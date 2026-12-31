/*
Technitium DNS Server
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.ResourceRecords;
using DnsServerCore.Dns.Trees;
using DnsServerCore.Dns.Zones;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DnsServerCore.Dns.ZoneManagers
{
    public sealed class AuthZoneManager : IDisposable
    {
        #region events

        public event EventHandler<SecondaryCatalogEventArgs> SecondaryCatalogZoneAdded;
        public event EventHandler<SecondaryCatalogEventArgs> SecondaryCatalogZoneRemoved;

        #endregion

        #region variables

        readonly DnsServer _dnsServer;

        string _serverDomain;
        readonly List<string> _knownServerDomains = new List<string>(2); //names already written into SOA/NS; guarded by _updateServerDomainLock
        uint _defaultRecordTtl = 3600;
        uint _defaultNsRecordTtl = 14400;
        uint _defaultSoaRecordTtl = 900;
        bool _useSoaSerialDateScheme;
        uint _minSoaRefresh = 300;
        uint _minSoaRetry = 300;

        readonly AuthZoneTree _root = new AuthZoneTree();

        readonly List<AuthZoneInfo> _zoneIndex = new List<AuthZoneInfo>(10);
        readonly List<AuthZoneInfo> _catalogZoneIndex = new List<AuthZoneInfo>(2);
        readonly ReaderWriterLockSlim _zoneIndexLock = new ReaderWriterLockSlim();

        readonly Lock _saveLock = new Lock();
        readonly Lock _updateServerDomainLock = new Lock();
        readonly Dictionary<string, object> _pendingSaveZones = new Dictionary<string, object>();
        readonly Timer _saveTimer;
        const int SAVE_TIMER_INITIAL_INTERVAL = 5000;

        volatile int _updateServerDomainId;

        #endregion

        #region constructor

        public AuthZoneManager(DnsServer dnsServer)
        {
            _dnsServer = dnsServer;

            _serverDomain = _dnsServer.ServerDomain;

            if (!string.IsNullOrEmpty(_serverDomain))
                _knownServerDomains.Add(_serverDomain);

            _saveTimer = new Timer(delegate (object state)
            {
                lock (_saveLock)
                {
                    List<string> failedZones = new List<string>();

                    foreach (KeyValuePair<string, object> pendingSaveZone in _pendingSaveZones)
                    {
                        try
                        {
                            SaveZoneFileInternal(pendingSaveZone.Key);
                        }
                        catch (Exception ex)
                        {
                            _dnsServer.LogManager.Write(ex);

                            failedZones.Add(pendingSaveZone.Key);
                        }
                    }

                    _pendingSaveZones.Clear();

                    foreach (string zoneName in failedZones)
                        _pendingSaveZones.TryAdd(zoneName, null);

                    if (_pendingSaveZones.Count > 0)
                        _saveTimer.Change(SAVE_TIMER_INITIAL_INTERVAL, Timeout.Infinite);
                }
            });
        }

        #endregion

        #region IDisposable

        bool _disposed;

        private void Dispose(bool disposing)
        {
            if (_disposed)
                return;

            if (disposing)
            {
                lock (_saveLock)
                {
                    _saveTimer?.Dispose();

                    try
                    {
                        foreach (KeyValuePair<string, object> pendingSaveZone in _pendingSaveZones)
                        {
                            try
                            {
                                SaveZoneFileInternal(pendingSaveZone.Key);
                            }
                            catch (Exception ex)
                            {
                                _dnsServer.LogManager.Write(ex);
                            }
                        }
                    }
                    finally
                    {
                        _pendingSaveZones.Clear();
                    }
                }

                foreach (AuthZoneNode zoneNode in _root)
                    zoneNode.Dispose();

                _zoneIndexLock.Dispose();
            }

            _disposed = true;
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        #endregion

        #region zone file serialization and loading

        public void LoadAllZoneFiles()
        {
            string zonesFolder = Path.Combine(_dnsServer.ConfigFolder, "zones");
            if (!Directory.Exists(zonesFolder))
                Directory.CreateDirectory(zonesFolder);

            //move zone files to new folder
            {
                string[] oldZoneFiles = Directory.GetFiles(_dnsServer.ConfigFolder, "*.zone", SearchOption.TopDirectoryOnly);

                foreach (string oldZoneFile in oldZoneFiles)
                    File.Move(oldZoneFile, Path.Combine(zonesFolder, Path.GetFileName(oldZoneFile)));
            }

            //remove old internal zones files
            {
                string[] oldZoneFiles = ["localhost.zone", "1.0.0.127.in-addr.arpa.zone", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.zone"];

                foreach (string oldZoneFile in oldZoneFiles)
                {
                    string filePath = Path.Combine(zonesFolder, oldZoneFile);

                    if (File.Exists(filePath))
                    {
                        try
                        {
                            File.Delete(filePath);
                        }
                        catch
                        { }
                    }
                }
            }

            //flush existing zones
            Flush();

            //load zone files
            _zoneIndexLock.EnterWriteLock();
            try
            {
                string[] zoneFiles = Directory.GetFiles(zonesFolder, "*.zone", SearchOption.TopDirectoryOnly);

                foreach (string zoneFile in zoneFiles)
                {
                    try
                    {
                        using (FileStream fS = new FileStream(zoneFile, FileMode.Open, FileAccess.Read))
                        {
                            AuthZoneInfo zoneInfo = LoadZoneFrom(fS, File.GetLastWriteTimeUtc(fS.SafeFileHandle));
                            _zoneIndex.Add(zoneInfo);

                            if (zoneInfo.Type == AuthZoneType.Catalog)
                                _catalogZoneIndex.Add(zoneInfo);
                        }

                        _dnsServer.LogManager.Write("DNS Server successfully loaded zone file: " + zoneFile);
                    }
                    catch (Exception ex)
                    {
                        _dnsServer.LogManager.Write("DNS Server failed to load zone file: " + zoneFile, ex);
                    }
                }

                _zoneIndex.Sort();
                _catalogZoneIndex.Sort();
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }
        }

        private void SaveZoneFileInternal(string zoneName)
        {
            zoneName = zoneName.ToLowerInvariant();

            string tmpZoneFile = Path.Combine(_dnsServer.ConfigFolder, "zones", zoneName + ".tmp");
            string zoneFile = Path.Combine(_dnsServer.ConfigFolder, "zones", zoneName + ".zone");

            using (FileStream fS = new FileStream(tmpZoneFile, FileMode.Create, FileAccess.Write))
            {
                WriteZoneTo(zoneName, fS);

                if (fS.Position == 0)
                {
                    //zone was not found
                    fS.Dispose();

                    try
                    {
                        File.Delete(tmpZoneFile);
                    }
                    catch (Exception ex)
                    {
                        _dnsServer.LogManager.Write(ex);
                    }

                    return;
                }
            }

            File.Move(tmpZoneFile, zoneFile, true);

            _dnsServer.LogManager.Write("Saved zone file for domain: " + (zoneName == "" ? "<root>" : zoneName));
        }

        public void SaveZoneFile(string zoneName)
        {
            zoneName = zoneName.ToLowerInvariant();

            lock (_saveLock)
            {
                if (!_pendingSaveZones.TryAdd(zoneName, null))
                    return;

                if (_pendingSaveZones.Count == 1)
                    _saveTimer.Change(SAVE_TIMER_INITIAL_INTERVAL, Timeout.Infinite);
            }
        }

        private void FlushZoneFileBeforeConversion(string zoneName)
        {
            zoneName = zoneName.ToLowerInvariant();

            lock (_saveLock)
            {
                _pendingSaveZones.Remove(zoneName);
                SaveZoneFileInternal(zoneName);
            }
        }

        private void RelinkRestoredCatalogMember(string memberZoneName, string catalogZoneName)
        {
            AuthZoneInfo restored = GetAuthZoneInfo(memberZoneName);
            if ((restored is null) || (restored.ApexZone is null))
                return;

            if (restored.ApexZone.CatalogZoneName is not null)
                return;

            restored.ApexZone.CatalogZoneName = catalogZoneName;
            SaveZoneFile(restored.Name);
        }

        private void AlignCatalogMemberZoneType(CatalogZone catalogZone, string memberZoneName, AuthZoneType zoneType)
        {
            try
            {
                catalogZone.SetZoneTypeProperty(memberZoneName, zoneType);
                SaveZoneFile(catalogZone.Name);
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write(ex);
            }
        }

        private void ClearPendingZoneSave(string zoneName, string tmpZoneFile)
        {
            zoneName = zoneName.ToLowerInvariant();

            lock (_saveLock)
            {
                _pendingSaveZones.Remove(zoneName);
            }

            try
            {
                if (File.Exists(tmpZoneFile))
                    File.Delete(tmpZoneFile);
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write(ex);
            }
        }

        private static uint GetMinExpiryTtlFor(IReadOnlyList<DnsResourceRecord> records)
        {
            uint minExpiryTtl = 0u;

            foreach (DnsResourceRecord record in records)
            {
                GenericRecordInfo recordInfo = record.GetAuthGenericRecordInfo();
                if (recordInfo.ExpiryTtl > 0u)
                {
                    uint pendingExpiryTtl = recordInfo.GetPendingExpiryTtl();
                    if (pendingExpiryTtl == 0)
                    {
                        //expired record found; set 10 sec ttl for timer to delete it
                        minExpiryTtl = 10;
                    }
                    else
                    {
                        if (minExpiryTtl == 0u)
                            minExpiryTtl = pendingExpiryTtl;
                        else
                            minExpiryTtl = Math.Min(minExpiryTtl, pendingExpiryTtl);
                    }
                }
            }

            return minExpiryTtl;
        }

        //RFC 4035: ANAME/ALIAS/APP synthesis cannot be signed — refuse loading them into DNSSEC-signed zones
        static void RejectUnsupportedSynthesisInSignedZoneRecords(IReadOnlyList<DnsResourceRecord> records)
        {
            bool hasDnsKey = false;
            DnsResourceRecordType unsupportedType = DnsResourceRecordType.Unknown;

            foreach (DnsResourceRecord record in records)
            {
                switch (record.Type)
                {
                    case DnsResourceRecordType.DNSKEY:
                        hasDnsKey = true;
                        break;

                    case DnsResourceRecordType.ANAME:
                    case DnsResourceRecordType.ALIAS:
                    case DnsResourceRecordType.APP:
                        unsupportedType = record.Type;
                        break;
                }
            }

            if (hasDnsKey && (unsupportedType != DnsResourceRecordType.Unknown))
                throw new DnsServerException("The record type [" + unsupportedType.ToString() + "] is not supported by DNSSEC signed primary zones.");
        }

        void RejectUnsupportedSynthesisForIncrementalTransfer(string zoneName, IReadOnlyList<IncrementalDifference> differences)
        {
            List<DnsResourceRecord> projected = new List<DnsResourceRecord>();
            ListAllZoneRecords(zoneName, projected);

            foreach (IncrementalDifference difference in differences)
            {
                foreach (DnsResourceRecord deleted in difference.DeletedRecords)
                {
                    for (int i = projected.Count - 1; i >= 0; i--)
                    {
                        if (projected[i].Equals(deleted))
                        {
                            projected.RemoveAt(i);
                            break;
                        }
                    }
                }

                projected.AddRange(difference.AddedRecords);
            }

            RejectUnsupportedSynthesisInSignedZoneRecords(projected);
        }

        internal void LoadAndInitZone(AuthZoneInfo zoneInfo, IReadOnlyList<DnsResourceRecord> records)
        {
            ApexZone apexZone = zoneInfo.ApexZone;
            List<DnsResourceRecord> recordsMovedToChild = new List<DnsResourceRecord>();
            List<string> childZonesToSave = new List<string>();
            List<KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>> namesForChildZones = new List<KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>>();

            RejectUnsupportedSynthesisInSignedZoneRecords(records);

            //load records
            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> zoneEntry in DnsResourceRecord.GroupRecords(records))
            {
                if (apexZone.Name.Equals(zoneEntry.Key, StringComparison.OrdinalIgnoreCase))
                {
                    AuthZone.RejectProhibitedRrsets(zoneEntry.Key, true, zoneEntry.Value.Keys);

                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in zoneEntry.Value)
                        apexZone.LoadRecords(rrsetEntry.Key, rrsetEntry.Value);
                }
                else
                {
                    ValidateIfDomainBelongsToZone(apexZone.Name, zoneEntry.Key);

                    if (IsNameInChildZone(apexZone.Name, zoneEntry.Key))
                    {
                        if ((apexZone is PrimaryZone) || (apexZone is ForwarderZone))
                        {
                            //A later illegal name must not leave this record in a child zone the failed load does not remove.
                            RejectLoadedNameForChildZone(zoneEntry.Key, zoneEntry.Value);
                            namesForChildZones.Add(new KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>(zoneEntry.Key, zoneEntry.Value));
                        }

                        continue;
                    }

                    if (_root.TryGet(apexZone.Name, zoneEntry.Key, out AuthZone existingZone) && (existingZone is SubDomainZone existingSubDomainZone) && !existingSubDomainZone.AuthoritativeZone.Name.Equals(apexZone.Name, StringComparison.OrdinalIgnoreCase))
                        continue; //name was already loaded for another zone

                    AuthZone.RejectProhibitedRrsets(zoneEntry.Key, false, zoneEntry.Value.Keys);

                    AuthZone authZone = GetOrAddSubDomainZone(apexZone.Name, zoneEntry.Key);

                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in zoneEntry.Value)
                        authZone.LoadRecords(rrsetEntry.Key, rrsetEntry.Value);

                    if (authZone is SubDomainZone subDomainZone)
                        subDomainZone.AutoUpdateState();
                }
            }

            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> childName in namesForChildZones)
                GiveLoadedNameToChildZone(childName.Key, childName.Value, recordsMovedToChild, childZonesToSave);

            //update dnssec status
            apexZone.UpdateDnssecStatus();

            if (recordsMovedToChild.Count > 0)
            {
                apexZone.PublishRemovedRecords(recordsMovedToChild);

                foreach (string childZoneName in childZonesToSave)
                    SaveZoneFile(childZoneName);
            }

            //init zone
            switch (zoneInfo.Type)
            {
                case AuthZoneType.Primary:
                    {
                        apexZone.TriggerNotify();

                        uint minExpiryTtl = GetMinExpiryTtlFor(records);
                        if (minExpiryTtl > 0u)
                            apexZone.StartRecordExpiryTimer(minExpiryTtl);
                    }
                    break;

                case AuthZoneType.Secondary:
                    {
                        SecondaryZone secondary = apexZone as SecondaryZone;

                        DnsResourceRecord soaRecord = secondary.GetRecords(DnsResourceRecordType.SOA)[0];
                        SOARecordInfo soaInfo = soaRecord.GetAuthSOARecordInfo();
                        if (soaInfo.Version == 1)
                        {
                            secondary.PrimaryNameServerAddresses = DnsServer.NormalizeNameServerAddresses(soaInfo.PrimaryNameServers, _dnsServer.AllowInsecureDohUpstreams);
                            try
                            {
                                secondary.PrimaryZoneTransferProtocol = soaInfo.ZoneTransferProtocol;
                            }
                            catch (NotSupportedException)
                            {
                                secondary.PrimaryZoneTransferProtocol = DnsTransportProtocol.Tcp;
                            }
                            secondary.PrimaryZoneTransferTsigKeyName = soaInfo.TsigKeyName;
                        }

                        secondary.TriggerNotify();
                        secondary.TriggerRefresh();
                    }
                    break;

                case AuthZoneType.Stub:
                    {
                        StubZone stub = apexZone as StubZone;

                        DnsResourceRecord soaRecord = stub.GetRecords(DnsResourceRecordType.SOA)[0];
                        SOARecordInfo soaInfo = soaRecord.GetAuthSOARecordInfo();
                        if (soaInfo.Version == 1)
                            stub.PrimaryNameServerAddresses = StubZone.NormalizePrimaryNameServerAddresses(soaInfo.PrimaryNameServers, _dnsServer.AllowInsecureDohUpstreams);

                        stub.TriggerRefresh();
                    }
                    break;

                case AuthZoneType.Forwarder:
                    {
                        IReadOnlyList<DnsResourceRecord> soaRecords = apexZone.GetRecords(DnsResourceRecordType.SOA);
                        if (soaRecords.Count == 0)
                            (apexZone as ForwarderZone).InitZone();

                        apexZone.TriggerNotify();

                        uint minExpiryTtl = GetMinExpiryTtlFor(records);
                        if (minExpiryTtl > 0u)
                            apexZone.StartRecordExpiryTimer(minExpiryTtl);
                    }
                    break;

                case AuthZoneType.SecondaryForwarder:
                    {
                        (apexZone as SecondaryZone).TriggerRefresh();
                    }
                    break;

                case AuthZoneType.Catalog:
                    {
                        (apexZone as CatalogZone).BuildMembersIndex();
                        apexZone.TriggerNotify();

                        uint minExpiryTtl = GetMinExpiryTtlFor(records);
                        if (minExpiryTtl > 0u)
                            apexZone.StartRecordExpiryTimer(minExpiryTtl);
                    }
                    break;

                case AuthZoneType.SecondaryCatalog:
                    {
                        SecondaryCatalogZone secondaryCatalogZone = apexZone as SecondaryCatalogZone;
                        secondaryCatalogZone.BuildMembersIndex();
                        secondaryCatalogZone.EnsureCatalogStateAfterLoad();
                        secondaryCatalogZone.TriggerRefresh();
                    }
                    break;
            }
        }

        public AuthZoneInfo LoadZoneFrom(Stream s, DateTime lastModified)
        {
            if (Encoding.ASCII.GetString(s.ReadExactly(2)) != "DZ")
                throw new InvalidDataException("DnsServer zone file format is invalid.");

            BinaryReader bR = new BinaryReader(s);

            switch (bR.ReadByte())
            {
                case 2:
                    {
                        DnsResourceRecord[] records = new DnsResourceRecord[bR.ReadInt32()];
                        if (records.Length == 0)
                            throw new InvalidDataException("Zone does not contain SOA record.");

                        DnsResourceRecord soaRecord = null;

                        for (int i = 0; i < records.Length; i++)
                        {
                            records[i] = new DnsResourceRecord(s);

                            if (records[i].Type == DnsResourceRecordType.SOA)
                                soaRecord = records[i];
                        }

                        if (soaRecord == null)
                            throw new InvalidDataException("Zone does not contain SOA record.");

                        //make zone info
                        AuthZoneType zoneType;
                        if (_dnsServer.ServerDomain.Equals((soaRecord.RDATA as DnsSOARecordData).PrimaryNameServer, StringComparison.OrdinalIgnoreCase))
                            zoneType = AuthZoneType.Primary;
                        else
                            zoneType = AuthZoneType.Stub;

                        AuthZoneInfo zoneInfo = new AuthZoneInfo(records[0].Name, zoneType, false);

                        //create zone
                        ApexZone apexZone = CreateEmptyApexZone(zoneInfo);
                        zoneInfo = new AuthZoneInfo(apexZone);

                        try
                        {
                            //load and init zone
                            LoadAndInitZone(zoneInfo, records);
                        }
                        catch
                        {
                            RemoveFailedApexZone(zoneInfo);
                            throw;
                        }

                        return zoneInfo;
                    }

                case 3:
                    {
                        bool zoneDisabled = bR.ReadBoolean();
                        DnsResourceRecord[] records = new DnsResourceRecord[bR.ReadInt32()];
                        if (records.Length == 0)
                            throw new InvalidDataException("Zone does not contain SOA record.");

                        DnsResourceRecord soaRecord = null;

                        for (int i = 0; i < records.Length; i++)
                        {
                            records[i] = new DnsResourceRecord(s);
                            records[i].Tag = AuthRecordInfo.ReadGenericRecordInfoFrom(bR, records[i].Type);

                            if (records[i].Type == DnsResourceRecordType.SOA)
                                soaRecord = records[i];
                        }

                        if (soaRecord == null)
                            throw new InvalidDataException("Zone does not contain SOA record.");

                        //make zone info
                        AuthZoneType zoneType;
                        if (_dnsServer.ServerDomain.Equals((soaRecord.RDATA as DnsSOARecordData).PrimaryNameServer, StringComparison.OrdinalIgnoreCase))
                            zoneType = AuthZoneType.Primary;
                        else
                            zoneType = AuthZoneType.Stub;

                        AuthZoneInfo zoneInfo = new AuthZoneInfo(records[0].Name, zoneType, zoneDisabled);

                        //create zone
                        ApexZone apexZone = CreateEmptyApexZone(zoneInfo);
                        zoneInfo = new AuthZoneInfo(apexZone);

                        try
                        {
                            //load and init zone
                            LoadAndInitZone(zoneInfo, records);
                        }
                        catch
                        {
                            RemoveFailedApexZone(zoneInfo);
                            throw;
                        }

                        return zoneInfo;
                    }

                case 4:
                    {
                        //read zone info
                        AuthZoneInfo zoneInfo = new AuthZoneInfo(bR, lastModified);

                        //create zone
                        ApexZone apexZone = CreateEmptyApexZone(zoneInfo);
                        zoneInfo = new AuthZoneInfo(apexZone);

                        try
                        {
                            //read all zone records
                            DnsResourceRecord[] records = new DnsResourceRecord[bR.ReadInt32()];
                            if (records.Length < 1)
                                throw new InvalidDataException("Failed to load DNS zone file: the zone file does not contain any records.");

                            for (int i = 0; i < records.Length; i++)
                            {
                                records[i] = new DnsResourceRecord(s);
                                records[i].Tag = AuthRecordInfo.ReadGenericRecordInfoFrom(bR, records[i].Type);
                            }

                            //load and init zone
                            LoadAndInitZone(zoneInfo, records);
                        }
                        catch
                        {
                            RemoveFailedApexZone(zoneInfo);
                            throw;
                        }

                        return zoneInfo;
                    }

                default:
                    throw new InvalidDataException("DNS Zone file version not supported.");
            }
        }

        public void WriteZoneTo(string zoneName, Stream s)
        {
            AuthZoneInfo zoneInfo = GetAuthZoneInfo(zoneName, true);
            if (zoneInfo is null)
                return;

            //serialize zone
            BinaryWriter bW = new BinaryWriter(s);

            bW.Write(Encoding.ASCII.GetBytes("DZ")); //format
            bW.Write((byte)4); //version

            //write zone info
            zoneInfo.WriteTo(bW);

            //write all zone records
            List<DnsResourceRecord> records = new List<DnsResourceRecord>();
            ListAllZoneRecords(zoneInfo.Name, records);

            bW.Write(records.Count);

            foreach (DnsResourceRecord record in records)
            {
                record.WriteTo(s);
                record.GetAuthGenericRecordInfo().WriteTo(bW);
            }
        }

        #endregion

        #region internal

        internal void TriggerUpdateServerDomain(bool useBlockingAnswerTtl = false)
        {
            int id = RandomNumberGenerator.GetInt32(int.MaxValue);
            _updateServerDomainId = id;

            ThreadPool.QueueUserWorkItem(delegate (object state)
            {
                lock (_updateServerDomainLock)
                {
                    while (true)
                    {
                        int runId = _updateServerDomainId;
                        string serverDomain = _dnsServer.ServerDomain;
                        bool superseded = false;
                        bool failed = false;

                        //record the name before writing so a throw still leaves it matchable
                        if (!MatchesServerDomain(serverDomain, _knownServerDomains))
                            _knownServerDomains.Add(serverDomain);

                        try
                        {
                            IReadOnlyList<AuthZoneInfo> zones = GetAllZones();

                            foreach (AuthZoneInfo zone in zones)
                            {
                                if (_updateServerDomainId != runId)
                                {
                                    superseded = true;
                                    break;
                                }

                                if (zone.Type != AuthZoneType.Primary)
                                    continue;

                                try
                                {
                                    DnsResourceRecord record = zone.ApexZone.GetRecords(DnsResourceRecordType.SOA)[0];
                                    DnsSOARecordData soa = record.RDATA as DnsSOARecordData;

                                    if (!MatchesServerDomain(soa.PrimaryNameServer, _knownServerDomains))
                                        continue;

                                    uint ttl;
                                    uint minimum;

                                    if (useBlockingAnswerTtl)
                                    {
                                        ttl = _dnsServer.BlockingAnswerTtl;
                                        minimum = ttl;
                                    }
                                    else
                                    {
                                        ttl = record.TTL;
                                        minimum = soa.Minimum;
                                    }

                                    SetRecord(zone.Name, new DnsResourceRecord(record.Name, record.Type, DnsClass.IN, ttl, new DnsSOARecordData(serverDomain, soa.ResponsiblePerson, soa.Serial, soa.Refresh, soa.Retry, soa.Expire, minimum)) { Tag = record.Tag }); //preserve record info (serial date scheme, comments)

                                    //update NS records
                                    IReadOnlyList<DnsResourceRecord> nsResourceRecords = zone.ApexZone.GetRecords(DnsResourceRecordType.NS);

                                    foreach (DnsResourceRecord nsResourceRecord in nsResourceRecords)
                                    {
                                        string nameServer = (nsResourceRecord.RDATA as DnsNSRecordData).NameServer;

                                        //the new name is already recorded, so skip an NS that was renamed and keep looking for the previous name
                                        if (nameServer.Equals(serverDomain, StringComparison.OrdinalIgnoreCase))
                                            continue;

                                        if (MatchesServerDomain(nameServer, _knownServerDomains))
                                        {
                                            UpdateRecord(zone.Name, nsResourceRecord, CreateRenamedNameServerRecord(nsResourceRecord, nameServer, serverDomain));
                                            break;
                                        }
                                    }

                                    //save zone file
                                    SaveZoneFile(zone.Name);
                                }
                                catch (Exception ex)
                                {
                                    //one zone must not abandon the rest, or leave its new name unmatched on the next rename
                                    _dnsServer.LogManager.Write(ex);
                                    failed = true;
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            _dnsServer.LogManager.Write(ex);
                            failed = true;
                        }

                        if (superseded || (_updateServerDomainId != runId))
                            continue; //a newer domain was saved while this pass was writing; rewrite again so every zone converges

                        if (!failed)
                        {
                            _serverDomain = serverDomain;
                            _knownServerDomains.Clear();

                            if (!string.IsNullOrEmpty(serverDomain))
                                _knownServerDomains.Add(serverDomain);
                        }

                        return;
                    }
                }
            });
        }

        private static DnsResourceRecord CreateRenamedNameServerRecord(DnsResourceRecord nsResourceRecord, string previousName, string serverDomain)
        {
            DnsResourceRecord newRecord = new DnsResourceRecord(nsResourceRecord.Name, nsResourceRecord.Type, nsResourceRecord.Class, nsResourceRecord.TTL, new DnsNSRecordData(serverDomain));
            NSRecordInfo oldInfo = nsResourceRecord.GetAuthNSRecordInfo();
            NSRecordInfo newInfo = newRecord.GetAuthNSRecordInfo();

            newInfo.Disabled = oldInfo.Disabled;
            newInfo.Comments = oldInfo.Comments;
            newInfo.LastModified = oldInfo.LastModified;
            newInfo.ExpiryTtl = oldInfo.ExpiryTtl;
            newInfo.LastUsedOn = oldInfo.LastUsedOn;

            if (oldInfo.GlueRecords is not null)
            {
                DnsResourceRecord[] glueRecords = new DnsResourceRecord[oldInfo.GlueRecords.Count];

                for (int i = 0; i < glueRecords.Length; i++)
                {
                    DnsResourceRecord glueRecord = oldInfo.GlueRecords[i];

                    if (glueRecord.Name.Equals(previousName, StringComparison.OrdinalIgnoreCase))
                        glueRecords[i] = new DnsResourceRecord(serverDomain, glueRecord.Type, glueRecord.Class, glueRecord.TTL, glueRecord.RDATA);
                    else
                        glueRecords[i] = glueRecord;
                }

                newInfo.GlueRecords = glueRecords;
            }

            return newRecord;
        }

        private static bool MatchesServerDomain(string nameServer, List<string> previousDomains)
        {
            foreach (string previousDomain in previousDomains)
            {
                if (nameServer.Equals(previousDomain, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        internal static string GetParentZone(string domain)
        {
            int i = domain.IndexOf('.');
            if (i > -1)
                return domain.Substring(i + 1);

            //dont return root zone
            return null;
        }

        internal static bool DomainBelongsToZone(string zoneName, string domain)
        {
            return domain.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || domain.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase) || (zoneName.Length == 0);
        }

        internal static void ValidateIfDomainBelongsToZone(string zoneName, string domain)
        {
            if (!DomainBelongsToZone(zoneName, domain))
                throw new DnsServerException("The domain name '" + domain + "' does not belong to the zone: " + zoneName);
        }

        #endregion

        #region auth zone tree methods

        private ApexZone CreateEmptyApexZone(AuthZoneInfo zoneInfo)
        {
            ApexZone apexZone;

            switch (zoneInfo.Type)
            {
                case AuthZoneType.Primary:
                    apexZone = new PrimaryZone(_dnsServer, zoneInfo);
                    break;

                case AuthZoneType.Secondary:
                    apexZone = new SecondaryZone(_dnsServer, zoneInfo);
                    break;

                case AuthZoneType.Stub:
                    apexZone = new StubZone(_dnsServer, zoneInfo);
                    break;

                case AuthZoneType.Forwarder:
                    apexZone = new ForwarderZone(_dnsServer, zoneInfo);
                    break;

                case AuthZoneType.SecondaryForwarder:
                    apexZone = new SecondaryForwarderZone(_dnsServer, zoneInfo);
                    break;

                case AuthZoneType.Catalog:
                    apexZone = new CatalogZone(_dnsServer, zoneInfo);
                    break;

                case AuthZoneType.SecondaryCatalog:
                    SecondaryCatalogZone secondaryCatalogZone = new SecondaryCatalogZone(_dnsServer, zoneInfo);
                    secondaryCatalogZone.ZoneAdded += SecondaryCatalogZoneAdded;
                    secondaryCatalogZone.ZoneRemoved += SecondaryCatalogZoneRemoved;

                    apexZone = secondaryCatalogZone;
                    break;

                default:
                    throw new InvalidDataException("DNS zone type not supported.");
            }

            if (_root.TryAdd(apexZone))
                return apexZone;

            throw new DnsServerException("Zone already exists: " + zoneInfo.DisplayName);
        }

        private void RemoveFailedApexZone(AuthZoneInfo zoneInfo)
        {
            //removes a partially loaded apex zone from the zone tree only; the zone was never added to the zone index
            //and the caller holds the non-recursive _zoneIndexLock write lock so DeleteZone() must not be used here
            if (_root.TryRemove(zoneInfo.Name, out ApexZone removedApexZone))
                removedApexZone.Dispose();
        }

        private bool IsNameInChildZone(string zoneName, string domain)
        {
            _ = _root.FindZone(domain, out _, out _, out ApexZone apexZone, out _);

            if ((apexZone is null) || zoneName.Equals(apexZone.Name, StringComparison.OrdinalIgnoreCase))
                return false;

            if (domain.Equals(apexZone.Name, StringComparison.OrdinalIgnoreCase))
                return false; //NS and DS at the cut belong to the parent

            if (!_root.TryGet(zoneName, out _))
                return false;

            if (zoneName.Length == 0)
                return true;

            return domain.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase);
        }

        private void RejectLoadedNameForChildZone(string domain, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> rrsets)
        {
            _ = _root.FindZone(domain, out _, out _, out ApexZone childZone, out _);

            if ((childZone is null) || domain.Equals(childZone.Name, StringComparison.OrdinalIgnoreCase))
                return;

            if ((childZone is not PrimaryZone) && (childZone is not ForwarderZone))
                return;

            if (!TryGetAuthZone(childZone.Name, domain, out _))
                AuthZone.RejectProhibitedRrsets(domain, false, rrsets.Keys);
        }

        private void GiveLoadedNameToChildZone(string domain, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> rrsets, List<DnsResourceRecord> recordsMovedToChild, List<string> childZonesToSave)
        {
            _ = _root.FindZone(domain, out _, out _, out ApexZone childZone, out _);

            if ((childZone is null) || domain.Equals(childZone.Name, StringComparison.OrdinalIgnoreCase))
                return;

            if ((childZone is not PrimaryZone) && (childZone is not ForwarderZone))
                return;

            if (!TryGetAuthZone(childZone.Name, domain, out _))
            {
                AuthZone.RejectProhibitedRrsets(domain, false, rrsets.Keys);

                AuthZone authZone;

                try
                {
                    authZone = GetOrAddSubDomainZone(childZone.Name, domain);
                }
                catch (DnsServerException)
                {
                    return;
                }

                foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in rrsets)
                    authZone.LoadRecords(rrsetEntry.Key, rrsetEntry.Value);

                if (authZone is SubDomainZone subDomainZone)
                    subDomainZone.AutoUpdateState();

                List<DnsResourceRecord> adoptedRecords = new List<DnsResourceRecord>();

                foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in rrsets)
                    adoptedRecords.AddRange(rrsetEntry.Value);

                childZone.ScheduleAdoptedRecordExpiry(adoptedRecords);

                bool childAlreadyQueued = false;

                foreach (string childZoneName in childZonesToSave)
                {
                    if (childZoneName.Equals(childZone.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        childAlreadyQueued = true;
                        break;
                    }
                }

                if (!childAlreadyQueued)
                    childZonesToSave.Add(childZone.Name);
            }

            foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in rrsets)
                recordsMovedToChild.AddRange(rrsetEntry.Value);
        }

        internal AuthZone GetOrAddSubDomainZone(string zoneName, string domain)
        {
            AuthZone authZone = _root.GetOrAddSubDomainZone(zoneName, domain, delegate ()
            {
                //ensure domain name is in zone's bailiwick before adding
                _ = _root.FindZone(domain, out _, out _, out ApexZone apexZone, out _);

                if (apexZone is null)
                    throw new DnsServerException("No such zone was found for: " + domain);

                if (!zoneName.Equals(apexZone.Name, StringComparison.OrdinalIgnoreCase))
                {
                    bool nameIsChildApex = domain.Equals(apexZone.Name, StringComparison.OrdinalIgnoreCase);

                    if (!_root.TryGet(zoneName, out apexZone))
                        throw new DnsServerException("No such zone was found for: " + domain);

                    if (!nameIsChildApex)
                    {
                        string subdomain;

                        if (zoneName.Length == 0)
                            subdomain = domain;
                        else if (domain.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase))
                            subdomain = domain.Substring(0, domain.Length - zoneName.Length - 1);
                        else
                            throw new DnsServerException("The domain name '" + domain + "' does not belong to the zone: " + zoneName);

                        if (subdomain.Contains('.', StringComparison.Ordinal))
                            throw new DnsServerException("The domain name '" + domain + "' does not belong to the zone: " + zoneName); //domain name falls into child zone's bailiwick
                    }
                    else if ((zoneName.Length > 0) && !domain.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new DnsServerException("The domain name '" + domain + "' does not belong to the zone: " + zoneName);
                    }
                }

                if (apexZone is PrimaryZone primaryZone)
                    return new PrimarySubDomainZone(primaryZone, domain);
                else if (apexZone is SecondaryCatalogZone secondaryCatalogZone)
                    return new SecondaryCatalogSubDomainZone(secondaryCatalogZone, domain);
                else if (apexZone is SecondaryZone secondaryZone)
                    return new SecondarySubDomainZone(secondaryZone, domain);
                else if (apexZone is CatalogZone catalogZone)
                    return new CatalogSubDomainZone(catalogZone, domain);
                else if (apexZone is ForwarderZone forwarderZone)
                    return new ForwarderSubDomainZone(forwarderZone, domain);

                throw new DnsServerException("Zone cannot have sub domains.");
            });

            if (authZone is SubDomainZone subDomainZone && !subDomainZone.AuthoritativeZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                throw new DnsServerException("The domain name '" + domain + "' does not belong to the zone: " + zoneName); //domain name falls into child zone's bailiwick

            return authZone;
        }

        internal IReadOnlyList<AuthZone> GetApexZoneWithSubDomainZones(string zoneName)
        {
            return _root.GetApexZoneWithSubDomainZones(zoneName);
        }

        public AuthZoneInfo GetAuthZoneInfo(string zoneName, bool loadHistory = false)
        {
            if (!DnsClient.IsDomainNameValid(zoneName))
                throw new ArgumentException("Invalid domain name was specified.", nameof(zoneName));

            if (_root.TryGet(zoneName, out AuthZoneNode authZoneNode) && (authZoneNode.ApexZone is not null))
                return new AuthZoneInfo(authZoneNode.ApexZone, loadHistory);

            return null;
        }

        public AuthZoneInfo FindAuthZoneInfo(string domain, bool loadHistory = false)
        {
            if (!DnsClient.IsDomainNameValid(domain))
                throw new ArgumentException("Invalid domain name was specified.", nameof(domain));

            _ = _root.FindZone(domain, out _, out _, out ApexZone apexZone, out _);
            if (apexZone is null)
                return null;

            return new AuthZoneInfo(apexZone, loadHistory);
        }

        internal ApexZone FindApexZone(string domain)
        {
            _ = _root.FindZone(domain, out _, out _, out ApexZone apexZone, out _);
            return apexZone;
        }

        internal AuthZone GetAuthZone(string zoneName, string domain)
        {
            AuthZone authZone = _root.GetAuthZone(zoneName, domain);

            if (authZone is not SubDomainZone subDomainZone || subDomainZone.AuthoritativeZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                return authZone;

            return null;
        }

        private bool TryGetAuthZone(string zoneName, string domain, out AuthZone authZone)
        {
            return _root.TryGet(zoneName, domain, out authZone) && (authZone is not SubDomainZone subDomainZone || subDomainZone.AuthoritativeZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase));
        }

        internal ApexZone GetApexZone(string zoneName)
        {
            return _root.GetApexZone(zoneName);
        }

        public bool NameExists(string zoneName, string domain)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            return TryGetAuthZone(zoneName, domain, out _);
        }

        public bool EnabledNameExists(string zoneName, string domain)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (!TryGetAuthZone(zoneName, domain, out AuthZone authZone))
                return false;

            foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in authZone.Entries)
            {
                foreach (DnsResourceRecord record in entry.Value)
                {
                    if (!record.GetAuthGenericRecordInfo().Disabled)
                        return true;
                }
            }

            return false;
        }

        public IReadOnlyList<DnsResourceRecord> GetEnabledRecords(string zoneName, string domain, DnsResourceRecordType type)
        {
            IReadOnlyList<DnsResourceRecord> records = GetRecords(zoneName, domain, type);

            bool recordDisabled = false;

            foreach (DnsResourceRecord record in records)
            {
                if (record.GetAuthGenericRecordInfo().Disabled)
                {
                    recordDisabled = true;
                    break;
                }
            }

            if (!recordDisabled)
                return records;

            List<DnsResourceRecord> enabledRecords = new List<DnsResourceRecord>(records.Count);

            foreach (DnsResourceRecord record in records)
            {
                if (!record.GetAuthGenericRecordInfo().Disabled)
                    enabledRecords.Add(record);
            }

            return enabledRecords;
        }

        internal AuthZone FindPreviousSubDomainZone(string zoneName, string domain)
        {
            return _root.FindPreviousSubDomainZone(zoneName, domain);
        }

        internal AuthZone FindNextSubDomainZone(string zoneName, string domain)
        {
            return _root.FindNextSubDomainZone(zoneName, domain);
        }

        public void ListSubDomains(string domain, List<string> subDomains)
        {
            _root.ListSubDomains(domain, subDomains);
        }

        internal bool SubDomainExistsFor(string zoneName, string domain)
        {
            return _root.SubDomainExistsFor(zoneName, domain);
        }

        internal void RemoveSubDomainZone(string domain, bool removeAllSubDomains = false)
        {
            _root.TryRemove(domain, out SubDomainZone _, removeAllSubDomains);
        }

        internal void Flush()
        {
            _zoneIndexLock.EnterWriteLock();
            try
            {
                foreach (AuthZoneNode zoneNode in _root)
                    zoneNode.Dispose();

                _root.Clear();
                _zoneIndex.Clear();
                _catalogZoneIndex.Clear();
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }
        }

        #endregion

        #region zone create / delete / convert / clone

        private static void ValidateZoneName(string zoneName)
        {
            if (zoneName.Contains('*'))
                throw new DnsWebServiceException("Domain name for a zone cannot contain wildcard character.");

            foreach (char invalidChar in Path.GetInvalidFileNameChars())
            {
                if (zoneName.Contains(invalidChar))
                    throw new DnsWebServiceException("The zone name contains an invalid character: " + invalidChar);
            }
        }

        internal AuthZoneInfo CreateSpecialPrimaryZone(string zoneName, DnsSOARecordData soaRecord, DnsNSRecordData ns)
        {
            PrimaryZone apexZone = new PrimaryZone(_dnsServer, zoneName, soaRecord, ns);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        internal void LoadSpecialPrimaryZones(IReadOnlyList<string> zoneNames, DnsSOARecordData soaRecord, DnsNSRecordData ns)
        {
            _zoneIndexLock.EnterWriteLock();
            try
            {
                foreach (string zoneName in zoneNames)
                {
                    PrimaryZone apexZone = new PrimaryZone(_dnsServer, zoneName, soaRecord, ns);

                    if (_root.TryAdd(apexZone))
                    {
                        AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                        _zoneIndex.Add(zoneInfo);
                    }
                }

                _zoneIndex.Sort();
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }
        }

        internal void LoadSpecialPrimaryZones(Func<string> getZoneName, DnsSOARecordData soaRecord, DnsNSRecordData ns)
        {
            _zoneIndexLock.EnterWriteLock();
            try
            {
                string zoneName;

                while (true)
                {
                    zoneName = getZoneName();
                    if (zoneName is null)
                        break;

                    PrimaryZone apexZone = new PrimaryZone(_dnsServer, zoneName, soaRecord, ns);

                    if (_root.TryAdd(apexZone))
                    {
                        AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                        _zoneIndex.Add(zoneInfo);
                    }
                }

                _zoneIndex.Sort();
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }
        }

        public AuthZoneInfo CreatePrimaryZone(string zoneName)
        {
            return CreatePrimaryZone(zoneName, _useSoaSerialDateScheme);
        }

        public AuthZoneInfo CreatePrimaryZone(string zoneName, bool useSoaSerialDateScheme)
        {
            ValidateZoneName(zoneName);

            PrimaryZone apexZone = new PrimaryZone(_dnsServer, zoneName, useSoaSerialDateScheme);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public Task<AuthZoneInfo> CreateSecondaryZoneAsync(string zoneName, string primaryNameServerAddresses = null, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null, bool validateZone = false, bool ignoreSoaFailure = false)
        {
            NameServerAddress[] primaryNameServers;

            if (string.IsNullOrEmpty(primaryNameServerAddresses))
                primaryNameServers = null;
            else
                primaryNameServers = primaryNameServerAddresses.Split(delegate (string address) { return NameServerAddress.Parse(address, _dnsServer.AllowInsecureDohUpstreams); }, ',');

            return CreateSecondaryZoneAsync(zoneName, primaryNameServers, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName, validateZone, ignoreSoaFailure);
        }

        public async Task<AuthZoneInfo> CreateSecondaryZoneAsync(string zoneName, IReadOnlyList<NameServerAddress> primaryNameServerAddresses = null, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null, bool validateZone = false, bool ignoreSoaFailure = false)
        {
            ValidateZoneName(zoneName);

            SecondaryZone apexZone = await SecondaryZone.CreateAsync(_dnsServer, zoneName, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName, validateZone, ignoreSoaFailure);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    apexZone.TriggerRefresh(0);

                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public Task<AuthZoneInfo> CreateStubZoneAsync(string zoneName, string primaryNameServerAddresses = null, bool ignoreSoaFailure = false)
        {
            NameServerAddress[] primaryNameServers;

            if (string.IsNullOrEmpty(primaryNameServerAddresses))
                primaryNameServers = null;
            else
                primaryNameServers = primaryNameServerAddresses.Split(delegate (string address) { return NameServerAddress.Parse(address, _dnsServer.AllowInsecureDohUpstreams); }, ',');

            return CreateStubZoneAsync(zoneName, primaryNameServers, ignoreSoaFailure);
        }

        public async Task<AuthZoneInfo> CreateStubZoneAsync(string zoneName, IReadOnlyList<NameServerAddress> primaryNameServerAddresses = null, bool ignoreSoaFailure = false)
        {
            ValidateZoneName(zoneName);

            StubZone apexZone = await StubZone.CreateAsync(_dnsServer, zoneName, primaryNameServerAddresses, ignoreSoaFailure);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    apexZone.TriggerRefresh(0);

                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public AuthZoneInfo CreateForwarderZone(string zoneName)
        {
            ValidateZoneName(zoneName);

            ForwarderZone apexZone = new ForwarderZone(_dnsServer, zoneName);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public AuthZoneInfo CreateForwarderZone(string zoneName, DnsTransportProtocol forwarderProtocol, string forwarder, bool dnssecValidation, DnsForwarderRecordProxyType proxyType, string proxyAddress, ushort proxyPort, string proxyUsername, string proxyPassword, string fwdRecordComments)
        {
            ValidateZoneName(zoneName);

            ForwarderZone apexZone = new ForwarderZone(_dnsServer, zoneName, forwarderProtocol, forwarder, dnssecValidation, proxyType, proxyAddress, proxyPort, proxyUsername, proxyPassword, fwdRecordComments);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public AuthZoneInfo CreateSecondaryForwarderZone(string zoneName, string primaryNameServerAddresses = null, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null)
        {
            NameServerAddress[] primaryNameServers;

            if (string.IsNullOrEmpty(primaryNameServerAddresses))
                primaryNameServers = null;
            else
                primaryNameServers = primaryNameServerAddresses.Split(delegate (string address) { return NameServerAddress.Parse(address, _dnsServer.AllowInsecureDohUpstreams); }, ',');

            return CreateSecondaryForwarderZone(zoneName, primaryNameServers, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName);
        }

        public AuthZoneInfo CreateSecondaryForwarderZone(string zoneName, IReadOnlyList<NameServerAddress> primaryNameServerAddresses = null, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null)
        {
            ValidateZoneName(zoneName);

            SecondaryForwarderZone apexZone = new SecondaryForwarderZone(_dnsServer, zoneName, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    apexZone.TriggerRefresh(0);

                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public AuthZoneInfo CreateCatalogZone(string zoneName)
        {
            ValidateZoneName(zoneName);

            CatalogZone apexZone = new CatalogZone(_dnsServer, zoneName);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    _catalogZoneIndex.Add(zoneInfo);
                    _catalogZoneIndex.Sort();

                    apexZone.InitZoneProperties();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public AuthZoneInfo CreateSecondaryCatalogZone(string zoneName, string primaryNameServerAddresses, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null)
        {
            NameServerAddress[] primaryNameServers;

            if (string.IsNullOrEmpty(primaryNameServerAddresses))
                primaryNameServers = null;
            else
                primaryNameServers = primaryNameServerAddresses.Split(delegate (string address) { return NameServerAddress.Parse(address, _dnsServer.AllowInsecureDohUpstreams); }, ',');

            return CreateSecondaryCatalogZone(zoneName, primaryNameServers, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName);
        }

        public AuthZoneInfo CreateSecondaryCatalogZone(string zoneName, IReadOnlyList<NameServerAddress> primaryNameServerAddresses, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null)
        {
            ValidateZoneName(zoneName);

            SecondaryCatalogZone apexZone = new SecondaryCatalogZone(_dnsServer, zoneName, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName);

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryAdd(apexZone))
                {
                    apexZone.ZoneAdded += SecondaryCatalogZoneAdded;
                    apexZone.ZoneRemoved += SecondaryCatalogZoneRemoved;
                    apexZone.TriggerRefresh(0);

                    AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);
                    _zoneIndex.Add(zoneInfo);
                    _zoneIndex.Sort();

                    SaveZoneFile(zoneInfo.Name);

                    return zoneInfo;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return null;
        }

        public bool DeleteZone(string zoneName, bool deleteZoneFile = false)
        {
            AuthZoneInfo zoneInfo = GetAuthZoneInfo(zoneName);
            if (zoneInfo is null)
                return false;

            return DeleteZone(zoneInfo, deleteZoneFile);
        }

        public bool DeleteZone(AuthZoneInfo zoneInfo, bool deleteZoneFile = false)
        {
            return DeleteZone(zoneInfo, deleteZoneFile, false);
        }

        private bool DeleteZone(AuthZoneInfo zoneInfo, bool deleteZoneFile, bool skipCatalogMemberZoneProcessing)
        {
            if (!skipCatalogMemberZoneProcessing)
            {
                switch (zoneInfo.Type)
                {
                    case AuthZoneType.Catalog:
                        //update all zone memberships for catalog zone to be deleted
                        foreach (string memberZoneName in (zoneInfo.ApexZone as CatalogZone).GetAllMemberZoneNames())
                        {
                            AuthZoneInfo memberZoneInfo = GetAuthZoneInfo(memberZoneName);
                            if (memberZoneInfo is null)
                                continue;

                            if (zoneInfo.Name.Equals(memberZoneInfo.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                            {
                                memberZoneInfo.ApexZone.CatalogZoneName = null;
                                SaveZoneFile(memberZoneInfo.Name);
                            }
                        }
                        break;

                    case AuthZoneType.SecondaryCatalog:
                        //delete all member zones for secondary catalog zone to be deleted
                        foreach (string memberZoneName in (zoneInfo.ApexZone as SecondaryCatalogZone).GetAllMemberZoneNames())
                        {
                            AuthZoneInfo memberZoneInfo = GetAuthZoneInfo(memberZoneName);
                            if (memberZoneInfo is null)
                                continue;

                            if (zoneInfo.Name.Equals(memberZoneInfo.CatalogZoneName, StringComparison.OrdinalIgnoreCase) && DeleteZone(memberZoneInfo, true))
                                (zoneInfo.ApexZone as SecondaryCatalogZone).NotifyMemberZoneRemoved(memberZoneInfo);
                        }
                        break;
                }
            }

            _zoneIndexLock.EnterWriteLock();
            try
            {
                if (_root.TryRemove(zoneInfo.Name, out ApexZone removedApexZone))
                {
                    removedApexZone.Dispose();

                    //Equals is by zone name — works even when the caller holds a pre-Create* AuthZoneInfo after ConvertZoneTypeTo
                    _zoneIndex.Remove(zoneInfo);
                    _catalogZoneIndex.Remove(zoneInfo);

                    if (zoneInfo.CatalogZoneName is not null)
                        RemoveCatalogMemberZone(zoneInfo); //remove catalog zone membership

                    if (deleteZoneFile)
                    {
                        File.Delete(Path.Combine(_dnsServer.ConfigFolder, "zones", zoneInfo.Name + ".zone"));

                        _dnsServer.LogManager.Write("Deleted zone file for domain: " + zoneInfo.DisplayName);
                    }

                    return true;
                }
            }
            finally
            {
                _zoneIndexLock.ExitWriteLock();
            }

            return false;
        }

        private static string RenameToClonedZone(string name, string sourceZoneName, string zoneName)
        {
            if (sourceZoneName.Length == 0)
            {
                if (name.Length == 0)
                    return zoneName;

                return name + "." + zoneName;
            }

            return string.Concat(name.AsSpan(0, name.Length - sourceZoneName.Length), zoneName);
        }

        public AuthZoneInfo CloneZone(string zoneName, string sourceZoneName)
        {
            AuthZoneInfo sourceZoneInfo = GetAuthZoneInfo(sourceZoneName);
            if (sourceZoneInfo is null)
                throw new DnsServerException("No such zone was found: " + (sourceZoneName.Length == 0 ? "." : sourceZoneName));

            AuthZoneInfo zoneInfo;

            switch (sourceZoneInfo.Type)
            {
                case AuthZoneType.Primary:
                    zoneInfo = CreatePrimaryZone(zoneName);
                    break;

                case AuthZoneType.Forwarder:
                    zoneInfo = CreateForwarderZone(zoneName);
                    break;

                default:
                    throw new DnsServerException("Cannot clone the zone: source zone must be a Primary or Conditional Forwarder zone.");
            }

            if (zoneInfo is null)
                throw new DnsServerException("Failed to clone the zone: zone already exists.");

            //copy zone options
            zoneInfo.Disabled = sourceZoneInfo.Disabled;
            zoneInfo.QueryAccess = sourceZoneInfo.QueryAccess;
            zoneInfo.QueryAccessNetworkACL = sourceZoneInfo.QueryAccessNetworkACL;
            zoneInfo.OverrideCatalogQueryAccess = sourceZoneInfo.OverrideCatalogQueryAccess;

            if (zoneInfo.Type == AuthZoneType.Primary)
            {
                zoneInfo.ZoneTransfer = sourceZoneInfo.ZoneTransfer;
                zoneInfo.ZoneTransferNetworkACL = sourceZoneInfo.ZoneTransferNetworkACL;
                zoneInfo.ZoneTransferTsigKeyNames = sourceZoneInfo.ZoneTransferTsigKeyNames;

                zoneInfo.Notify = sourceZoneInfo.Notify;
                zoneInfo.NotifyNameServers = sourceZoneInfo.NotifyNameServers;

                zoneInfo.Update = sourceZoneInfo.Update;
                zoneInfo.UpdateNetworkACL = sourceZoneInfo.UpdateNetworkACL;

                if (sourceZoneInfo.UpdateSecurityPolicies is not null)
                {
                    Dictionary<string, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>>> updateSecurityPolicies = new Dictionary<string, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>>>(sourceZoneInfo.UpdateSecurityPolicies.Count);

                    foreach (KeyValuePair<string, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>>> sourceSecurityPolicy in sourceZoneInfo.UpdateSecurityPolicies)
                    {
                        Dictionary<string, IReadOnlyList<DnsResourceRecordType>> policyMap = new Dictionary<string, IReadOnlyList<DnsResourceRecordType>>();

                        foreach (KeyValuePair<string, IReadOnlyList<DnsResourceRecordType>> sourcePolicyMap in sourceSecurityPolicy.Value)
                            policyMap.Add(RenameToClonedZone(sourcePolicyMap.Key, sourceZoneName, zoneName), sourcePolicyMap.Value);

                        updateSecurityPolicies.Add(sourceSecurityPolicy.Key, policyMap);
                    }

                    zoneInfo.UpdateSecurityPolicies = updateSecurityPolicies;
                }
            }

            //copy records
            List<DnsResourceRecord> sourceRecords = new List<DnsResourceRecord>();
            ListAllZoneRecords(sourceZoneName, sourceRecords);

            List<DnsResourceRecord> newRecords = new List<DnsResourceRecord>(sourceRecords.Count);

            foreach (DnsResourceRecord sourceRecord in sourceRecords)
            {
                switch (sourceRecord.Type)
                {
                    case DnsResourceRecordType.DNSKEY:
                    case DnsResourceRecordType.RRSIG:
                    case DnsResourceRecordType.NSEC:
                    case DnsResourceRecordType.NSEC3:
                    case DnsResourceRecordType.NSEC3PARAM:
                    case DnsResourceRecordType.DS:
                        continue; //skip DNSSEC records

                    default:
                        DnsResourceRecord newRecord = new DnsResourceRecord(RenameToClonedZone(sourceRecord.Name, sourceZoneName, zoneName), sourceRecord.Type, sourceRecord.Class, sourceRecord.TTL, sourceRecord.RDATA);

                        if (sourceRecord.Tag is NSRecordInfo nsInfo)
                        {
                            NSRecordInfo nrInfo = new NSRecordInfo();

                            nrInfo.Disabled = nsInfo.Disabled;
                            nrInfo.Comments = nsInfo.Comments;
                            nrInfo.GlueRecords = nsInfo.GlueRecords;

                            newRecord.Tag = nrInfo;
                        }
                        else if (sourceRecord.Tag is SOARecordInfo soaInfo)
                        {
                            SOARecordInfo nrInfo = new SOARecordInfo();

                            nrInfo.Disabled = soaInfo.Disabled;
                            nrInfo.Comments = soaInfo.Comments;
                            nrInfo.UseSoaSerialDateScheme = soaInfo.UseSoaSerialDateScheme;

                            newRecord.Tag = nrInfo;
                        }
                        else if (sourceRecord.Tag is SVCBRecordInfo svcbInfo)
                        {
                            SVCBRecordInfo nrInfo = new SVCBRecordInfo();

                            nrInfo.Disabled = svcbInfo.Disabled;
                            nrInfo.Comments = svcbInfo.Comments;
                            nrInfo.AutoIpv4Hint = svcbInfo.AutoIpv4Hint;
                            nrInfo.AutoIpv6Hint = svcbInfo.AutoIpv6Hint;

                            newRecord.Tag = nrInfo;
                        }
                        else if (sourceRecord.Tag is GenericRecordInfo srInfo)
                        {
                            GenericRecordInfo nrInfo = new GenericRecordInfo();

                            nrInfo.Disabled = srInfo.Disabled;
                            nrInfo.Comments = srInfo.Comments;

                            newRecord.Tag = nrInfo;
                        }

                        newRecords.Add(newRecord);
                        break;
                }
            }

            //load and init zone
            LoadAndInitZone(zoneInfo, newRecords);

            //save zone file
            SaveZoneFile(zoneInfo.Name);

            return zoneInfo;
        }

        public AuthZoneInfo ConvertZoneTypeTo(string zoneName, AuthZoneType newType)
        {
            AuthZoneInfo currentZoneInfo = GetAuthZoneInfo(zoneName);
            if (currentZoneInfo is null)
                throw new DnsServerException("No such zone was found: " + (zoneName.Length == 0 ? "." : zoneName));

            //validate conversion type
            if (currentZoneInfo.Type == newType)
                throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: the zone is already of the same type.");

            switch (currentZoneInfo.Type)
            {
                case AuthZoneType.Primary:
                    switch (newType)
                    {
                        case AuthZoneType.Forwarder:
                            if (currentZoneInfo.ApexZone.DnssecStatus != AuthZoneDnssecStatus.Unsigned)
                                throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: converting the zone will cause lose of DNSSEC private keys.");

                            break;

                        default:
                            throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: not supported.");
                    }

                    break;

                case AuthZoneType.Secondary:
                case AuthZoneType.SecondaryForwarder:
                case AuthZoneType.SecondaryCatalog:
                    switch (newType)
                    {
                        case AuthZoneType.Primary:
                        case AuthZoneType.Forwarder:
                            if ((currentZoneInfo.Type == AuthZoneType.SecondaryCatalog) && (currentZoneInfo.ApexZone is SecondaryCatalogZone secondaryCatalog) && (secondaryCatalog.GetAllMemberZoneNames().Count > 0))
                                throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: remove or migrate all member zones first.");

                            break;

                        case AuthZoneType.Catalog:
                            break;

                        default:
                            throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: not supported.");
                    }

                    break;

                case AuthZoneType.Forwarder:
                    switch (newType)
                    {
                        case AuthZoneType.Primary:
                            break;

                        default:
                            throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: not supported.");
                    }

                    break;

                default:
                    throw new DnsServerException("Cannot convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone: not supported.");
            }

            return ConvertZoneTypeTo(currentZoneInfo, newType);
        }

        private AuthZoneInfo ConvertZoneTypeTo(AuthZoneInfo currentZoneInfo, AuthZoneType newType)
        {
            //read all current records
            List<DnsResourceRecord> allRecords = new List<DnsResourceRecord>();
            ListAllZoneRecords(currentZoneInfo.Name, allRecords);

            //Create* queues an early SaveZoneFile of the skeleton; flush in-memory records then snapshot so catch-path reload cannot restore stale/skeleton disk
            string zoneNameKey = currentZoneInfo.Name.ToLowerInvariant();
            string zoneFile = Path.Combine(_dnsServer.ConfigFolder, "zones", zoneNameKey + ".zone");
            string snapshotFile = Path.Combine(_dnsServer.ConfigFolder, "zones", zoneNameKey + ".zone.convertbak");
            string tmpZoneFile = Path.Combine(_dnsServer.ConfigFolder, "zones", zoneNameKey + ".tmp");
            bool hasSnapshot = false;

            try
            {
                FlushZoneFileBeforeConversion(zoneNameKey);

                if (File.Exists(zoneFile))
                {
                    File.Copy(zoneFile, snapshotFile, true);
                    hasSnapshot = true;
                }

                //delete current zone from auth tree
                DeleteZone(currentZoneInfo, false, true);

                //create new zone
                AuthZoneInfo newZoneInfo;

                switch (newType)
                {
                    case AuthZoneType.Primary:
                        switch (currentZoneInfo.Type)
                        {
                            case AuthZoneType.Secondary:
                                {
                                    //reset SOA metadata and remove DNSSEC records
                                    List<DnsResourceRecord> updateRecords = new List<DnsResourceRecord>(allRecords.Count);

                                    foreach (DnsResourceRecord record in allRecords)
                                    {
                                        switch (record.Type)
                                        {
                                            case DnsResourceRecordType.SOA:
                                                {
                                                    GenericRecordInfo recordInfo = record.GetAuthGenericRecordInfo();
                                                    record.Tag = null;

                                                    GenericRecordInfo newRecordInfo = record.GetAuthGenericRecordInfo();
                                                    newRecordInfo.Comments = recordInfo.Comments;
                                                }
                                                break;

                                            case DnsResourceRecordType.DNSKEY:
                                            case DnsResourceRecordType.RRSIG:
                                            case DnsResourceRecordType.NSEC:
                                            case DnsResourceRecordType.NSEC3:
                                            case DnsResourceRecordType.NSEC3PARAM:
                                                continue;
                                        }

                                        updateRecords.Add(record);
                                    }

                                    allRecords = updateRecords;
                                }
                                break;

                            case AuthZoneType.Forwarder:
                            case AuthZoneType.SecondaryForwarder:
                                {
                                    //remove all FWD records
                                    List<DnsResourceRecord> updateRecords = new List<DnsResourceRecord>(allRecords.Count);

                                    foreach (DnsResourceRecord record in allRecords)
                                    {
                                        if (record.Type == DnsResourceRecordType.FWD)
                                            continue;

                                        updateRecords.Add(record);
                                    }

                                    allRecords = updateRecords;
                                }
                                break;
                        }

                        newZoneInfo = CreatePrimaryZone(currentZoneInfo.Name);
                        break;

                    case AuthZoneType.Forwarder:
                        switch (currentZoneInfo.Type)
                        {
                            case AuthZoneType.Primary:
                            case AuthZoneType.SecondaryForwarder:
                                {
                                    //remove SOA and NS records
                                    List<DnsResourceRecord> updateRecords = new List<DnsResourceRecord>(allRecords.Count);

                                    foreach (DnsResourceRecord record in allRecords)
                                    {
                                        switch (record.Type)
                                        {
                                            case DnsResourceRecordType.SOA:
                                            case DnsResourceRecordType.NS:
                                                continue;
                                        }

                                        updateRecords.Add(record);
                                    }

                                    allRecords = updateRecords;
                                }
                                break;

                            case AuthZoneType.Secondary:
                                {
                                    //remove SOA, NS and DNSSEC records
                                    List<DnsResourceRecord> updateRecords = new List<DnsResourceRecord>(allRecords.Count);

                                    foreach (DnsResourceRecord record in allRecords)
                                    {
                                        switch (record.Type)
                                        {
                                            case DnsResourceRecordType.SOA:
                                            case DnsResourceRecordType.NS:
                                            case DnsResourceRecordType.DNSKEY:
                                            case DnsResourceRecordType.RRSIG:
                                            case DnsResourceRecordType.NSEC:
                                            case DnsResourceRecordType.NSEC3:
                                            case DnsResourceRecordType.NSEC3PARAM:
                                            case DnsResourceRecordType.DS:
                                                continue;
                                        }

                                        updateRecords.Add(record);
                                    }

                                    allRecords = updateRecords;
                                }
                                break;
                        }

                        newZoneInfo = CreateForwarderZone(currentZoneInfo.Name);
                        break;

                    case AuthZoneType.Catalog:
                        newZoneInfo = CreateCatalogZone(currentZoneInfo.Name);
                        break;

                    default:
                        throw new InvalidOperationException();
                }

                //load and init zone
                LoadAndInitZone(newZoneInfo, allRecords);

                //save zone file
                SaveZoneFile(newZoneInfo.Name);

                //post processing for catalog zones
                if (newType == AuthZoneType.Catalog)
                {
                    //convert all member zones too
                    CatalogZone newCatalogZone = newZoneInfo.ApexZone as CatalogZone;

                    foreach (string memberZoneName in newCatalogZone.GetAllMemberZoneNames())
                    {
                        AuthZoneInfo memberZoneInfo = GetAuthZoneInfo(memberZoneName);
                        if (memberZoneInfo is null)
                            continue;

                        switch (memberZoneInfo.Type)
                        {
                            case AuthZoneType.Secondary:
                                try
                                {
                                    AuthZoneType originalMemberZoneType = newCatalogZone.GetZoneTypeProperty(memberZoneInfo.Name);
                                    if (originalMemberZoneType != AuthZoneType.Primary)
                                    {
                                        memberZoneInfo.ApexZone.CatalogZoneName = newZoneInfo.Name; //reset catalog zone object reference
                                        break;
                                    }

                                    // clear before ConvertZoneTypeTo so DeleteZone does not remove the new catalog PTR; re-link if convert restores a null-catalog snapshot
                                    string memberCatalogName = newZoneInfo.Name;
                                    memberZoneInfo.ApexZone.CatalogZoneName = null;

                                    try
                                    {
                                        AuthZoneInfo newMemberZoneInfo = ConvertZoneTypeTo(memberZoneInfo, AuthZoneType.Primary);
                                        newMemberZoneInfo.ApexZone.CatalogZoneName = memberCatalogName;

                                        AuthZoneDnssecStatus dnssecStatus = memberZoneInfo.ApexZone.DnssecStatus;
                                        if (dnssecStatus != AuthZoneDnssecStatus.Unsigned)
                                        {
                                            //sign the new primary zone if the secondary zone was signed
                                            SecondaryZone secondaryZone = memberZoneInfo.ApexZone as SecondaryZone;

                                            IReadOnlyCollection<DnssecPrivateKey> dnssecPrivateKeys = secondaryZone.DnssecPrivateKeys;
                                            if (dnssecPrivateKeys is not null)
                                            {
                                                try
                                                {
                                                    IReadOnlyList<DnsResourceRecord> existingDnsKeyRecords = secondaryZone.GetRecords(DnsResourceRecordType.DNSKEY);

                                                    uint dnsKeyTtl = existingDnsKeyRecords[0].OriginalTtlValue;
                                                    bool useNSec3 = dnssecStatus == AuthZoneDnssecStatus.SignedWithNSEC3;
                                                    ushort iterations = 0;
                                                    byte[] salt = [];

                                                    if (useNSec3)
                                                    {
                                                        IReadOnlyList<DnsResourceRecord> existingNsec3ParamRecord = secondaryZone.GetRecords(DnsResourceRecordType.NSEC3PARAM);
                                                        DnsNSEC3PARAMRecordData nsec3Param = existingNsec3ParamRecord[0].RDATA as DnsNSEC3PARAMRecordData;

                                                        iterations = nsec3Param.Iterations;
                                                        salt = nsec3Param.Salt;
                                                    }

                                                    PrimaryZone newPrimaryZone = newMemberZoneInfo.ApexZone as PrimaryZone;
                                                    newPrimaryZone.SignZone(dnssecPrivateKeys, dnsKeyTtl, useNSec3, iterations, salt);
                                                }
                                                catch (Exception ex)
                                                {
                                                    _dnsServer.LogManager.Write(ex);
                                                }
                                            }
                                        }

                                        SaveZoneFile(newMemberZoneInfo.Name);
                                    }
                                    catch
                                    {
                                        RelinkRestoredCatalogMember(memberZoneInfo.Name, memberCatalogName);
                                        //catalog zone-type still says Primary — align with restored Secondary
                                        AlignCatalogMemberZoneType(newCatalogZone, memberZoneInfo.Name, AuthZoneType.Secondary);
                                        throw;
                                    }
                                }
                                catch
                                {
                                    //ignore errors since they were already logged
                                }
                                break;

                            case AuthZoneType.SecondaryForwarder:
                                try
                                {
                                    string memberCatalogName = newZoneInfo.Name;
                                    memberZoneInfo.ApexZone.CatalogZoneName = null;

                                    try
                                    {
                                        AuthZoneInfo newMemberZoneInfo = ConvertZoneTypeTo(memberZoneInfo, AuthZoneType.Forwarder);
                                        newMemberZoneInfo.ApexZone.CatalogZoneName = memberCatalogName;

                                        SaveZoneFile(newMemberZoneInfo.Name);
                                    }
                                    catch
                                    {
                                        RelinkRestoredCatalogMember(memberZoneInfo.Name, memberCatalogName);
                                        //restore catalog zone-type to match the still-SecondaryForwarder member
                                        AlignCatalogMemberZoneType(newCatalogZone, memberZoneInfo.Name, AuthZoneType.SecondaryForwarder);
                                        throw;
                                    }
                                }
                                catch
                                {
                                    //ignore errors since they were already logged
                                }
                                break;

                            default: //stub zone
                                memberZoneInfo.ApexZone.CatalogZoneName = newZoneInfo.Name; //reset catalog zone object reference
                                break;
                        }
                    }
                }

                return newZoneInfo;
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write("DNS Server failed to convert the zone '" + currentZoneInfo.DisplayName + "' from " + currentZoneInfo.TypeName + " to " + AuthZoneInfo.GetZoneTypeName(newType) + " zone.", ex);

                //drop any deferred Create* skeleton save before restoring the pre-conversion snapshot
                ClearPendingZoneSave(zoneNameKey, tmpZoneFile);

                //restore pre-conversion zone file before dropping the live apex (Create* may already have flushed a skeleton)
                if (hasSnapshot)
                {
                    try
                    {
                        File.Copy(snapshotFile, zoneFile, true);
                    }
                    catch (Exception exSnapshot)
                    {
                        _dnsServer.LogManager.Write("DNS Server failed to restore zone file snapshot after conversion failure: " + zoneFile, exSnapshot);
                    }
                }

                //remove conversion apex by name and reload under one write lock so catalog-index ghosts cannot linger
                _zoneIndexLock.EnterWriteLock();
                try
                {
                    if (_root.TryRemove(currentZoneInfo.Name, out ApexZone removedApexZone))
                    {
                        removedApexZone.Dispose();
                        _zoneIndex.Remove(currentZoneInfo);
                        _catalogZoneIndex.Remove(currentZoneInfo);
                    }

                    using (FileStream fS = new FileStream(zoneFile, FileMode.Open, FileAccess.Read))
                    {
                        AuthZoneInfo zoneInfo = LoadZoneFrom(fS, File.GetLastWriteTimeUtc(fS.SafeFileHandle));
                        _zoneIndex.Add(zoneInfo);
                        _zoneIndex.Sort();

                        if (zoneInfo.Type == AuthZoneType.Catalog)
                        {
                            _catalogZoneIndex.Add(zoneInfo);
                            _catalogZoneIndex.Sort();
                        }
                    }

                    _dnsServer.LogManager.Write("DNS Server successfully loaded zone file: " + zoneFile);
                }
                catch (Exception ex2)
                {
                    _dnsServer.LogManager.Write("DNS Server failed to load zone file: " + zoneFile, ex2);
                }
                finally
                {
                    _zoneIndexLock.ExitWriteLock();
                }

                throw;
            }
            finally
            {
                if (hasSnapshot)
                {
                    try
                    {
                        File.Delete(snapshotFile);
                    }
                    catch (Exception ex)
                    {
                        _dnsServer.LogManager.Write(ex);
                    }
                }
            }
        }

        #endregion

        #region catalog member zones

        public void AddCatalogMemberZone(string catalogZoneName, AuthZoneInfo memberZoneInfo, bool ignoreValidationErrors = false, string preferredUniqueLabel = null)
        {
            switch (memberZoneInfo.Type)
            {
                case AuthZoneType.Primary:
                case AuthZoneType.Secondary:
                case AuthZoneType.Stub:
                case AuthZoneType.Forwarder:
                    if (!ignoreValidationErrors)
                    {
                        string currentCatalogZoneName = memberZoneInfo.ApexZone.CatalogZoneName;
                        if (currentCatalogZoneName is not null)
                            throw new DnsServerException("The zone '" + memberZoneInfo.DisplayName + "' is already a member of Catalog zone '" + currentCatalogZoneName + "'.");
                    }

                    ApexZone apexZone = _root.GetApexZone(catalogZoneName);
                    if (apexZone is not CatalogZone catalogZone)
                    {
                        if (ignoreValidationErrors)
                            return;

                        throw new DnsServerException("No such Catalog zone was found: " + catalogZoneName);
                    }

                    //set catalog zone name in member zone so that properties can be set below correctly
                    memberZoneInfo.ApexZone.CatalogZoneName = catalogZone.Name;

                    if (!memberZoneInfo.Disabled)
                    {
                        catalogZone.AddMemberZone(memberZoneInfo.Name, memberZoneInfo.Type, preferredUniqueLabel);

                        //update properties in catalog zone by settings member zone property values again
                        switch (memberZoneInfo.Type)
                        {
                            case AuthZoneType.Primary:
                                memberZoneInfo.QueryAccess = memberZoneInfo.QueryAccess;
                                memberZoneInfo.ZoneTransfer = memberZoneInfo.ZoneTransfer;
                                memberZoneInfo.ZoneTransferTsigKeyNames = memberZoneInfo.ZoneTransferTsigKeyNames;
                                break;

                            case AuthZoneType.Secondary:
                                memberZoneInfo.PrimaryNameServerAddresses = memberZoneInfo.PrimaryNameServerAddresses;
                                memberZoneInfo.PrimaryZoneTransferProtocol = memberZoneInfo.PrimaryZoneTransferProtocol;
                                memberZoneInfo.PrimaryZoneTransferTsigKeyName = memberZoneInfo.PrimaryZoneTransferTsigKeyName;
                                memberZoneInfo.ValidateZone = memberZoneInfo.ValidateZone;
                                memberZoneInfo.QueryAccess = memberZoneInfo.QueryAccess;
                                memberZoneInfo.ZoneTransfer = memberZoneInfo.ZoneTransfer;
                                memberZoneInfo.ZoneTransferTsigKeyNames = memberZoneInfo.ZoneTransferTsigKeyNames;
                                break;

                            case AuthZoneType.Stub:
                                memberZoneInfo.PrimaryNameServerAddresses = memberZoneInfo.PrimaryNameServerAddresses;
                                memberZoneInfo.QueryAccess = memberZoneInfo.QueryAccess;
                                break;

                            case AuthZoneType.Forwarder:
                                memberZoneInfo.QueryAccess = memberZoneInfo.QueryAccess;
                                break;
                        }

                        //save catalog changes
                        SaveZoneFile(catalogZone.Name);
                    }

                    break;

                default:
                    throw new NotSupportedException();
            }
        }

        public void RemoveCatalogMemberZone(AuthZoneInfo memberZoneInfo, bool disableOnly = false)
        {
            switch (memberZoneInfo.Type)
            {
                case AuthZoneType.Primary:
                case AuthZoneType.Secondary:
                case AuthZoneType.Stub:
                case AuthZoneType.Forwarder:
                case AuthZoneType.SecondaryForwarder:
                    string catalogZoneName = memberZoneInfo.ApexZone.CatalogZoneName;
                    if (catalogZoneName is null)
                        return;

                    CatalogZone catalogZone = memberZoneInfo.ApexZone.CatalogZone;
                    if (catalogZone is not null)
                    {
                        catalogZone.RemoveMemberZone(memberZoneInfo.Name);

                        //save catalog changes
                        SaveZoneFile(catalogZone.Name);
                    }

                    if (!disableOnly)
                        memberZoneInfo.ApexZone.CatalogZoneName = null;

                    break;

                default:
                    throw new NotSupportedException();
            }
        }

        public void ChangeCatalogMemberZoneOwnership(AuthZoneInfo memberZoneInfo, string newCatalogZoneName)
        {
            switch (memberZoneInfo.Type)
            {
                case AuthZoneType.Primary:
                case AuthZoneType.Secondary:
                case AuthZoneType.Stub:
                case AuthZoneType.Forwarder:
                    string currentCatalogZoneName = memberZoneInfo.ApexZone.CatalogZoneName;
                    if (currentCatalogZoneName is null)
                        throw new DnsServerException("The zone '" + memberZoneInfo.DisplayName + "' is not a member of any Catalog zone.");

                    if (currentCatalogZoneName.Equals(newCatalogZoneName, StringComparison.OrdinalIgnoreCase))
                        throw new DnsServerException("The zone '" + memberZoneInfo.DisplayName + "' is already a member of Catalog zone '" + currentCatalogZoneName + "'.");

                    if (_root.GetApexZone(newCatalogZoneName) is not CatalogZone)
                        throw new DnsServerException("No such Catalog zone was found: " + newCatalogZoneName);

                    //RFC 9432 §4.3.1: keep the unique label when moving between catalogs
                    string preferredUniqueLabel = null;
                    if (_root.GetApexZone(currentCatalogZoneName) is CatalogZone oldCatalogForLabel)
                        preferredUniqueLabel = oldCatalogForLabel.TryGetMemberUniqueLabel(memberZoneInfo.Name);

                    AddCatalogMemberZone(newCatalogZoneName, memberZoneInfo, true, preferredUniqueLabel);

                    //disabled members skip AddMemberZone in AddCatalogMemberZone — COO still needs the new catalog PTR
                    if (memberZoneInfo.Disabled && (_root.GetApexZone(newCatalogZoneName) is CatalogZone newCatalogZone))
                    {
                        newCatalogZone.AddMemberZone(memberZoneInfo.Name, memberZoneInfo.Type, preferredUniqueLabel);
                        SaveZoneFile(newCatalogZone.Name);
                    }

                    //publish old-catalog coo only while the member PTR still exists (disable already withdrew it)
                    ApexZone oldCatalogApex = _root.GetApexZone(currentCatalogZoneName);
                    if ((oldCatalogApex is CatalogZone currentCatalogZone) && (currentCatalogZone.TryGetMemberUniqueLabel(memberZoneInfo.Name) is not null))
                    {
                        currentCatalogZone.ChangeMemberZoneOwnership(memberZoneInfo.Name, newCatalogZoneName);
                        SaveZoneFile(currentCatalogZone.Name);
                    }

                    break;

                default:
                    throw new NotSupportedException();
            }
        }

        #endregion

        #region DNSSEC

        public void SignPrimaryZone(string zoneName, DnssecPrivateKey kskPrivateKey, DnssecPrivateKey zskPrivateKey, uint dnsKeyTtl, bool useNSec3, ushort iterations = 0, byte saltLength = 0)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.SignZone(kskPrivateKey, zskPrivateKey, dnsKeyTtl, useNSec3, iterations, saltLength);

            SaveZoneFile(primaryZone.Name);
        }

        public void UnsignPrimaryZone(string zoneName)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.UnsignZone();

            SaveZoneFile(primaryZone.Name);
        }

        public void ConvertPrimaryZoneToNSEC(string zoneName)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.ConvertToNSec();

            SaveZoneFile(primaryZone.Name);
        }

        public void ConvertPrimaryZoneToNSEC3(string zoneName, ushort iterations, byte saltLength)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.ConvertToNSec3(iterations, saltLength);

            SaveZoneFile(primaryZone.Name);
        }

        public void UpdatePrimaryZoneNSEC3Parameters(string zoneName, ushort iterations, byte saltLength)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.UpdateNSec3Parameters(iterations, saltLength);

            SaveZoneFile(primaryZone.Name);
        }

        public void UpdatePrimaryZoneDnsKeyTtl(string zoneName, uint dnsKeyTtl)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.UpdateDnsKeyTtl(dnsKeyTtl);

            SaveZoneFile(primaryZone.Name);
        }

        public DnssecPrivateKey GenerateAndAddPrimaryZoneDnssecPrivateKey(string zoneName, DnssecPrivateKeyType keyType, DnssecAlgorithm algorithm, ushort rolloverDays, int keySize = -1)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            DnssecPrivateKey privateKey = primaryZone.GenerateAndAddPrivateKey(keyType, algorithm, rolloverDays, keySize);

            SaveZoneFile(primaryZone.Name);

            return privateKey;
        }

        public void AddPrimaryZoneDnssecPrivateKey(string zoneName, DnssecPrivateKey privateKey)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.AddPrivateKey(privateKey);

            SaveZoneFile(primaryZone.Name);
        }

        public DnssecPrivateKey UpdatePrimaryZoneDnssecPrivateKey(string zoneName, ushort keyTag, ushort rolloverDays)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            DnssecPrivateKey privateKey = primaryZone.UpdatePrivateKey(keyTag, rolloverDays);

            SaveZoneFile(primaryZone.Name);

            return privateKey;
        }

        public void DeletePrimaryZoneDnssecPrivateKey(string zoneName, ushort keyTag)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.DeletePrivateKey(keyTag);

            SaveZoneFile(primaryZone.Name);
        }

        public void PublishAllGeneratedPrimaryZoneDnssecPrivateKeys(string zoneName)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.PublishAllGeneratedKeys();

            SaveZoneFile(primaryZone.Name);
        }

        public void ActivatePrimaryZoneKskDnsKey(string zoneName, ushort keyTag)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.ActivateKskDnsKey(keyTag);

            SaveZoneFile(primaryZone.Name);
        }

        public void RolloverPrimaryZoneDnsKey(string zoneName, ushort keyTag)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            primaryZone.RolloverDnsKey(keyTag);

            SaveZoneFile(primaryZone.Name);
        }

        public async Task RetirePrimaryZoneDnsKeyAsync(string zoneName, ushort keyTag)
        {
            if (!_root.TryGet(zoneName, out ApexZone apexZone) || (apexZone is not PrimaryZone primaryZone))
                throw new DnsServerException("No such primary zone was found: " + zoneName);

            await primaryZone.RetireDnsKeyAsync(keyTag);

            SaveZoneFile(primaryZone.Name);
        }

        public void LoadTrustAnchorsTo(DnsClient dnsClient, string domain, DnsResourceRecordType type)
        {
            if (type == DnsResourceRecordType.DS)
            {
                domain = GetParentZone(domain);
                if (domain is null)
                    domain = "";
            }

            AuthZoneInfo zoneInfo = _dnsServer.AuthZoneManager.FindAuthZoneInfo(domain, false);
            if ((zoneInfo is not null) && (zoneInfo.ApexZone.DnssecStatus != AuthZoneDnssecStatus.Unsigned))
            {
                IReadOnlyList<DnsResourceRecord> dnsKeyRecords = zoneInfo.ApexZone.GetRecords(DnsResourceRecordType.DNSKEY);
                List<DnsResourceRecord> dsRecords = new List<DnsResourceRecord>(dnsKeyRecords.Count);

                foreach (DnsResourceRecord dnsKeyRecord in dnsKeyRecords)
                {
                    DnsDNSKEYRecordData dnsKey = dnsKeyRecord.RDATA as DnsDNSKEYRecordData;

                    if (dnsKey.Flags.HasFlag(DnsDnsKeyFlag.SecureEntryPoint) && !dnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke))
                        dsRecords.Add(new DnsResourceRecord(dnsKeyRecord.Name, DnsResourceRecordType.DS, DnsClass.IN, 0, dnsKey.CreateDS(dnsKeyRecord.Name, DnssecDigestType.SHA256)));
                }

                //set trust anchor
                dnsClient.TrustAnchors[zoneInfo.Name] = dsRecords;
            }
        }

        #endregion

        #region zone listing

        public IEnumerable<AuthZoneInfo> EnumerateAllZones()
        {
            _zoneIndexLock.EnterReadLock();
            try
            {
                foreach (AuthZoneInfo zoneInfo in _zoneIndex)
                    yield return zoneInfo;
            }
            finally
            {
                _zoneIndexLock.ExitReadLock();
            }
        }

        public IReadOnlyList<AuthZoneInfo> GetAllZones()
        {
            _zoneIndexLock.EnterReadLock();
            try
            {
                return _zoneIndex.ToArray();
            }
            finally
            {
                _zoneIndexLock.ExitReadLock();
            }
        }

        public IReadOnlyList<AuthZoneInfo> GetZones(Func<AuthZoneInfo, bool> predicate)
        {
            _zoneIndexLock.EnterReadLock();
            try
            {
                List<AuthZoneInfo> zoneInfoList = new List<AuthZoneInfo>();

                foreach (AuthZoneInfo zoneInfo in _zoneIndex)
                {
                    if (predicate(zoneInfo))
                        zoneInfoList.Add(zoneInfo);
                }

                return zoneInfoList;
            }
            finally
            {
                _zoneIndexLock.ExitReadLock();
            }
        }

        public IReadOnlyList<AuthZoneInfo> GetAllCatalogZones()
        {
            _zoneIndexLock.EnterReadLock();
            try
            {
                return _catalogZoneIndex.ToArray();
            }
            finally
            {
                _zoneIndexLock.ExitReadLock();
            }
        }

        public IReadOnlyList<AuthZoneInfo> GetCatalogZones(Func<AuthZoneInfo, bool> predicate)
        {
            _zoneIndexLock.EnterReadLock();
            try
            {
                List<AuthZoneInfo> catalogZoneInfoList = new List<AuthZoneInfo>();

                foreach (AuthZoneInfo zone in _catalogZoneIndex)
                {
                    if (predicate(zone))
                        catalogZoneInfoList.Add(zone);
                }

                return catalogZoneInfoList;
            }
            finally
            {
                _zoneIndexLock.ExitReadLock();
            }
        }

        #endregion

        #region zone record management

        public void ListAllZoneRecords(string zoneName, List<DnsResourceRecord> records)
        {
            foreach (AuthZone authZone in _root.GetApexZoneWithSubDomainZones(zoneName))
                authZone.ListAllRecords(records);
        }

        public void ListAllZoneRecords(string zoneName, DnsResourceRecordType[] types, List<DnsResourceRecord> records)
        {
            foreach (AuthZone authZone in _root.GetApexZoneWithSubDomainZones(zoneName))
            {
                foreach (DnsResourceRecordType type in types)
                    records.AddRange(authZone.GetRecords(type));
            }
        }

        public void ListAllRecords(string zoneName, string domain, List<DnsResourceRecord> records)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (TryGetAuthZone(zoneName, domain, out AuthZone authZone))
                authZone.ListAllRecords(records);
        }

        public IEnumerable<DnsResourceRecord> EnumerateAllRecords(string zoneName, string domain, bool includeAllSubDomainNames = false)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (includeAllSubDomainNames)
            {
                foreach (AuthZone authZone in _root.GetSubDomainZoneWithSubDomainZones(domain))
                {
                    foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in authZone.Entries)
                    {
                        foreach (DnsResourceRecord record in entry.Value)
                            yield return record;
                    }
                }
            }
            else
            {
                if (TryGetAuthZone(zoneName, domain, out AuthZone authZone))
                {
                    foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in authZone.Entries)
                    {
                        foreach (DnsResourceRecord record in entry.Value)
                            yield return record;
                    }
                }
            }
        }

        public IReadOnlyList<DnsResourceRecord> GetRecords(string zoneName, string domain, DnsResourceRecordType type)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (TryGetAuthZone(zoneName, domain, out AuthZone authZone))
                return authZone.GetRecords(type);

            return Array.Empty<DnsResourceRecord>();
        }

        public IReadOnlyDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> GetEntriesFor(string zoneName, string domain)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (TryGetAuthZone(zoneName, domain, out AuthZone authZone))
                return authZone.Entries;

            return new Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(1);
        }

        public void SetRecords(string zoneName, IReadOnlyList<DnsResourceRecord> records)
        {
            if (records.Count < 1)
                throw new ArgumentException();

            string domain = records[0].Name;

            for (int i = 1; i < records.Count; i++)
            {
                if (!records[i].Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException();

                if (records[i].Type != records[0].Type)
                    throw new ArgumentException();

                if (records[i].Class != records[0].Class)
                    throw new ArgumentException();
            }

            ValidateIfDomainBelongsToZone(zoneName, domain);

            AuthZone authZone = GetOrAddSubDomainZone(zoneName, domain);

            authZone.SetRecords(records[0].Type, records);

            if (authZone is SubDomainZone subDomainZone)
                subDomainZone.AutoUpdateState();
        }

        public void SetRecord(string zoneName, DnsResourceRecord record)
        {
            ValidateIfDomainBelongsToZone(zoneName, record.Name);

            AuthZone authZone = GetOrAddSubDomainZone(zoneName, record.Name);

            authZone.SetRecords(record.Type, new DnsResourceRecord[] { record });

            if (authZone is SubDomainZone subDomainZone)
                subDomainZone.AutoUpdateState();
        }

        public bool AddRecord(string zoneName, DnsResourceRecord record)
        {
            ValidateIfDomainBelongsToZone(zoneName, record.Name);

            AuthZone authZone = GetOrAddSubDomainZone(zoneName, record.Name);

            if (authZone.AddRecord(record))
            {
                if (authZone is SubDomainZone subDomainZone)
                    subDomainZone.AutoUpdateState();

                return true;
            }

            return false;
        }

        public void UpdateRecord(string zoneName, DnsResourceRecord oldRecord, DnsResourceRecord newRecord)
        {
            ValidateIfDomainBelongsToZone(zoneName, oldRecord.Name);
            ValidateIfDomainBelongsToZone(zoneName, newRecord.Name);

            if (oldRecord.Type != newRecord.Type)
                throw new DnsServerException("Cannot update record: new record must be of same type.");

            if (oldRecord.Type == DnsResourceRecordType.SOA)
                throw new DnsServerException("Cannot update record: use SetRecords() for updating SOA record.");

            if (!TryGetAuthZone(zoneName, oldRecord.Name, out AuthZone authZone))
                throw new DnsServerException("Cannot update record: domain '" + oldRecord.Name + "' does not exists.");

            switch (oldRecord.Type)
            {
                case DnsResourceRecordType.CNAME:
                case DnsResourceRecordType.DNAME:
                case DnsResourceRecordType.APP:
                    if (oldRecord.Name.Equals(newRecord.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        authZone.SetRecords(newRecord.Type, new DnsResourceRecord[] { newRecord });

                        if (authZone is SubDomainZone subDomainZone)
                            subDomainZone.AutoUpdateState();
                    }
                    else
                    {
                        //add the new record first so that a failure while adding (CNAME conflict, TTL validation, bailiwick) does not lose the old record
                        AuthZone newZone = GetOrAddSubDomainZone(zoneName, newRecord.Name);

                        try
                        {
                            newZone.SetRecords(newRecord.Type, new DnsResourceRecord[] { newRecord });
                        }
                        catch
                        {
                            RemoveSubDomainZoneIfEmpty(newZone, newRecord.Name);
                            throw;
                        }

                        if (newZone is SubDomainZone subDomainZone1)
                            subDomainZone1.AutoUpdateState();

                        authZone.DeleteRecords(oldRecord.Type);

                        if (authZone is SubDomainZone subDomainZone)
                        {
                            if (authZone.IsEmpty)
                                _root.TryRemove(oldRecord.Name, out SubDomainZone _); //remove empty sub zone
                            else
                                subDomainZone.AutoUpdateState();
                        }
                    }
                    break;

                default:
                    if (oldRecord.Name.Equals(newRecord.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        authZone.UpdateRecord(oldRecord, newRecord);

                        if (authZone is SubDomainZone subDomainZone)
                            subDomainZone.AutoUpdateState();
                    }
                    else
                    {
                        //check that the old record exists before making any changes
                        bool oldRecordExists = false;

                        foreach (DnsResourceRecord existingRecord in authZone.GetRecords(oldRecord.Type))
                        {
                            if (oldRecord.RDATA.Equals(existingRecord.RDATA))
                            {
                                oldRecordExists = true;
                                break;
                            }
                        }

                        if (!oldRecordExists)
                            throw new DnsWebServiceException("Cannot update record: the old record does not exists.");

                        //add the new record first so that a failure while adding (CNAME conflict, TTL validation, bailiwick) does not lose the old record
                        AuthZone newZone = GetOrAddSubDomainZone(zoneName, newRecord.Name);

                        try
                        {
                            newZone.AddRecord(newRecord);
                        }
                        catch
                        {
                            RemoveSubDomainZoneIfEmpty(newZone, newRecord.Name);
                            throw;
                        }

                        if (newZone is SubDomainZone subDomainZone1)
                            subDomainZone1.AutoUpdateState();

                        if (!authZone.DeleteRecord(oldRecord.Type, oldRecord.RDATA))
                            throw new DnsWebServiceException("Cannot update record: the old record does not exists.");

                        if (authZone is SubDomainZone subDomainZone)
                        {
                            if (authZone.IsEmpty)
                                _root.TryRemove(oldRecord.Name, out SubDomainZone _); //remove empty sub zone
                            else
                                subDomainZone.AutoUpdateState();
                        }
                    }
                    break;
            }
        }

        private void RemoveSubDomainZoneIfEmpty(AuthZone authZone, string domain)
        {
            if ((authZone is SubDomainZone) && authZone.IsEmpty)
                _root.TryRemove(domain, out SubDomainZone _);
        }

        public bool DeleteRecord(string zoneName, DnsResourceRecord record)
        {
            return DeleteRecord(zoneName, record.Name, record.Type, record.RDATA);
        }

        public bool DeleteRecord(string zoneName, string domain, DnsResourceRecordType type, DnsResourceRecordData rdata)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (TryGetAuthZone(zoneName, domain, out AuthZone authZone))
            {
                if (authZone.DeleteRecord(type, rdata))
                {
                    if (authZone is SubDomainZone subDomainZone)
                    {
                        if (authZone.IsEmpty)
                            _root.TryRemove(domain, out SubDomainZone _); //remove empty sub zone
                        else
                            subDomainZone.AutoUpdateState();
                    }

                    return true;
                }
            }

            return false;
        }

        public bool DeleteRecords(string zoneName, string domain, DnsResourceRecordType type)
        {
            ValidateIfDomainBelongsToZone(zoneName, domain);

            if (TryGetAuthZone(zoneName, domain, out AuthZone authZone))
            {
                if (authZone.DeleteRecords(type))
                {
                    if (authZone is SubDomainZone subDomainZone)
                    {
                        if (authZone.IsEmpty)
                            _root.TryRemove(domain, out SubDomainZone _); //remove empty sub zone
                        else
                            subDomainZone.AutoUpdateState();
                    }

                    return true;
                }
            }

            return false;
        }

        public void DeleteAllRecords(string zoneName)
        {
            foreach (AuthZone authZone in _root.GetApexZoneWithSubDomainZones(zoneName))
            {
                foreach (DnsResourceRecordType recordType in authZone.Entries.Keys)
                {
                    switch (recordType)
                    {
                        case DnsResourceRecordType.SOA:
                            break; //skip SOA record

                        case DnsResourceRecordType.DNSKEY:
                        case DnsResourceRecordType.RRSIG:
                        case DnsResourceRecordType.NSEC:
                        case DnsResourceRecordType.NSEC3PARAM:
                        case DnsResourceRecordType.NSEC3:
                            break; //DNSSEC is managed via sign/unsign APIs (DeleteRecords rejects these types)

                        default:
                            authZone.DeleteRecords(recordType);
                            break;
                    }
                }

                if (authZone is SubDomainZone subDomainZone)
                {
                    if (authZone.IsEmpty)
                        _root.TryRemove(authZone.Name, out SubDomainZone _); //remove empty sub zone
                    else
                        subDomainZone.AutoUpdateState();
                }
            }
        }

        #endregion

        #region zone transfer / import

        public IReadOnlyList<DnsResourceRecord> QueryZoneTransferRecords(string zoneName)
        {
            AuthZoneInfo zoneInfo = GetAuthZoneInfo(zoneName);
            if (zoneInfo is null)
                throw new InvalidOperationException("Zone was not found: " + zoneName);

            //primary, secondary, and forwarder zones support zone transfer
            IReadOnlyList<DnsResourceRecord> soaRecords = zoneInfo.ApexZone.GetRecords(DnsResourceRecordType.SOA);
            if (soaRecords.Count != 1)
                throw new InvalidOperationException("Zone must be a primary, secondary, or forwarder zone.");

            DnsResourceRecord soaRecord = soaRecords[0];

            List<DnsResourceRecord> records = new List<DnsResourceRecord>();
            ListAllZoneRecords(zoneName, records);

            List<DnsResourceRecord> xfrRecords = new List<DnsResourceRecord>(records.Count + 1);

            //start message
            xfrRecords.Add(soaRecord);

            foreach (DnsResourceRecord record in records)
            {
                GenericRecordInfo authRecordInfo = record.GetAuthGenericRecordInfo();
                if (authRecordInfo.Disabled)
                    continue;

                switch (record.Type)
                {
                    case DnsResourceRecordType.SOA:
                        break; //skip record

                    case DnsResourceRecordType.NS:
                        xfrRecords.Add(record);

                        IReadOnlyList<DnsResourceRecord> glueRecords = (authRecordInfo as NSRecordInfo).GlueRecords;
                        if (glueRecords is not null)
                        {
                            foreach (DnsResourceRecord glueRecord in glueRecords)
                            {
                                //in-zone glue is already in the zone contents; RFC 5936 says the same record is sent once
                                if (ZoneTransferContains(xfrRecords, glueRecord) || ZoneWillEmit(records, glueRecord))
                                    continue;

                                xfrRecords.Add(glueRecord);
                            }
                        }
                        break;

                    default:
                        xfrRecords.Add(record);
                        break;
                }
            }

            //end message
            xfrRecords.Add(soaRecord);

            return xfrRecords;

            static bool ZoneTransferContains(List<DnsResourceRecord> xfrRecords, DnsResourceRecord glueRecord)
            {
                foreach (DnsResourceRecord record in xfrRecords)
                {
                    if (SameRecordData(record, glueRecord))
                        return true;
                }

                return false;
            }

            static bool ZoneWillEmit(List<DnsResourceRecord> records, DnsResourceRecord glueRecord)
            {
                foreach (DnsResourceRecord record in records)
                {
                    GenericRecordInfo info = record.GetAuthGenericRecordInfo();
                    if (info.Disabled || (record.Type == DnsResourceRecordType.SOA))
                        continue;

                    if (SameRecordData(record, glueRecord))
                        return true;
                }

                return false;
            }

            static bool SameRecordData(DnsResourceRecord left, DnsResourceRecord right)
            {
                if ((left.Class != right.Class) || !left.Name.Equals(right.Name, StringComparison.OrdinalIgnoreCase))
                    return false;

                if ((left.Type == right.Type) && left.RDATA.Equals(right.RDATA))
                    return true;

                //RFC 5936 glue dedup: IPv4 A and IPv4-mapped AAAA are the same address
                IPAddress leftAddress = GetGlueAddress(left);
                IPAddress rightAddress = GetGlueAddress(right);
                if ((leftAddress is null) || (rightAddress is null))
                    return false;

                return DnsServer.SameAddress(leftAddress, rightAddress);
            }

            static IPAddress GetGlueAddress(DnsResourceRecord record)
            {
                switch (record.Type)
                {
                    case DnsResourceRecordType.A:
                        return (record.RDATA as DnsARecordData)?.Address;

                    case DnsResourceRecordType.AAAA:
                        return (record.RDATA as DnsAAAARecordData)?.Address;

                    default:
                        return null;
                }
            }
        }

        public IReadOnlyList<DnsResourceRecord> QueryIncrementalZoneTransferRecords(string zoneName, DnsResourceRecord clientSoaRecord)
        {
            AuthZoneInfo authZone = GetAuthZoneInfo(zoneName, true);
            if (authZone is null)
                throw new InvalidOperationException("Zone was not found: " + zoneName);

            //primary, secondary, forwarder, and catalog zones support zone transfer
            IReadOnlyList<DnsResourceRecord> soaRecords = authZone.ApexZone.GetRecords(DnsResourceRecordType.SOA);
            if (soaRecords.Count != 1)
                throw new InvalidOperationException("No SOA record was found for IXFR.");

            DnsResourceRecord currentSoaRecord = soaRecords[0];
            DnsSOARecordData currentSoa = currentSoaRecord.RDATA as DnsSOARecordData;
            DnsSOARecordData clientSoa = clientSoaRecord.RDATA as DnsSOARecordData;

            //RFC 1995 §2: same or newer client serial gets only the current SOA
            if (!clientSoa.IsZoneUpdateAvailable(currentSoa))
                return [currentSoaRecord];

            //find history record start from client serial
            IReadOnlyList<DnsResourceRecord> zoneHistory = authZone.ZoneHistory;

            int index = 0;
            while (index < zoneHistory.Count)
            {
                //check difference sequence
                if ((zoneHistory[index].RDATA as DnsSOARecordData).Serial == clientSoa.Serial)
                    break; //found history for client's serial

                //skip to next difference sequence
                index++;
                int soaCount = 1;

                while (index < zoneHistory.Count)
                {
                    if (zoneHistory[index].Type == DnsResourceRecordType.SOA)
                    {
                        soaCount++;

                        if (soaCount == 3)
                            break;
                    }

                    index++;
                }
            }

            if (index == zoneHistory.Count)
            {
                //client's serial was not found in zone history
                //do full zone transfer
                return QueryZoneTransferRecords(zoneName);
            }

            List<DnsResourceRecord> xfrRecords = new List<DnsResourceRecord>();

            //start incremental message
            xfrRecords.Add(currentSoaRecord);

            //write history
            for (int i = index; i < zoneHistory.Count; i++)
                xfrRecords.Add(zoneHistory[i]);

            //end incremental message
            xfrRecords.Add(currentSoaRecord);

            //condense
            return CondenseIncrementalZoneTransferRecords(zoneName, clientSoaRecord, xfrRecords);
        }

        static void EnsureExpectedSecondaryApex(string zoneName, ApexZone apexZone, object expectedSecondary, string transferKind)
        {
            if (expectedSecondary is null)
                return;

            if (expectedSecondary is not SecondaryZone expected || expected.IsDisposed || !ReferenceEquals(apexZone, expected))
                throw new InvalidOperationException("Cannot apply " + transferKind + " records: the secondary zone was replaced or disposed: " + zoneName);
        }

        public void SyncZoneTransferRecords(string zoneName, IReadOnlyList<DnsResourceRecord> xfrRecords, object expectedSecondary = null)
        {
            if ((xfrRecords.Count < 2) || (xfrRecords[0].Type != DnsResourceRecordType.SOA) || !xfrRecords[0].Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || !xfrRecords[xfrRecords.Count - 1].Equals(xfrRecords[0]))
                throw new DnsServerException("Invalid AXFR response was received.");

            if (!_root.TryGet(zoneName, out ApexZone apexZone))
                throw new InvalidOperationException();

            //in-flight XFR from a disposed/replaced Secondary must not mutate a new apex under the same name
            if (apexZone is not SecondaryZone)
                throw new InvalidOperationException("Cannot apply zone transfer records to a non-secondary zone: " + zoneName);

            EnsureExpectedSecondaryApex(zoneName, apexZone, expectedSecondary, "zone transfer");

            Dictionary<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> xfrRecordsGroupedByDomain = DnsResourceRecord.GroupRecords(xfrRecords, true);

            //find delegations and attach glue records
            bool rootZone = zoneName.Length == 0;
            string zoneEnd = "." + zoneName;
            HashSet<string> delegatedNames = new HashSet<string>();

            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> xfrEntry in xfrRecordsGroupedByDomain)
            {
                string domain = xfrEntry.Key;

                if (!rootZone && !domain.Equals(zoneName, StringComparison.OrdinalIgnoreCase) && !domain.EndsWith(zoneEnd, StringComparison.OrdinalIgnoreCase))
                    continue; //skip out of bailiwick records

                if (xfrEntry.Value.TryGetValue(DnsResourceRecordType.NS, out List<DnsResourceRecord> nsRRSet))
                {
                    foreach (DnsResourceRecord nsRecord in nsRRSet)
                    {
                        if (nsRecord.Name.Length > zoneName.Length)
                            delegatedNames.Add(nsRecord.Name.ToLowerInvariant());

                        string nsDomain = (nsRecord.RDATA as DnsNSRecordData).NameServer.ToLowerInvariant();

                        if (xfrRecordsGroupedByDomain.TryGetValue(nsDomain, out Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> glueEntry))
                        {
                            List<DnsResourceRecord> allGlueRecords = new List<DnsResourceRecord>(2);

                            if (glueEntry.TryGetValue(DnsResourceRecordType.A, out List<DnsResourceRecord> aRRSet))
                                allGlueRecords.AddRange(aRRSet);

                            if (glueEntry.TryGetValue(DnsResourceRecordType.AAAA, out List<DnsResourceRecord> aaaaRRSet))
                                allGlueRecords.AddRange(aaaaRRSet);

                            if (allGlueRecords.Count > 0)
                                nsRecord.GetAuthNSRecordInfo().GlueRecords = allGlueRecords;
                        }
                    }
                }
            }

            //RFC 4035: refuse DNSKEY + unsigneable ANAME/ALIAS/APP before mutating the zone
            RejectUnsupportedSynthesisInSignedZoneRecords(xfrRecords);

            //refuse the transfer before any name is removed or replaced
            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> xfrEntry in xfrRecordsGroupedByDomain)
            {
                string domain = xfrEntry.Key.ToLowerInvariant();

                if (ZoneTransferNameIsSkipped(zoneName, domain, rootZone, zoneEnd, delegatedNames))
                    continue;

                string ownerName = domain;

                if (TryGetAuthZone(zoneName, domain, out AuthZone existing))
                    ownerName = existing.Name;

                AuthZone.RejectProhibitedRrsets(ownerName, domain.Equals(zoneName, StringComparison.OrdinalIgnoreCase), xfrEntry.Value.Keys);
            }

            //sync records
            List<DnsResourceRecord> currentRecords = new List<DnsResourceRecord>();
            ListAllZoneRecords(zoneName, currentRecords);

            Dictionary<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> currentRecordsGroupedByDomain = DnsResourceRecord.GroupRecords(currentRecords);

            //remove domains that do not exists in new records
            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> currentEntry in currentRecordsGroupedByDomain)
            {
                if (!xfrRecordsGroupedByDomain.ContainsKey(currentEntry.Key))
                    _root.TryRemove(currentEntry.Key, out SubDomainZone _);
            }

            //sync new records
            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> xfrEntry in xfrRecordsGroupedByDomain)
            {
                string domain = xfrEntry.Key.ToLowerInvariant();

                if (ZoneTransferNameIsSkipped(zoneName, domain, rootZone, zoneEnd, delegatedNames))
                    continue;

                AuthZone zone = GetOrAddSubDomainZone(zoneName, domain);

                if (zone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                    zone.SyncRecords(xfrEntry.Value);
                else if ((zone is SubDomainZone subDomainZone) && subDomainZone.AuthoritativeZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                    zone.SyncRecords(xfrEntry.Value);
            }

            apexZone.UpdateDnssecStatus();

            SaveZoneFile(apexZone.Name);
        }

        public IReadOnlyList<DnsResourceRecord> SyncIncrementalZoneTransferRecords(string zoneName, IReadOnlyList<DnsResourceRecord> xfrRecords, object expectedSecondary = null)
        {
            if ((xfrRecords.Count < 2) || (xfrRecords[0].Type != DnsResourceRecordType.SOA) || !xfrRecords[0].Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || !xfrRecords[xfrRecords.Count - 1].Equals(xfrRecords[0]))
                throw new DnsServerException("Invalid IXFR/AXFR response was received.");

            if ((xfrRecords.Count < 4) || (xfrRecords[1].Type != DnsResourceRecordType.SOA))
            {
                //received AXFR response
                SyncZoneTransferRecords(zoneName, xfrRecords, expectedSecondary);
                return Array.Empty<DnsResourceRecord>();
            }

            if (!_root.TryGet(zoneName, out ApexZone apexZone))
                throw new InvalidOperationException("No such zone was found: " + zoneName);

            if (apexZone is not SecondaryZone)
                throw new InvalidOperationException("Cannot apply incremental zone transfer records to a non-secondary zone: " + zoneName);

            EnsureExpectedSecondaryApex(zoneName, apexZone, expectedSecondary, "incremental zone transfer");

            IReadOnlyList<DnsResourceRecord> soaRecords = apexZone.GetRecords(DnsResourceRecordType.SOA);
            if (soaRecords.Count != 1)
                throw new InvalidOperationException("No authoritative zone was found: " + zoneName);

            //process IXFR response
            DnsResourceRecord currentSoaRecord = soaRecords[0];
            DnsSOARecordData currentSoa = currentSoaRecord.RDATA as DnsSOARecordData;

            List<DnsResourceRecord> condensedXfrRecords = CondenseIncrementalZoneTransferRecords(zoneName, currentSoaRecord, xfrRecords);

            List<DnsResourceRecord> deletedRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> deletedGlueRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> addedRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> addedGlueRecords = new List<DnsResourceRecord>();
            List<IncrementalDifference> differences = new List<IncrementalDifference>();

            //read difference sequences
            int index = 1;
            int count = condensedXfrRecords.Count - 1;

            while (index < count)
            {
                //read deleted records
                DnsResourceRecord deletedSoaRecord = condensedXfrRecords[index];
                if ((deletedSoaRecord.Type != DnsResourceRecordType.SOA) || !deletedSoaRecord.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException();

                index++;

                while (index < count)
                {
                    DnsResourceRecord record = condensedXfrRecords[index];
                    if (record.Type == DnsResourceRecordType.SOA)
                        break;

                    if ((zoneName.Length == 0) || record.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || record.Name.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        //the root zone name is empty, so every name belongs to the zone and its addresses are zone data
                        deletedRecords.Add(record);
                    }
                    else
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.A:
                            case DnsResourceRecordType.AAAA:
                                deletedGlueRecords.Add(record);
                                break;
                        }
                    }

                    index++;
                }

                //read added records
                DnsResourceRecord addedSoaRecord = condensedXfrRecords[index];
                if (!addedSoaRecord.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException();

                index++;

                while (index < count)
                {
                    DnsResourceRecord record = condensedXfrRecords[index];
                    if (record.Type == DnsResourceRecordType.SOA)
                        break;

                    if ((zoneName.Length == 0) || record.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || record.Name.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        //the root zone name is empty, so every name belongs to the zone and its addresses are zone data
                        addedRecords.Add(record);
                    }
                    else
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.A:
                            case DnsResourceRecordType.AAAA:
                                addedGlueRecords.Add(record);
                                break;
                        }
                    }

                    index++;
                }

                //check sequence soa serial
                DnsSOARecordData deletedSoa = deletedSoaRecord.RDATA as DnsSOARecordData;

                if (currentSoa.Serial != deletedSoa.Serial)
                    throw new InvalidOperationException("Current SOA serial does not match with the IXFR difference sequence deleted SOA.");

                differences.Add(new IncrementalDifference(new List<DnsResourceRecord>(deletedRecords), new List<DnsResourceRecord>(deletedGlueRecords), new List<DnsResourceRecord>(addedRecords), new List<DnsResourceRecord>(addedGlueRecords), addedSoaRecord));

                //check next difference sequence
                currentSoa = addedSoaRecord.RDATA as DnsSOARecordData;

                deletedRecords.Clear();
                deletedGlueRecords.Clear();
                addedRecords.Clear();
                addedGlueRecords.Clear();
            }

            //refuse the transfer before any difference is applied
            Dictionary<string, List<DnsResourceRecord>> transferredRecords = new Dictionary<string, List<DnsResourceRecord>>(StringComparer.OrdinalIgnoreCase);

            foreach (IncrementalDifference difference in differences)
                RejectProhibitedIncrementalRecords(zoneName, difference.DeletedRecords, difference.AddedRecords, transferredRecords);

            //RFC 4035: refuse a post-IXFR state that would combine DNSKEY with ANAME/ALIAS/APP
            RejectUnsupportedSynthesisForIncrementalTransfer(zoneName, differences);

            foreach (IncrementalDifference difference in differences)
            {
                //abort if this secondary was replaced while applying a long multi-difference IXFR
                EnsureExpectedSecondaryApex(zoneName, apexZone, expectedSecondary, "incremental zone transfer");

                if (difference.DeletedRecords.Count > 0)
                {
                    foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> deletedEntry in DnsResourceRecord.GroupRecords(difference.DeletedRecords))
                    {
                        if (IsNameInChildZone(zoneName, deletedEntry.Key))
                            continue; //this server already hosts that child zone

                        AuthZone zone = GetOrAddSubDomainZone(zoneName, deletedEntry.Key);

                        if (zone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                        {
                            zone.SyncRecords(deletedEntry.Value, null);
                        }
                        else if ((zone is SubDomainZone subDomainZone) && subDomainZone.AuthoritativeZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                        {
                            zone.SyncRecords(deletedEntry.Value, null);

                            if (zone.IsEmpty)
                                _root.TryRemove(deletedEntry.Key, out SubDomainZone _); //remove empty sub zone
                        }
                    }
                }

                if (difference.AddedRecords.Count > 0)
                {
                    foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> addedEntry in DnsResourceRecord.GroupRecords(difference.AddedRecords))
                    {
                        if (IsNameInChildZone(zoneName, addedEntry.Key))
                            continue; //this server already hosts that child zone

                        AuthZone zone = GetOrAddSubDomainZone(zoneName, addedEntry.Key);

                        if (zone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                            zone.SyncRecords(null, addedEntry.Value);
                        else if ((zone is SubDomainZone subDomainZone) && subDomainZone.AuthoritativeZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                            zone.SyncRecords(null, addedEntry.Value);
                    }
                }

                if ((difference.DeletedGlueRecords.Count > 0) || (difference.AddedGlueRecords.Count > 0))
                {
                    foreach (AuthZone zone in _root.GetApexZoneWithSubDomainZones(zoneName))
                        zone.SyncGlueRecords(difference.DeletedGlueRecords, difference.AddedGlueRecords);
                }

                {
                    AuthZone zone = GetOrAddSubDomainZone(zoneName, zoneName);

                    difference.AddedSoaRecord.CopyRecordInfoFrom(currentSoaRecord);

                    zone.LoadRecords(DnsResourceRecordType.SOA, new DnsResourceRecord[] { difference.AddedSoaRecord });
                }
            }

            apexZone.UpdateDnssecStatus();

            SaveZoneFile(apexZone.Name);

            //return history
            List<DnsResourceRecord> historyRecords = new List<DnsResourceRecord>(xfrRecords.Count - 2);

            for (int i = 1; i < xfrRecords.Count - 1; i++)
                historyRecords.Add(xfrRecords[i]);

            return historyRecords;
        }

        private bool ZoneTransferNameIsSkipped(string zoneName, string domain, bool rootZone, string zoneEnd, HashSet<string> delegatedNames)
        {
            domain = domain.ToLowerInvariant();

            if (!rootZone && !domain.Equals(zoneName, StringComparison.OrdinalIgnoreCase) && !domain.EndsWith(zoneEnd, StringComparison.OrdinalIgnoreCase))
                return true; //skip out of bailiwick records

            if (IsNameInChildZone(zoneName, domain))
                return true; //this server already hosts that child zone

            if ((domain.Length > zoneName.Length) && !delegatedNames.Contains(domain))
            {
                //domain is not zone apex and not delegation subdomain
                //check if domain is in delegated zone
                string parent = domain;

                while (true)
                {
                    parent = GetParentZone(parent);
                    if ((parent is null) || (parent.Length == zoneName.Length))
                        break; //record belongs to zone

                    if (delegatedNames.Contains(parent))
                        return true;
                }
            }

            return false;
        }

        private void RejectProhibitedIncrementalRecords(string zoneName, List<DnsResourceRecord> deletedRecords, List<DnsResourceRecord> addedRecords, Dictionary<string, List<DnsResourceRecord>> shadow)
        {
            if (deletedRecords.Count > 0)
            {
                foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> deletedEntry in DnsResourceRecord.GroupRecords(deletedRecords))
                {
                    if (IsNameInChildZone(zoneName, deletedEntry.Key))
                        continue;

                    List<DnsResourceRecord> records = TransferShadow(zoneName, deletedEntry.Key, shadow);
                    AuthZone.RejectProhibitedChange(TransferOwnerName(zoneName, deletedEntry.Key), deletedEntry.Key.Equals(zoneName, StringComparison.OrdinalIgnoreCase), GroupTransferRecords(records), deletedEntry.Value, null);
                    RemoveTransferRecords(records, deletedEntry.Value);
                }
            }

            if (addedRecords.Count > 0)
            {
                foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> addedEntry in DnsResourceRecord.GroupRecords(addedRecords))
                {
                    if (IsNameInChildZone(zoneName, addedEntry.Key))
                        continue;

                    List<DnsResourceRecord> records = TransferShadow(zoneName, addedEntry.Key, shadow);
                    AuthZone.RejectProhibitedChange(TransferOwnerName(zoneName, addedEntry.Key), addedEntry.Key.Equals(zoneName, StringComparison.OrdinalIgnoreCase), GroupTransferRecords(records), null, addedEntry.Value);
                    AddTransferRecords(records, addedEntry.Value);
                }
            }
        }

        private List<DnsResourceRecord> TransferShadow(string zoneName, string domain, Dictionary<string, List<DnsResourceRecord>> shadow)
        {
            if (!shadow.TryGetValue(domain, out List<DnsResourceRecord> records))
            {
                records = new List<DnsResourceRecord>();
                ListAllRecords(zoneName, domain, records);
                shadow.Add(domain, records);
            }

            return records;
        }

        private string TransferOwnerName(string zoneName, string domain)
        {
            if (TryGetAuthZone(zoneName, domain, out AuthZone existing))
                return existing.Name;

            return domain;
        }

        private static Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> GroupTransferRecords(List<DnsResourceRecord> records)
        {
            Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> grouped = new Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>();

            foreach (DnsResourceRecord record in records)
            {
                if (!grouped.TryGetValue(record.Type, out List<DnsResourceRecord> typed))
                {
                    typed = new List<DnsResourceRecord>();
                    grouped.Add(record.Type, typed);
                }

                typed.Add(record);
            }

            Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> existing = new Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(grouped.Count);

            foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> entry in grouped)
                existing.Add(entry.Key, entry.Value);

            return existing;
        }

        private static void RemoveTransferRecords(List<DnsResourceRecord> records, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> deletedEntries)
        {
            foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> deletedEntry in deletedEntries)
            {
                for (int i = records.Count - 1; i >= 0; i--)
                {
                    if (records[i].Type != deletedEntry.Key)
                        continue;

                    foreach (DnsResourceRecord deletedRecord in deletedEntry.Value)
                    {
                        if (records[i].RDATA.Equals(deletedRecord.RDATA))
                        {
                            records.RemoveAt(i);
                            break;
                        }
                    }
                }
            }
        }

        private static void AddTransferRecords(List<DnsResourceRecord> records, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> addedEntries)
        {
            foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> addedEntry in addedEntries)
            {
                foreach (DnsResourceRecord addedRecord in addedEntry.Value)
                {
                    bool exists = false;

                    foreach (DnsResourceRecord existingRecord in records)
                    {
                        if ((existingRecord.Type == addedRecord.Type) && existingRecord.RDATA.Equals(addedRecord.RDATA))
                        {
                            exists = true;
                            break;
                        }
                    }

                    if (!exists)
                        records.Add(addedRecord);
                }
            }
        }

        private sealed class IncrementalDifference
        {
            public readonly List<DnsResourceRecord> DeletedRecords;
            public readonly List<DnsResourceRecord> DeletedGlueRecords;
            public readonly List<DnsResourceRecord> AddedRecords;
            public readonly List<DnsResourceRecord> AddedGlueRecords;
            public readonly DnsResourceRecord AddedSoaRecord;

            public IncrementalDifference(List<DnsResourceRecord> deletedRecords, List<DnsResourceRecord> deletedGlueRecords, List<DnsResourceRecord> addedRecords, List<DnsResourceRecord> addedGlueRecords, DnsResourceRecord addedSoaRecord)
            {
                DeletedRecords = deletedRecords;
                DeletedGlueRecords = deletedGlueRecords;
                AddedRecords = addedRecords;
                AddedGlueRecords = addedGlueRecords;
                AddedSoaRecord = addedSoaRecord;
            }
        }

        private static List<DnsResourceRecord> CondenseIncrementalZoneTransferRecords(string zoneName, DnsResourceRecord currentSoaRecord, IReadOnlyList<DnsResourceRecord> xfrRecords)
        {
            DnsResourceRecord firstSoaRecord = xfrRecords[0];
            DnsResourceRecord lastSoaRecord = xfrRecords[xfrRecords.Count - 1];

            DnsResourceRecord firstDeletedSoaRecord = null;
            DnsResourceRecord lastAddedSoaRecord = null;

            List<DnsResourceRecord> deletedRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> deletedGlueRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> addedRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> addedGlueRecords = new List<DnsResourceRecord>();
            List<DnsResourceRecord> unchangedGlueRecords = new List<DnsResourceRecord>();

            //read and apply difference sequences
            int index = 1;
            int count = xfrRecords.Count - 1;
            DnsSOARecordData currentSoa = (DnsSOARecordData)currentSoaRecord.RDATA;

            while (index < count)
            {
                //read deleted records
                DnsResourceRecord deletedSoaRecord = xfrRecords[index];
                if ((deletedSoaRecord.Type != DnsResourceRecordType.SOA) || !deletedSoaRecord.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException();

                if (firstDeletedSoaRecord is null)
                    firstDeletedSoaRecord = deletedSoaRecord;

                index++;

                while (index < count)
                {
                    DnsResourceRecord record = xfrRecords[index];
                    if (record.Type == DnsResourceRecordType.SOA)
                        break;

                    if ((zoneName.Length == 0) || record.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || record.Name.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        //the root zone name is empty, so every name belongs to the zone and its addresses are zone data
                        if (!addedRecords.Remove(record))
                        {
                            if (!deletedRecords.Contains(record)) //check to prevent duplicate delete entries which Microsoft DNS Server may emit in IXFR response
                                deletedRecords.Add(record);
                        }
                    }
                    else
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.A:
                            case DnsResourceRecordType.AAAA:
                                if (!addedGlueRecords.Remove(record))
                                {
                                    if (!deletedGlueRecords.Contains(record)) //check to prevent duplicate delete entries
                                        deletedGlueRecords.Add(record);
                                }

                                break;
                        }
                    }

                    index++;
                }

                //read added records
                DnsResourceRecord addedSoaRecord = xfrRecords[index];
                if (!addedSoaRecord.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException();

                lastAddedSoaRecord = addedSoaRecord;

                index++;

                while (index < count)
                {
                    DnsResourceRecord record = xfrRecords[index];
                    if (record.Type == DnsResourceRecordType.SOA)
                        break;

                    if ((zoneName.Length == 0) || record.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase) || record.Name.EndsWith("." + zoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        //the root zone name is empty, so every name belongs to the zone and its addresses are zone data
                        if (!deletedRecords.Remove(record))
                        {
                            if (!addedRecords.Contains(record)) //check to prevent duplicate add entries
                                addedRecords.Add(record);
                        }
                    }
                    else
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.A:
                            case DnsResourceRecordType.AAAA:
                                if (!deletedGlueRecords.Remove(record))
                                {
                                    if (!addedGlueRecords.Contains(record)) //check to prevent duplicate add entries
                                        addedGlueRecords.Add(record);
                                }
                                else if (!unchangedGlueRecords.Contains(record))
                                {
                                    // same glue on both sides is dropped, which also drops it from an NS record this difference replaces
                                    unchangedGlueRecords.Add(record);
                                }

                                break;
                        }
                    }

                    index++;
                }

                //check sequence soa serial
                DnsSOARecordData deletedSoa = deletedSoaRecord.RDATA as DnsSOARecordData;

                if (currentSoa.Serial != deletedSoa.Serial)
                    throw new InvalidOperationException("Current SOA serial does not match with the IXFR difference sequence deleted SOA.");

                //check next difference sequence
                currentSoa = addedSoaRecord.RDATA as DnsSOARecordData;
            }

            foreach (DnsResourceRecord glueRecord in unchangedGlueRecords)
            {
                if (deletedGlueRecords.Contains(glueRecord))
                    continue; //a later difference removed this address

                if (NameServerRecordWasReplaced(glueRecord.Name, deletedRecords, addedRecords) && !addedGlueRecords.Contains(glueRecord))
                    addedGlueRecords.Add(glueRecord);
            }

            //create condensed records
            List<DnsResourceRecord> condensedRecords = new List<DnsResourceRecord>(2 + 2 + deletedRecords.Count + deletedGlueRecords.Count + addedRecords.Count + addedGlueRecords.Count);

            condensedRecords.Add(firstSoaRecord);

            condensedRecords.Add(firstDeletedSoaRecord);
            condensedRecords.AddRange(deletedRecords);
            condensedRecords.AddRange(deletedGlueRecords);

            condensedRecords.Add(lastAddedSoaRecord);
            condensedRecords.AddRange(addedRecords);
            condensedRecords.AddRange(addedGlueRecords);

            condensedRecords.Add(lastSoaRecord);

            return condensedRecords;
        }

        private static bool NameServerRecordWasReplaced(string glueName, List<DnsResourceRecord> deletedRecords, List<DnsResourceRecord> addedRecords)
        {
            bool deleted = false;

            foreach (DnsResourceRecord record in deletedRecords)
            {
                if ((record.Type == DnsResourceRecordType.NS) && (record.RDATA is DnsNSRecordData deletedNameServer) && deletedNameServer.NameServer.Equals(glueName, StringComparison.OrdinalIgnoreCase))
                {
                    deleted = true;
                    break;
                }
            }

            if (!deleted)
                return false;

            foreach (DnsResourceRecord record in addedRecords)
            {
                if ((record.Type == DnsResourceRecordType.NS) && (record.RDATA is DnsNSRecordData addedNameServer) && addedNameServer.NameServer.Equals(glueName, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        static bool ZoneOverwriteKeeps(DnsResourceRecordType type)
        {
            switch (type)
            {
                case DnsResourceRecordType.SOA:
                case DnsResourceRecordType.DNSKEY:
                case DnsResourceRecordType.RRSIG:
                case DnsResourceRecordType.NSEC:
                case DnsResourceRecordType.NSEC3PARAM:
                case DnsResourceRecordType.NSEC3:
                    return true;

                default:
                    return false;
            }
        }

        void RejectIllegalImport(ApexZone apexZone, IReadOnlyList<DnsResourceRecord> records, bool overwriteRecords, bool overwriteZone)
        {
            bool replacing = overwriteRecords || overwriteZone;
            bool signedPrimary = (apexZone is PrimaryZone) && (apexZone.DnssecStatus != AuthZoneDnssecStatus.Unsigned);
            uint expire = apexZone.GetZoneSoaExpire();

            //deduplicate so AXFR SOA bookends pass the singleton SOA check
            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> zoneEntry in DnsResourceRecord.GroupRecords(records, true))
            {
                bool atApex = apexZone.Name.Equals(zoneEntry.Key, StringComparison.OrdinalIgnoreCase);

                if (!atApex)
                {
                    ValidateIfDomainBelongsToZone(apexZone.Name, zoneEntry.Key);

                    if (IsNameInChildZone(apexZone.Name, zoneEntry.Key))
                        continue;
                }

                List<DnsResourceRecordType> types = new List<DnsResourceRecordType>();

                if (TryGetAuthZone(apexZone.Name, zoneEntry.Key, out AuthZone authZone))
                {
                    foreach (DnsResourceRecordType existingType in authZone.Entries.Keys)
                    {
                        if (overwriteZone && !ZoneOverwriteKeeps(existingType))
                            continue;

                        if (replacing && zoneEntry.Value.ContainsKey(existingType))
                            continue;

                        types.Add(existingType);
                    }
                }

                foreach (DnsResourceRecordType importedType in zoneEntry.Value.Keys)
                    types.Add(importedType);

                AuthZone.RejectProhibitedRrsets(zoneEntry.Key, atApex, types);

                foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in zoneEntry.Value)
                {
                    RejectImportRrset(apexZone, zoneEntry.Key, atApex, rrsetEntry.Key, rrsetEntry.Value, replacing, signedPrimary, expire);

                    if (atApex && (rrsetEntry.Key == DnsResourceRecordType.SOA) && (rrsetEntry.Value[0].RDATA is DnsSOARecordData importedSoa))
                        expire = importedSoa.Expire;
                }
            }
        }

        static void RejectImportRrset(ApexZone apexZone, string owner, bool atApex, DnsResourceRecordType type, IReadOnlyList<DnsResourceRecord> records, bool replacing, bool signedPrimary, uint expire)
        {
            if ((records is null) || (records.Count == 0))
                throw new DnsServerException("Cannot set records: the record set is empty: " + owner);

            if (signedPrimary)
            {
                switch (type)
                {
                    case DnsResourceRecordType.ANAME:
                    case DnsResourceRecordType.ALIAS:
                    case DnsResourceRecordType.APP:
                        throw new DnsServerException("The record type is not supported by DNSSEC signed primary zones.");

                    default:
                        foreach (DnsResourceRecord record in records)
                        {
                            if (record.GetAuthGenericRecordInfo().Disabled)
                                throw new DnsServerException("Cannot set records: disabling records in a signed zones is not supported.");
                        }

                        break;
                }
            }

            if (apexZone is PrimaryZone)
            {
                switch (type)
                {
                    case DnsResourceRecordType.FWD:
                        throw new DnsServerException("The record type is not supported by primary zones.");

                    case DnsResourceRecordType.DNSKEY:
                    case DnsResourceRecordType.RRSIG:
                    case DnsResourceRecordType.NSEC:
                    case DnsResourceRecordType.NSEC3PARAM:
                    case DnsResourceRecordType.NSEC3:
                        throw new InvalidOperationException("Cannot set DNSSEC records.");
                }
            }
            else
            {
                switch (type)
                {
                    case DnsResourceRecordType.DS:
                    case DnsResourceRecordType.DNSKEY:
                    case DnsResourceRecordType.RRSIG:
                    case DnsResourceRecordType.NSEC:
                    case DnsResourceRecordType.NSEC3PARAM:
                    case DnsResourceRecordType.NSEC3:
                        throw new InvalidOperationException("Cannot set DNSSEC records.");
                }
            }

            if (atApex)
            {
                switch (type)
                {
                    case DnsResourceRecordType.CNAME:
                        throw new InvalidOperationException("Cannot set CNAME record at zone apex.");

                    case DnsResourceRecordType.DS:
                        if (apexZone is PrimaryZone)
                            throw new InvalidOperationException("Cannot set DS record at zone apex.");

                        break;

                    case DnsResourceRecordType.SOA:
                        if ((records.Count != 1) || !records[0].Name.Equals(owner, StringComparison.OrdinalIgnoreCase) || (records[0].RDATA is not DnsSOARecordData soa))
                            throw new InvalidOperationException("Invalid SOA record.");

                        if (records[0].OriginalTtlValue > soa.Expire)
                            throw new DnsServerException("Cannot set record: TTL cannot be greater than SOA EXPIRE.");

                        if (soa.Retry > soa.Refresh)
                            throw new DnsServerException("Cannot set record: SOA RETRY cannot be greater than SOA REFRESH.");

                        if (soa.Refresh > soa.Expire)
                            throw new DnsServerException("Cannot set record: SOA REFRESH cannot be greater than SOA EXPIRE.");

                        return;
                }
            }
            else if (type == DnsResourceRecordType.SOA)
            {
                throw new InvalidOperationException("Cannot set SOA record on sub domain.");
            }

            if (replacing || (type == DnsResourceRecordType.CNAME) || (type == DnsResourceRecordType.DNAME) || (atApex && (type == DnsResourceRecordType.APP)))
            {
                if (records[0].OriginalTtlValue > expire)
                    throw new DnsServerException("Cannot set records: TTL cannot be greater than SOA EXPIRE.");
            }
            else
            {
                foreach (DnsResourceRecord record in records)
                {
                    if (record.OriginalTtlValue > expire)
                        throw new DnsServerException("Cannot set records: TTL cannot be greater than SOA EXPIRE.");
                }
            }
        }

        internal void ImportRecords(string zoneName, IReadOnlyList<DnsResourceRecord> records, bool overwriteRecords, bool overwriteZone, bool overwriteSoaSerial, DnsResourceRecordType? removeApexRecordType = null)
        {
            _ = _root.FindZone(zoneName, out _, out _, out ApexZone apexZone, out _);
            if ((apexZone is null) || !apexZone.Name.Equals(zoneName, StringComparison.OrdinalIgnoreCase))
                throw new DnsServerException("No such zone was found: " + zoneName);

            if ((apexZone is not PrimaryZone) && (apexZone is not ForwarderZone))
                throw new DnsServerException("Zone must be a primary or forwarder type: " + apexZone.ToString());

            //Refuse an illegal name before overwrite deletes the zone, a generated apex record is removed, or any record is committed.
            RejectIllegalImport(apexZone, records, overwriteRecords, overwriteZone);

            if (removeApexRecordType is DnsResourceRecordType apexType)
                DeleteRecords(apexZone.Name, apexZone.Name, apexType);

            if (overwriteZone)
            {
                //remove all existing records from the zone (SOA/DNSSEC retained — see DeleteAllRecords)
                DeleteAllRecords(zoneName);

                overwriteRecords = true; //set to true for optimization
            }

            List<DnsResourceRecord> soaRRSet = null;

            //deduplicate so AXFR SOA bookends (RFC 5936) collapse to a single apex SOA
            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> zoneEntry in DnsResourceRecord.GroupRecords(records, true))
            {
                if (zoneName.Equals(zoneEntry.Key, StringComparison.OrdinalIgnoreCase))
                {
                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in zoneEntry.Value)
                    {
                        switch (rrsetEntry.Key)
                        {
                            case DnsResourceRecordType.CNAME:
                            case DnsResourceRecordType.DNAME:
                            case DnsResourceRecordType.APP:
                                apexZone.SetRecords(rrsetEntry.Key, rrsetEntry.Value);
                                break;

                            case DnsResourceRecordType.SOA:
                                if (!overwriteSoaSerial)
                                    rrsetEntry.Value[0].GetAuthSOARecordInfo().UseSoaSerialDateScheme = apexZone.GetRecords(DnsResourceRecordType.SOA)[0].GetAuthSOARecordInfo().UseSoaSerialDateScheme;

                                apexZone.SetRecords(rrsetEntry.Key, rrsetEntry.Value);
                                soaRRSet = rrsetEntry.Value;
                                break;

                            default:
                                if (overwriteRecords)
                                {
                                    apexZone.SetRecords(rrsetEntry.Key, rrsetEntry.Value);
                                }
                                else
                                {
                                    foreach (DnsResourceRecord record in rrsetEntry.Value)
                                        apexZone.AddRecord(record);
                                }
                                break;
                        }
                    }
                }
                else
                {
                    ValidateIfDomainBelongsToZone(zoneName, zoneEntry.Key);

                    if (IsNameInChildZone(zoneName, zoneEntry.Key))
                        continue;

                    AuthZone authZone = GetOrAddSubDomainZone(zoneName, zoneEntry.Key);

                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in zoneEntry.Value)
                    {
                        switch (rrsetEntry.Key)
                        {
                            case DnsResourceRecordType.CNAME:
                            case DnsResourceRecordType.DNAME:
                            case DnsResourceRecordType.SOA:
                                authZone.SetRecords(rrsetEntry.Key, rrsetEntry.Value);
                                break;

                            default:
                                if (overwriteRecords)
                                {
                                    authZone.SetRecords(rrsetEntry.Key, rrsetEntry.Value);
                                }
                                else
                                {
                                    foreach (DnsResourceRecord record in rrsetEntry.Value)
                                        authZone.AddRecord(record);
                                }
                                break;
                        }
                    }

                    if (authZone is SubDomainZone subDomainZone)
                        subDomainZone.AutoUpdateState();
                }
            }

            if (overwriteSoaSerial && (soaRRSet is not null) && ((apexZone is PrimaryZone) || (apexZone is ForwarderZone)))
                apexZone.SetSoaSerial((soaRRSet[0].RDATA as DnsSOARecordData).Serial);

            SaveZoneFile(apexZone.Name);
        }

        #endregion

        #region query processing

        public DnsDatagram QueryClosestDelegation(DnsDatagram request)
        {
            _ = _root.FindZone(request.Question[0].Name, out _, out SubDomainZone delegation, out ApexZone apexZone, out _);

            if ((apexZone is null) || !apexZone.IsActive)
                return null;

            if ((delegation is not null) && delegation.IsActive && (delegation.Name.Length > apexZone.Name.Length))
            {
                bool dnssecOk = request.DnssecOk && (apexZone.DnssecStatus != AuthZoneDnssecStatus.Unsigned);

                return GetReferralResponse(request, dnssecOk, delegation, apexZone, null).GetAwaiter().GetResult();
            }

            if (apexZone is StubZone)
                return GetReferralResponse(request, false, apexZone, apexZone, null).GetAwaiter().GetResult();

            //no delegation found
            return null;
        }

        public async Task<DnsDatagram> QueryAsync(DnsDatagram request, IPAddress remoteIP, bool isRecursionAllowed, IPAddress forwardedClient = null)
        {
            AuthZone zone = _root.FindZone(request.Question[0].Name, out SubDomainZone closest, out SubDomainZone delegation, out ApexZone apexZone, out bool hasSubDomains);

            if ((apexZone is null) || !apexZone.IsActive)
                return null; //no authority for requested zone

            if (!await IsQueryAllowedAsync(apexZone, remoteIP, forwardedClient))
                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question);

            return await InternalQuery(request, isRecursionAllowed, zone, closest, delegation, apexZone, hasSubDomains, remoteIP, forwardedClient);
        }

        public DnsDatagram Query(DnsDatagram request, bool isRecursionAllowed)
        {
            AuthZone zone = _root.FindZone(request.Question[0].Name, out SubDomainZone closest, out SubDomainZone delegation, out ApexZone apexZone, out bool hasSubDomains);

            if ((apexZone is null) || !apexZone.IsActive)
                return null; //no authority for requested zone

            //no client address, so zone query access is not applied again while following a name
            return InternalQuery(request, isRecursionAllowed, zone, closest, delegation, apexZone, hasSubDomains, null).GetAwaiter().GetResult();
        }

        private async Task<DnsDatagram> InternalQuery(DnsDatagram request, bool isRecursionAllowed, AuthZone zone, SubDomainZone closest, SubDomainZone delegation, ApexZone apexZone, bool hasSubDomains, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            DnsQuestionRecord question = request.Question[0];
            bool dnssecOk = request.DnssecOk && (apexZone.DnssecStatus != AuthZoneDnssecStatus.Unsigned);

            if ((zone is null) || !zone.IsActive)
            {
                //zone not found
                if ((delegation is not null) && delegation.IsActive && (delegation.Name.Length > apexZone.Name.Length))
                    return await GetReferralResponse(request, dnssecOk, delegation, apexZone, remoteIP, forwardedClient);

                if (apexZone is StubZone)
                    return await GetReferralResponse(request, false, apexZone, apexZone, remoteIP, forwardedClient);

                DnsResponseCode rCode = DnsResponseCode.NoError;
                IReadOnlyList<DnsResourceRecord> answer = null;
                IReadOnlyList<DnsResourceRecord> authority = null;

                if (closest is not null)
                {
                    answer = closest.QueryRecords(DnsResourceRecordType.DNAME, dnssecOk);
                    if ((answer.Count > 0) && (answer[0].Type == DnsResourceRecordType.DNAME))
                    {
                        List<DnsResourceRecord> dnameAuthority = new List<DnsResourceRecord>();
                        IReadOnlyList<DnsResourceRecord> dnameAnswer = await DoDNAMESubstitution(question, dnssecOk, answer, dnameAuthority, remoteIP, forwardedClient);
                        if (dnameAnswer is null)
                            rCode = DnsResponseCode.YXDomain;
                        else
                            answer = dnameAnswer;

                        if (dnameAuthority.Count > 0)
                            authority = dnameAuthority;
                    }
                    else
                    {
                        answer = null;
                        authority = closest.QueryRecords(DnsResourceRecordType.APP, false);
                    }
                }

                if (((answer is null) || (answer.Count == 0)) && ((authority is null) || (authority.Count == 0)))
                {
                    answer = apexZone.QueryRecords(DnsResourceRecordType.DNAME, dnssecOk);
                    if ((answer.Count > 0) && (answer[0].Type == DnsResourceRecordType.DNAME))
                    {
                        List<DnsResourceRecord> dnameAuthority = new List<DnsResourceRecord>();
                        IReadOnlyList<DnsResourceRecord> dnameAnswer = await DoDNAMESubstitution(question, dnssecOk, answer, dnameAuthority, remoteIP, forwardedClient);
                        if (dnameAnswer is null)
                            rCode = DnsResponseCode.YXDomain;
                        else
                            answer = dnameAnswer;

                        if (dnameAuthority.Count > 0)
                            authority = dnameAuthority;
                    }
                    else
                    {
                        answer = null;
                        authority = apexZone.QueryRecords(DnsResourceRecordType.APP, false);
                        if (authority.Count == 0)
                        {
                            if ((apexZone is ForwarderZone) || (apexZone is SecondaryForwarderZone))
                                return await GetForwarderResponse(request, null, closest, apexZone, remoteIP, forwardedClient); //no DNAME or APP record available so process FWD response

                            if (!hasSubDomains)
                                rCode = DnsResponseCode.NxDomain;

                            authority = WithNegativeCacheTtl(apexZone.QueryRecords(DnsResourceRecordType.SOA, dnssecOk));

                            if (dnssecOk)
                            {
                                //add proof of non existence to prove the qname does not have a RRset of its own.
                                //When hasSubDomains is true, qname is an empty non-terminal (rCode stays NoError
                                //above) rather than a genuinely non-existent name - RFC 4035 2.3 forbids creating
                                //an NSEC record for an ENT, so the covering NSEC from the closest real predecessor
                                //is the only proof available, and the wildcard-disproof step that would normally
                                //follow must be skipped: the wildcard name it computes from qname can itself be a
                                //real, existing record (the ENT's own child), and asserting its non-existence is
                                //simply wrong. NSEC3 is unaffected: an ENT always gets its own NSEC3 record
                                //(RFC 5155 7.1), so a genuine ENT never reaches this "zone not found" branch.
                                IReadOnlyList<DnsResourceRecord> nsecRecords;

                                if (apexZone.DnssecStatus == AuthZoneDnssecStatus.SignedWithNSEC3)
                                    nsecRecords = _root.FindNSec3ProofOfNonExistenceNxDomain(question.Name, false);
                                else
                                    nsecRecords = _root.FindNSecProofOfNonExistenceNxDomain(question.Name, hasSubDomains);

                                if (nsecRecords.Count > 0)
                                {
                                    List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(authority.Count + nsecRecords.Count);

                                    newAuthority.AddRange(authority);
                                    newAuthority.AddRange(nsecRecords);

                                    //RFC 2308 §3 / RFC 9077: clamp SOA + NSEC/NSEC3 + covering RRSIGs together
                                    authority = WithNegativeCacheTtl(newAuthority);
                                }
                            }
                        }
                    }
                }

                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, rCode, request.Question, answer, authority);
            }
            else
            {
                //zone found
                bool atDelegationCut = (delegation is not null) && delegation.IsActive && (delegation.Name.Length > apexZone.Name.Length);

                if (question.Type == DnsResourceRecordType.DS)
                {
                    if (zone is ApexZone)
                    {
                        if ((delegation is null) || !delegation.IsActive || !delegation.AuthoritativeZone.IsActive || (delegation.Name.Length > apexZone.Name.Length))
                            return null; //no authoritative parent side delegation zone available to answer for DS

                        zone = delegation; //switch zone to parent side sub domain delegation zone for DS record

                        if (request.DnssecOk)
                            dnssecOk = delegation.AuthoritativeZone.DnssecStatus != AuthZoneDnssecStatus.Unsigned;
                    }
                    else if (atDelegationCut && !zone.Name.Equals(delegation.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        //DS for a name below the cut is answered with a referral (RFC 4035 §3.1.4.1)
                        return await GetReferralResponse(request, dnssecOk, delegation, apexZone, remoteIP, forwardedClient);
                    }
                }
                else if (atDelegationCut)
                {
                    //zone is delegation
                    return await GetReferralResponse(request, dnssecOk, delegation, apexZone, remoteIP, forwardedClient);
                }

                DnsResponseCode rCode = DnsResponseCode.NoError;
                IReadOnlyList<DnsResourceRecord> answer = null;
                IReadOnlyList<DnsResourceRecord> authority = null;
                IReadOnlyList<DnsResourceRecord> additional = null;
                IReadOnlyList<EDnsOption> eDnsOptions = null;

                if (closest is not null)
                {
                    answer = closest.QueryRecords(DnsResourceRecordType.DNAME, dnssecOk);
                    if ((answer.Count > 0) && (answer[0].Type == DnsResourceRecordType.DNAME))
                    {
                        List<DnsResourceRecord> dnameAuthority = new List<DnsResourceRecord>();
                        IReadOnlyList<DnsResourceRecord> dnameAnswer = await DoDNAMESubstitution(question, dnssecOk, answer, dnameAuthority, remoteIP, forwardedClient);
                        if (dnameAnswer is null)
                            rCode = DnsResponseCode.YXDomain;
                        else
                            answer = dnameAnswer;

                        if (dnameAuthority.Count > 0)
                            authority = dnameAuthority;
                    }
                }

                if (((answer is null) || (answer.Count == 0)) && (question.Name.Length > apexZone.Name.Length))
                {
                    //query for DNAME only for subdomain names
                    answer = apexZone.QueryRecords(DnsResourceRecordType.DNAME, dnssecOk);
                    if ((answer.Count > 0) && (answer[0].Type == DnsResourceRecordType.DNAME))
                    {
                        List<DnsResourceRecord> dnameAuthority = new List<DnsResourceRecord>();
                        IReadOnlyList<DnsResourceRecord> dnameAnswer = await DoDNAMESubstitution(question, dnssecOk, answer, dnameAuthority, remoteIP, forwardedClient);
                        if (dnameAnswer is null)
                            rCode = DnsResponseCode.YXDomain;
                        else
                            answer = dnameAnswer;

                        if (dnameAuthority.Count > 0)
                            authority = dnameAuthority;
                    }
                }

                if ((answer is null) || (answer.Count == 0))
                {
                    answer = zone.QueryRecords(question.Type, dnssecOk);
                    if (answer.Count == 0)
                    {
                        //record type not found
                        if (question.Type == DnsResourceRecordType.DS)
                        {
                            //check for correct auth zone
                            if (apexZone.Name.Equals(question.Name, StringComparison.OrdinalIgnoreCase))
                            {
                                //current auth zone is child side; find parent side auth zone for DS
                                string parentZone = GetParentZone(question.Name);
                                if (parentZone is null)
                                    parentZone = string.Empty;

                                _ = _root.FindZone(parentZone, out _, out _, out apexZone, out _);

                                if ((apexZone is null) || !apexZone.IsActive)
                                    return null; //no authority for requested zone
                            }
                        }
                        else
                        {
                            //check for delegation, stub & forwarder
                            if ((delegation is not null) && delegation.IsActive && (delegation.Name.Length > apexZone.Name.Length))
                                return await GetReferralResponse(request, dnssecOk, delegation, apexZone, remoteIP, forwardedClient);

                            if (apexZone is StubZone)
                                return await GetReferralResponse(request, false, apexZone, apexZone, remoteIP, forwardedClient);
                        }

                        authority = zone.QueryRecords(DnsResourceRecordType.APP, false);
                        if (authority.Count == 0)
                        {
                            if ((apexZone is ForwarderZone) || (apexZone is SecondaryForwarderZone))
                                return await GetForwarderResponse(request, zone, closest, apexZone, remoteIP, forwardedClient); //no APP record available so process FWD response

                            authority = WithNegativeCacheTtl(apexZone.QueryRecords(DnsResourceRecordType.SOA, dnssecOk));

                            if (dnssecOk)
                            {
                                //add proof of non existence (NODATA) to prove that no such type or record exists
                                IReadOnlyList<DnsResourceRecord> nsecRecords;

                                if (apexZone.DnssecStatus == AuthZoneDnssecStatus.SignedWithNSEC3)
                                    nsecRecords = _root.FindNSec3ProofOfNonExistenceNoData(question.Name, zone, apexZone);
                                else
                                    nsecRecords = _root.FindNSecProofOfNonExistenceNoData(question.Name, zone);

                                if (nsecRecords.Count > 0)
                                {
                                    List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(authority.Count + nsecRecords.Count);

                                    newAuthority.AddRange(authority);
                                    newAuthority.AddRange(nsecRecords);

                                    //RFC 2308 §3 / RFC 9077: clamp SOA + NSEC/NSEC3 + covering RRSIGs together
                                    authority = WithNegativeCacheTtl(newAuthority);
                                }
                            }
                        }

                        additional = null;
                    }
                    else
                    {
                        //record type found
                        if (zone.Name.StartsWith('*') && !zone.Name.Equals(question.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            //wildcard zone; generate new answer records
                            DnsResourceRecord[] wildcardAnswers = new DnsResourceRecord[answer.Count];

                            for (int i = 0; i < answer.Count; i++)
                                wildcardAnswers[i] = new DnsResourceRecord(question.Name, answer[i].Type, answer[i].Class, answer[i].TTL, answer[i].RDATA) { Tag = answer[i].Tag };

                            answer = wildcardAnswers;

                            //add proof of non existence (WILDCARD) to prove that the wildcard expansion was legit and the qname actually does not exists
                            if (dnssecOk)
                            {
                                IReadOnlyList<DnsResourceRecord> nsecRecords;

                                if (apexZone.DnssecStatus == AuthZoneDnssecStatus.SignedWithNSEC3)
                                    nsecRecords = _root.FindNSec3ProofOfNonExistenceNxDomain(question.Name, true);
                                else
                                    nsecRecords = _root.FindNSecProofOfNonExistenceNxDomain(question.Name, true);

                                if (nsecRecords.Count > 0)
                                    authority = nsecRecords;
                            }
                        }

                        DnsResourceRecord lastRR = answer[answer.Count - 1];

                        if (dnssecOk)
                        {
                            //skip trailing RRSIG records appended for DNSSEC OK queries to find the actual last RR
                            for (int i = answer.Count - 1; i >= 0; i--)
                            {
                                if (answer[i].Type != DnsResourceRecordType.RRSIG)
                                {
                                    lastRR = answer[i];
                                    break;
                                }
                            }
                        }

                        if ((lastRR.Type != question.Type) && (question.Type != DnsResourceRecordType.ANY))
                        {
                            switch (lastRR.Type)
                            {
                                case DnsResourceRecordType.CNAME:
                                    List<DnsResourceRecord> newAnswers = new List<DnsResourceRecord>(answer.Count + 1);
                                    newAnswers.AddRange(answer);

                                    List<DnsResourceRecord> cnameAuthority = new List<DnsResourceRecord>();
                                    await ResolveCNAME(question, dnssecOk, lastRR, newAnswers, cnameAuthority, remoteIP, forwardedClient);

                                    answer = newAnswers;

                                    if (cnameAuthority.Count > 0)
                                    {
                                        if (authority is null)
                                        {
                                            authority = cnameAuthority;
                                        }
                                        else
                                        {
                                            List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(authority.Count + cnameAuthority.Count);
                                            newAuthority.AddRange(authority);
                                            newAuthority.AddRange(cnameAuthority);
                                            authority = newAuthority;
                                        }
                                    }

                                    break;

                                case DnsResourceRecordType.ANAME:
                                case DnsResourceRecordType.ALIAS:
                                    authority = WithNegativeCacheTtl(apexZone.GetRecords(DnsResourceRecordType.SOA)); //adding SOA for use with NO DATA response
                                    break;
                            }
                        }

                        switch (question.Type)
                        {
                            case DnsResourceRecordType.SOA:
                                if (request.EDNS is not null)
                                {
                                    //RFC 7314 EDNS EXPIRE option support
                                    if ((zone is PrimaryZone) || (zone is SecondaryZone && zone is not SecondaryForwarderZone))
                                    {
                                        foreach (EDnsOption option in request.EDNS.Options)
                                        {
                                            if ((option.Code == EDnsOptionCode.EDNS_EXPIRE) && (option.Data is EDnsExpireOptionData))
                                            {
                                                if (zone is PrimaryZone primaryZone)
                                                {
                                                    DnsResourceRecord soaRecord = primaryZone.GetRecords(DnsResourceRecordType.SOA)[0];
                                                    DnsSOARecordData soa = soaRecord.RDATA as DnsSOARecordData;

                                                    eDnsOptions = [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(soa.Expire))];
                                                }
                                                else if (zone is SecondaryZone secondaryZone)
                                                {
                                                    eDnsOptions = [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(secondaryZone.CurrentExpireValue))];
                                                }

                                                break;
                                            }
                                        }
                                    }
                                }

                                break;

                            case DnsResourceRecordType.NS:
                            case DnsResourceRecordType.MX:
                            case DnsResourceRecordType.SRV:
                            case DnsResourceRecordType.SVCB:
                            case DnsResourceRecordType.HTTPS:
                                additional = await GetAdditionalRecords(answer, dnssecOk, remoteIP, forwardedClient);
                                break;

                            default:
                                additional = null;
                                break;
                        }
                    }
                }

                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, rCode, request.Question, answer, authority, additional, _dnsServer.UdpPayloadSize, dnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, eDnsOptions);
            }
        }

        //RFC 2308 section 3: a negative answer caches for min(SOA TTL, SOA MINIMUM).
        internal static IReadOnlyList<DnsResourceRecord> WithNegativeCacheTtl(IReadOnlyList<DnsResourceRecord> records)
        {
            return NegativeCache.WithNegativeCacheTtl(records);
        }

        private static async Task<bool> IsQueryAllowedAsync(ApexZone apexZone, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            if (!await IsAddressAllowedToQueryAsync(apexZone, remoteIP))
                return false;

            IPAddress queryAddress = remoteIP;

            if (queryAddress.IsIPv4MappedToIPv6)
                queryAddress = queryAddress.MapToIPv4();

            //a loopback query is already internal or local, so the forwarded address cannot widen it
            if ((forwardedClient is null) || IPAddress.IsLoopback(queryAddress) || DnsServer.SameAddress(remoteIP, forwardedClient))
                return true;

            return await IsAddressAllowedToQueryAsync(apexZone, forwardedClient);
        }

        private static async Task<bool> IsAddressAllowedToQueryAsync(ApexZone apexZone, IPAddress remoteIP)
        {
            ApexZone memberApexZone = apexZone;

            async Task<bool> IsZoneNameServerAllowedAsync()
            {
                //NS allow-list is always the member zone, not the catalog apex
                IReadOnlyList<NameServerAddress> zoneNameServers = await memberApexZone.GetAllResolvedNameServerAddressesAsync();

                foreach (NameServerAddress nameServer in zoneNameServers)
                {
                    if (DnsServer.SameAddress(nameServer.IPEndPoint.Address, remoteIP))
                        return true;
                }

                return false;
            }

            CatalogZone catalogZone = apexZone.CatalogZone;
            if (catalogZone is not null)
            {
                if (!apexZone.OverrideCatalogQueryAccess)
                    apexZone = catalogZone; //use catalog query access options
            }
            else
            {
                SecondaryCatalogZone secondaryCatalogZone = apexZone.SecondaryCatalogZone;
                if (secondaryCatalogZone is not null)
                {
                    if (!apexZone.OverrideCatalogQueryAccess)
                        apexZone = secondaryCatalogZone; //use secondary query access options
                }
            }

            switch (apexZone.QueryAccess)
            {
                case AuthZoneQueryAccess.Allow:
                    return true;

                case AuthZoneQueryAccess.AllowOnlyPrivateNetworks:
                    if (IPAddress.IsLoopback(remoteIP))
                        return true;

                    switch (remoteIP.AddressFamily)
                    {
                        case AddressFamily.InterNetwork:
                        case AddressFamily.InterNetworkV6:
                            return NetUtilities.IsPrivateIP(remoteIP);

                        default:
                            return false;
                    }

                case AuthZoneQueryAccess.AllowOnlyZoneNameServers:
                    if (IPAddress.IsLoopback(remoteIP))
                        return true;

                    return await IsZoneNameServerAllowedAsync();

                case AuthZoneQueryAccess.UseSpecifiedNetworkACL:
                    if (IPAddress.IsLoopback(remoteIP))
                        return true;

                    return NetworkAccessControl.IsAddressAllowed(remoteIP, apexZone.QueryAccessNetworkACL);

                case AuthZoneQueryAccess.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                    if (IPAddress.IsLoopback(remoteIP))
                        return true;

                    return NetworkAccessControl.IsAddressAllowed(remoteIP, apexZone.QueryAccessNetworkACL) || await IsZoneNameServerAllowedAsync();

                default:
                    if (IPAddress.IsLoopback(remoteIP))
                        return true;

                    return false;
            }
        }

        private async Task ResolveCNAME(DnsQuestionRecord question, bool dnssecOk, DnsResourceRecord lastCNAME, List<DnsResourceRecord> answerRecords, List<DnsResourceRecord> authorityRecords, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            int queryCount = 0;
            ApexZone cnameApex;

            do
            {
                string cnameDomain = (lastCNAME.RDATA as DnsCNAMERecordData).Domain;
                if (lastCNAME.Name.Equals(cnameDomain, StringComparison.OrdinalIgnoreCase))
                    break; //loop detected

                AuthZone cnameZone = _root.FindZone(cnameDomain, out _, out _, out cnameApex, out _);
                if ((cnameZone is null) || !cnameZone.IsActive || (cnameApex is null) || !cnameApex.IsActive)
                    break; //do not serve data from a disabled zone

                if ((remoteIP is not null) && !await IsQueryAllowedAsync(cnameApex, remoteIP, forwardedClient))
                    break; //do not serve data from a zone this client cannot query

                IReadOnlyList<DnsResourceRecord> records = cnameZone.QueryRecordsWildcard(question.Type, dnssecOk, cnameDomain);
                if (records.Count < 1)
                    break;

                if (dnssecOk && cnameZone.Name.StartsWith('*') && !cnameZone.Name.Equals(cnameDomain, StringComparison.OrdinalIgnoreCase))
                {
                    //wildcard expansion of a chased name needs the same non-existence proof as a direct wildcard answer
                    IReadOnlyList<DnsResourceRecord> nsecRecords;

                    if (cnameApex.DnssecStatus == AuthZoneDnssecStatus.SignedWithNSEC3)
                        nsecRecords = _root.FindNSec3ProofOfNonExistenceNxDomain(cnameDomain, true);
                    else
                        nsecRecords = _root.FindNSecProofOfNonExistenceNxDomain(cnameDomain, true);

                    foreach (DnsResourceRecord nsecRecord in nsecRecords)
                    {
                        if (!authorityRecords.Contains(nsecRecord))
                            authorityRecords.Add(nsecRecord);
                    }
                }

                DnsResourceRecord lastRR = records[records.Count - 1];

                if (dnssecOk)
                {
                    //skip trailing RRSIG records appended for DNSSEC OK queries to find the actual last RR
                    for (int i = records.Count - 1; i >= 0; i--)
                    {
                        if (records[i].Type != DnsResourceRecordType.RRSIG)
                        {
                            lastRR = records[i];
                            break;
                        }
                    }
                }

                if (lastRR.Type != DnsResourceRecordType.CNAME)
                {
                    answerRecords.AddRange(records);
                    break;
                }

                foreach (DnsResourceRecord answerRecord in answerRecords)
                {
                    if (answerRecord.Type != DnsResourceRecordType.CNAME)
                        continue;

                    if (answerRecord.RDATA.Equals(lastRR.RDATA))
                        return; //loop detected
                }

                answerRecords.AddRange(records);

                lastCNAME = lastRR;
            }
            while (++queryCount < DnsServer.MAX_CNAME_HOPS);
        }

        private async Task<IReadOnlyList<DnsResourceRecord>> DoDNAMESubstitution(DnsQuestionRecord question, bool dnssecOk, IReadOnlyList<DnsResourceRecord> answer, List<DnsResourceRecord> authorityRecords, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            DnsResourceRecord dnameRR = answer[0];

            string result = (dnameRR.RDATA as DnsDNAMERecordData).Substitute(question.Name, dnameRR.Name);

            if (!DnsClient.IsDomainNameValid(result))
                return null;

            DnsResourceRecord cnameRR = new DnsResourceRecord(question.Name, DnsResourceRecordType.CNAME, question.Class, dnameRR.TTL, new DnsCNAMERecordData(result));

            List<DnsResourceRecord> list = new List<DnsResourceRecord>(5);

            list.AddRange(answer);
            list.Add(cnameRR);

            await ResolveCNAME(question, dnssecOk, cnameRR, list, authorityRecords, remoteIP, forwardedClient);

            return list;
        }

        private async Task<List<DnsResourceRecord>> GetAdditionalRecords(IReadOnlyList<DnsResourceRecord> refRecords, bool dnssecOk, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            List<DnsResourceRecord> additionalRecords = new List<DnsResourceRecord>(refRecords.Count);

            foreach (DnsResourceRecord refRecord in refRecords)
            {
                switch (refRecord.Type)
                {
                    case DnsResourceRecordType.NS:
                        IReadOnlyList<DnsResourceRecord> glueRecords = refRecord.GetAuthNSRecordInfo().GlueRecords;
                        if (glueRecords is not null)
                        {
                            additionalRecords.AddRange(glueRecords);
                        }
                        else
                        {
                            await ResolveAdditionalRecords(refRecord, (refRecord.RDATA as DnsNSRecordData).NameServer, dnssecOk, additionalRecords, remoteIP, forwardedClient);
                        }
                        break;

                    case DnsResourceRecordType.MX:
                        await ResolveAdditionalRecords(refRecord, (refRecord.RDATA as DnsMXRecordData).Exchange, dnssecOk, additionalRecords, remoteIP, forwardedClient);
                        break;

                    case DnsResourceRecordType.SRV:
                        await ResolveAdditionalRecords(refRecord, (refRecord.RDATA as DnsSRVRecordData).Target, dnssecOk, additionalRecords, remoteIP, forwardedClient);
                        break;

                    case DnsResourceRecordType.SVCB:
                    case DnsResourceRecordType.HTTPS:
                        DnsSVCBRecordData svcb = refRecord.RDATA as DnsSVCBRecordData;
                        string targetName = EffectiveSvcbTargetName(svcb.TargetName, refRecord.Name, svcb.SvcPriority == 0);

                        if (svcb.SvcPriority == 0)
                        {
                            //For AliasMode SVCB RRs, a TargetName of "." indicates that the service is not available or does not exist [RFC 9460]
                            if (targetName is null)
                                break;
                        }

                        await ResolveAdditionalRecords(refRecord, targetName, dnssecOk, additionalRecords, remoteIP, forwardedClient);
                        break;
                }
            }

            return additionalRecords;
        }

        //RFC 9460: TargetName "." is the root label. AliasMode treats it as unavailable; ServiceMode uses the owner name.
        static string EffectiveSvcbTargetName(string targetName, string ownerName, bool aliasMode)
        {
            if ((targetName is null) || (targetName.Length == 0) || targetName.Equals(".", StringComparison.Ordinal))
                return aliasMode ? null : ownerName;

            if (aliasMode && targetName.Equals(ownerName, StringComparison.OrdinalIgnoreCase))
                return null;

            return targetName;
        }

        private async Task ResolveAdditionalRecords(DnsResourceRecord refRecord, string domain, bool dnssecOk, List<DnsResourceRecord> additionalRecords, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            int count = 0;
            ApexZone apexZone;

            while (count++ < DnsServer.MAX_CNAME_HOPS)
            {
                AuthZone zone = _root.FindZone(domain, out _, out _, out apexZone, out _);
                if ((zone is null) || (apexZone is null) || !apexZone.IsActive || !zone.IsActive)
                    break; //a subdomain of a disabled apex is not authoritative glue

                if ((remoteIP is not null) && !await IsQueryAllowedAsync(apexZone, remoteIP, forwardedClient))
                    break; //do not attach records from a zone this client cannot query

                if (((refRecord.Type == DnsResourceRecordType.SVCB) || (refRecord.Type == DnsResourceRecordType.HTTPS)) && ((refRecord.RDATA as DnsSVCBRecordData).SvcPriority == 0))
                {
                    //resolve SVCB/HTTPS for Alias mode refRecord
                    IReadOnlyList<DnsResourceRecord> records = zone.QueryRecordsWildcard(refRecord.Type, dnssecOk, domain);
                    if ((records.Count > 0) && (records[0].Type == refRecord.Type) && (records[0].RDATA is DnsSVCBRecordData svcb))
                    {
                        additionalRecords.AddRange(records);

                        string targetName = EffectiveSvcbTargetName(svcb.TargetName, records[0].Name, svcb.SvcPriority == 0);

                        if (svcb.SvcPriority == 0)
                        {
                            //Alias mode
                            if (targetName is null)
                                break; //For AliasMode SVCB RRs, a TargetName of "." indicates that the service is not available or does not exist [RFC 9460]

                            foreach (DnsResourceRecord additionalRecord in additionalRecords)
                            {
                                if (additionalRecord.Name.Equals(targetName, StringComparison.OrdinalIgnoreCase))
                                    return; //loop detected
                            }

                            //continue to resolve SVCB/HTTPS further
                            domain = targetName;
                            refRecord = records[0];
                            continue;
                        }
                        else
                        {
                            //Service mode — TargetName "." means the owner name (already applied above)
                            if (!targetName.Equals(records[0].Name, StringComparison.OrdinalIgnoreCase))
                            {
                                //continue to resolve A/AAAA for target name
                                domain = targetName;
                                refRecord = records[0];
                                continue;
                            }

                            //resolve A/AAAA below
                        }
                    }
                }

                bool hasA = false;
                bool hasAAAA = false;

                if ((refRecord.Type == DnsResourceRecordType.SRV) || (refRecord.Type == DnsResourceRecordType.SVCB) || (refRecord.Type == DnsResourceRecordType.HTTPS))
                {
                    foreach (DnsResourceRecord additionalRecord in additionalRecords)
                    {
                        if (additionalRecord.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (additionalRecord.Type)
                            {
                                case DnsResourceRecordType.A:
                                    hasA = true;
                                    break;

                                case DnsResourceRecordType.AAAA:
                                    hasAAAA = true;
                                    break;
                            }
                        }

                        if (hasA && hasAAAA)
                            break;
                    }
                }

                if (!hasA)
                {
                    IReadOnlyList<DnsResourceRecord> records = zone.QueryRecordsWildcard(DnsResourceRecordType.A, dnssecOk, domain);
                    if ((records.Count > 0) && (records[0].Type == DnsResourceRecordType.A))
                        additionalRecords.AddRange(records);
                }

                if (!hasAAAA)
                {
                    IReadOnlyList<DnsResourceRecord> records = zone.QueryRecordsWildcard(DnsResourceRecordType.AAAA, dnssecOk, domain);
                    if ((records.Count > 0) && (records[0].Type == DnsResourceRecordType.AAAA))
                        additionalRecords.AddRange(records);
                }

                break;
            }
        }

        private async Task<DnsDatagram> GetReferralResponse(DnsDatagram request, bool dnssecOk, AuthZone delegationZone, ApexZone apexZone, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            IReadOnlyList<DnsResourceRecord> authority;

            if (delegationZone is StubZone)
            {
                authority = delegationZone.GetRecords(DnsResourceRecordType.NS); //stub zone has no authority so cant query

                //update last used on
                DateTime utcNow = DateTime.UtcNow;

                foreach (DnsResourceRecord record in authority)
                    record.GetAuthGenericRecordInfo().TouchLastUsedOn(utcNow);
            }
            else
            {
                authority = delegationZone.QueryRecords(DnsResourceRecordType.NS, false);

                if (dnssecOk)
                {
                    IReadOnlyList<DnsResourceRecord> dsRecords = delegationZone.QueryRecords(DnsResourceRecordType.DS, true);
                    if (dsRecords.Count > 0)
                    {
                        List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(authority.Count + dsRecords.Count);

                        newAuthority.AddRange(authority);
                        newAuthority.AddRange(dsRecords);

                        authority = newAuthority;
                    }
                    else
                    {
                        //add proof of non existence (NODATA) to prove DS record does not exists
                        IReadOnlyList<DnsResourceRecord> nsecRecords;

                        if (apexZone.DnssecStatus == AuthZoneDnssecStatus.SignedWithNSEC3)
                            nsecRecords = _root.FindNSec3ProofOfNonExistenceNoData(request.Question[0].Name, delegationZone, apexZone);
                        else
                            nsecRecords = _root.FindNSecProofOfNonExistenceNoData(request.Question[0].Name, delegationZone);

                        if (nsecRecords.Count > 0)
                        {
                            List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(authority.Count + nsecRecords.Count);

                            newAuthority.AddRange(authority);
                            newAuthority.AddRange(nsecRecords);

                            authority = newAuthority;
                        }
                    }
                }
            }

            IReadOnlyList<DnsResourceRecord> additional = await GetAdditionalRecords(authority, dnssecOk, remoteIP, forwardedClient);

            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, authority, additional);
        }

        private async Task<DnsDatagram> GetForwarderResponse(DnsDatagram request, AuthZone zone, SubDomainZone closestZone, ApexZone forwarderZone, IPAddress remoteIP, IPAddress forwardedClient = null)
        {
            IReadOnlyList<DnsResourceRecord> authority = null;

            if (zone is not null)
            {
                if (zone.ContainsNameServerRecords())
                    return await GetReferralResponse(request, false, zone, forwarderZone, remoteIP, forwardedClient);

                authority = zone.QueryRecords(DnsResourceRecordType.FWD, false);
            }

            if (((authority is null) || (authority.Count == 0)) && (closestZone is not null))
            {
                if (closestZone.ContainsNameServerRecords())
                    return await GetReferralResponse(request, false, closestZone, forwarderZone, remoteIP, forwardedClient);

                authority = closestZone.QueryRecords(DnsResourceRecordType.FWD, false);
            }

            if ((authority is null) || (authority.Count == 0))
            {
                if (forwarderZone.ContainsNameServerRecords())
                    return await GetReferralResponse(request, false, forwarderZone, forwarderZone, remoteIP, forwardedClient);

                authority = forwarderZone.QueryRecords(DnsResourceRecordType.FWD, false);
            }

            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, authority);
        }

        #endregion

        #region properties

        public uint DefaultRecordTtl
        {
            get { return _defaultRecordTtl; }
            set { _defaultRecordTtl = value; }
        }

        public uint DefaultNsRecordTtl
        {
            get { return _defaultNsRecordTtl; }
            set { _defaultNsRecordTtl = value; }
        }

        public uint DefaultSoaRecordTtl
        {
            get { return _defaultSoaRecordTtl; }
            set { _defaultSoaRecordTtl = value; }
        }

        public bool UseSoaSerialDateScheme
        {
            get { return _useSoaSerialDateScheme; }
            set { _useSoaSerialDateScheme = value; }
        }

        public uint MinSoaRefresh
        {
            get { return _minSoaRefresh; }
            set { _minSoaRefresh = value; }
        }

        public uint MinSoaRetry
        {
            get { return _minSoaRetry; }
            set { _minSoaRetry = value; }
        }

        public int TotalZones
        { get { return _zoneIndex.Count; } }

        #endregion
    }
}
