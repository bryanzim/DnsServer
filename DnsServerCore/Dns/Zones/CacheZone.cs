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

using DnsServerCore.Dns.ResourceRecords;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DnsServerCore.Dns.Zones
{
    class CacheZone : Zone
    {
        #region variables

        ConcurrentDictionary<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> _ecsEntries;

        #endregion

        #region constructor

        public CacheZone(string name, int capacity)
            : base(name, capacity)
        { }

        private CacheZone(string name, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries)
            : base(name, entries)
        { }

        #endregion

        #region static

        public static CacheZone ReadFrom(BinaryReader bR, bool serveStale)
        {
            byte version = bR.ReadByte();
            switch (version)
            {
                case 1:
                    string name = bR.ReadString();
                    ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries = ReadEntriesFrom(bR, serveStale);

                    CacheZone cacheZone = new CacheZone(name, entries);

                    //write all ECS cache records
                    {
                        int ecsCount = bR.ReadInt32();
                        if (ecsCount > 0)
                        {
                            ConcurrentDictionary<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntries = new ConcurrentDictionary<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>>(1, ecsCount);

                            for (int i = 0; i < ecsCount; i++)
                            {
                                NetworkAddress key = NetworkAddress.ReadFrom(bR);
                                ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> ecsEntry = ReadEntriesFrom(bR, serveStale);

                                if (!ecsEntry.IsEmpty)
                                    ecsEntries.TryAdd(key, ecsEntry);
                            }

                            if (!ecsEntries.IsEmpty)
                                cacheZone._ecsEntries = ecsEntries;
                        }
                    }

                    return cacheZone;

                default:
                    throw new InvalidDataException("CacheZone format version not supported.");
            }
        }

        #endregion

        #region private

        private IReadOnlyList<DnsResourceRecord> ValidateRRSet(IReadOnlyList<DnsResourceRecord> records, bool serveStale, bool skipSpecialCacheRecord)
        {
            foreach (DnsResourceRecord record in records)
            {
                if (record.IsExpired(serveStale))
                    return []; //RR Set is expired

                if (skipSpecialCacheRecord && (record.RDATA is DnsCache.DnsSpecialCacheRecordData))
                    return []; //RR Set is special cache record
            }

            //update last used on
            DateTime utcNow = DateTime.UtcNow;

            foreach (DnsResourceRecord record in records)
                record.GetCacheRecordInfo().TouchLastUsedOn(utcNow);

            if (records.Count > 1)
            {
                switch (records[0].Type)
                {
                    case DnsResourceRecordType.A:
                    case DnsResourceRecordType.AAAA:
                        return new RoundRobinReadOnlyList(records, NextRoundRobinStart(records.Count)); //rotate records to allow load balancing
                }
            }

            return records;
        }

        private static ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> ReadEntriesFrom(BinaryReader bR, bool serveStale)
        {
            int count = bR.ReadInt32();
            ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries = new ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(1, count);

            for (int i = 0; i < count; i++)
            {
                DnsResourceRecordType key = (DnsResourceRecordType)bR.ReadUInt16();
                int rrCount = bR.ReadInt32();
                DnsResourceRecord[] records = new DnsResourceRecord[rrCount];

                for (int j = 0; j < rrCount; j++)
                {
                    records[j] = DnsResourceRecord.ReadCacheRecordFrom(bR, delegate (DnsResourceRecord record)
                    {
                        record.Tag = new CacheRecordInfo(bR);
                    });
                }

                if (!DnsResourceRecord.IsRRSetExpired(records, serveStale))
                    entries.TryAdd(key, records);
            }

            return entries;
        }

        private static void WriteEntriesTo(ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries, BinaryWriter bW)
        {
            bW.Write(entries.Count);

            foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in entries)
            {
                bW.Write((ushort)entry.Key);
                bW.Write(entry.Value.Count);

                foreach (DnsResourceRecord record in entry.Value)
                {
                    record.WriteCacheRecordTo(bW, delegate ()
                    {
                        if (record.Tag is not CacheRecordInfo rrInfo)
                            rrInfo = CacheRecordInfo.Default; //default info

                        rrInfo.WriteTo(bW);
                    });
                }
            }
        }

        #endregion

        #region public

        public int SetRecords(IReadOnlyList<DnsResourceRecord> records, bool serveStale)
        {
            if (records.Count == 0)
                return 0;

            DnsResourceRecord firstRecord = records[0];
            CacheRecordInfo cacheRecordInfo = firstRecord.GetCacheRecordInfo();
            NetworkAddress eDnsClientSubnet = cacheRecordInfo.EDnsClientSubnet;

            ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries;

            if (eDnsClientSubnet is null)
            {
                entries = _entries;
            }
            else
            {
                if (_ecsEntries is null)
                {
                    _ecsEntries = new ConcurrentDictionary<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>>(1, 5);
                    entries = new ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(1, 1);
                    if (!_ecsEntries.TryAdd(eDnsClientSubnet, entries))
                        return 0;
                }
                else if (!_ecsEntries.TryGetValue(eDnsClientSubnet, out entries))
                {
                    entries = new ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(1, 1);
                    if (!_ecsEntries.TryAdd(eDnsClientSubnet, entries))
                        return 0;
                }
            }

            DnsResourceRecordType type = firstRecord.Type;
            int removedSets = 0;

            if (firstRecord.RDATA is DnsCache.DnsSpecialCacheRecordData splRecord)
            {
                if (splRecord.IsFailureOrBadCache)
                {
                    //call trying to cache failure record
                    if (entries.TryGetValue(type, out IReadOnlyList<DnsResourceRecord> existingRecords) && (existingRecords.Count > 0) && !DnsResourceRecord.IsRRSetExpired(existingRecords, serveStale))
                    {
                        if ((existingRecords[0].RDATA is not DnsCache.DnsSpecialCacheRecordData existingSplRecord) || !existingSplRecord.IsFailureOrBadCache)
                            return 0; //skip to avoid overwriting a useful record with a failure record

                        //copy extended errors from existing spl record
                        splRecord.CopyExtendedDnsErrorsFrom(existingSplRecord);
                    }
                }
                else if (serveStale)
                {
                    //remove stale CNAME entry only when serve stale is enabled
                    //making sure current record is not a failure record causing removal of useful stale CNAME record
                    switch (type)
                    {
                        case DnsResourceRecordType.CNAME:
                        case DnsResourceRecordType.SOA:
                        case DnsResourceRecordType.NS:
                        case DnsResourceRecordType.DS:
                            //do nothing
                            break;

                        default:
                            //remove stale CNAME entry since current new entry type overlaps any existing CNAME entry in cache
                            //keeping both entries will create issue with serve stale implementation since stale CNAME entry will be always returned

                            if (entries.TryGetValue(DnsResourceRecordType.CNAME, out IReadOnlyList<DnsResourceRecord> existingCNAMERecords))
                            {
                                if ((existingCNAMERecords.Count > 0) && (existingCNAMERecords[0].RDATA is DnsCNAMERecordData) && existingCNAMERecords[0].IsStale)
                                {
                                    //delete CNAME entry only when it contains stale DnsCNAMERecord RDATA and not special cache records
                                    if (entries.TryRemove(DnsResourceRecordType.CNAME, out _))
                                        removedSets++;
                                }
                            }
                            break;
                    }
                }

                if (type == DnsResourceRecordType.NS)
                {
                    //remove expired CHILD_NS entry only when parent side NS record being cached is a special cache record
                    if (entries.TryGetValue(DnsResourceRecordType.CHILD_NS, out IReadOnlyList<DnsResourceRecord> existingChildNSRecords))
                    {
                        if ((existingChildNSRecords.Count > 0) && (existingChildNSRecords[0].RDATA is DnsNSRecordData) && existingChildNSRecords[0].IsStale)
                        {
                            //delete CHILD_NS entry only when it contains expired records and not special cache records
                            if (entries.TryRemove(DnsResourceRecordType.CHILD_NS, out _))
                                removedSets++;
                        }
                    }
                }
            }
            else if (type == DnsResourceRecordType.CHILD_NS)
            {
                //convert back RRSet to correct type
                DnsResourceRecord[] newRecords = new DnsResourceRecord[records.Count];

                for (int i = 0; i < records.Count; i++)
                {
                    DnsResourceRecord record = records[i];

                    if (record.Type == DnsResourceRecordType.CHILD_NS)
                        record = record.CloneAs(DnsResourceRecordType.NS);

                    newRecords[i] = record;
                }

                records = newRecords;
            }

            //set last used date time
            DateTime utcNow = DateTime.UtcNow;

            foreach (DnsResourceRecord record in records)
                record.GetCacheRecordInfo().LastUsedOn = utcNow;

            //set records
            bool added = true;

            entries.AddOrUpdate(type, records, delegate (DnsResourceRecordType key, IReadOnlyList<DnsResourceRecord> existingRecords)
            {
                added = false;
                return records;
            });

            return (added ? 1 : 0) - removedSets;
        }

        public int RemoveExpiredRecords(bool serveStale)
        {
            int removedEntries = 0;

            if (_ecsEntries is not null)
            {
                foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                {
                    foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in ecsEntry.Value)
                    {
                        if (DnsResourceRecord.IsRRSetExpired(entry.Value, serveStale))
                        {
                            if (TryRemoveRecordSet(ecsEntry.Value, entry)) //RR Set is expired; remove entry
                                removedEntries++;
                        }
                    }

                    RemoveEmptyEcsBucket(ecsEntry.Key, ecsEntry.Value);
                }
            }

            foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in _entries)
            {
                if (DnsResourceRecord.IsRRSetExpired(entry.Value, serveStale))
                {
                    if (TryRemoveRecordSet(_entries, entry)) //RR Set is expired; remove entry
                        removedEntries++;
                }
            }

            return removedEntries;
        }

        public int RemoveLeastUsedRecords(DateTime cutoff)
        {
            int removedEntries = 0;

            if (_ecsEntries is not null)
            {
                foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                {
                    foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in ecsEntry.Value)
                    {
                        if ((entry.Value.Count == 0) || (entry.Value[0].GetCacheRecordInfo().LastUsedOn < cutoff))
                        {
                            if (TryRemoveRecordSet(ecsEntry.Value, entry)) //RR Set was last used before cutoff; remove entry
                                removedEntries++;
                        }
                    }

                    RemoveEmptyEcsBucket(ecsEntry.Key, ecsEntry.Value);
                }
            }

            foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in _entries)
            {
                if ((entry.Value.Count == 0) || (entry.Value[0].GetCacheRecordInfo().LastUsedOn < cutoff))
                {
                    if (TryRemoveRecordSet(_entries, entry)) //RR Set was last used before cutoff; remove entry
                        removedEntries++;
                }
            }

            return removedEntries;
        }

        private void RemoveEmptyEcsBucket(NetworkAddress network, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries)
        {
            if ((entries is null) || !entries.IsEmpty || (_ecsEntries is null))
                return;

            //recheck under the zone lock so a refresh that just filled this bucket is kept
            lock (this)
            {
                if (entries.IsEmpty)
                    _ecsEntries.TryRemove(new KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>>(network, entries));
            }
        }

        private static bool TryRemoveRecordSet(ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries, KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry)
        {
            //remove only the set that was checked; a refresh may have stored a new one under this type
            return entries.TryRemove(new KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>(entry.Key, entry.Value));
        }

        public int DeleteEDnsClientSubnetData()
        {
            if (_ecsEntries is null)
                return 0;

            int count = 0;

            foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                count += ecsEntry.Value.Count;

            _ecsEntries = null;

            return count;
        }

        public IReadOnlyList<DnsResourceRecord> QueryRecords(DnsResourceRecordType type, bool serveStale, bool skipSpecialCacheRecord, NetworkAddress eDnsClientSubnet, bool advancedForwardingClientSubnet, bool dnssecOk = false)
        {
            ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entries;

            if (eDnsClientSubnet is null)
            {
                entries = _entries;
            }
            else
            {
                if (_ecsEntries is null)
                    return [];

                if (advancedForwardingClientSubnet)
                {
                    if (!_ecsEntries.TryGetValue(eDnsClientSubnet, out entries))
                        return [];
                }
                else
                {
                    NetworkAddress selectedNetwork = null;
                    entries = null;

                    foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                    {
                        NetworkAddress cacheSubnet = ecsEntry.Key;

                        if (cacheSubnet.PrefixLength > eDnsClientSubnet.PrefixLength)
                            continue;

                        if (cacheSubnet.Equals(eDnsClientSubnet) || cacheSubnet.Contains(eDnsClientSubnet.Address))
                        {
                            //longest prefix that still covers the client; a scope of zero must not hide a more specific answer
                            if ((selectedNetwork is null) || (cacheSubnet.PrefixLength > selectedNetwork.PrefixLength))
                            {
                                selectedNetwork = cacheSubnet;
                                entries = ecsEntry.Value;
                            }
                        }
                    }

                    if (entries is null)
                        return [];
                }
            }

            switch (type)
            {
                case DnsResourceRecordType.DS:
                    {
                        //since some zones have CNAME at apex so no CNAME lookup for DS queries!
                        if (entries.TryGetValue(type, out IReadOnlyList<DnsResourceRecord> existingRecords))
                            return ValidateRRSet(existingRecords, serveStale, skipSpecialCacheRecord);

                        return [];
                    }

                case DnsResourceRecordType.ANY:
                    {
                        //serve a cached NXDOMAIN for ANY before synthesizing a minimal answer; NODATA/failure for one type must not hide other RRsets
                        foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in entries)
                        {
                            switch (entry.Key)
                            {
                                case DnsResourceRecordType.DS:
                                case DnsResourceRecordType.NS: //parent side NS
                                    continue;
                            }

                            IReadOnlyList<DnsResourceRecord> special = ValidateRRSet(entry.Value, serveStale, false);
                            if ((special.Count > 0) && (special[0].RDATA is DnsCache.DnsSpecialCacheRecordData splRecord) && (splRecord.Type == DnsCache.DnsSpecialCacheRecordType.NegativeCache) && (splRecord.RCODE == DnsResponseCode.NxDomain))
                                return special;
                        }

                        //RFC 8482: do not dump every cached RRset for ANY
                        foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in entries)
                        {
                            switch (entry.Key)
                            {
                                case DnsResourceRecordType.DS:
                                case DnsResourceRecordType.NS: //parent side NS
                                case DnsResourceRecordType.RRSIG:
                                case DnsResourceRecordType.NSEC:
                                case DnsResourceRecordType.NSEC3:
                                    continue;
                            }

                            IReadOnlyList<DnsResourceRecord> rrset = ValidateRRSet(entry.Value, serveStale, true);
                            if (rrset.Count > 0)
                            {
                                if (dnssecOk)
                                    return rrset; //under DO, one real RRset (RRSIG attached by CacheZoneManager)

                                return [new DnsResourceRecord(_name, DnsResourceRecordType.HINFO, DnsClass.IN, 3600, new DnsHINFORecordData("RFC8482", ""))];
                            }
                        }

                        return [];
                    }

                default:
                    {
                        switch (type)
                        {
                            case DnsResourceRecordType.NS: //normal NS query
                                type = DnsResourceRecordType.CHILD_NS; //answer with child NS
                                break;

                            case DnsResourceRecordType.PARENT_NS: //explicit parent side NS query
                                type = DnsResourceRecordType.NS; //answer with parent NS
                                break;
                        }

                        IReadOnlyList<DnsResourceRecord> records = [];

                        if (entries.TryGetValue(type, out IReadOnlyList<DnsResourceRecord> existingRecords))
                        {
                            IReadOnlyList<DnsResourceRecord> rrset = ValidateRRSet(existingRecords, serveStale, skipSpecialCacheRecord);
                            if (rrset.Count > 0)
                            {
                                if (rrset[0].RDATA is DnsCache.DnsSpecialCacheRecordData splRecord && ((splRecord.Type == DnsCache.DnsSpecialCacheRecordType.FailureCache) || (splRecord.Type == DnsCache.DnsSpecialCacheRecordType.NegativeCache)))
                                    records = rrset; //hold this rrset so that a CNAME at the same name is checked before answering
                                else
                                    return rrset;
                            }
                        }

                        if (!skipSpecialCacheRecord && (type == DnsResourceRecordType.CHILD_NS))
                        {
                            //child NS does not exist so check for parent side NS if that too does not exist
                            if (entries.TryGetValue(DnsResourceRecordType.NS, out IReadOnlyList<DnsResourceRecord> existingParentNSRecords))
                            {
                                if ((existingParentNSRecords.Count > 0) && (existingParentNSRecords[0].RDATA is DnsCache.DnsSpecialCacheRecordData))
                                    return ValidateRRSet(existingParentNSRecords, serveStale, false); //parent side NS record does not exist so use this to answer for child NS queries
                            }
                        }

                        if ((type != DnsResourceRecordType.CNAME) && entries.TryGetValue(DnsResourceRecordType.CNAME, out IReadOnlyList<DnsResourceRecord> existingCNAMERecords))
                        {
                            IReadOnlyList<DnsResourceRecord> rrset = ValidateRRSet(existingCNAMERecords, serveStale, skipSpecialCacheRecord);
                            if (rrset.Count > 0)
                            {
                                if (rrset[0].RDATA is DnsCNAMERecordData) //ensure that the rrset has CNAME record since the query is not for CNAME and thus cannot return Negative/Failure Cache entry
                                    return rrset;
                            }
                        }

                        return records;
                    }
            }
        }

        public override void ListAllRecords(List<DnsResourceRecord> records)
        {
            if (_ecsEntries is not null)
            {
                foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                {
                    foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> entry in ecsEntry.Value)
                        records.AddRange(entry.Value);
                }
            }

            base.ListAllRecords(records);
        }

        public override bool ContainsNameServerRecords()
        {
            if (!_entries.TryGetValue(DnsResourceRecordType.NS, out IReadOnlyList<DnsResourceRecord> records))
            {
                if ((_name.Length > 0) || !_entries.TryGetValue(DnsResourceRecordType.CHILD_NS, out records)) //root zone case
                    return false;
            }

            foreach (DnsResourceRecord record in records)
            {
                if (record.IsStale)
                    continue;

                if (record.RDATA is DnsNSRecordData)
                    return true;
            }

            return false;
        }

        public override bool ContainsDNAMERecord()
        {
            if (!_entries.TryGetValue(DnsResourceRecordType.DNAME, out IReadOnlyList<DnsResourceRecord> records))
                return false;

            foreach (DnsResourceRecord record in records)
            {
                if (record.IsStale)
                    continue;

                if (record.RDATA is DnsDNAMERecordData)
                    return true;
            }

            return false;
        }

        public void WriteTo(BinaryWriter bW)
        {
            bW.Write((byte)1); //version

            //cache zone info
            bW.Write(_name);

            //write all cache records
            WriteEntriesTo(_entries, bW);

            //write all ECS cache records
            if (_ecsEntries is null)
            {
                bW.Write(0);
            }
            else
            {
                bW.Write(_ecsEntries.Count);

                foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                {
                    ecsEntry.Key.WriteTo(bW);
                    WriteEntriesTo(ecsEntry.Value, bW);
                }
            }
        }

        #endregion

        #region properties

        public override bool IsEmpty
        {
            get
            {
                if (_ecsEntries is null)
                    return _entries.IsEmpty;

                return _ecsEntries.IsEmpty && _entries.IsEmpty;
            }
        }

        public int TotalEntries
        {
            get
            {
                if (_ecsEntries is null)
                    return _entries.Count;

                int count = _entries.Count;

                foreach (KeyValuePair<NetworkAddress, ConcurrentDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> ecsEntry in _ecsEntries)
                    count += ecsEntry.Value.Count;

                return count;
            }
        }

        #endregion
    }
}
