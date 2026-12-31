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
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DnsServerCore.Dns.Zones
{
    class SecondaryCatalogZone : SecondaryForwarderZone
    {
        #region events

        public event EventHandler<SecondaryCatalogEventArgs> ZoneAdded;
        public event EventHandler<SecondaryCatalogEventArgs> ZoneRemoved;

        #endregion

        #region variables

        readonly static IReadOnlyCollection<NetworkAccessControl> _allowACL =
            [
                new NetworkAccessControl(IPAddress.Any, 0),
                new NetworkAccessControl(IPAddress.IPv6Any, 0)
            ];

        readonly static IReadOnlyCollection<NetworkAccessControl> _queryAccessAllowOnlyPrivateNetworksACL =
            [
                new NetworkAccessControl(IPAddress.Parse("127.0.0.0"), 8),
                new NetworkAccessControl(IPAddress.Parse("10.0.0.0"), 8),
                new NetworkAccessControl(IPAddress.Parse("100.64.0.0"), 10),
                new NetworkAccessControl(IPAddress.Parse("169.254.0.0"), 16),
                new NetworkAccessControl(IPAddress.Parse("172.16.0.0"), 12),
                new NetworkAccessControl(IPAddress.Parse("192.168.0.0"), 16),
                new NetworkAccessControl(IPAddress.Parse("2000::"), 3, true),
                new NetworkAccessControl(IPAddress.IPv6Any, 0)
            ];

        readonly static IReadOnlyCollection<NetworkAccessControl> _allowOnlyZoneNameServersACL =
            [
                new NetworkAccessControl(IPAddress.Parse("224.0.0.0"), 32)
            ];

        readonly static IReadOnlyCollection<NetworkAccessControl> _denyACL =
            [
                new NetworkAccessControl(IPAddress.Parse("127.0.0.0"), 8),
                new NetworkAccessControl(IPAddress.Parse("::1"), 128)
            ];

        //matches ApexZone.GetZoneTransferNetworkACL for AuthZoneTransfer.Deny
        readonly static IReadOnlyCollection<NetworkAccessControl> _zoneTransferDenyACL =
            [
                new NetworkAccessControl(IPAddress.Any, 0, true),
                new NetworkAccessControl(IPAddress.IPv6Any, 0, true)
            ];

        readonly static NetworkAccessControl _allowZoneNameServersAndUseSpecifiedNetworkACL = new NetworkAccessControl(IPAddress.Parse("224.0.0.0"), 32);

        Dictionary<string, string> _membersIndex = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        bool _catalogVersionRejected; //legacy persisted flag: prior unsupported-version wipe semantics; still forces full reconcile
        bool _catalogReconcileRequired; //RFC 9432 §5.1 freeze — full reconcile once the catalog is valid again

        #endregion

        #region constructor

        public SecondaryCatalogZone(DnsServer dnsServer, AuthZoneInfo zoneInfo)
            : base(dnsServer, zoneInfo)
        {
            _catalogVersionRejected = zoneInfo.CatalogVersionRejected;
            _catalogReconcileRequired = zoneInfo.CatalogReconcileRequired;
        }

        public SecondaryCatalogZone(DnsServer dnsServer, string name, IReadOnlyList<NameServerAddress> primaryNameServerAddresses, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null)
            : base(dnsServer, name, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName)
        { }

        #endregion

        #region protected

        protected override void InitZone()
        {
            //init secondary catalog zone with dummy SOA and NS records
            DnsSOARecordData soa = new DnsSOARecordData("invalid", "invalid", 0, 300, 60, 604800, 900);
            DnsResourceRecord soaRecord = new DnsResourceRecord(_name, DnsResourceRecordType.SOA, DnsClass.IN, 0, soa);
            soaRecord.GetAuthGenericRecordInfo().LastModified = DateTime.UtcNow;

            _entries[DnsResourceRecordType.SOA] = [soaRecord];
            _entries[DnsResourceRecordType.NS] = [new DnsResourceRecord(_name, DnsResourceRecordType.NS, DnsClass.IN, 0, new DnsNSRecordData("invalid"))];
        }

        #endregion

        #region internal

        internal void BuildMembersIndex()
        {
            Dictionary<string, string> membersIndex = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, string> memberEntry in EnumerateCatalogMemberZones(_dnsServer))
                membersIndex.TryAdd(memberEntry.Key.ToLowerInvariant(), memberEntry.Value);

            _membersIndex = membersIndex;
        }

        //re-detect freeze / version-reject / provision drift after restart so flags are not memory-only
        internal void EnsureCatalogStateAfterLoad()
        {
            switch (GetCatalogVersionStatus(out _))
            {
                case CatalogVersionStatus.MissingOrBroken:
                    _catalogReconcileRequired = true;
                    _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' loaded with a broken or missing version RRset; membership reconcile required.");
                    return;

                case CatalogVersionStatus.Unsupported:
                    _catalogReconcileRequired = true;
                    _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' loaded with an unsupported catalog version; membership reconcile required.");
                    return;
            }

            if (IsCatalogMembershipBroken())
            {
                _catalogReconcileRequired = true;
                _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' loaded with a broken members/coo RRset; membership reconcile required.");
                return;
            }

            if (HasCatalogProvisionDivergence())
                _catalogReconcileRequired = true;
        }

        internal bool NeedsCatalogReconcile
        { get { return _catalogVersionRejected || _catalogReconcileRequired; } }

        internal bool CatalogVersionRejected
        { get { return _catalogVersionRejected; } }

        internal bool CatalogReconcileRequired
        { get { return _catalogReconcileRequired; } }

        #endregion

        #region secondary catalog

        public IReadOnlyCollection<string> GetAllMemberZoneNames()
        {
            //snapshot so concurrent IXFR/coo readers are not invalidated mid-enumeration
            return _membersIndex.Keys.ToArray();
        }

        protected override async Task OnZoneTransferUpToDateAsync()
        {
            //SOA already current after a freeze/wipe — still run full reconcile when flags say membership lagged
            if (NeedsCatalogReconcile)
                await FinalizeZoneTransferAsync();
        }

        protected override async Task FinalizeZoneTransferAsync()
        {
            //secondary catalog does not maintain zone history; no need to call base method
            switch (GetCatalogVersionStatus(out string version))
            {
                case CatalogVersionStatus.MissingOrBroken:
                    //RFC 9432 §5.1: missing/multi version → freeze; do not wipe members
                    FreezeCatalogMembership("broken or missing version RRset");
                    return;

                case CatalogVersionStatus.Unsupported:
                    //RFC 9432 §4.2.1 / §5.1: unsupported version is a broken catalog — freeze; do not wipe members
                    FreezeCatalogMembership("unsupported catalog version");
                    return;
            }

            _catalogVersionRejected = false;
            _catalogReconcileRequired = false;

            if (IsCatalogMembershipBroken())
            {
                FreezeCatalogMembership("broken members/coo RRset");
                return;
            }

            TryBuildCatalogMembersIndex(_dnsServer, out Dictionary<string, string> updatedMembersIndex);

            Dictionary<string, object> membersToRemove = new Dictionary<string, object>();
            Dictionary<string, string> membersToAdd = new Dictionary<string, string>();

            foreach (KeyValuePair<string, string> memberEntry in _membersIndex)
            {
                if (!updatedMembersIndex.TryGetValue(memberEntry.Key, out string updatedMembersZoneDomain))
                {
                    //member was removed from catalog zone; remove local zone
                    membersToRemove.Add(memberEntry.Key, null);
                }
                else if (!memberEntry.Value.Equals(updatedMembersZoneDomain, StringComparison.OrdinalIgnoreCase))
                {
                    //member exists but label does not match; reprovision zone
                    membersToRemove.Add(memberEntry.Key, null);
                    membersToAdd.Add(memberEntry.Key, updatedMembersZoneDomain);
                }
            }

            //orphans: provisioned under this catalog but missing from the new PTR index
            foreach (AuthZoneInfo zoneInfo in _dnsServer.AuthZoneManager.GetAllZones())
            {
                if (zoneInfo.ApexZone is null)
                    continue;

                if (!_name.Equals(zoneInfo.ApexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (ReferenceEquals(zoneInfo.ApexZone, this))
                    continue;

                string orphanName = zoneInfo.Name.ToLowerInvariant();
                if (!updatedMembersIndex.ContainsKey(orphanName))
                    membersToRemove.TryAdd(orphanName, null);
            }

            foreach (KeyValuePair<string, string> updatedMemberEntry in updatedMembersIndex)
            {
                if (_membersIndex.TryGetValue(updatedMemberEntry.Key, out _))
                {
                    ApexZone apexZone = _dnsServer.AuthZoneManager.GetApexZone(updatedMemberEntry.Key);
                    if ((apexZone is not null) && _name.Equals(apexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                        continue; //this catalog already provisioned the member
                }

                //member was added to catalog zone; provision zone
                membersToAdd.TryAdd(updatedMemberEntry.Key, updatedMemberEntry.Value);
            }

            //set global custom properties — soft-fail so ACL/TSIG setter throws cannot strand members after SOA sync
            try
            {
                UpdateGlobalAllowQueryProperty();
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to apply global allow-query properties.", ex);
            }

            try
            {
                UpdateGlobalAllowTransferAndTsigKeyNamesProperties();
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to apply global allow-transfer properties.", ex);
            }

            //publish index before provision so concurrent old-catalog coo/hand-off can see membership (same as IXFR)
            Dictionary<string, string> priorMembersIndex = _membersIndex;
            _membersIndex = new Dictionary<string, string>(updatedMembersIndex, StringComparer.OrdinalIgnoreCase);

            //add and remove member zones — if a removal fails, restore that name into the published index
            if ((membersToRemove.Count > 0) || (membersToAdd.Count > 0))
            {
                HashSet<string> completedRemovals = await AddAndRemoveMemberZonesAsync(membersToRemove, membersToAdd);
                bool removalFailed = false;
                Dictionary<string, string> finalizedMembersIndex = new Dictionary<string, string>(_membersIndex, StringComparer.OrdinalIgnoreCase);

                foreach (KeyValuePair<string, object> removedMember in membersToRemove)
                {
                    if (!completedRemovals.Contains(removedMember.Key))
                    {
                        if (priorMembersIndex.TryGetValue(removedMember.Key, out string priorDomain))
                            finalizedMembersIndex[removedMember.Key] = priorDomain;
                        else
                            finalizedMembersIndex[removedMember.Key] = removedMember.Key;

                        removalFailed = true;
                    }
                }

                if (removalFailed)
                {
                    _membersIndex = finalizedMembersIndex;
                    _catalogReconcileRequired = true;
                }
            }

            //set member zone custom properties
            if (updatedMembersIndex.Count > 0)
                UpdateMemberZoneCustomProperties(updatedMembersIndex);

            _dnsServer.AuthZoneManager.SaveZoneFile(_name);
        }

        protected override async Task FinalizeIncrementalZoneTransferAsync(IReadOnlyList<DnsResourceRecord> historyRecords)
        {
            //secondary catalog does not maintain zone history; no need to call base method
            switch (GetCatalogVersionStatus(out _))
            {
                case CatalogVersionStatus.MissingOrBroken:
                    FreezeCatalogMembership("broken or missing version RRset");
                    return;

                case CatalogVersionStatus.Unsupported:
                    //RFC 9432 §4.2.1 / §5.1: unsupported version is a broken catalog — freeze; do not wipe members
                    FreezeCatalogMembership("unsupported catalog version");
                    return;
            }

            //full reconcile after §5.1 freeze / prior unsupported — IXFR deltas alone cannot restore skipped membership
            if (_catalogVersionRejected || _catalogReconcileRequired)
            {
                await FinalizeZoneTransferAsync();
                return;
            }

            //RFC 9432 §5.1: broken multi-PTR / multi-coo must freeze — do not apply IXFR member mutations
            if (IsCatalogMembershipBroken())
            {
                FreezeCatalogMembership("broken members/coo RRset");
                return;
            }

            bool isAddHistoryRecord = false;
            bool updateGlobalAllowQueryProperty = false;
            bool updateGlobalAllowTransferAndTsigKeyNamesProperties = false;
            bool updateGlobalPrimariesProperty = false;
            Dictionary<string, object> membersToRemove = new Dictionary<string, object>();
            Dictionary<string, string> membersToAdd = new Dictionary<string, string>();
            Dictionary<string, string> membersToUpdate = new Dictionary<string, string>();

            //inspect records in history
            for (int i = 1; i < historyRecords.Count; i++)
            {
                DnsResourceRecord historyRecord = historyRecords[i];
                if (historyRecord.Type == DnsResourceRecordType.SOA)
                {
                    //the first deleted SOA is skipped, so each following SOA switches between the add and delete sections
                    isAddHistoryRecord = !isAddHistoryRecord;
                    continue;
                }

                if (!historyRecord.Name.EndsWith("." + _name, StringComparison.OrdinalIgnoreCase))
                    continue; //skip the apex and out-of-zone glue carried in the difference

                string subdomain = historyRecord.Name.Substring(0, historyRecord.Name.Length - _name.Length - 1).ToLowerInvariant();
                string[] labels = subdomain.Split('.');
                Array.Reverse(labels);

                switch (labels[0])
                {
                    case "ext":
                        if (labels.Length > 1)
                        {
                            switch (labels[1])
                            {
                                case "allow-query":
                                    updateGlobalAllowQueryProperty = true;
                                    break;

                                case "allow-transfer":
                                case "transfer-tsig-key-names":
                                    updateGlobalAllowTransferAndTsigKeyNamesProperties = true;
                                    break;

                                case "primaries":
                                    updateGlobalPrimariesProperty = true;
                                    break;
                            }
                        }
                        break;

                    case "zones":
                        if (labels.Length == 2)
                        {
                            if (historyRecord.Type == DnsResourceRecordType.PTR)
                            {
                                string memberZoneName = (historyRecord.RDATA as DnsPTRRecordData).Domain.ToLowerInvariant();

                                if (isAddHistoryRecord)
                                {
                                    string memberZoneDomain = subdomain + "." + _name;

                                    //a later delete in this transfer still wins over an earlier add
                                    //a second label for the same member is ignored so AXFR TryAdd and IXFR agree
                                    if (membersToAdd.ContainsKey(memberZoneName))
                                        break;

                                    //RFC 9432 §5.6 zone reset: unique-label change must delete+recreate, not cancel the remove
                                    bool labelChanged = _membersIndex.TryGetValue(memberZoneName, out string existingMemberZoneDomain) && !existingMemberZoneDomain.Equals(memberZoneDomain, StringComparison.OrdinalIgnoreCase);
                                    if (labelChanged)
                                    {
                                        membersToRemove[memberZoneName] = null;
                                        membersToAdd[memberZoneName] = memberZoneDomain;
                                        membersToUpdate[memberZoneName] = memberZoneDomain;
                                        break;
                                    }

                                    membersToRemove.Remove(memberZoneName);
                                    membersToAdd[memberZoneName] = memberZoneDomain;
                                    membersToUpdate[memberZoneName] = memberZoneDomain;
                                }
                                else
                                {
                                    string memberZoneDomain = subdomain + "." + _name;

                                    //ignore deletes of a non-indexed duplicate PTR while the indexed label still lists the member
                                    if (_membersIndex.TryGetValue(memberZoneName, out string indexedMemberZoneDomain) && !indexedMemberZoneDomain.Equals(memberZoneDomain, StringComparison.OrdinalIgnoreCase))
                                        break;

                                    membersToAdd.Remove(memberZoneName);
                                    membersToUpdate.Remove(memberZoneName);
                                    membersToRemove[memberZoneName] = null;
                                }
                            }
                        }
                        else if (labels.Length > 2)
                        {
                            switch (labels[2])
                            {
                                case "group":
                                    //allow-query.ext.group.<G>.zones.<catalog> → labels: zones, G, group, ext, …
                                    //group.<unique>.zones.<catalog> (RFC 9432 §4.4.2) is a member property, not a group ACL
                                    if ((labels.Length > 3) && labels[3].Equals("ext", StringComparison.OrdinalIgnoreCase))
                                    {
                                        string groupName = labels[1].ToLowerInvariant();
                                        foreach (KeyValuePair<string, string> memberEntry in _membersIndex)
                                        {
                                            if (membersToRemove.ContainsKey(memberEntry.Key))
                                                continue;

                                            if (groupName.Equals(GetGroupProperty(memberEntry.Value), StringComparison.OrdinalIgnoreCase))
                                                membersToUpdate.TryAdd(memberEntry.Key, memberEntry.Value);
                                        }
                                    }
                                    else
                                    {
                                        QueueMemberPropertyUpdateFromHistory(historyRecords, i, labels, membersToUpdate);
                                    }
                                    break;

                                case "ext":
                                case "coo":
                                    QueueMemberPropertyUpdateFromHistory(historyRecords, i, labels, membersToUpdate);
                                    break;
                            }
                        }

                        break;
                }
            }

            //apply changes — soft-fail so ACL/TSIG setter throws cannot strand members after SOA sync
            if (updateGlobalAllowQueryProperty)
            {
                try
                {
                    UpdateGlobalAllowQueryProperty();
                }
                catch (Exception ex)
                {
                    _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to apply global allow-query properties.", ex);
                }
            }

            if (updateGlobalAllowTransferAndTsigKeyNamesProperties)
            {
                try
                {
                    UpdateGlobalAllowTransferAndTsigKeyNamesProperties();
                }
                catch (Exception ex)
                {
                    _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to apply global allow-transfer properties.", ex);
                }
            }

            if (updateGlobalPrimariesProperty)
            {
                foreach (KeyValuePair<string, string> memberEntry in _membersIndex)
                {
                    if (!membersToRemove.ContainsKey(memberEntry.Key))
                        membersToUpdate.TryAdd(memberEntry.Key, memberEntry.Value);
                }
            }

            //property updates for an indexed-but-unprovisioned member (e.g. primary-addresses.ext arrived after a permanent skip) must reprovision
            foreach (KeyValuePair<string, string> memberEntry in membersToUpdate)
            {
                if (_dnsServer.AuthZoneManager.GetApexZone(memberEntry.Key) is null)
                    membersToAdd.TryAdd(memberEntry.Key, memberEntry.Value);
            }

            //Index PTR membership before provision/coo so a concurrent old-catalog coo can migrate (RFC 9432 §5.6)
            //copy-on-write so cross-catalog coo / DeleteZone readers never see a half-mutated Dictionary
            if (membersToAdd.Count > 0)
            {
                Dictionary<string, string> indexedMembers = new Dictionary<string, string>(_membersIndex, StringComparer.OrdinalIgnoreCase);
                foreach (KeyValuePair<string, string> addedMember in membersToAdd)
                    indexedMembers[addedMember.Key] = addedMember.Value;

                _membersIndex = indexedMembers;
            }

            HashSet<string> completedRemovals = null;

            if ((membersToRemove.Count > 0) || (membersToAdd.Count > 0))
                completedRemovals = await AddAndRemoveMemberZonesAsync(membersToRemove, membersToAdd);

            if (membersToUpdate.Count > 0)
                UpdateMemberZoneCustomProperties(membersToUpdate);

            if ((membersToRemove.Count > 0) || (membersToAdd.Count > 0))
            {
                //finalize members index — only drop removals that completed delete/handoff; keep failed removals for reconcile
                Dictionary<string, string> updatedMembersIndex = new Dictionary<string, string>(_membersIndex, StringComparer.OrdinalIgnoreCase);
                bool removalFailed = false;

                foreach (KeyValuePair<string, object> removedMember in membersToRemove)
                {
                    if ((completedRemovals is not null) && completedRemovals.Contains(removedMember.Key))
                        updatedMembersIndex.Remove(removedMember.Key);
                    else
                        removalFailed = true;
                }

                foreach (KeyValuePair<string, string> addedMember in membersToAdd)
                    updatedMembersIndex[addedMember.Key] = addedMember.Value;

                _membersIndex = updatedMembersIndex;

                if (removalFailed)
                    _catalogReconcileRequired = true;
            }

            _dnsServer.AuthZoneManager.SaveZoneFile(_name);
        }

        private async Task<HashSet<string>> AddAndRemoveMemberZonesAsync(Dictionary<string, object> membersToRemove, Dictionary<string, string> membersToAdd)
        {
            HashSet<string> completedRemovals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            //remove zones — per-member soft-fail so one delete error cannot strand remaining removals
            foreach (KeyValuePair<string, object> removeMember in membersToRemove)
            {
                try
                {
                    ApexZone apexZone = _dnsServer.AuthZoneManager.GetApexZone(removeMember.Key);
                    if ((apexZone is null) || !_name.Equals(apexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        completedRemovals.Add(removeMember.Key);
                        continue;
                    }

                    //RFC 9432 §5.6: if another secondary catalog already indexes this member (pending/complete coo), do not delete
                    if (TryHandOffMemberInsteadOfDelete(apexZone, removeMember.Key))
                    {
                        completedRemovals.Add(removeMember.Key);
                        continue;
                    }

                    DeleteMemberZone(apexZone);
                    completedRemovals.Add(removeMember.Key);
                }
                catch (Exception ex)
                {
                    _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to remove member zone '" + removeMember.Key + "'.", ex);
                }
            }

            //add zones
            List<Task> tasks = new List<Task>(membersToAdd.Count);
            ConcurrentDictionary<string, byte> permanentProvisionSkips = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, string> addMember in membersToAdd)
            {
                string zoneName = addMember.Key;
                string memberZoneDomain = addMember.Value;

                try
                {
                ApexZone apexZone = _dnsServer.AuthZoneManager.GetApexZone(zoneName);
                if (apexZone is not null)
                {
                    //RFC 9432 §5.6: when this catalog indexes first, adopt if the current owner published coo here
                    if (!_name.Equals(apexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!TryAdoptMemberFromChangeOfOwnership(apexZone, zoneName, memberZoneDomain))
                        {
                            //RFC 9432 §5.2: name clash — log and leave the existing zone alone
                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' cannot provision member zone '" + zoneName + "': zone already exists under catalog '" + (apexZone.CatalogZoneName ?? "<none>") + "'.");
                        }
                    }
                }
                else
                {
                    //create zone
                    AuthZoneType zoneType = GetZoneTypeProperty(memberZoneDomain);
                    switch (zoneType)
                    {
                        case AuthZoneType.Primary:
                            {
                                TaskCompletionSource taskSource = new TaskCompletionSource();

                                if (_dnsServer.TryQueueResolverTask(async delegate (object state)
                                {
                                    //create secondary zone
                                    try
                                    {
                                        IReadOnlyList<NameServerAddress> primaryNameServerAddresses;
                                        DnsTransportProtocol primaryZoneTransferProtocol;
                                        string primaryZoneTransferTsigKeyName;

                                        List<Tuple<IPAddress, string>> primaries = GetPrimariesProperty(memberZoneDomain);
                                        if (primaries.Count == 0)
                                            primaries = GetPrimariesProperty(_name);

                                        bool overrideCatalogPrimaryNameServers;

                                        if (primaries.Count > 0)
                                        {
                                            List<NameServerAddress> primaryNameServerAddressesList = new List<NameServerAddress>();

                                            primaryNameServerAddresses = primaryNameServerAddressesList;
                                            primaryZoneTransferProtocol = PrimaryZoneTransferProtocol;
                                            primaryZoneTransferTsigKeyName = SelectCatalogPrimaryTsigKeyName(primaries);
                                            overrideCatalogPrimaryNameServers = true;

                                            foreach (Tuple<IPAddress, string> primaryNameServer in primaries)
                                            {
                                                if (string.Equals(primaryNameServer.Item2, primaryZoneTransferTsigKeyName, StringComparison.OrdinalIgnoreCase))
                                                    primaryNameServerAddressesList.Add(new NameServerAddress(primaryNameServer.Item1, primaryZoneTransferProtocol));
                                            }
                                        }
                                        else
                                        {
                                            overrideCatalogPrimaryNameServers = false;
                                            primaryNameServerAddresses = PrimaryNameServerAddresses;
                                            primaryZoneTransferProtocol = PrimaryZoneTransferProtocol;
                                            primaryZoneTransferTsigKeyName = PrimaryZoneTransferTsigKeyName;
                                        }

                                        AuthZoneInfo zoneInfo = await _dnsServer.AuthZoneManager.CreateSecondaryZoneAsync(zoneName, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName, false, true);
                                        if (zoneInfo is null)
                                        {
                                            permanentProvisionSkips.TryAdd(zoneName, 0);
                                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped provisioning primary-as-secondary member '" + zoneName + "': zone already exists.");
                                            return;
                                        }

                                        zoneInfo.OverrideCatalogPrimaryNameServers = overrideCatalogPrimaryNameServers;

                                        //set as catalog zone member
                                        zoneInfo.ApexZone.CatalogZoneName = _name;
                                        _dnsServer.AuthZoneManager.SaveZoneFile(zoneInfo.Name);

                                        //raise event
                                        ZoneAdded?.Invoke(this, new SecondaryCatalogEventArgs(zoneInfo));

                                        //write log
                                        _dnsServer.LogManager.Write(zoneInfo.TypeName + " zone '" + zoneInfo.DisplayName + "' was added via Secondary Catalog zone '" + ToString() + "' sucessfully.");
                                    }
                                    catch (Exception ex)
                                    {
                                        if (IsPermanentMemberProvisionFailure(ex))
                                            permanentProvisionSkips.TryAdd(zoneName, 0);

                                        _dnsServer.LogManager.Write(ex);
                                    }
                                    finally
                                    {
                                        (state as TaskCompletionSource).TrySetResult();
                                    }
                                }, taskSource))
                                {
                                    tasks.Add(taskSource.Task);
                                }
                            }
                            break;

                        case AuthZoneType.Secondary:
                            {
                                TaskCompletionSource taskSource = new TaskCompletionSource();

                                if (_dnsServer.TryQueueResolverTask(async delegate (object state)
                                {
                                    //create secondary zone
                                    try
                                    {
                                        if (!TryGetPrimaryAddressesProperty(memberZoneDomain, out IReadOnlyList<NameServerAddress> primaryNameServerAddresses) || (primaryNameServerAddresses.Count == 0))
                                        {
                                            permanentProvisionSkips.TryAdd(zoneName, 0);
                                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped provisioning secondary member '" + zoneName + "': primary-addresses.ext is missing or unusable.");
                                            return;
                                        }

                                        DnsTransportProtocol primaryZoneTransferProtocol = GetPrimaryZoneTransferProtocolProperty(memberZoneDomain);
                                        string primaryZoneTransferTsigKeyName = GetPrimaryZoneTransferTsigKeyNameProperty(memberZoneDomain);
                                        bool validateZone = GetZoneMdValidationProperty(memberZoneDomain);

                                        AuthZoneInfo zoneInfo = await _dnsServer.AuthZoneManager.CreateSecondaryZoneAsync(zoneName, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName, validateZone, true);
                                        if (zoneInfo is null)
                                        {
                                            permanentProvisionSkips.TryAdd(zoneName, 0);
                                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped provisioning secondary member '" + zoneName + "': zone already exists.");
                                            return;
                                        }

                                        zoneInfo.OverrideCatalogPrimaryNameServers = true; //always true for secondary member zones

                                        //set as catalog zone member
                                        zoneInfo.ApexZone.CatalogZoneName = _name;
                                        _dnsServer.AuthZoneManager.SaveZoneFile(zoneInfo.Name);

                                        //raise event
                                        ZoneAdded?.Invoke(this, new SecondaryCatalogEventArgs(zoneInfo));

                                        //write log
                                        _dnsServer.LogManager.Write(zoneInfo.TypeName + " zone '" + zoneInfo.DisplayName + "' was added via Secondary Catalog zone '" + ToString() + "' sucessfully.");
                                    }
                                    catch (Exception ex)
                                    {
                                        if (IsPermanentMemberProvisionFailure(ex))
                                            permanentProvisionSkips.TryAdd(zoneName, 0);

                                        _dnsServer.LogManager.Write(ex);
                                    }
                                    finally
                                    {
                                        (state as TaskCompletionSource).TrySetResult();
                                    }
                                }, taskSource))
                                {
                                    tasks.Add(taskSource.Task);
                                }
                            }
                            break;

                        case AuthZoneType.Stub:
                            {
                                TaskCompletionSource taskSource = new TaskCompletionSource();

                                if (_dnsServer.TryQueueResolverTask(async delegate (object state)
                                {
                                    //create stub zone
                                    try
                                    {
                                        if (!TryGetPrimaryAddressesProperty(memberZoneDomain, out IReadOnlyList<NameServerAddress> rawPrimaryAddresses) || (rawPrimaryAddresses.Count == 0))
                                        {
                                            permanentProvisionSkips.TryAdd(zoneName, 0);
                                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped provisioning stub member '" + zoneName + "': primary-addresses.ext is missing or unusable.");
                                            return;
                                        }

                                        IReadOnlyList<NameServerAddress> primaryNameServerAddresses = StubZone.NormalizePrimaryNameServerAddresses(rawPrimaryAddresses, _dnsServer.AllowInsecureDohUpstreams);

                                        AuthZoneInfo zoneInfo = await _dnsServer.AuthZoneManager.CreateStubZoneAsync(zoneName, primaryNameServerAddresses, true);
                                        if (zoneInfo is null)
                                        {
                                            permanentProvisionSkips.TryAdd(zoneName, 0);
                                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped provisioning stub member '" + zoneName + "': zone already exists.");
                                            return;
                                        }

                                        //set as catalog zone member
                                        zoneInfo.ApexZone.CatalogZoneName = _name;
                                        _dnsServer.AuthZoneManager.SaveZoneFile(zoneInfo.Name);

                                        //raise event
                                        ZoneAdded?.Invoke(this, new SecondaryCatalogEventArgs(zoneInfo));

                                        //write log
                                        _dnsServer.LogManager.Write(zoneInfo.TypeName + " zone '" + zoneInfo.DisplayName + "' was added via Secondary Catalog zone '" + ToString() + "' sucessfully.");
                                    }
                                    catch (Exception ex)
                                    {
                                        if (IsPermanentMemberProvisionFailure(ex))
                                            permanentProvisionSkips.TryAdd(zoneName, 0);

                                        _dnsServer.LogManager.Write(ex);
                                    }
                                    finally
                                    {
                                        (state as TaskCompletionSource).TrySetResult();
                                    }
                                }, taskSource))
                                {
                                    tasks.Add(taskSource.Task);
                                }
                            }
                            break;

                        case AuthZoneType.Forwarder:
                        case AuthZoneType.SecondaryForwarder:
                            {
                                //create secondary forwarder zone (catalog Forwarder and SecondaryForwarder zone-type both map here)
                                try
                                {
                                    AuthZoneInfo zoneInfo = _dnsServer.AuthZoneManager.CreateSecondaryForwarderZone(zoneName, PrimaryNameServerAddresses, PrimaryZoneTransferProtocol, PrimaryZoneTransferTsigKeyName);
                                    if (zoneInfo is null)
                                    {
                                        permanentProvisionSkips.TryAdd(zoneName, 0);
                                        _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped provisioning forwarder member '" + zoneName + "': zone already exists.");
                                        break;
                                    }

                                    //set as catalog zone member
                                    zoneInfo.ApexZone.CatalogZoneName = _name;
                                    _dnsServer.AuthZoneManager.SaveZoneFile(zoneInfo.Name);

                                    //raise event
                                    ZoneAdded?.Invoke(this, new SecondaryCatalogEventArgs(zoneInfo));

                                    //write log
                                    _dnsServer.LogManager.Write(zoneInfo.TypeName + " zone '" + zoneInfo.DisplayName + "' was added via Secondary Catalog zone '" + ToString() + "' sucessfully.");
                                }
                                catch (Exception ex)
                                {
                                    if (IsPermanentMemberProvisionFailure(ex))
                                        permanentProvisionSkips.TryAdd(zoneName, 0);

                                    _dnsServer.LogManager.Write(ex);
                                }
                            }
                            break;
                    }
                }
                }
                catch (Exception ex)
                {
                    //bad member catalog data must not abort provisioning remaining members (RFC 9432)
                    _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to provision member zone '" + zoneName + "'.", ex);
                }
            }

            //wait for all zones to be added
            foreach (Task task in tasks)
                await task;

            //only retry transient create failures — permanent primary-addresses skips must not force forever AXFR
            foreach (KeyValuePair<string, string> addMember in membersToAdd)
            {
                if (permanentProvisionSkips.ContainsKey(addMember.Key))
                    continue;

                if (_dnsServer.AuthZoneManager.GetApexZone(addMember.Key) is null)
                    RequestMemberProvisionRetry();
            }

            return completedRemovals;
        }

        private void UpdateGlobalAllowQueryProperty()
        {
            //allow query global custom property
            IReadOnlyCollection<NetworkAccessControl> globalAllowQueryACL = GetAllowQueryProperty(_name);
            if (globalAllowQueryACL.Count > 0)
            {
                _queryAccess = GetQueryAccessType(globalAllowQueryACL);
                switch (_queryAccess)
                {
                    case AuthZoneQueryAccess.UseSpecifiedNetworkACL:
                        QueryAccessNetworkACL = globalAllowQueryACL;
                        break;

                    case AuthZoneQueryAccess.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                        QueryAccessNetworkACL = GetFilteredACL(globalAllowQueryACL);
                        break;

                    default:
                        QueryAccessNetworkACL = null;
                        break;
                }
            }
            else
            {
                _queryAccess = AuthZoneQueryAccess.Allow;
                QueryAccessNetworkACL = null;
            }
        }

        private void UpdateGlobalAllowTransferAndTsigKeyNamesProperties()
        {
            //allow transfer global custom property
            IReadOnlyCollection<NetworkAccessControl> globalAllowTransferACL = GetAllowTransferProperty(_name);
            if (globalAllowTransferACL.Count > 0)
            {
                _zoneTransfer = GetZoneTransferType(globalAllowTransferACL);
                switch (_zoneTransfer)
                {
                    case AuthZoneTransfer.UseSpecifiedNetworkACL:
                        ZoneTransferNetworkACL = globalAllowTransferACL;
                        break;

                    case AuthZoneTransfer.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                        ZoneTransferNetworkACL = GetFilteredACL(globalAllowTransferACL);
                        break;

                    default:
                        ZoneTransferNetworkACL = null;
                        break;
                }

                //zone tranfer tsig key names global custom property
                ZoneTransferTsigKeyNames = GetZoneTransferTsigKeyNamesProperty(_name);
            }
            else
            {
                _zoneTransfer = AuthZoneTransfer.Deny;
                ZoneTransferNetworkACL = null;
                ZoneTransferTsigKeyNames = null;
            }
        }

        private void UpdateMemberZoneCustomProperties(Dictionary<string, string> membersToUpdate)
        {
            foreach (KeyValuePair<string, string> updatedMemberEntry in membersToUpdate)
            {
                string zoneName = updatedMemberEntry.Key;
                string memberZoneDomain = updatedMemberEntry.Value;

                ApexZone memberApexZone = _dnsServer.AuthZoneManager.GetApexZone(zoneName);
                if ((memberApexZone is not null) && _name.Equals(memberApexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        UpdateSingleMemberZoneCustomProperties(memberApexZone, zoneName, memberZoneDomain);
                    }
                    catch (Exception ex)
                    {
                        //bad member catalog data must not strand remaining members (RFC 9432)
                        _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' failed to update member zone '" + zoneName + "'.", ex);
                    }
                }
            }
        }

        private void UpdateSingleMemberZoneCustomProperties(ApexZone memberApexZone, string zoneName, string memberZoneDomain, bool applyChangeOfOwnership = true)
        {
            //apply ACL/primary properties while still owned here; pending coo only delays migration (RFC 9432 §4.3.1)
            ApplyMemberZoneCustomProperties(memberApexZone, zoneName, memberZoneDomain);

            //change of ownership property
            if (applyChangeOfOwnership)
            {
                string newCatalogZoneName = GetChangeOfOwnershipProperty(memberZoneDomain);
                //self-referential coo is a no-op
                if ((newCatalogZoneName is not null) && !_name.Equals(newCatalogZoneName, StringComparison.OrdinalIgnoreCase))
                {
                    ApexZone catalogApexZone = _dnsServer.AuthZoneManager.GetApexZone(newCatalogZoneName);
                    if (catalogApexZone is SecondaryCatalogZone secondaryCatalogZone)
                    {
                        //RFC 9432 §5.6: migrate only once the member appears in the new catalog
                        if (secondaryCatalogZone._membersIndex.TryGetValue(zoneName, out string newMemberZoneDomain))
                        {
                            MigrateMemberToCatalog(memberApexZone, zoneName, memberZoneDomain, secondaryCatalogZone, newMemberZoneDomain);
                            return;
                        }
                    }

                    //wait for new catalog membership — properties already applied above
                    return;
                }
            }
        }

        private static string GetCatalogUniqueLabel(string memberZoneDomain)
        {
            int zonesMarker = memberZoneDomain.IndexOf(".zones.", StringComparison.OrdinalIgnoreCase);
            return zonesMarker > 0 ? memberZoneDomain.Substring(0, zonesMarker) : memberZoneDomain;
        }

        private void MigrateMemberToCatalog(ApexZone memberApexZone, string zoneName, string oldMemberZoneDomain, SecondaryCatalogZone newCatalog, string newMemberZoneDomain)
        {
            //RFC 9432 §4.3.1 / §5.6: differing unique labels (not catalog suffixes) require a full state reset
            bool labelChanged = !GetCatalogUniqueLabel(oldMemberZoneDomain).Equals(GetCatalogUniqueLabel(newMemberZoneDomain), StringComparison.OrdinalIgnoreCase);
            if (labelChanged)
            {
                DeleteMemberZone(memberApexZone);
                //new catalog already indexes the member; refresh will recreate under the new unique label
                newCatalog.RequestMemberProvisionRetry();
                return;
            }

            memberApexZone.CatalogZoneName = newCatalog._name;
            try
            {
                newCatalog.UpdateSingleMemberZoneCustomProperties(memberApexZone, zoneName, newMemberZoneDomain, applyChangeOfOwnership: false);
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write("Secondary Catalog zone '" + newCatalog.ToString() + "' failed to apply properties after coo migration of '" + zoneName + "'.", ex);
            }
        }

        private void ApplyMemberZoneCustomProperties(ApexZone memberApexZone, string zoneName, string memberZoneDomain)
        {
            //allow query member zone custom property (stub QueryAccess is fixed — skip to avoid aborting later property sync)
            if (memberApexZone is not StubZone)
            {
                IReadOnlyCollection<NetworkAccessControl> allowQueryACL = GetAllowQueryProperty(memberZoneDomain);
                if (allowQueryACL.Count > 0)
                {
                    AuthZoneQueryAccess queryAccess = GetQueryAccessType(allowQueryACL);

                    //Secondary Forwarder rejects zone-NS query ACL types — skip rather than abort property sync / SaveZoneFile
                    if ((memberApexZone is SecondaryForwarderZone) &&
                        ((queryAccess == AuthZoneQueryAccess.AllowOnlyZoneNameServers) || (queryAccess == AuthZoneQueryAccess.AllowZoneNameServersAndUseSpecifiedNetworkACL)))
                    {
                        _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' skipped unsupported allow-query option '" + queryAccess + "' for forwarder member '" + zoneName + "'.");
                    }
                    else
                    {
                        memberApexZone.QueryAccess = queryAccess;

                        switch (memberApexZone.QueryAccess)
                        {
                            case AuthZoneQueryAccess.UseSpecifiedNetworkACL:
                                memberApexZone.QueryAccessNetworkACL = allowQueryACL;
                                break;

                            case AuthZoneQueryAccess.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                                memberApexZone.QueryAccessNetworkACL = GetFilteredACL(allowQueryACL);
                                break;

                            default:
                                memberApexZone.QueryAccessNetworkACL = null;
                                break;
                        }

                        memberApexZone.OverrideCatalogQueryAccess = true;
                    }
                }
                else
                {
                    memberApexZone.OverrideCatalogQueryAccess = false;
                    memberApexZone.QueryAccess = AuthZoneQueryAccess.Allow;
                    memberApexZone.QueryAccessNetworkACL = null;
                }
            }

            if (memberApexZone is StubZone stubZone)
            {
                //primary addresses property — stub queries use UDP/53; present-but-unusable must not clear existing primaries
                if (TryGetPrimaryAddressesProperty(memberZoneDomain, out IReadOnlyList<NameServerAddress> stubPrimaries))
                {
                    if (stubPrimaries.Count > 0)
                        stubZone.PrimaryNameServerAddresses = StubZone.NormalizePrimaryNameServerAddresses(stubPrimaries, _dnsServer.AllowInsecureDohUpstreams);
                    else
                        _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' left stub member '" + zoneName + "' primaries unchanged: primary-addresses.ext is unusable.");
                }
            }
            else if (memberApexZone is SecondaryForwarderZone)
            {
                //do nothing
            }
            else if (memberApexZone is SecondaryZone secondaryZone)
            {
                AuthZoneType zoneType = GetZoneTypeProperty(memberZoneDomain);
                if (zoneType == AuthZoneType.Secondary)
                {
                    if (TryGetPrimaryAddressesProperty(memberZoneDomain, out IReadOnlyList<NameServerAddress> secondaryPrimaries))
                    {
                        if (secondaryPrimaries.Count > 0)
                            secondaryZone.PrimaryNameServerAddresses = secondaryPrimaries;
                        else
                            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' left secondary member '" + zoneName + "' primaries unchanged: primary-addresses.ext is unusable.");
                    }
                    else
                    {
                        secondaryZone.PrimaryNameServerAddresses = null;
                    }

                    secondaryZone.PrimaryZoneTransferProtocol = GetPrimaryZoneTransferProtocolProperty(memberZoneDomain);
                    secondaryZone.PrimaryZoneTransferTsigKeyName = GetPrimaryZoneTransferTsigKeyNameProperty(memberZoneDomain);
                    secondaryZone.ValidateZone = GetZoneMdValidationProperty(memberZoneDomain);
                    secondaryZone.OverrideCatalogPrimaryNameServers = true; //match create path
                }
                else
                {
                    //primaries property
                    List<Tuple<IPAddress, string>> primaries = GetPrimariesProperty(memberZoneDomain);
                    if (primaries.Count == 0)
                        primaries = GetPrimariesProperty(_name);

                    if (primaries.Count > 0)
                    {
                        List<NameServerAddress> primaryNameServerAddresses = new List<NameServerAddress>();
                        string primaryZoneTransferTsigKeyName = SelectCatalogPrimaryTsigKeyName(primaries);

                        DnsTransportProtocol catalogTransferProtocol = PrimaryZoneTransferProtocol;

                        foreach (Tuple<IPAddress, string> primaryNameServer in primaries)
                        {
                            if (string.Equals(primaryNameServer.Item2, primaryZoneTransferTsigKeyName, StringComparison.OrdinalIgnoreCase))
                                primaryNameServerAddresses.Add(new NameServerAddress(primaryNameServer.Item1, catalogTransferProtocol));
                        }

                        secondaryZone.PrimaryNameServerAddresses = primaryNameServerAddresses;
                        secondaryZone.PrimaryZoneTransferProtocol = catalogTransferProtocol;
                        secondaryZone.PrimaryZoneTransferTsigKeyName = primaryZoneTransferTsigKeyName;
                        secondaryZone.OverrideCatalogPrimaryNameServers = true;
                    }
                    else
                    {
                        secondaryZone.OverrideCatalogPrimaryNameServers = false;
                        secondaryZone.PrimaryNameServerAddresses = null;
                        secondaryZone.PrimaryZoneTransferProtocol = DnsTransportProtocol.Tcp;
                        secondaryZone.PrimaryZoneTransferTsigKeyName = null;
                    }
                }

                //allow transfer member zone custom property
                IReadOnlyCollection<NetworkAccessControl> allowTransferACL = GetAllowTransferProperty(memberZoneDomain);
                if (allowTransferACL.Count > 0)
                {
                    memberApexZone.ZoneTransfer = GetZoneTransferType(allowTransferACL);

                    switch (memberApexZone.ZoneTransfer)
                    {
                        case AuthZoneTransfer.UseSpecifiedNetworkACL:
                            memberApexZone.ZoneTransferNetworkACL = allowTransferACL;
                            break;

                        case AuthZoneTransfer.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                            memberApexZone.ZoneTransferNetworkACL = GetFilteredACL(allowTransferACL);
                            break;

                        default:
                            memberApexZone.ZoneTransferNetworkACL = null;
                            break;
                    }

                    //zone tranfer tsig key names member zone custom property
                    memberApexZone.ZoneTransferTsigKeyNames = GetZoneTransferTsigKeyNamesProperty(memberZoneDomain);

                    memberApexZone.OverrideCatalogZoneTransfer = true;
                }
                else
                {
                    memberApexZone.OverrideCatalogZoneTransfer = false;
                    memberApexZone.ZoneTransfer = AuthZoneTransfer.Deny;
                    memberApexZone.ZoneTransferNetworkACL = null;
                    memberApexZone.ZoneTransferTsigKeyNames = null;
                }
            }

            _dnsServer.AuthZoneManager.SaveZoneFile(memberApexZone.Name);
        }

        internal void NotifyMemberZoneRemoved(AuthZoneInfo zoneInfo)
        {
            ZoneRemoved?.Invoke(this, new SecondaryCatalogEventArgs(zoneInfo));
        }

        private void DeleteMemberZone(ApexZone apexZone)
        {
            AuthZoneInfo zoneInfo = new AuthZoneInfo(apexZone);

            if (_dnsServer.AuthZoneManager.DeleteZone(zoneInfo, true))
            {
                NotifyMemberZoneRemoved(zoneInfo);

                _dnsServer.LogManager.Write(apexZone.GetZoneTypeName() + " zone '" + apexZone.ToString() + "' was removed via Secondary Catalog zone '" + ToString() + "' sucessfully.");
            }
        }

        private enum CatalogVersionStatus
        {
            Valid,
            MissingOrBroken,
            Unsupported
        }

        private static bool IsPermanentMemberProvisionFailure(Exception ex)
        {
            //invalid names / path chars / argument issues will not heal on retry
            return (ex is ArgumentException) || (ex is FormatException) || (ex is DnsWebServiceException) || (ex is DnsServerException);
        }

        private void FreezeCatalogMembership(string reason)
        {
            //RFC 9432 §5.1: keep provisioned members; force full reconcile once the catalog is valid again
            _catalogReconcileRequired = true;
            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' has a " + reason + "; freezing provisioned members.");
            _dnsServer.AuthZoneManager.SaveZoneFile(_name);
        }

        private CatalogVersionStatus GetCatalogVersionStatus(out string version)
        {
            version = null;
            string domain = "version." + _name;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.TXT);
            //RFC 9432 §4.2.1: multi-RR or missing version denotes a broken catalog
            if (records.Count != 1)
                return CatalogVersionStatus.MissingOrBroken;

            version = (records[0].RDATA as DnsTXTRecordData).GetText();
            if (version.Equals("2", StringComparison.OrdinalIgnoreCase))
                return CatalogVersionStatus.Valid;

            return CatalogVersionStatus.Unsupported;
        }

        private string GetVersion()
        {
            return GetCatalogVersionStatus(out string version) == CatalogVersionStatus.Valid ? version : null;
        }

        internal Task ApplyCatalogAfterZoneTransferAsync()
        {
            return FinalizeZoneTransferAsync();
        }

        internal Task ApplyCatalogAfterIncrementalTransferAsync(IReadOnlyList<DnsResourceRecord> historyRecords)
        {
            return FinalizeIncrementalZoneTransferAsync(historyRecords);
        }

        internal void ReplaceMembersIndexForTests(IReadOnlyDictionary<string, string> members)
        {
            _membersIndex = new Dictionary<string, string>(members, StringComparer.OrdinalIgnoreCase);
        }

        private void QueueMemberPropertyUpdateFromHistory(IReadOnlyList<DnsResourceRecord> historyRecords, int i, string[] labels, Dictionary<string, string> membersToUpdate)
        {
            string memberZoneDomain = labels[1] + "." + labels[0] + "." + _name;
            DnsResourceRecord prevHistoryRecord = historyRecords[i - 1];

            if (prevHistoryRecord.Name.Equals(memberZoneDomain, StringComparison.OrdinalIgnoreCase) || prevHistoryRecord.Name.EndsWith("." + memberZoneDomain, StringComparison.OrdinalIgnoreCase))
                return; //skip since its same member zone's custom property

            IReadOnlyList<DnsResourceRecord> ptrRecords = _dnsServer.AuthZoneManager.GetRecords(_name, memberZoneDomain, DnsResourceRecordType.PTR);
            if (ptrRecords.Count > 0)
                membersToUpdate.TryAdd((ptrRecords[0].RDATA as DnsPTRRecordData).Domain.ToLowerInvariant(), memberZoneDomain);
        }

        private bool TryAdoptMemberFromChangeOfOwnership(ApexZone memberApexZone, string zoneName, string memberZoneDomain)
        {
            string ownerCatalogName = memberApexZone.CatalogZoneName;
            if (string.IsNullOrEmpty(ownerCatalogName))
                return false;

            ApexZone ownerApex = _dnsServer.AuthZoneManager.GetApexZone(ownerCatalogName);
            if (ownerApex is not SecondaryCatalogZone ownerCatalog)
                return false;

            //owner must still list the member and publish coo pointing at this catalog
            if (!ownerCatalog._membersIndex.TryGetValue(zoneName, out string ownerMemberDomain))
                return false;

            string cooTarget = ownerCatalog.GetChangeOfOwnershipProperty(ownerMemberDomain);
            if ((cooTarget is null) || !_name.Equals(cooTarget, StringComparison.OrdinalIgnoreCase))
                return false;

            ownerCatalog.MigrateMemberToCatalog(memberApexZone, zoneName, ownerMemberDomain, this, memberZoneDomain);

            _dnsServer.LogManager.Write("Secondary Catalog zone '" + ToString() + "' adopted member zone '" + zoneName + "' from catalog '" + ownerCatalogName + "' via change of ownership.");
            return true;
        }

        private bool TryHandOffMemberInsteadOfDelete(ApexZone memberApexZone, string zoneName)
        {
            //prefer an explicit coo target that already indexes the member
            string ownerMemberDomain = null;
            if (_membersIndex.TryGetValue(zoneName, out string indexedDomain))
                ownerMemberDomain = indexedDomain;

            string cooTarget = ownerMemberDomain is null ? null : GetChangeOfOwnershipProperty(ownerMemberDomain);
            if ((cooTarget is not null) && !_name.Equals(cooTarget, StringComparison.OrdinalIgnoreCase))
            {
                ApexZone targetApex = _dnsServer.AuthZoneManager.GetApexZone(cooTarget);
                if ((targetApex is SecondaryCatalogZone targetCatalog) && targetCatalog._membersIndex.TryGetValue(zoneName, out string targetMemberDomain))
                {
                    MigrateMemberToCatalog(memberApexZone, zoneName, ownerMemberDomain ?? targetMemberDomain, targetCatalog, targetMemberDomain);
                    return true;
                }
            }

            //RFC 9432 §5.3 / §5.6: without an explicit coo target, do not hand off to a peer that merely indexes the name
            return false;
        }

        //RFC 9432 §4.1 / §4.3.1 / §5.1: multi-PTR membership or multi-RR coo → freeze
        private bool IsCatalogMembershipBroken()
        {
            if (!TryBuildCatalogMembersIndex(_dnsServer, out Dictionary<string, string> membersIndex))
                return true;

            foreach (KeyValuePair<string, string> memberEntry in membersIndex)
            {
                IReadOnlyList<DnsResourceRecord> cooRecords = _dnsServer.AuthZoneManager.GetRecords(_name, "coo." + memberEntry.Value, DnsResourceRecordType.PTR);
                if (cooRecords.Count > 1)
                    return true;
            }

            return false;
        }

        //PTR index vs locally provisioned catalog members diverged (e.g. freeze skipped provision across restart)
        private bool HasCatalogProvisionDivergence()
        {
            foreach (KeyValuePair<string, string> memberEntry in _membersIndex)
            {
                ApexZone apexZone = _dnsServer.AuthZoneManager.GetApexZone(memberEntry.Key);
                if ((apexZone is null) || !_name.Equals(apexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            foreach (AuthZoneInfo zoneInfo in _dnsServer.AuthZoneManager.GetAllZones())
            {
                if (zoneInfo.ApexZone is null)
                    continue;

                if (!_name.Equals(zoneInfo.ApexZone.CatalogZoneName, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (ReferenceEquals(zoneInfo.ApexZone, this))
                    continue;

                if (!_membersIndex.ContainsKey(zoneInfo.Name.ToLowerInvariant()))
                    return true;
            }

            return false;
        }

        private string GetChangeOfOwnershipProperty(string memberZoneDomain)
        {
            string domain = "coo." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.PTR);
            if (records.Count == 1)
                return (records[0].RDATA as DnsPTRRecordData).Domain;

            return null;
        }

        private AuthZoneType GetZoneTypeProperty(string memberZoneDomain)
        {
            string domain = "zone-type.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.TXT);
            if (records.Count > 0)
                return ParseCatalogMemberZoneType((records[0].RDATA as DnsTXTRecordData).GetText());

            return AuthZoneType.Primary;
        }

        internal static AuthZoneType ParseCatalogMemberZoneType(string text)
        {
            if (Enum.TryParse(text, true, out AuthZoneType zoneType))
            {
                switch (zoneType)
                {
                    case AuthZoneType.Primary:
                    case AuthZoneType.Secondary:
                    case AuthZoneType.SecondaryForwarder:
                    case AuthZoneType.Stub:
                    case AuthZoneType.Forwarder:
                        return zoneType;
                }
            }

            return AuthZoneType.Primary;
        }

        internal static string SelectCatalogPrimaryTsigKeyName(List<Tuple<IPAddress, string>> primaries)
        {
            //Secondary zones support one TSIG key; keep the largest same-key primary set (null = unkeyed).
            string selectedKey = null;
            int selectedCount = 0;

            for (int i = 0; i < primaries.Count; i++)
            {
                string key = primaries[i].Item2;
                int count = 0;

                for (int j = 0; j < primaries.Count; j++)
                {
                    if (string.Equals(primaries[j].Item2, key, StringComparison.OrdinalIgnoreCase))
                        count++;
                }

                if ((count > selectedCount) || ((count == selectedCount) && (selectedKey is null) && (key is not null)))
                {
                    selectedKey = key;
                    selectedCount = count;
                }
            }

            return selectedKey;
        }

        private List<Tuple<IPAddress, string>> GetPrimariesProperty(string memberZoneDomain)
        {
            string domain = "primaries.ext." + memberZoneDomain;

            List<Tuple<IPAddress, string>> primaries = new List<Tuple<IPAddress, string>>(2);

            AuthZone authZone = _dnsServer.AuthZoneManager.GetAuthZone(_name, domain);
            if (authZone is not null)
            {
                foreach (DnsResourceRecord record in authZone.GetRecords(DnsResourceRecordType.A))
                    primaries.Add(new Tuple<IPAddress, string>((record.RDATA as DnsARecordData).Address, null));

                foreach (DnsResourceRecord record in authZone.GetRecords(DnsResourceRecordType.AAAA))
                    primaries.Add(new Tuple<IPAddress, string>((record.RDATA as DnsAAAARecordData).Address, null));
            }

            List<string> subdomains = new List<string>();
            _dnsServer.AuthZoneManager.ListSubDomains(domain, subdomains);

            foreach (string subdomain in subdomains)
            {
                AuthZone subZone = _dnsServer.AuthZoneManager.GetAuthZone(_name, subdomain + "." + domain);
                if (subZone is null)
                    continue;

                string tsigKeyName = null;
                IReadOnlyList<DnsResourceRecord> szTXTRecords = subZone.GetRecords(DnsResourceRecordType.TXT);
                if (szTXTRecords.Count > 0)
                    tsigKeyName = (szTXTRecords[0].RDATA as DnsTXTRecordData).GetText();

                foreach (DnsResourceRecord record in subZone.GetRecords(DnsResourceRecordType.A))
                    primaries.Add(new Tuple<IPAddress, string>((record.RDATA as DnsARecordData).Address, tsigKeyName));

                foreach (DnsResourceRecord record in subZone.GetRecords(DnsResourceRecordType.AAAA))
                    primaries.Add(new Tuple<IPAddress, string>((record.RDATA as DnsAAAARecordData).Address, tsigKeyName));
            }

            return primaries;
        }

        //true when primary-addresses.ext is present (even if every address soft-skipped / unusable)
        private bool TryGetPrimaryAddressesProperty(string memberZoneDomain, out IReadOnlyList<NameServerAddress> nameServers)
        {
            string domain = "primary-addresses.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.TXT);
            if (records.Count == 0)
            {
                nameServers = null;
                return false;
            }

            List<NameServerAddress> parsed = new List<NameServerAddress>();

            foreach (string address in (records[0].RDATA as DnsTXTRecordData).GetCharacterStrings())
            {
                try
                {
                    parsed.Add(NameServerAddress.Parse(address, _dnsServer.AllowInsecureDohUpstreams));
                }
                catch (ArgumentException)
                {
                    //cleartext DoH rejected by policy; soft-skip
                }
            }

            nameServers = parsed;
            return true;
        }

        private DnsTransportProtocol GetPrimaryZoneTransferProtocolProperty(string memberZoneDomain)
        {
            string domain = "primary-transfer-protocol.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.TXT);
            if (records.Count > 0)
            {
                string text = (records[0].RDATA as DnsTXTRecordData).GetText();
                if (!string.IsNullOrWhiteSpace(text) && Enum.TryParse(text, true, out DnsTransportProtocol protocol) && Enum.IsDefined(protocol))
                {
                    switch (protocol)
                    {
                        case DnsTransportProtocol.Tcp:
                        case DnsTransportProtocol.Tls:
                        case DnsTransportProtocol.Quic:
                            return protocol;
                    }
                }
            }

            return DnsTransportProtocol.Tcp;
        }

        private string GetPrimaryZoneTransferTsigKeyNameProperty(string memberZoneDomain)
        {
            string domain = "primary-transfer-tsig-key-name.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.PTR);
            if (records.Count > 0)
                return (records[0].RDATA as DnsPTRRecordData).Domain;

            return null;
        }

        private bool GetZoneMdValidationProperty(string memberZoneDomain)
        {
            string domain = "zonemd-validation.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.TXT);
            if (records.Count > 0)
            {
                string text = (records[0].RDATA as DnsTXTRecordData).GetText();
                if (bool.TryParse(text, out bool validateZone))
                    return validateZone;
            }

            return false;
        }

        private IReadOnlyCollection<NetworkAccessControl> GetAllowQueryProperty(string memberZoneDomain)
        {
            string domain = "allow-query.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.APL);
            if (records.Count > 0)
                return NetworkAccessControl.ConvertFromAPLRecordData(records[0].RDATA as DnsAPLRecordData);

            //RFC 9432 §4.2: inherit catalog defaults from the member's group
            string groupName = GetGroupProperty(memberZoneDomain);
            if (!string.IsNullOrEmpty(groupName))
            {
                string groupDomain = "allow-query.ext.group." + groupName + ".zones." + _name;
                records = _dnsServer.AuthZoneManager.GetRecords(_name, groupDomain, DnsResourceRecordType.APL);
                if (records.Count > 0)
                    return NetworkAccessControl.ConvertFromAPLRecordData(records[0].RDATA as DnsAPLRecordData);
            }

            return [];
        }

        private string GetGroupProperty(string memberZoneDomain)
        {
            //Technitium extension owner; RFC 9432 §4.4.2 standard owner as fallback for interop
            string domain = "group.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.TXT);
            if (records.Count > 0)
                return (records[0].RDATA as DnsTXTRecordData).GetText().ToLowerInvariant();

            //group.<unique-label>.zones.<catalog>
            int zonesMarker = memberZoneDomain.IndexOf(".zones.", StringComparison.OrdinalIgnoreCase);
            if (zonesMarker > 0)
            {
                string uniqueLabel = memberZoneDomain.Substring(0, zonesMarker);
                string rfcDomain = "group." + uniqueLabel + ".zones." + _name;
                records = _dnsServer.AuthZoneManager.GetRecords(_name, rfcDomain, DnsResourceRecordType.TXT);
                if (records.Count > 0)
                    return (records[0].RDATA as DnsTXTRecordData).GetText().ToLowerInvariant();
            }

            return null;
        }

        private IReadOnlyCollection<NetworkAccessControl> GetAllowTransferProperty(string memberZoneDomain)
        {
            string domain = "allow-transfer.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.APL);
            if (records.Count > 0)
                return NetworkAccessControl.ConvertFromAPLRecordData(records[0].RDATA as DnsAPLRecordData);

            return [];
        }

        private HashSet<string> GetZoneTransferTsigKeyNamesProperty(string memberZoneDomain)
        {
            string domain = "transfer-tsig-key-names.ext." + memberZoneDomain;

            IReadOnlyList<DnsResourceRecord> records = _dnsServer.AuthZoneManager.GetRecords(_name, domain, DnsResourceRecordType.PTR);
            HashSet<string> keyNames = new HashSet<string>(records.Count);

            foreach (DnsResourceRecord record in records)
                keyNames.Add((record.RDATA as DnsPTRRecordData).Domain.ToLowerInvariant());

            return keyNames;
        }

        private static AuthZoneQueryAccess GetQueryAccessType(IReadOnlyCollection<NetworkAccessControl> acl)
        {
            if (acl.HasSameItems(_allowACL))
                return AuthZoneQueryAccess.Allow;

            if (acl.HasSameItems(_queryAccessAllowOnlyPrivateNetworksACL))
                return AuthZoneQueryAccess.AllowOnlyPrivateNetworks;

            if (acl.HasSameItems(_allowOnlyZoneNameServersACL))
                return AuthZoneQueryAccess.AllowOnlyZoneNameServers;

            if ((acl.Count > 1) && acl.Contains(_allowZoneNameServersAndUseSpecifiedNetworkACL))
                return AuthZoneQueryAccess.AllowZoneNameServersAndUseSpecifiedNetworkACL;

            if (acl.HasSameItems(_denyACL))
                return AuthZoneQueryAccess.Deny;

            return AuthZoneQueryAccess.UseSpecifiedNetworkACL;
        }

        private static AuthZoneTransfer GetZoneTransferType(IReadOnlyCollection<NetworkAccessControl> acl)
        {
            if (acl.HasSameItems(_allowACL))
                return AuthZoneTransfer.Allow;

            if (acl.HasSameItems(_allowOnlyZoneNameServersACL))
                return AuthZoneTransfer.AllowOnlyZoneNameServers;

            if ((acl.Count > 1) && acl.Contains(_allowZoneNameServersAndUseSpecifiedNetworkACL))
                return AuthZoneTransfer.AllowZoneNameServersAndUseSpecifiedNetworkACL;

            if (acl.HasSameItems(_zoneTransferDenyACL))
                return AuthZoneTransfer.Deny;

            return AuthZoneTransfer.UseSpecifiedNetworkACL;
        }

        private static List<NetworkAccessControl> GetFilteredACL(IReadOnlyCollection<NetworkAccessControl> acl)
        {
            List<NetworkAccessControl> filteredACL = new List<NetworkAccessControl>(acl.Count);

            foreach (NetworkAccessControl ac in acl)
            {
                if (ac.Equals(_allowZoneNameServersAndUseSpecifiedNetworkACL))
                    continue;

                filteredACL.Add(ac);
            }

            return filteredACL;
        }

        #endregion

        #region public

        public override string GetZoneTypeName()
        {
            return "Secondary Catalog";
        }

        public override IReadOnlyList<DnsResourceRecord> QueryRecords(DnsResourceRecordType type, bool dnssecOk)
        {
            return []; //secondary catalog zone is not queriable
        }

        #endregion

        #region properties

        public override string CatalogZoneName
        {
            get { return base.CatalogZoneName; }
            set { throw new InvalidOperationException(); }
        }

        public override bool OverrideCatalogQueryAccess
        {
            get { throw new InvalidOperationException(); }
            set { throw new InvalidOperationException(); }
        }

        public override AuthZoneQueryAccess QueryAccess
        {
            get { return _queryAccess; }
            set { throw new InvalidOperationException(); }
        }

        public override AuthZoneTransfer ZoneTransfer
        {
            get { return _zoneTransfer; }
            set { throw new InvalidOperationException(); }
        }

        public override AuthZoneUpdate Update
        {
            get { return base.Update; }
            set { throw new InvalidOperationException(); }
        }

        #endregion
    }

    public class SecondaryCatalogEventArgs : EventArgs
    {
        #region variables

        readonly AuthZoneInfo _zoneInfo;

        #endregion

        #region constructor

        public SecondaryCatalogEventArgs(AuthZoneInfo zoneInfo)
        {
            _zoneInfo = zoneInfo;
        }

        #endregion

        #region properties

        public AuthZoneInfo ZoneInfo
        { get { return _zoneInfo; } }

        #endregion
    }
}
