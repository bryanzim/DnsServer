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

using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.ResourceRecords;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace DnsServerCore.Dns.Zones
{
    //Message Digest for DNS Zones
    //https://datatracker.ietf.org/doc/rfc8976/

    class SecondaryZone : ApexZone
    {
        #region variables

        IReadOnlyCollection<DnssecPrivateKey> _dnssecPrivateKeys; //for holding DNSSEC private keys as a backup on secondary cluster nodes

        readonly Lock _refreshTimerLock = new Lock();
        Timer _refreshTimer;
        bool _refreshTimerTriggered;
        bool _refreshInProgress; //guarded by _refreshTimerLock; prevents two RefreshZoneAsync calls overlapping on the same zone
        bool _refreshPending; //guarded by _refreshTimerLock; set when the timer fires while a refresh is in progress
        const int REFRESH_TIMER_INTERVAL = 5000;

        const int REFRESH_SOA_TIMEOUT = 10000;
        const int REFRESH_XFR_TIMEOUT = 120000;
        const int REFRESH_RETRIES = 2;

        const int REFRESH_TSIG_FUDGE = 300;

        bool _overrideCatalogPrimaryNameServers;

        IReadOnlyList<NameServerAddress> _primaryNameServerAddresses;
        DnsTransportProtocol _primaryZoneTransferProtocol;
        string _primaryZoneTransferTsigKeyName;

        DateTime _expiry;
        bool _isExpired;

        bool _validateZone;
        bool _validationFailed;
        bool _forceIxfrApplyFailureForTests;

        bool _resync;
        bool _resyncRequested; //guarded by _refreshTimerLock; sticky when TriggerResync races an in-flight refresh
        bool _memberProvisionPending;

        #endregion

        #region constructor

        public SecondaryZone(DnsServer dnsServer, AuthZoneInfo zoneInfo)
            : base(dnsServer, zoneInfo)
        {
            _dnssecPrivateKeys = zoneInfo.DnssecPrivateKeys;

            _overrideCatalogPrimaryNameServers = zoneInfo.OverrideCatalogPrimaryNameServers;

            _primaryNameServerAddresses = DnsServer.NormalizeNameServerAddresses(zoneInfo.PrimaryNameServerAddresses, dnsServer.AllowInsecureDohUpstreams);
            _primaryZoneTransferProtocol = zoneInfo.PrimaryZoneTransferProtocol;
            _primaryZoneTransferTsigKeyName = zoneInfo.PrimaryZoneTransferTsigKeyName;

            _expiry = zoneInfo.Expiry;
            _isExpired = DateTime.UtcNow > _expiry;

            _validateZone = zoneInfo.ValidateZone;
            _validationFailed = zoneInfo.ValidationFailed;
            _memberProvisionPending = zoneInfo.MemberProvisionPending;

            _refreshTimer = new Timer(RefreshTimerCallback, null, Timeout.Infinite, Timeout.Infinite);

            InitNotify();
        }

        protected SecondaryZone(DnsServer dnsServer, string name, IReadOnlyList<NameServerAddress> primaryNameServerAddresses, DnsTransportProtocol primaryZoneTransferProtocol, string primaryZoneTransferTsigKeyName, bool validateZone)
            : base(dnsServer, name)
        {
            PrimaryZoneTransferProtocol = primaryZoneTransferProtocol;

            PrimaryNameServerAddresses = primaryNameServerAddresses?.Convert(delegate (NameServerAddress nameServer)
            {
                if (nameServer.Protocol != primaryZoneTransferProtocol)
                    nameServer = nameServer.Clone(primaryZoneTransferProtocol);

                return nameServer;
            });

            PrimaryZoneTransferTsigKeyName = primaryZoneTransferTsigKeyName;
            _validateZone = validateZone;

            _isExpired = true; //new secondary zone is considered expired till it refreshes

            _refreshTimer = new Timer(RefreshTimerCallback, null, Timeout.Infinite, Timeout.Infinite);

            InitNotify();
        }

        #endregion

        #region static

        public static async Task<SecondaryZone> CreateAsync(DnsServer dnsServer, string name, IReadOnlyList<NameServerAddress> primaryNameServerAddresses = null, DnsTransportProtocol primaryZoneTransferProtocol = DnsTransportProtocol.Tcp, string primaryZoneTransferTsigKeyName = null, bool validateZone = false, bool ignoreSoaFailure = false)
        {
            SecondaryZone secondaryZone = new SecondaryZone(dnsServer, name, primaryNameServerAddresses, primaryZoneTransferProtocol, primaryZoneTransferTsigKeyName, validateZone);

            try
            {
                DnsDatagram soaResponse;

                DnsQuestionRecord soaQuestion = new DnsQuestionRecord(secondaryZone._name, DnsResourceRecordType.SOA, DnsClass.IN);

                if (secondaryZone.PrimaryNameServerAddresses is null)
                {
                    soaResponse = await secondaryZone._dnsServer.DirectQueryAsync(soaQuestion);
                }
                else
                {
                    IReadOnlyList<NameServerAddress> soaPrimaries = FilterPrivatePrimaryAddressesForCreate(secondaryZone.PrimaryNameServerAddresses, secondaryZone._dnsServer.AllowPrivateNameServers);
                    if (soaPrimaries.Count == 0)
                        throw new DnsServerException("DNS Server has no usable primary name server addresses for SOA probe (private addresses filtered) for: " + secondaryZone.ToString());

                    DnsClient dnsClient = new DnsClient(soaPrimaries);
                    List<Task> tasks = new List<Task>(dnsClient.Servers.Count);

                    foreach (NameServerAddress nameServerAddress in dnsClient.Servers)
                    {
                        if (nameServerAddress.IsIPEndPointStale)
                            tasks.Add(nameServerAddress.ResolveIPAddressAsync(secondaryZone._dnsServer, secondaryZone._dnsServer.IPv6Mode, allowPrivateNameServers: secondaryZone._dnsServer.AllowPrivateNameServers));
                    }

                    await Task.WhenAll(tasks);

                    dnsClient.Proxy = secondaryZone._dnsServer.Proxy;
                    dnsClient.IPv6Mode = secondaryZone._dnsServer.IPv6Mode;
                    dnsClient.AllowPrivateNameServers = secondaryZone._dnsServer.AllowPrivateNameServers;

                    DnsDatagram soaRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [soaQuestion], null, null, null, secondaryZone._dnsServer.UdpPayloadSize);

                    if (string.IsNullOrEmpty(primaryZoneTransferTsigKeyName))
                        soaResponse = await dnsClient.RawResolveAsync(soaRequest);
                    else if ((secondaryZone._dnsServer.TsigKeys is not null) && secondaryZone._dnsServer.TsigKeys.TryGetValue(NormalizeZoneTransferTsigKeyName(primaryZoneTransferTsigKeyName), out TsigKey key))
                        soaResponse = await dnsClient.TsigResolveAsync(soaRequest, key, REFRESH_TSIG_FUDGE);
                    else
                        throw new DnsServerException("No such TSIG key was found configured: " + primaryZoneTransferTsigKeyName);
                }

                if ((soaResponse.Answer.Count == 0) || (soaResponse.Answer[0].Type != DnsResourceRecordType.SOA))
                    throw new DnsServerException("DNS Server did not receive SOA record in response from any of the primary name servers for: " + secondaryZone.ToString());

                DnsResourceRecord receivedSoaRecord = soaResponse.Answer[0];
                DnsSOARecordData receivedSoa = receivedSoaRecord.RDATA as DnsSOARecordData;

                DnsSOARecordData soa = new DnsSOARecordData(receivedSoa.PrimaryNameServer, receivedSoa.ResponsiblePerson, 0u, receivedSoa.Refresh, receivedSoa.Retry, receivedSoa.Expire, receivedSoa.Minimum);
                DnsResourceRecord soaRecord = new DnsResourceRecord(secondaryZone._name, DnsResourceRecordType.SOA, DnsClass.IN, receivedSoaRecord.OriginalTtlValue, soa);

                secondaryZone._entries[DnsResourceRecordType.SOA] = [soaRecord];
            }
            catch
            {
                if (!ignoreSoaFailure)
                    throw;

                //continue with dummy SOA
                DnsSOARecordData soa = new DnsSOARecordData(secondaryZone._dnsServer.ServerDomain, "invalid", 0, 300, 60, 604800, 900);
                DnsResourceRecord soaRecord = new DnsResourceRecord(secondaryZone._name, DnsResourceRecordType.SOA, DnsClass.IN, 0, soa);
                soaRecord.GetAuthGenericRecordInfo().LastModified = DateTime.UtcNow;

                secondaryZone._entries[DnsResourceRecordType.SOA] = [soaRecord];
            }

            return secondaryZone;
        }

        #endregion

        #region IDisposable

        bool _disposed;

        protected override void Dispose(bool disposing)
        {
            try
            {
                if (_disposed)
                    return;

                if (disposing)
                {
                    lock (_refreshTimerLock)
                    {
                        if (_refreshTimer != null)
                        {
                            _refreshTimer.Dispose();
                            _refreshTimer = null;
                        }
                    }
                }

                _disposed = true;
            }
            finally
            {
                base.Dispose(disposing);
            }
        }

        internal bool IsDisposed
        { get { return _disposed; } }

        #endregion

        #region private

        private void RefreshTimerCallback(object state)
        {
            //refresh zone in DNS server's resolver thread pool
            if (!_dnsServer.TryQueueResolverTask(async delegate (object state)
                {
                    lock (_refreshTimerLock)
                    {
                        if (_refreshInProgress)
                        {
                            //a refresh is already running (e.g. NOTIFY arrived mid transfer); run again once it completes
                            _refreshPending = true;
                            return;
                        }

                        _refreshInProgress = true;
                    }

                    try
                    {
                        lock (_refreshTimerLock)
                        {
                            if (_resyncRequested)
                            {
                                _resync = true;
                                _resyncRequested = false;
                            }
                        }

                        if (Disabled && !_resync)
                            return;

                        _isExpired = DateTime.UtcNow > _expiry;

                        //get primary name server addresses
                        IReadOnlyList<NameServerAddress> primaryNameServerAddresses;
                        DnsTransportProtocol primaryZoneTransferProtocol;
                        string primaryZoneTransferTsigKeyName;

                        SecondaryCatalogZone secondaryCatalogZone = SecondaryCatalogZone;

                        if ((secondaryCatalogZone is not null) && !_overrideCatalogPrimaryNameServers)
                        {
                            primaryNameServerAddresses = await GetResolvedNameServerAddressesAsync(secondaryCatalogZone.PrimaryNameServerAddresses, forOutboundConnection: true);
                            primaryZoneTransferProtocol = secondaryCatalogZone.PrimaryZoneTransferProtocol;
                            primaryZoneTransferTsigKeyName = secondaryCatalogZone.PrimaryZoneTransferTsigKeyName;
                        }
                        else
                        {
                            primaryNameServerAddresses = await GetResolvedPrimaryNameServerAddressesAsync(forOutboundConnection: true);
                            primaryZoneTransferProtocol = _primaryZoneTransferProtocol;
                            primaryZoneTransferTsigKeyName = _primaryZoneTransferTsigKeyName;
                        }

                        DnsResourceRecord currentSoaRecord = _entries[DnsResourceRecordType.SOA][0];
                        DnsSOARecordData currentSoa = currentSoaRecord.RDATA as DnsSOARecordData;

                        if (primaryNameServerAddresses.Count == 0)
                        {
                            _dnsServer.LogManager.Write("DNS Server could not find primary name server IP addresses for " + GetZoneTypeName() + " zone: " + ToString());

                            //set timer for retry
                            ResetRefreshTimer(Math.Max(currentSoa.Retry, _dnsServer.AuthZoneManager.MinSoaRetry) * 1000);
                            _syncFailed = true;
                            return;
                        }

                        TsigKey key = null;

                        if (!string.IsNullOrEmpty(primaryZoneTransferTsigKeyName) && ((_dnsServer.TsigKeys is null) || !_dnsServer.TsigKeys.TryGetValue(NormalizeZoneTransferTsigKeyName(primaryZoneTransferTsigKeyName), out key)))
                        {
                            _dnsServer.LogManager.Write("DNS Server does not have TSIG key '" + primaryZoneTransferTsigKeyName + "' configured for refreshing " + GetZoneTypeName() + " zone: " + ToString());

                            //set timer for retry
                            ResetRefreshTimer(Math.Max(currentSoa.Retry, _dnsServer.AuthZoneManager.MinSoaRetry) * 1000);
                            _syncFailed = true;
                            return;
                        }

                        //refresh zone
                        (bool, uint) result = await RefreshZoneAsync(primaryNameServerAddresses, primaryZoneTransferProtocol, key, _validateZone);
                        if (result.Item1)
                        {
                            DnsSOARecordData latestSoa = _entries[DnsResourceRecordType.SOA][0].RDATA as DnsSOARecordData;

                            _syncFailed = false;
                            _expiry = DateTime.UtcNow.AddSeconds(result.Item2);
                            _isExpired = false;
                            _dnsServer.AuthZoneManager.SaveZoneFile(_name);

                            if (_memberProvisionPending)
                            {
                                //a catalog member was not created; transfer again so it can be provisioned
                                _memberProvisionPending = false;
                                _resync = true;
                                ResetRefreshTimer(Math.Max(latestSoa.Retry, _dnsServer.AuthZoneManager.MinSoaRetry) * 1000);
                            }
                            else
                            {
                                _resync = false;

                                if (_validationFailed)
                                    ResetRefreshTimer(Math.Max(latestSoa.Retry, _dnsServer.AuthZoneManager.MinSoaRetry) * 1000); //zone validation failed, set timer for retry
                                else
                                    ResetRefreshTimer(Math.Max(latestSoa.Refresh, _dnsServer.AuthZoneManager.MinSoaRefresh) * 1000); //zone refreshed; set timer for refresh
                            }

                            return;
                        }

                        //no response from any of the name servers; set timer for retry
                        ResetRefreshTimer(Math.Max(GetZoneSoaRetry(), _dnsServer.AuthZoneManager.MinSoaRetry) * 1000);
                        _syncFailed = true;
                    }
                    catch (Exception ex)
                    {
                        _dnsServer.LogManager.Write(ex);

                        //set timer for retry
                        ResetRefreshTimer(Math.Max(GetZoneSoaRetry(), _dnsServer.AuthZoneManager.MinSoaRetry) * 1000);
                        _syncFailed = true;
                    }
                    finally
                    {
                        bool refreshPending;

                        lock (_refreshTimerLock)
                        {
                            _refreshInProgress = false;
                            _refreshTimerTriggered = false;

                            refreshPending = _refreshPending;
                            _refreshPending = false;
                        }

                        if (refreshPending)
                            ResetRefreshTimer(REFRESH_TIMER_INTERVAL); //a trigger was missed while refreshing; schedule it now
                    }
                })
            )
            {
                //failed to queue refresh zone task; try again in some time
                ResetRefreshTimer(REFRESH_TIMER_INTERVAL);
            }
        }

        private void ResetRefreshTimer(long dueTime)
        {
            lock (_refreshTimerLock)
            {
                _refreshTimer?.Change(dueTime, Timeout.Infinite);
            }
        }

        private async Task<(bool, uint)> RefreshZoneAsync(IReadOnlyList<NameServerAddress> primaryNameServers, DnsTransportProtocol zoneTransferProtocol, TsigKey key, bool validateZone)
        {
            try
            {
                _dnsServer.LogManager.Write("DNS Server has started zone refresh for " + GetZoneTypeName() + " zone: " + ToString());

                //get nameservers list with correct zone tranfer protocol
                List<NameServerAddress> updatedNameServers = new List<NameServerAddress>(primaryNameServers.Count);
                {
                    switch (zoneTransferProtocol)
                    {
                        case DnsTransportProtocol.Tls:
                        case DnsTransportProtocol.Quic:
                            //change name server protocol to TLS/QUIC
                            foreach (NameServerAddress primaryNameServer in primaryNameServers)
                            {
                                if (primaryNameServer.Protocol == zoneTransferProtocol)
                                    updatedNameServers.Add(primaryNameServer);
                                else
                                    updatedNameServers.Add(primaryNameServer.Clone(zoneTransferProtocol));
                            }

                            break;

                        default:
                            //change name server protocol to TCP
                            foreach (NameServerAddress primaryNameServer in primaryNameServers)
                            {
                                if (primaryNameServer.Protocol == DnsTransportProtocol.Tcp)
                                    updatedNameServers.Add(primaryNameServer);
                                else
                                    updatedNameServers.Add(primaryNameServer.Clone(DnsTransportProtocol.Tcp));
                            }

                            break;
                    }
                }

                //init XFR DNS Client
                DnsClient xfrClient = new DnsClient(updatedNameServers);
                xfrClient.Proxy = _dnsServer.Proxy;
                xfrClient.IPv6Mode = _dnsServer.IPv6Mode;
                xfrClient.AllowPrivateNameServers = _dnsServer.AllowPrivateNameServers;
                xfrClient.Retries = REFRESH_RETRIES;
                xfrClient.Concurrency = 1;

                DnsResourceRecord currentSoaRecord = _entries[DnsResourceRecordType.SOA][0];
                DnsSOARecordData currentSoa = currentSoaRecord.RDATA as DnsSOARecordData;

                if (!_resync && (this is not SecondaryForwarderZone)) //skip SOA probe for Secondary Forwarder/Catalog since Forwarder/Catalog is not authoritative for SOA
                {
                    //check for update
                    xfrClient.Timeout = REFRESH_SOA_TIMEOUT;

                    DnsDatagram soaRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(_name, DnsResourceRecordType.SOA, DnsClass.IN)], null, null, null, _dnsServer.UdpPayloadSize, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData())]);
                    DnsDatagram soaResponse;

                    if (key is null)
                        soaResponse = await xfrClient.RawResolveAsync(soaRequest);
                    else
                        soaResponse = await xfrClient.TsigResolveAsync(soaRequest, key, REFRESH_TSIG_FUDGE);

                    if (soaResponse.RCODE != DnsResponseCode.NoError)
                    {
                        _dnsServer.LogManager.Write("DNS Server received RCODE=" + soaResponse.RCODE.ToString() + " for '" + ToString() + "' " + GetZoneTypeName() + " zone refresh from: " + soaResponse.Metadata.NameServer.ToString());
                        return (false, 0u);
                    }

                    if ((soaResponse.Answer.Count < 1) || (soaResponse.Answer[0].Type != DnsResourceRecordType.SOA) || !_name.Equals(soaResponse.Answer[0].Name, StringComparison.OrdinalIgnoreCase))
                    {
                        _dnsServer.LogManager.Write("DNS Server received an empty response for SOA query for '" + ToString() + "' " + GetZoneTypeName() + " zone refresh from: " + soaResponse.Metadata.NameServer.ToString());
                        return (false, 0u);
                    }

                    DnsResourceRecord receivedSoaRecord = soaResponse.Answer[0];
                    DnsSOARecordData receivedSoa = receivedSoaRecord.RDATA as DnsSOARecordData;

                    //expired / never-transferred must always transfer; a real serial 0 after first sync is still subject to RFC 1982
                    if (!_isExpired && !currentSoa.IsZoneUpdateAvailable(receivedSoa))
                    {
                        _dnsServer.LogManager.Write("DNS Server successfully checked for '" + ToString() + "' " + GetZoneTypeName() + " zone update from: " + soaResponse.Metadata.NameServer.ToString());

                        if (validateZone && _validationFailed)
                            await ValidateZoneAsync(); //the transferred zone is already current, so a failed check has to be retried here

                        if (soaResponse.EDNS is not null)
                        {
                            //RFC 7314 EDNS EXPIRE option support
                            foreach (EDnsOption option in soaResponse.EDNS.Options)
                            {
                                if (option.Code == EDnsOptionCode.EDNS_EXPIRE)
                                {
                                    if (option.Data is EDnsExpireOptionData expireOptionData && (expireOptionData.Expire is not null))
                                    {
                                        //RFC 7314: a refresh that does not change the serial keeps the longer remaining expiry
                                        uint ednsExpire = Math.Min(expireOptionData.Expire.Value, receivedSoa.Expire);
                                        uint expire = Math.Max(ednsExpire, CurrentExpireValue);

                                        return (true, expire);
                                    }

                                    break;
                                }
                            }
                        }

                        return (true, receivedSoa.Expire);
                    }
                }

                //update available; do zone transfer
                xfrClient.Timeout = REFRESH_XFR_TIMEOUT;

                bool doIXFR = !_isExpired && !_resync;

                while (true)
                {
                    DnsQuestionRecord xfrQuestion;
                    IReadOnlyList<DnsResourceRecord> xfrAuthority;

                    if (doIXFR)
                    {
                        xfrQuestion = new DnsQuestionRecord(_name, DnsResourceRecordType.IXFR, DnsClass.IN);
                        xfrAuthority = [currentSoaRecord];
                    }
                    else
                    {
                        xfrQuestion = new DnsQuestionRecord(_name, DnsResourceRecordType.AXFR, DnsClass.IN);
                        xfrAuthority = null;
                    }

                    DnsDatagram xfrRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [xfrQuestion], null, xfrAuthority, udpPayloadSize: _dnsServer.UdpPayloadSize, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData())]);
                    DnsDatagram xfrResponse;

                    if (key is null)
                        xfrResponse = await xfrClient.RawResolveAsync(xfrRequest);
                    else
                        xfrResponse = await xfrClient.TsigResolveAsync(xfrRequest, key, REFRESH_TSIG_FUDGE);

                    if (doIXFR && ((xfrResponse.RCODE == DnsResponseCode.NotImplemented) || (xfrResponse.RCODE == DnsResponseCode.Refused) || (xfrResponse.RCODE == DnsResponseCode.FormatError)))
                    {
                        doIXFR = false;
                        continue;
                    }

                    if (xfrResponse.RCODE != DnsResponseCode.NoError)
                    {
                        _dnsServer.LogManager.Write("DNS Server received a zone transfer response (RCODE=" + xfrResponse.RCODE.ToString() + ") for '" + ToString() + "' " + GetZoneTypeName() + " zone from: " + xfrResponse.Metadata.NameServer.ToString());
                        return (false, 0u);
                    }

                    if (xfrResponse.Answer.Count < 1)
                    {
                        _dnsServer.LogManager.Write("DNS Server received an empty response for zone transfer query for '" + ToString() + "' " + GetZoneTypeName() + " zone from: " + xfrResponse.Metadata.NameServer.ToString());
                        return (false, 0u);
                    }

                    if (!_name.Equals(xfrResponse.Answer[0].Name, StringComparison.OrdinalIgnoreCase) || (xfrResponse.Answer[0].RDATA is not DnsSOARecordData xfrSoa))
                    {
                        _dnsServer.LogManager.Write("DNS Server received invalid response for zone transfer query for '" + ToString() + "' " + GetZoneTypeName() + " zone from: " + xfrResponse.Metadata.NameServer.ToString());
                        return (false, 0u);
                    }

                    //expired / never-transferred / resync must apply; a real serial 0 after first sync uses RFC 1982 only
                    if (_resync || _isExpired || currentSoa.IsZoneUpdateAvailable(xfrSoa))
                    {
                        if (_disposed)
                            return (false, 0u); //zone was replaced/deleted while this XFR was in flight

                        xfrResponse = xfrResponse.Join(); //join multi message response

                        //Join can outlast a delete+recreate under the same name — refuse apply to a replacement apex
                        if (_disposed)
                            return (false, 0u);

                        if (doIXFR)
                        {
                            IReadOnlyList<DnsResourceRecord> historyRecords;

                            try
                            {
                                if (_forceIxfrApplyFailureForTests)
                                {
                                    _forceIxfrApplyFailureForTests = false;
                                    throw new DnsServerException("Forced IXFR apply failure for tests.");
                                }

                                historyRecords = _dnsServer.AuthZoneManager.SyncIncrementalZoneTransferRecords(_name, xfrResponse.Answer, this);
                            }
                            catch (Exception ex)
                            {
                                _dnsServer.LogManager.Write(ex);
                                _dnsServer.LogManager.Write("DNS Server is retrying zone refresh with AXFR for " + GetZoneTypeName() + " zone: " + ToString());

                                //retry with AXFR
                                doIXFR = false;
                                continue;
                            }

                            if (_disposed)
                                return (false, 0u);

                            if (historyRecords.Count > 0)
                                await FinalizeIncrementalZoneTransferAsync(historyRecords);
                            else
                                await FinalizeZoneTransferAsync(); //AXFR response was received
                        }
                        else
                        {
                            _dnsServer.AuthZoneManager.SyncZoneTransferRecords(_name, xfrResponse.Answer, this);

                            if (_disposed)
                                return (false, 0u);

                            await FinalizeZoneTransferAsync();
                        }

                        _lastModified = DateTime.UtcNow;

                        if (validateZone)
                            await ValidateZoneAsync();
                        else
                            _validationFailed = false;

                        if (_validationFailed)
                        {
                            _dnsServer.LogManager.Write("DNS Server refreshed '" + ToString() + "' " + GetZoneTypeName() + " zone with validation failure from: " + xfrResponse.Metadata.NameServer.ToString());
                        }
                        else
                        {
                            //trigger notify
                            TriggerNotify();

                            _dnsServer.LogManager.Write("DNS Server successfully refreshed '" + ToString() + "' " + GetZoneTypeName() + " zone from: " + xfrResponse.Metadata.NameServer.ToString());
                        }

                        if (xfrResponse.EDNS is not null)
                        {
                            //RFC 7314 EDNS EXPIRE option support
                            foreach (EDnsOption option in xfrResponse.EDNS.Options)
                            {
                                if (option.Code == EDnsOptionCode.EDNS_EXPIRE)
                                {
                                    if (option.Data is EDnsExpireOptionData expireOptionData && (expireOptionData.Expire is not null))
                                    {
                                        uint ednsExpire = Math.Min(expireOptionData.Expire.Value, xfrSoa.Expire);

                                        return (true, ednsExpire);
                                    }

                                    break;
                                }
                            }
                        }
                    }
                    else
                    {
                        _dnsServer.LogManager.Write("DNS Server successfully checked for '" + ToString() + "' " + GetZoneTypeName() + " zone update from: " + xfrResponse.Metadata.NameServer.ToString());

                        await OnZoneTransferUpToDateAsync();

                        if (xfrResponse.EDNS is not null)
                        {
                            //RFC 7314 EDNS EXPIRE option support
                            foreach (EDnsOption option in xfrResponse.EDNS.Options)
                            {
                                if (option.Code == EDnsOptionCode.EDNS_EXPIRE)
                                {
                                    if (option.Data is EDnsExpireOptionData expireOptionData && (expireOptionData.Expire is not null))
                                    {
                                        //RFC 7314: an up-to-date IXFR keeps the longer remaining expiry
                                        uint ednsExpire = Math.Min(expireOptionData.Expire.Value, xfrSoa.Expire);
                                        uint expire = Math.Max(ednsExpire, CurrentExpireValue);

                                        return (true, expire);
                                    }

                                    break;
                                }
                            }
                        }
                    }

                    return (true, xfrSoa.Expire);
                }
            }
            catch (Exception ex)
            {
                _dnsServer.LogManager.Write("DNS Server failed to refresh '" + ToString() + "' " + GetZoneTypeName() + " zone from: " + primaryNameServers.Join(), ex);

                return (false, 0u);
            }
        }

        private Task ValidateZoneAsync(CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
                return Task.FromCanceled(cancellationToken);

            try
            {
                //read the transferred zone directly; a query would miss it while the secondary is still inactive
                List<DnsZONEMDRecordData> zoneMdList = new List<DnsZONEMDRecordData>();

                foreach (DnsResourceRecord record in GetRecords(DnsResourceRecordType.ZONEMD))
                {
                    if (record.RDATA is DnsZONEMDRecordData zoneMd)
                        zoneMdList.Add(zoneMd);
                }

                if (zoneMdList.Count == 0)
                {
                    //ZONEMD RRSet does not exists; digest verification cannot occur
                    _validationFailed = false;
                    _dnsServer.LogManager.Write("ZONEMD validation cannot occur for the " + GetZoneTypeName() + " zone '" + ToString() + "': ZONEMD RRset does not exists in the zone.");
                    return Task.CompletedTask;
                }

                for (int i = 0; i < zoneMdList.Count; i++)
                {
                    for (int j = 0; j < zoneMdList.Count; j++)
                    {
                        if (i == j)
                            continue; //skip comparing self

                        DnsZONEMDRecordData zoneMd = zoneMdList[i];
                        DnsZONEMDRecordData checkZoneMd = zoneMdList[j];

                        if ((checkZoneMd.Scheme == zoneMd.Scheme) && (checkZoneMd.HashAlgorithm == zoneMd.HashAlgorithm))
                        {
                            _validationFailed = true;
                            _dnsServer.LogManager.Write("ZONEMD validation failed for the " + GetZoneTypeName() + " zone '" + ToString() + "': ZONEMD RRset contains more than one RR with the same Scheme and Hash Algorithm.");
                            return Task.CompletedTask;
                        }
                    }
                }

                DnsSOARecordData soa = null;

                IReadOnlyList<DnsResourceRecord> soaRecords = GetRecords(DnsResourceRecordType.SOA);
                if (soaRecords.Count == 1)
                    soa = soaRecords[0].RDATA as DnsSOARecordData;

                if (soa is null)
                {
                    _validationFailed = true;
                    _dnsServer.LogManager.Write("ZONEMD validation failed for the " + GetZoneTypeName() + " zone '" + ToString() + "': failed to find SOA record.");
                    return Task.CompletedTask;
                }

                using MemoryStream hashStream = new MemoryStream(4096);
                byte[] computedDigestSHA384 = null;
                byte[] computedDigestSHA512 = null;
                bool zoneSerialized = false;

                foreach (DnsZONEMDRecordData zoneMd in zoneMdList)
                {
                    if (soa.Serial != zoneMd.Serial)
                        continue;

                    if (zoneMd.Scheme != ZoneMdScheme.Simple)
                        continue;

                    byte[] computedDigest;

                    switch (zoneMd.HashAlgorithm)
                    {
                        case ZoneMdHashAlgorithm.SHA384:
                            if (zoneMd.Digest.Length != 48)
                                continue;

                            if (computedDigestSHA384 is null)
                            {
                                if (!zoneSerialized)
                                {
                                    SerializeZoneTo(hashStream);
                                    zoneSerialized = true;
                                }

                                hashStream.Position = 0;
                                computedDigestSHA384 = SHA384.HashData(hashStream);
                            }

                            computedDigest = computedDigestSHA384;
                            break;

                        case ZoneMdHashAlgorithm.SHA512:
                            if (zoneMd.Digest.Length != 64)
                                continue;

                            if (computedDigestSHA512 is null)
                            {
                                if (!zoneSerialized)
                                {
                                    SerializeZoneTo(hashStream);
                                    zoneSerialized = true;
                                }

                                hashStream.Position = 0;
                                computedDigestSHA512 = SHA512.HashData(hashStream);
                            }

                            computedDigest = computedDigestSHA512;
                            break;

                        default:
                            continue;
                    }

                    if (computedDigest.SequenceEqual(zoneMd.Digest))
                    {
                        //validation successfull
                        _validationFailed = false;
                        _dnsServer.LogManager.Write("ZONEMD validation was completed successfully for the " + GetZoneTypeName() + " zone: " + ToString());
                        return Task.CompletedTask;
                    }
                }

                //validation failed
                _validationFailed = true;
                _dnsServer.LogManager.Write("ZONEMD validation failed for the " + GetZoneTypeName() + " zone '" + ToString() + "': none of the ZONEMD records could successfully validate the zone.");
            }
            catch (Exception ex)
            {
                //validation failed
                _validationFailed = true;
                _dnsServer.LogManager.Write("ZONEMD validation failed for the " + GetZoneTypeName() + " zone '" + ToString() + "'.", ex);
            }

            return Task.CompletedTask;
        }

        private void SerializeZoneTo(MemoryStream hashStream)
        {
            //list zone records for ZONEMD Simple scheme
            List<DnsResourceRecord> records;
            {
                List<DnsResourceRecord> allZoneRecords = new List<DnsResourceRecord>();

                _dnsServer.AuthZoneManager.ListAllZoneRecords(_name, allZoneRecords);

                records = new List<DnsResourceRecord>(allZoneRecords.Count);

                foreach (DnsResourceRecord record in allZoneRecords)
                {
                    switch (record.Type)
                    {
                        case DnsResourceRecordType.NS:
                            records.Add(record); //out-of-zone glue is not zone data and must not be hashed
                            break;

                        case DnsResourceRecordType.RRSIG:
                            if (record.Name.Equals(_name, StringComparison.OrdinalIgnoreCase) && (record.RDATA is DnsRRSIGRecordData rdata) && (rdata.TypeCovered == DnsResourceRecordType.ZONEMD))
                                break; //skip RRSIG covering the apex ZONEMD

                            records.Add(record);
                            break;

                        case DnsResourceRecordType.ZONEMD:
                            if (record.Name.Equals(_name, StringComparison.OrdinalIgnoreCase))
                                break; //skip apex ZONEMD

                            records.Add(record);
                            break;

                        default:
                            records.Add(record);
                            break;
                    }
                }
            }

            //group records into zones by DNS name
            List<KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>> zones = new List<KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>>(DnsResourceRecord.GroupRecords(records, true));

            //sort zones by canonical DNS name
            zones.Sort(delegate (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> x, KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> y)
            {
                return DnsNSECRecordData.CanonicalComparison(x.Key, y.Key);
            });

            //start serialization, zone by zone
            using MemoryStream rrBuffer = new MemoryStream(512);

            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> zone in zones)
            {
                //list all RRSets for current zone owner name
                List<KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>>> rrSets = new List<KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>>>(zone.Value);

                //RRsets having the same owner name MUST be numerically ordered, in ascending order, by their numeric RR TYPE
                rrSets.Sort(delegate (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> x, KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> y)
                {
                    return x.Key.CompareTo(y.Key);
                });

                //serialize records
                List<CanonicallySerializedResourceRecord> rrList = new List<CanonicallySerializedResourceRecord>(rrSets.Count * 4);

                foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrSet in rrSets)
                {
                    //serialize current RRSet records
                    List<CanonicallySerializedResourceRecord> serializedResourceRecords = new List<CanonicallySerializedResourceRecord>(rrSet.Value.Count);

                    List<DnsResourceRecord> uniqueRecords = new List<DnsResourceRecord>(rrSet.Value.Count);

                    foreach (DnsResourceRecord record in rrSet.Value)
                    {
                        //RFC 8976: equal owner, class, type, and RDATA are one instance even when the TTL differs
                        bool duplicateRData = false;

                        foreach (DnsResourceRecord existingRecord in uniqueRecords)
                        {
                            if (record.RDATA.Equals(existingRecord.RDATA))
                            {
                                duplicateRData = true;
                                break;
                            }
                        }

                        if (!duplicateRData)
                            uniqueRecords.Add(record);
                    }

                    foreach (DnsResourceRecord record in uniqueRecords)
                        serializedResourceRecords.Add(CanonicallySerializedResourceRecord.Create(record.Name, record.Type, record.Class, record.OriginalTtlValue, record.RDATA, rrBuffer));

                    //Canonical RR Ordering by sorting RDATA portion of the canonical form of each RR
                    serializedResourceRecords.Sort();

                    foreach (CanonicallySerializedResourceRecord serializedResourceRecord in serializedResourceRecords)
                        serializedResourceRecord.WriteTo(hashStream);
                }
            }
        }

        protected virtual Task FinalizeZoneTransferAsync()
        {
            ClearZoneHistory();

            return Task.CompletedTask;
        }

        protected virtual Task FinalizeIncrementalZoneTransferAsync(IReadOnlyList<DnsResourceRecord> historyRecords)
        {
            CommitZoneHistory(historyRecords);

            return Task.CompletedTask;
        }

        #endregion

        #region public

        public override string GetZoneTypeName()
        {
            return "Secondary";
        }

        public void TriggerRefresh(int refreshInterval = REFRESH_TIMER_INTERVAL)
        {
            if (Disabled)
                return;

            lock (_refreshTimerLock)
            {
                //NOTIFY during an in-flight transfer must not be dropped; re-run once the current refresh finishes
                if (_refreshInProgress)
                {
                    _refreshPending = true;
                    return;
                }

                if (_refreshTimerTriggered)
                    return;

                _refreshTimerTriggered = true;
                _refreshTimer?.Change(refreshInterval, Timeout.Infinite);
            }
        }

        internal static IReadOnlyList<NameServerAddress> FilterPrivatePrimaryAddressesForCreate(IReadOnlyList<NameServerAddress> primaryNameServerAddresses, bool allowPrivateNameServers)
        {
            if (allowPrivateNameServers || (primaryNameServerAddresses is null) || (primaryNameServerAddresses.Count == 0))
                return primaryNameServerAddresses ?? [];

            List<NameServerAddress> filtered = new List<NameServerAddress>(primaryNameServerAddresses.Count);
            foreach (NameServerAddress nameServer in primaryNameServerAddresses)
            {
                //resolved private literals must not SOA-probe when AllowPrivateNameServers is off; unresolved hosts still resolve under that policy
                if (!nameServer.IsIPEndPointStale && (nameServer.IPEndPoint is not null) && NetUtilities.IsPrivateIP(nameServer.IPEndPoint.Address))
                    continue;

                filtered.Add(nameServer);
            }

            return filtered;
        }

        protected void RequestMemberProvisionRetry()
        {
            _memberProvisionPending = true;
            //cross-catalog coo/hand-off must not wait for the peer's next scheduled refresh/NOTIFY
            TriggerRefresh();
        }

        internal bool MemberProvisionPending
        { get { return _memberProvisionPending; } }

        //Secondary Catalog may still need membership reconcile when the SOA is already current
        protected virtual Task OnZoneTransferUpToDateAsync()
        {
            return Task.CompletedTask;
        }

        public void TriggerResync()
        {
            lock (_refreshTimerLock)
            {
                _resync = true;

                if (_refreshInProgress)
                {
                    //do not clear _resync on the in-flight success path without a follow-up run
                    _resyncRequested = true;
                    _refreshPending = true;
                    return;
                }

                if (_refreshTimerTriggered)
                {
                    _resyncRequested = true;
                    return;
                }

                _refreshTimerTriggered = true;
                _refreshTimer?.Change(0, Timeout.Infinite);
            }
        }

        public override void SetRecords(DnsResourceRecordType type, IReadOnlyList<DnsResourceRecord> records)
        {
            throw new InvalidOperationException("Cannot set records in " + GetZoneTypeName() + " zone.");
        }

        public override bool AddRecord(DnsResourceRecord record)
        {
            throw new InvalidOperationException("Cannot add record in " + GetZoneTypeName() + " zone.");
        }

        public override bool DeleteRecord(DnsResourceRecordType type, DnsResourceRecordData record)
        {
            throw new InvalidOperationException("Cannot delete record in " + GetZoneTypeName() + " zone.");
        }

        public override bool DeleteRecords(DnsResourceRecordType type)
        {
            throw new InvalidOperationException("Cannot delete records in " + GetZoneTypeName() + " zone.");
        }

        public override void UpdateRecord(DnsResourceRecord oldRecord, DnsResourceRecord newRecord)
        {
            throw new InvalidOperationException("Cannot update record in " + GetZoneTypeName() + " zone.");
        }

        #endregion

        #region properties

        public override bool Disabled
        {
            get { return base.Disabled; }
            set
            {
                if (base.Disabled == value)
                    return;

                base.Disabled = value; //set value early to be able to use it for notify

                if (value)
                {
                    DisableNotifyTimer();
                    ResetRefreshTimer(Timeout.Infinite);
                }
                else
                {
                    TriggerNotify();
                    TriggerRefresh();
                }
            }
        }

        public override bool OverrideCatalogNotify
        {
            get
            {
                //return true so that notification does not trigger when secondary zone is a member of catalog
                return true;
            }
            set { throw new InvalidOperationException(); }
        }

        public virtual bool OverrideCatalogPrimaryNameServers
        {
            get { return _overrideCatalogPrimaryNameServers; }
            set { _overrideCatalogPrimaryNameServers = value; }
        }

        public override AuthZoneNotify Notify
        {
            get { return base.Notify; }
            set
            {
                switch (value)
                {
                    case AuthZoneNotify.SeparateNameServersForCatalogAndMemberZones:
                        throw new ArgumentException("The Notify option is invalid for " + GetZoneTypeName() + " zones: " + value.ToString(), nameof(Notify));
                }

                base.Notify = value;
            }
        }

        public override AuthZoneUpdate Update
        {
            get { return base.Update; }
            set
            {
                switch (value)
                {
                    case AuthZoneUpdate.AllowOnlyZoneNameServers:
                    case AuthZoneUpdate.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                        throw new ArgumentException("The Dynamic Updates option is invalid for Secondary zones: " + value.ToString(), nameof(Update));
                }

                base.Update = value;
            }
        }

        public virtual IReadOnlyList<NameServerAddress> PrimaryNameServerAddresses
        {
            get { return _primaryNameServerAddresses; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _primaryNameServerAddresses = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(PrimaryNameServerAddresses), "Name server addresses cannot have more than 255 entries.");
                else
                    _primaryNameServerAddresses = value;

                //update catalog zone property
                if (!Disabled)
                    CatalogZone?.SetPrimaryAddressesProperty(_primaryNameServerAddresses, _name);
            }
        }

        public DnsTransportProtocol PrimaryZoneTransferProtocol
        {
            get { return _primaryZoneTransferProtocol; }
            set
            {
                switch (value)
                {
                    case DnsTransportProtocol.Tcp:
                    case DnsTransportProtocol.Tls:
                    case DnsTransportProtocol.Quic:
                        _primaryZoneTransferProtocol = value;

                        //update catalog zone property
                        if (!Disabled)
                        {
                            CatalogZone catalogZone = CatalogZone;
                            if (catalogZone is not null)
                            {
                                if (_primaryZoneTransferProtocol != DnsTransportProtocol.Tcp)
                                    catalogZone.SetPrimaryZoneTransferProtocolProperty(_primaryZoneTransferProtocol, _name); //update member zone custom property
                                else
                                    catalogZone.SetPrimaryZoneTransferProtocolProperty(null, _name); //remove member zone custom property
                            }
                        }
                        break;

                    default:
                        throw new NotSupportedException("Zone transfer protocol is not supported: XFR-over-" + value.ToString().ToUpper());
                }
            }
        }

        internal static string NormalizeZoneTransferTsigKeyName(string keyName)
        {
            keyName = keyName.TrimEnd('.').ToLowerInvariant();

            if (DnsClient.IsDomainNameUnicode(keyName))
                keyName = DnsClient.ConvertDomainNameToAscii(keyName);

            return keyName;
        }

        public string PrimaryZoneTransferTsigKeyName
        {
            get { return _primaryZoneTransferTsigKeyName; }
            set
            {
                if (value is null)
                    _primaryZoneTransferTsigKeyName = string.Empty;
                else
                    _primaryZoneTransferTsigKeyName = NormalizeZoneTransferTsigKeyName(value);

                //update catalog zone property
                if (!Disabled)
                {
                    CatalogZone catalogZone = CatalogZone;
                    if (catalogZone is not null)
                    {
                        if (_primaryZoneTransferTsigKeyName.Length > 0)
                            catalogZone.SetPrimaryZoneTransferTsigKeyNameProperty(_primaryZoneTransferTsigKeyName, _name); //update member zone custom property
                        else
                            catalogZone.SetPrimaryZoneTransferTsigKeyNameProperty(null, _name); //remove member zone custom property
                    }
                }
            }
        }

        public DateTime Expiry
        { get { return _expiry; } }

        public bool IsExpired
        {
            get
            {
                //recompute on read so answers stop at SOA EXPIRE even before the refresh timer runs
                if (!_isExpired && (DateTime.UtcNow > _expiry))
                    _isExpired = true;

                return _isExpired;
            }
        }

        public uint CurrentExpireValue
        {
            get
            {
                double expirySeconds = (_expiry - DateTime.UtcNow).TotalSeconds;
                return expirySeconds > 0 ? Convert.ToUInt32(expirySeconds) : 0u;
            }
        }

        internal void SetExpiryStateForTests(DateTime expiry, bool isExpiredFlag)
        {
            _expiry = expiry;
            _isExpired = isExpiredFlag;
        }

        internal Task ValidateZoneForTestsAsync(CancellationToken cancellationToken = default)
        {
            return ValidateZoneAsync(cancellationToken);
        }

        internal byte[] ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm hashAlgorithm)
        {
            using MemoryStream hashStream = new MemoryStream(4096);
            SerializeZoneTo(hashStream);
            hashStream.Position = 0;

            return hashAlgorithm switch
            {
                ZoneMdHashAlgorithm.SHA384 => SHA384.HashData(hashStream),
                ZoneMdHashAlgorithm.SHA512 => SHA512.HashData(hashStream),
                _ => throw new NotSupportedException("Unsupported ZONEMD hash algorithm: " + hashAlgorithm)
            };
        }

        //returns whether TriggerRefresh armed the timer or queued a follow-up; cancels the timer so a live refresh does not race the assertion
        internal bool ConsumeRefreshTimerTriggeredForTests()
        {
            lock (_refreshTimerLock)
            {
                bool triggered = _refreshTimerTriggered || _refreshPending;
                _refreshTimerTriggered = false;
                _refreshPending = false;
                _refreshTimer?.Change(Timeout.Infinite, Timeout.Infinite);
                return triggered;
            }
        }

        internal bool IsRefreshInProgressForTests
        {
            get
            {
                lock (_refreshTimerLock)
                    return _refreshInProgress;
            }
        }

        //next SyncIncrementalZoneTransferRecords path throws once so refresh retries with AXFR
        internal void ForceNextIxfrApplyFailureForTests()
        {
            _forceIxfrApplyFailureForTests = true;
        }

        public virtual bool ValidateZone
        {
            get { return _validateZone; }
            set
            {
                _validateZone = value;

                //update catalog zone property
                if (!Disabled)
                {
                    CatalogZone catalogZone = CatalogZone;
                    if (catalogZone is not null)
                    {
                        if (_validateZone)
                            catalogZone.SetZoneMdValidationProperty(_validateZone, _name); //update member zone custom property
                        else
                            catalogZone.SetZoneMdValidationProperty(null, _name); //remove member zone custom property
                    }
                }
            }
        }

        public bool ValidationFailed
        { get { return _validationFailed; } }

        public override bool IsActive
        {
            get { return !Disabled && !IsExpired && !_validationFailed; }
        }

        public IReadOnlyCollection<DnssecPrivateKey> DnssecPrivateKeys
        {
            get { return _dnssecPrivateKeys; }
            set { _dnssecPrivateKeys = value; }
        }

        #endregion
    }
}
