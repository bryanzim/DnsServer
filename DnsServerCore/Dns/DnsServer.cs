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
using DnsServerCore.Dns.Applications;
using DnsServerCore.Dns.ResourceRecords;
using DnsServerCore.Dns.Trees;
using DnsServerCore.Dns.ZoneManagers;
using DnsServerCore.Dns.Zones;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;
using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Mail;
using System.Net.NetworkInformation;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.IO;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using TechnitiumLibrary.Net.ProxyProtocol;

namespace DnsServerCore.Dns
{
#pragma warning disable CA1416 // Validate platform compatibility

    public enum DnsServerRecursion : byte
    {
        Deny = 0,
        Allow = 1,
        AllowOnlyForPrivateNetworks = 2,
        UseSpecifiedNetworkACL = 3
    }

    public enum DnsServerBlockingType : byte
    {
        AnyAddress = 0,
        NxDomain = 1,
        CustomAddress = 2
    }

    public sealed class DnsServer : IAsyncDisposable, IDisposable, IDnsClient
    {
        #region enum

        enum ServiceState
        {
            Stopped = 0,
            Starting = 1,
            Running = 2,
            Stopping = 3
        }

        #endregion

        #region variables

        //linux socket
        const int SOL_SOCKET = 1;
        const int SO_BINDTODEVICE = 25;

        //macOs socket
        const int IPPROTO_IP = 0;
        const int IP_BOUND_IF = 25;
        const int IPPROTO_IPV6 = 41;
        const int IPV6_BOUND_IF = 125;

        readonly static char[] commaSeparator = new char[] { ',' };

        internal const int MAX_CNAME_HOPS = 16;
        internal const int SERVE_STALE_MAX_WAIT_TIME = 1800; //max time to wait before serve stale [RFC 8767]
        const int SERVE_STALE_TIME_DIFFERENCE = 200; //200ms before client timeout [RFC 8767]
        internal const int RECURSIVE_RESOLUTION_TIMEOUT = 60000; //max time that can be spent per recursive resolution task

        static readonly IPEndPoint IPENDPOINT_ANY_0 = new IPEndPoint(IPAddress.Any, 0);
        static readonly System.Runtime.CompilerServices.ConditionalWeakTable<DnsDatagram, IPAddress> _forwardedClients = new System.Runtime.CompilerServices.ConditionalWeakTable<DnsDatagram, IPAddress>();
        static readonly IReadOnlyCollection<DnsARecordData> _aRecords = [new DnsARecordData(IPAddress.Any)];
        static readonly IReadOnlyCollection<DnsAAAARecordData> _aaaaRecords = [new DnsAAAARecordData(IPAddress.IPv6Any)];
        static readonly List<SslApplicationProtocol> _doqApplicationProtocols = new List<SslApplicationProtocol>() { new SslApplicationProtocol("doq") };

        string _serverDomain;
        readonly string _configFolder;
        readonly string _dohwwwFolder;
        IReadOnlyList<IPEndPoint> _localEndPoints;
        readonly LogManager _log;

        MailAddress _defaultResponsiblePerson;
        MailAddress _fallbackResponsiblePerson;

        NameServerAddress _thisServer;

        readonly List<Socket> _udpListeners = new List<Socket>();
        readonly List<Socket> _udpProxyListeners = new List<Socket>();
        readonly List<Socket> _tcpListeners = new List<Socket>();
        readonly List<Socket> _tcpProxyListeners = new List<Socket>();
        readonly List<Socket> _tlsListeners = new List<Socket>();
        readonly List<QuicListener> _quicListeners = new List<QuicListener>();

        WebApplication _dohWebService;

        readonly AuthZoneManager _authZoneManager;
        readonly SpecialZoneManager _specialZoneManager;
        readonly AllowedZoneManager _allowedZoneManager;
        readonly BlockedZoneManager _blockedZoneManager;
        readonly BlockListZoneManager _blockListZoneManager;
        readonly CacheZoneManager _cacheZoneManager;
        readonly DnsApplicationManager _dnsApplicationManager;

        readonly ResolverDnsCache _dnsCache;
        readonly ResolverDnsCache _dnsCacheSkipDnsApps; //to prevent request reaching apps again
        readonly StatsManager _statsManager;

        IReadOnlyCollection<NetworkAddress> _zoneTransferAllowedNetworks;
        IReadOnlyCollection<NetworkAddress> _notifyAllowedNetworks;

        bool _enableCheckForUpdate = true;

        IPv6Mode _ipv6Mode;
        bool _enableUdpSocketPool;
        ushort _udpPayloadSize = DnsDatagram.EDNS_DEFAULT_UDP_PAYLOAD_SIZE;
        bool _dnssecValidation = true;

        bool _eDnsClientSubnet;
        byte _eDnsClientSubnetIPv4PrefixLength = 24;
        byte _eDnsClientSubnetIPv6PrefixLength = 56;
        NetworkAddress _eDnsClientSubnetIpv4Override;
        NetworkAddress _eDnsClientSubnetIpv6Override;

        //ipv4 prefix: udp, tcp
        IReadOnlyDictionary<int, (int, int)> _qpmPrefixLimitsIPv4 = new Dictionary<int, (int, int)>()
        {
            { 32, (600, 600) },
            { 24, (6000, 6000) }
        };

        //ipv6 prefix: udp, tcp
        IReadOnlyDictionary<int, (int, int)> _qpmPrefixLimitsIPv6 = new Dictionary<int, (int, int)>()
        {
            { 128, (600, 600) },
            { 64, (1200, 1200) },
            { 56, (6000, 6000) }
        };

        int _qpmLimitSampleMinutes = 5;
        int _qpmLimitUdpTruncationPercentage = 50; //percentage of requests that are responded with TC when QPM limit exceeds for UDP (Slip)
        IReadOnlyCollection<NetworkAddress> _qpmLimitBypassList;

        readonly byte[] _dnsCookieSecret = RandomNumberGenerator.GetBytes(16);

        int _clientTimeout = 2000;
        int _tcpSendTimeout = 10000;
        int _tcpReceiveTimeout = 10000;
        int _quicIdleTimeout = 60000;
        int _quicMaxInboundStreams = 100;
        int _listenBacklog = 100;
        int _udpSendBufferSizeKB = 2048;
        int _udpReceiveBufferSizeKB = 2048;

        bool _enableEDnsClientSubnetSourceAddress;
        bool _enableDnsOverUdpProxy;
        bool _enableDnsOverTcpProxy;
        bool _enableDnsOverHttp;
        bool _enableDnsOverHttpUnixSocket;
        bool _enableDnsOverHttpsUnixSocket;
        bool _enableDnsOverTls;
        bool _enableDnsOverHttps;
        bool _enableDnsOverHttp3;
        bool _enableDnsOverQuic;
        bool _enableDnsOverHttpHelpRedirect = true;
        int _dnsOverUdpProxyPort = 538;
        int _dnsOverTcpProxyPort = 538;
        int _dnsOverHttpPort = 80;
        string _dnsOverHttpUnixSocket;
        string _dnsOverHttpsUnixSocket;
        int _dnsOverTlsPort = 853;
        int _dnsOverHttpsPort = 443;
        int _dnsOverQuicPort = 853;
        IReadOnlyCollection<NetworkAccessControl> _dnsReverseProxyNetworkACL;
        string _dnsTlsCertificatePath;
        string _dnsTlsCertificatePassword;
        string _dnsOverHttpRealIpHeader = "X-Real-IP";

        Timer _tlsCertificateUpdateTimer;
        const int TLS_CERTIFICATE_UPDATE_TIMER_INITIAL_INTERVAL = 60000;
        const int TLS_CERTIFICATE_UPDATE_TIMER_INTERVAL = 60000;

        DateTime _dnsTlsCertificateLastModifiedOn;
        SslServerAuthenticationOptions _dotSslServerAuthenticationOptions;
        SslServerAuthenticationOptions _doqSslServerAuthenticationOptions;
        SslServerAuthenticationOptions _dohSslServerAuthenticationOptions;

        IReadOnlyDictionary<string, TsigKey> _tsigKeys;

        DnsServerRecursion _recursion;
        IReadOnlyCollection<NetworkAccessControl> _recursionNetworkACL;

        bool _randomizeName;
        bool _qnameMinimization = true;
        bool _locallyServedDnsZones = true;
        bool _allowPrivateNameServers = true;
        bool _allowInsecureDohUpstreams;

        int _resolverRetries = 2;
        int _resolverTimeout = 1500;
        int _resolverConcurrency = 2;
        int _resolverMaxStackCount = 16;

        bool _saveCacheToDisk = true;
        bool _serveStale = true;
        int _serveStaleMaxWaitTime = SERVE_STALE_MAX_WAIT_TIME;
        bool _enableCachePrefetch = true;
        int _cachePrefetchEligibility = 2;
        int _cachePrefetchTrigger = 9;

        bool _enableBlocking = true;
        bool _allowTxtBlockingReport = true;
        IReadOnlyCollection<NetworkAddress> _blockingBypassList;
        DnsServerBlockingType _blockingType = DnsServerBlockingType.NxDomain;
        uint _blockingAnswerTtl = 30;
        IReadOnlyCollection<DnsARecordData> _customBlockingARecords = [];
        IReadOnlyCollection<DnsAAAARecordData> _customBlockingAAAARecords = [];

        NetProxy _proxy;
        IReadOnlyList<NameServerAddress> _forwarders;
        bool _concurrentForwarding = true;
        int _forwarderRetries = 3;
        int _forwarderTimeout = 2000;
        int _forwarderConcurrency = 2;

        LogManager _resolverLog;
        LogManager _queryLog;

        Timer _qpmLimitSamplingTimer;
        readonly Lock _qpmLimitSamplingTimerLock = new Lock();
        const int QPM_LIMIT_SAMPLING_TIMER_INTERVAL = 10000;
        IReadOnlyDictionary<NetworkAddress, ValueTuple<long, long>> _qpmLimitClientSubnetStats;

        readonly IndependentTaskScheduler _queryTaskScheduler = new IndependentTaskScheduler(threadName: "QueryThreadPool");

        TaskPool _resolverTaskPool;
        readonly IndependentTaskScheduler _resolverTaskScheduler = new IndependentTaskScheduler(priority: ThreadPriority.AboveNormal, threadName: "ResolverThreadPool");
        readonly ConcurrentDictionary<string, Task<RecursiveResolveResponse>> _resolverTasks = new ConcurrentDictionary<string, Task<RecursiveResolveResponse>>(-1, 1000);

        volatile ServiceState _state = ServiceState.Stopped;

        readonly Lock _saveLock = new Lock();
        bool _pendingSave;
        readonly Timer _saveTimer;
        const int SAVE_TIMER_INITIAL_INTERVAL = 5000;

        #endregion

        #region constructor

        static DnsServer()
        {
            //set min threads since the default value is too small
            {
                ThreadPool.GetMinThreads(out int minWorker, out int minIOC);

                int minThreads = Environment.ProcessorCount * 16;

                if (minWorker < minThreads)
                    minWorker = minThreads;

                if (minIOC < minThreads)
                    minIOC = minThreads;

                ThreadPool.SetMinThreads(minWorker, minIOC);
            }
        }

        public DnsServer(string configFolder, string dohwwwFolder, LogManager log, string serverDomain = null)
            : this(configFolder, dohwwwFolder, [new IPEndPoint(IPAddress.Any, 53), new IPEndPoint(IPAddress.IPv6Any, 53)], log, serverDomain)
        { }

        public DnsServer(string configFolder, string dohwwwFolder, IPEndPoint localEndPoint, LogManager log, string serverDomain = null)
            : this(configFolder, dohwwwFolder, [localEndPoint], log, serverDomain)
        { }

        public DnsServer(string configFolder, string dohwwwFolder, IReadOnlyList<IPEndPoint> localEndPoints, LogManager log, string serverDomain = null)
        {
            if (string.IsNullOrEmpty(serverDomain))
                serverDomain = Environment.MachineName.ToLowerInvariant();

            if (!DnsClient.IsDomainNameValid(serverDomain) || IPAddress.TryParse(serverDomain, out _))
                serverDomain = "dns-server-1"; //use this name instead since machine name is not a valid domain name

            _serverDomain = serverDomain;
            _configFolder = configFolder;
            _dohwwwFolder = dohwwwFolder;
            LocalEndPoints = localEndPoints;
            _log = log;

            ReconfigureResolverTaskPool(100);

            _authZoneManager = new AuthZoneManager(this);
            _specialZoneManager = new SpecialZoneManager(this);
            _allowedZoneManager = new AllowedZoneManager(this);
            _blockedZoneManager = new BlockedZoneManager(this);
            _blockListZoneManager = new BlockListZoneManager(this);
            _cacheZoneManager = new CacheZoneManager(this);
            _cacheZoneManager.AllowPrivateGlue = _allowPrivateNameServers;
            _dnsApplicationManager = new DnsApplicationManager(this);

            _dnsCache = new ResolverDnsCache(this, false);
            _dnsCacheSkipDnsApps = new ResolverDnsCache(this, true); //to prevent request reaching apps again

            //init stats
            _statsManager = new StatsManager(this);

            //load dns cache async
            if (_saveCacheToDisk)
            {
                ThreadPool.QueueUserWorkItem(delegate (object state)
                {
                    try
                    {
                        _cacheZoneManager.LoadCacheZoneFile();
                    }
                    catch (Exception ex)
                    {
                        _log.Write("Failed to fully load DNS Cache from disk.", ex);
                    }
                });
            }

            _saveTimer = new Timer(delegate (object state)
            {
                lock (_saveLock)
                {
                    if (_pendingSave)
                    {
                        try
                        {
                            SaveConfigFileInternal();
                            _pendingSave = false;
                        }
                        catch (Exception ex)
                        {
                            _log.Write(ex);
                        }
                    }
                }
            });
        }

        #endregion

        #region IDisposable

        bool _disposed;

        public async ValueTask DisposeAsync()
        {
            if (_disposed)
                return;

            await StopAsync();

            StopTlsCertificateUpdateTimer();

            _authZoneManager?.Dispose();
            _cacheZoneManager?.Dispose();

            _allowedZoneManager?.Dispose();
            _blockedZoneManager?.Dispose();
            _blockListZoneManager?.Dispose();

            _dnsApplicationManager?.Dispose();

            _statsManager?.Dispose();

            _resolverTaskPool?.Dispose();

            _queryTaskScheduler?.Dispose();
            _resolverTaskScheduler?.Dispose();

            lock (_saveLock)
            {
                _saveTimer?.Dispose();

                if (_pendingSave)
                {
                    try
                    {
                        SaveConfigFileInternal();
                    }
                    catch (Exception ex)
                    {
                        _log.Write(ex);
                    }
                    finally
                    {
                        _pendingSave = false;
                    }
                }
            }

            if (_saveCacheToDisk)
            {
                try
                {
                    _cacheZoneManager?.SaveCacheZoneFile();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            _disposed = true;
            GC.SuppressFinalize(this);
        }

        public void Dispose()
        {
            DisposeAsync().Sync();
        }

        #endregion

        #region config

        public void LoadConfigFile()
        {
            string dnsConfigFile = Path.Combine(_configFolder, "dns.config");

            try
            {
                using (FileStream fS = new FileStream(dnsConfigFile, FileMode.Open, FileAccess.Read))
                {
                    ReadConfigFrom(fS, false);
                }

                _log.Write("DNS Server config file was loaded: " + dnsConfigFile);
            }
            catch (FileNotFoundException)
            {
                //general
                string serverDomain = Environment.GetEnvironmentVariable("DNS_SERVER_DOMAIN");
                if (!string.IsNullOrEmpty(serverDomain))
                    ServerDomain = serverDomain;

                EnableCheckForUpdate = true;
                _dnsApplicationManager.EnableAutomaticUpdate = true;

                string strPreferIPv6 = Environment.GetEnvironmentVariable("DNS_SERVER_PREFER_IPV6");
                if (!string.IsNullOrEmpty(strPreferIPv6))
                    IPv6Mode = bool.Parse(strPreferIPv6) ? IPv6Mode.Preferred : IPv6Mode.Disabled;

                string strIPv6Mode = Environment.GetEnvironmentVariable("DNS_SERVER_IPV6_MODE");
                if (!string.IsNullOrEmpty(strIPv6Mode))
                    IPv6Mode = Enum.Parse<IPv6Mode>(strIPv6Mode);

                DnssecValidation = true;

                EnableUdpSocketPool = Environment.OSVersion.Platform == PlatformID.Win32NT;

                //optional protocols
                EnableEDnsClientSubnetSourceAddress = false;

                string strDnsOverHttp = Environment.GetEnvironmentVariable("DNS_SERVER_OPTIONAL_PROTOCOL_DNS_OVER_HTTP");
                if (!string.IsNullOrEmpty(strDnsOverHttp))
                    EnableDnsOverHttp = bool.Parse(strDnsOverHttp);

                EnableDnsOverHttpHelpRedirect = true;

                string strDnsReverseProxyNetworkACL = Environment.GetEnvironmentVariable("DNS_SERVER_REVERSE_PROXY_NETWORK_ACL");
                if (!string.IsNullOrEmpty(strDnsReverseProxyNetworkACL))
                    DnsReverseProxyNetworkACL = strDnsReverseProxyNetworkACL.Split(NetworkAccessControl.Parse, ',');

                //recursion
                string strRecursion = Environment.GetEnvironmentVariable("DNS_SERVER_RECURSION");
                if (!string.IsNullOrEmpty(strRecursion))
                    Recursion = Enum.Parse<DnsServerRecursion>(strRecursion, true);
                else
                    Recursion = DnsServerRecursion.AllowOnlyForPrivateNetworks; //default for security reasons

                string strRecursionNetworkACL = Environment.GetEnvironmentVariable("DNS_SERVER_RECURSION_NETWORK_ACL");
                if (!string.IsNullOrEmpty(strRecursionNetworkACL))
                {
                    RecursionNetworkACL = strRecursionNetworkACL.Split(NetworkAccessControl.Parse, ',');
                }
                else
                {
                    NetworkAddress[] recursionDeniedNetworks = null;
                    NetworkAddress[] recursionAllowedNetworks = null;

                    string strRecursionDeniedNetworks = Environment.GetEnvironmentVariable("DNS_SERVER_RECURSION_DENIED_NETWORKS");
                    if (!string.IsNullOrEmpty(strRecursionDeniedNetworks))
                        recursionDeniedNetworks = strRecursionDeniedNetworks.Split(NetworkAddress.Parse, ',');

                    string strRecursionAllowedNetworks = Environment.GetEnvironmentVariable("DNS_SERVER_RECURSION_ALLOWED_NETWORKS");
                    if (!string.IsNullOrEmpty(strRecursionAllowedNetworks))
                        recursionAllowedNetworks = strRecursionAllowedNetworks.Split(NetworkAddress.Parse, ',');

                    RecursionNetworkACL = AuthZoneInfo.ConvertDenyAllowToACL(recursionDeniedNetworks, recursionAllowedNetworks);
                }

                RandomizeName = false; //default false to allow resolving from bad name servers
                QnameMinimization = true; //default true to enable privacy feature
                LocallyServedDnsZones = true; //default true as per RFC 6303

                //cache
                _cacheZoneManager.MaximumEntries = 10000;

                //blocking
                string strEnableBlocking = Environment.GetEnvironmentVariable("DNS_SERVER_ENABLE_BLOCKING");
                if (!string.IsNullOrEmpty(strEnableBlocking))
                    EnableBlocking = bool.Parse(strEnableBlocking);

                string strAllowTxtBlockingReport = Environment.GetEnvironmentVariable("DNS_SERVER_ALLOW_TXT_BLOCKING_REPORT");
                if (!string.IsNullOrEmpty(strAllowTxtBlockingReport))
                    AllowTxtBlockingReport = bool.Parse(strAllowTxtBlockingReport);

                string strBlockListUrls = Environment.GetEnvironmentVariable("DNS_SERVER_BLOCK_LIST_URLS");
                if (!string.IsNullOrEmpty(strBlockListUrls))
                    _blockListZoneManager.BlockListUrls = strBlockListUrls.Split(commaSeparator, StringSplitOptions.RemoveEmptyEntries);

                //proxy & forwarders
                string strForwarders = Environment.GetEnvironmentVariable("DNS_SERVER_FORWARDERS");
                if (!string.IsNullOrEmpty(strForwarders))
                {
                    DnsTransportProtocol forwarderProtocol;

                    string strAllowInsecureDohUpstreams = Environment.GetEnvironmentVariable("DNS_SERVER_ALLOW_INSECURE_DOH_UPSTREAMS");
                    if (!string.IsNullOrEmpty(strAllowInsecureDohUpstreams))
                        _allowInsecureDohUpstreams = bool.Parse(strAllowInsecureDohUpstreams);

                    string strForwarderProtocol = Environment.GetEnvironmentVariable("DNS_SERVER_FORWARDER_PROTOCOL");
                    if (string.IsNullOrEmpty(strForwarderProtocol))
                    {
                        forwarderProtocol = DnsTransportProtocol.Udp;
                    }
                    else
                    {
                        forwarderProtocol = Enum.Parse<DnsTransportProtocol>(strForwarderProtocol, true);
                        if (forwarderProtocol == DnsTransportProtocol.HttpsJson)
                            forwarderProtocol = DnsTransportProtocol.Https;
                    }

                    List<NameServerAddress> envForwarders = new List<NameServerAddress>();

                    foreach (string value in strForwarders.Split(commaSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        try
                        {
                            NameServerAddress forwarder = NameServerAddress.Parse(value, allowInsecureHttp: true);

                            if (forwarder.Protocol != forwarderProtocol)
                                forwarder = forwarder.Clone(forwarderProtocol);

                            if (TryApplyInsecureDohPolicy(forwarder, _allowInsecureDohUpstreams, out NameServerAddress policyForwarder))
                                envForwarders.Add(policyForwarder);
                        }
                        catch (ArgumentException)
                        {
                            //skip unreadable/rejected cleartext DoH forwarder like config load
                        }
                    }

                    Forwarders = envForwarders.Count > 0 ? envForwarders : null;
                }

                //logging
                ResolverLogManager = _log;

                string strEnableInMemoryStats = Environment.GetEnvironmentVariable("DNS_SERVER_STATS_ENABLE_IN_MEMORY_STATS");
                if (!string.IsNullOrEmpty(strEnableInMemoryStats))
                    _statsManager.EnableInMemoryStats = bool.Parse(strEnableInMemoryStats);

                string strMaxStatFileDays = Environment.GetEnvironmentVariable("DNS_SERVER_STATS_MAX_STAT_FILE_DAYS");
                if (!string.IsNullOrEmpty(strMaxStatFileDays))
                    _statsManager.MaxStatFileDays = int.Parse(strMaxStatFileDays);
                else
                    _statsManager.MaxStatFileDays = 365;

                lock (_saveLock)
                {
                    SaveConfigFileInternal();
                }
            }
            catch (Exception ex)
            {
                _log.Write("DNS Server encountered an error while loading DNS config file: " + dnsConfigFile, ex);
                _log.Write("Note: You may try deleting the DNS config file to fix this issue. However, you will lose DNS settings but, other data wont be affected.");
            }
        }

        public void LoadConfig(Stream s, bool isConfigTransfer)
        {
            lock (_saveLock)
            {
                ReadConfigFrom(s, isConfigTransfer);

                //save config file
                SaveConfigFileInternal();
                _pendingSave = false;
            }
        }

        private void SaveConfigFileInternal()
        {
            string tmpConfigFile = Path.Combine(_configFolder, "dns.tmp");
            string configFile = Path.Combine(_configFolder, "dns.config");

            using (FileStream fS = new FileStream(tmpConfigFile, FileMode.Create, FileAccess.Write))
            {
                WriteConfigTo(fS);
            }

            File.Move(tmpConfigFile, configFile, true);

            _log.Write("DNS Server config file was saved: " + configFile);
        }

        public void SaveConfigFile(bool immediately = false)
        {
            lock (_saveLock)
            {
                if (immediately)
                {
                    SaveConfigFileInternal();
                    _pendingSave = false;
                    return;
                }

                if (_pendingSave)
                    return;

                _pendingSave = true;
                _saveTimer.Change(SAVE_TIMER_INITIAL_INTERVAL, Timeout.Infinite);
            }
        }

        private void ReadConfigFrom(Stream s, bool isConfigTransfer)
        {
            if (Encoding.ASCII.GetString(s.ReadExactly(2)) != "DC") //format
                throw new InvalidDataException("DNS Server config file format is invalid.");

            BinaryReader bR = new BinaryReader(s);

            int version = bR.ReadByte();
            if ((version < 1) || (version > 9))
                throw new InvalidDataException("DNS Server config version not supported.");

            //general
            string serverDomain = s.ReadShortString();
            if (!isConfigTransfer)
            {
                try
                {
                    ServerDomain = serverDomain;
                }
                catch
                {
                    //server domain failed validation
                    _serverDomain = serverDomain;
                }
            }

            {
                IPEndPoint[] localEndPoints;

                int count = bR.ReadByte();
                if (count > 0)
                {
                    IPEndPoint[] localEPs = new IPEndPoint[count];

                    for (int i = 0; i < count; i++)
                        localEPs[i] = (IPEndPoint)EndPointExtensions.ReadFrom(bR);

                    localEndPoints = localEPs;
                }
                else
                {
                    localEndPoints = [new IPEndPoint(IPAddress.Any, 53), new IPEndPoint(IPAddress.IPv6Any, 53)];
                }

                if (!isConfigTransfer)
                    _localEndPoints = localEndPoints;
            }

            NetworkAddress[] ipv4SourceAddresses = AuthZoneInfo.ReadNetworkAddressesFrom(bR);
            if (!isConfigTransfer)
                DnsClientConnection.IPv4SourceAddresses = ipv4SourceAddresses;

            NetworkAddress[] ipv6SourceAddresses = AuthZoneInfo.ReadNetworkAddressesFrom(bR);
            if (!isConfigTransfer)
                DnsClientConnection.IPv6SourceAddresses = ipv6SourceAddresses;

            _authZoneManager.DefaultRecordTtl = bR.ReadUInt32();

            if (version >= 2)
            {
                _authZoneManager.DefaultNsRecordTtl = bR.ReadUInt32();
                _authZoneManager.DefaultSoaRecordTtl = bR.ReadUInt32();
            }
            else
            {
                _authZoneManager.DefaultNsRecordTtl = 14400;
                _authZoneManager.DefaultSoaRecordTtl = 900;
            }

            string rp = bR.ReadString();
            if (rp.Length == 0)
                _defaultResponsiblePerson = null;
            else
                _defaultResponsiblePerson = new MailAddress(rp);

            _authZoneManager.UseSoaSerialDateScheme = bR.ReadBoolean();
            _authZoneManager.MinSoaRefresh = bR.ReadUInt32();
            _authZoneManager.MinSoaRetry = bR.ReadUInt32();

            _zoneTransferAllowedNetworks = AuthZoneInfo.ReadNetworkAddressesFrom(bR);
            _notifyAllowedNetworks = AuthZoneInfo.ReadNetworkAddressesFrom(bR);

            if (version >= 4)
                _enableCheckForUpdate = bR.ReadBoolean();
            else
                _enableCheckForUpdate = true;

            _dnsApplicationManager.EnableAutomaticUpdate = bR.ReadBoolean();

            if (version >= 3)
            {
                IPv6Mode ipv6Mode = (IPv6Mode)bR.ReadByte();
                if (!isConfigTransfer)
                    _ipv6Mode = ipv6Mode;
            }
            else
            {
                bool preferIPv6 = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _ipv6Mode = preferIPv6 ? IPv6Mode.Preferred : IPv6Mode.Disabled;
            }

            {
                bool enableUdpSocketPool = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _enableUdpSocketPool = enableUdpSocketPool;

                int count = bR.ReadUInt16();
                ushort[] socketPoolExcludedPorts = new ushort[count];

                for (int i = 0; i < count; i++)
                    socketPoolExcludedPorts[i] = bR.ReadUInt16();

                if (!isConfigTransfer)
                    UdpClientConnection.SocketPoolExcludedPorts = socketPoolExcludedPorts;
            }

            _udpPayloadSize = bR.ReadUInt16();
            //assigning fields directly bypasses the property setters, so replicate their side effects here (matters when config is loaded at runtime via restore or cluster sync)
            bool oldDnssecValidation = _dnssecValidation;
            _dnssecValidation = bR.ReadBoolean();
            if (!oldDnssecValidation && _dnssecValidation)
                _cacheZoneManager.Flush(); //flush cache to remove non validated data

            bool oldEDnsClientSubnet = _eDnsClientSubnet;
            _eDnsClientSubnet = bR.ReadBoolean();
            if (oldEDnsClientSubnet && !_eDnsClientSubnet)
            {
                ThreadPool.QueueUserWorkItem(delegate (object state)
                {
                    try
                    {
                        _cacheZoneManager.DeleteEDnsClientSubnetData();
                    }
                    catch (Exception ex)
                    {
                        _log.Write(ex);
                    }
                });
            }

            _eDnsClientSubnetIPv4PrefixLength = bR.ReadByte();
            _eDnsClientSubnetIPv6PrefixLength = bR.ReadByte();

            if (bR.ReadBoolean())
                _eDnsClientSubnetIpv4Override = NetworkAddress.ReadFrom(bR);
            else
                _eDnsClientSubnetIpv4Override = null;

            if (bR.ReadBoolean())
                _eDnsClientSubnetIpv6Override = NetworkAddress.ReadFrom(bR);
            else
                _eDnsClientSubnetIpv6Override = null;

            {
                int count = bR.ReadByte();
                Dictionary<int, (int, int)> qpmPrefixLimitsIPv4 = new Dictionary<int, (int, int)>(count);

                for (int i = 0; i < count; i++)
                    qpmPrefixLimitsIPv4.Add(bR.ReadInt32(), (bR.ReadInt32(), bR.ReadInt32()));

                _qpmPrefixLimitsIPv4 = qpmPrefixLimitsIPv4;
            }

            {
                int count = bR.ReadByte();
                Dictionary<int, (int, int)> qpmPrefixLimitsIPv6 = new Dictionary<int, (int, int)>(count);

                for (int i = 0; i < count; i++)
                    qpmPrefixLimitsIPv6.Add(bR.ReadInt32(), (bR.ReadInt32(), bR.ReadInt32()));

                _qpmPrefixLimitsIPv6 = qpmPrefixLimitsIPv6;
            }

            ResetQpsLimitTimer(); //start/stop sampling timer to match loaded limits; no-op unless the server is already running

            _qpmLimitSampleMinutes = bR.ReadInt32();
            _qpmLimitUdpTruncationPercentage = bR.ReadInt32();

            _qpmLimitBypassList = AuthZoneInfo.ReadNetworkAddressesFrom(bR);

            _clientTimeout = bR.ReadInt32();
            _tcpSendTimeout = bR.ReadInt32();
            _tcpReceiveTimeout = bR.ReadInt32();
            _quicIdleTimeout = bR.ReadInt32();
            _quicMaxInboundStreams = bR.ReadInt32();
            _listenBacklog = bR.ReadInt32();

            if (version >= 3)
            {
                _udpSendBufferSizeKB = bR.ReadInt32();
                _udpReceiveBufferSizeKB = bR.ReadInt32();
            }
            else
            {
                _udpSendBufferSizeKB = 2048;
                _udpReceiveBufferSizeKB = 2048;
            }

            MaxConcurrentResolutionsPerCore = bR.ReadUInt16();

            //optional protocols
            if (version >= 3)
            {
                bool enableEDnsClientSubnetSourceAddress = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _enableEDnsClientSubnetSourceAddress = enableEDnsClientSubnetSourceAddress;
            }
            else
            {
                _enableEDnsClientSubnetSourceAddress = false;
            }

            bool enableDnsOverUdpProxy = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverUdpProxy = enableDnsOverUdpProxy;

            bool enableDnsOverTcpProxy = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverTcpProxy = enableDnsOverTcpProxy;

            bool enableDnsOverHttp = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverHttp = enableDnsOverHttp;

            if (version >= 4)
            {
                bool enableDnsOverHttpUnixSocket = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _enableDnsOverHttpUnixSocket = enableDnsOverHttpUnixSocket;
            }
            else
            {
                _enableDnsOverHttpUnixSocket = false;
            }

            if (version >= 5)
            {
                bool enableDnsOverHttpsUnixSocket = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _enableDnsOverHttpsUnixSocket = enableDnsOverHttpsUnixSocket;
            }
            else
            {
                _enableDnsOverHttpsUnixSocket = false;
            }

            bool enableDnsOverTls = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverTls = enableDnsOverTls;

            bool enableDnsOverHttps = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverHttps = enableDnsOverHttps;

            bool enableDnsOverHttp3 = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverHttp3 = enableDnsOverHttp3;

            bool enableDnsOverQuic = bR.ReadBoolean();
            if (!isConfigTransfer)
                _enableDnsOverQuic = enableDnsOverQuic;

            if (version >= 4)
            {
                bool enableDnsOverHttpHelpRedirect = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _enableDnsOverHttpHelpRedirect = enableDnsOverHttpHelpRedirect;
            }
            else
            {
                if (!isConfigTransfer)
                    _enableDnsOverHttpHelpRedirect = true;
            }

            int dnsOverUdpProxyPort = bR.ReadInt32();
            if (!isConfigTransfer)
                _dnsOverUdpProxyPort = dnsOverUdpProxyPort;

            int dnsOverTcpProxyPort = bR.ReadInt32();
            if (!isConfigTransfer)
                _dnsOverTcpProxyPort = dnsOverTcpProxyPort;

            int dnsOverHttpPort = bR.ReadInt32();
            if (!isConfigTransfer)
                _dnsOverHttpPort = dnsOverHttpPort;

            if (version >= 4)
            {
                string unixSocket = s.ReadShortString();
                if (!isConfigTransfer)
                    _dnsOverHttpUnixSocket = unixSocket.Length == 0 ? null : unixSocket;
            }
            else
            {
                if (!isConfigTransfer)
                    _dnsOverHttpUnixSocket = null;
            }

            if (version >= 5)
            {
                string unixSocket = s.ReadShortString();
                if (!isConfigTransfer)
                    _dnsOverHttpsUnixSocket = unixSocket.Length == 0 ? null : unixSocket;
            }
            else
            {
                if (!isConfigTransfer)
                    _dnsOverHttpsUnixSocket = null;
            }

            int dnsOverTlsPort = bR.ReadInt32();
            if (!isConfigTransfer)
                _dnsOverTlsPort = dnsOverTlsPort;

            int dnsOverHttpsPort = bR.ReadInt32();
            if (!isConfigTransfer)
                _dnsOverHttpsPort = dnsOverHttpsPort;

            int dnsOverQuicPort = bR.ReadInt32();
            if (!isConfigTransfer)
                _dnsOverQuicPort = dnsOverQuicPort;

            NetworkAccessControl[] dnsReverseProxyNetworkACL = AuthZoneInfo.ReadNetworkACLFrom(bR);
            if (!isConfigTransfer)
                _dnsReverseProxyNetworkACL = dnsReverseProxyNetworkACL;

            string dnsTlsCertificatePath = s.ReadShortString();
            string dnsTlsCertificatePassword = s.ReadShortString();

            if (!isConfigTransfer)
            {
                _dnsTlsCertificatePath = dnsTlsCertificatePath;
                _dnsTlsCertificatePassword = dnsTlsCertificatePassword;

                if (_dnsTlsCertificatePath.Length == 0)
                    _dnsTlsCertificatePath = null;

                if (_dnsTlsCertificatePath is null)
                {
                    StopTlsCertificateUpdateTimer();
                }
                else
                {
                    string dnsTlsCertificateAbsolutePath = _log.ConvertToAbsolutePath(_dnsTlsCertificatePath);

                    try
                    {
                        LoadDnsTlsCertificate(dnsTlsCertificateAbsolutePath, _dnsTlsCertificatePassword);
                    }
                    catch (Exception ex)
                    {
                        _log.Write("DNS Server encountered an error while loading DNS Server TLS certificate: " + dnsTlsCertificateAbsolutePath, ex);
                    }

                    StartTlsCertificateUpdateTimer();
                }
            }

            string dnsOverHttpRealIpHeader = s.ReadShortString();
            if (!isConfigTransfer)
                _dnsOverHttpRealIpHeader = dnsOverHttpRealIpHeader;

            //tsig
            {
                int count = bR.ReadByte();
                Dictionary<string, TsigKey> tsigKeys = new Dictionary<string, TsigKey>(count);

                for (int i = 0; i < count; i++)
                {
                    string keyName = s.ReadShortString();
                    string sharedSecret = s.ReadShortString();
                    TsigAlgorithm algorithm = (TsigAlgorithm)bR.ReadByte();

                    if (TryCreateConfiguredTsigKey(keyName, sharedSecret, algorithm, out TsigKey key, out Exception error))
                        tsigKeys.Add(keyName, key);
                    else
                        _log.Write("DNS Server skipped loading TSIG key '" + keyName + "': " + error.Message);
                }

                _tsigKeys = tsigKeys;
            }

            //recursion
            _recursion = (DnsServerRecursion)bR.ReadByte();
            _recursionNetworkACL = AuthZoneInfo.ReadNetworkACLFrom(bR);

            _randomizeName = bR.ReadBoolean();
            _qnameMinimization = bR.ReadBoolean();

            if (version >= 4)
                _locallyServedDnsZones = bR.ReadBoolean();
            else
                _locallyServedDnsZones = true;

            if (version >= 8)
            {
                bool allowPrivateNameServers = bR.ReadBoolean();
                if (!isConfigTransfer)
                {
                    _allowPrivateNameServers = allowPrivateNameServers;
                    _cacheZoneManager.AllowPrivateGlue = allowPrivateNameServers;
                }
            }
            else if (!isConfigTransfer)
            {
                _allowPrivateNameServers = true;
                _cacheZoneManager.AllowPrivateGlue = true;
            }

            if (version >= 9)
            {
                bool allowInsecureDohUpstreams = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _allowInsecureDohUpstreams = allowInsecureDohUpstreams;
            }
            else if (!isConfigTransfer)
            {
                _allowInsecureDohUpstreams = false;
            }

            _resolverRetries = bR.ReadInt32();
            _resolverTimeout = bR.ReadInt32();
            _resolverConcurrency = bR.ReadInt32();
            _resolverMaxStackCount = bR.ReadInt32();

            //cache
            bool saveCacheToDisk = bR.ReadBoolean();
            if (!isConfigTransfer)
                _saveCacheToDisk = saveCacheToDisk;

            bool serveStale = bR.ReadBoolean();
            if (!isConfigTransfer)
                _serveStale = serveStale;

            uint serveStaleTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.ServeStaleTtl = serveStaleTtl;

            uint serveStaleAnswerTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.ServeStaleAnswerTtl = serveStaleAnswerTtl;

            uint serveStaleResetTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.ServeStaleResetTtl = serveStaleResetTtl;

            int serveStaleMaxWaitTime = bR.ReadInt32();
            if (!isConfigTransfer)
                _serveStaleMaxWaitTime = serveStaleMaxWaitTime;

            long cacheMaximumEntries = bR.ReadInt64();
            if (!isConfigTransfer)
                _cacheZoneManager.MaximumEntries = cacheMaximumEntries;

            uint minimumRecordTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.MinimumRecordTtl = minimumRecordTtl;

            uint maximumRecordTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.MaximumRecordTtl = maximumRecordTtl;

            uint negativeRecordTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.NegativeRecordTtl = negativeRecordTtl;

            uint failureRecordTtl = bR.ReadUInt32();
            if (!isConfigTransfer)
                _cacheZoneManager.FailureRecordTtl = Math.Clamp(failureRecordTtl, TechnitiumLibrary.Net.Dns.DnsCache.FAILURE_RECORD_TTL_MIN, TechnitiumLibrary.Net.Dns.DnsCache.FAILURE_RECORD_TTL_MAX);

            if (version >= 7)
            {
                bool enableCachePrefetch = bR.ReadBoolean();
                if (!isConfigTransfer)
                    _enableCachePrefetch = enableCachePrefetch;
            }
            else
            {
                if (!isConfigTransfer)
                    _enableCachePrefetch = true;
            }

            int cachePrefetchEligibility = bR.ReadInt32();
            if (!isConfigTransfer)
                _cachePrefetchEligibility = cachePrefetchEligibility;

            int cachePrefetchTrigger = bR.ReadInt32();
            if (!isConfigTransfer)
            {
                _cachePrefetchTrigger = cachePrefetchTrigger;

                if (version < 7)
                {
                    if (_cachePrefetchTrigger < 1)
                        _enableCachePrefetch = false;
                }
            }

            if (version < 6)
            {
                int cachePrefetchSampleIntervalMinutes = bR.ReadInt32();
                int cachePrefetchSampleEligibilityHitsPerHour = bR.ReadInt32();
            }

            //blocking
            _enableBlocking = bR.ReadBoolean();
            _allowTxtBlockingReport = bR.ReadBoolean();

            _blockingBypassList = AuthZoneInfo.ReadNetworkAddressesFrom(bR);

            _blockingType = (DnsServerBlockingType)bR.ReadByte();

            {
                //read custom blocking addresses
                List<DnsARecordData> dnsARecords = new List<DnsARecordData>();
                List<DnsAAAARecordData> dnsAAAARecords = new List<DnsAAAARecordData>();

                int count = bR.ReadByte();
                if (count > 0)
                {
                    for (int i = 0; i < count; i++)
                    {
                        IPAddress customAddress = IPAddressExtensions.ReadFrom(bR);

                        switch (customAddress.AddressFamily)
                        {
                            case AddressFamily.InterNetwork:
                                dnsARecords.Add(new DnsARecordData(customAddress));
                                break;

                            case AddressFamily.InterNetworkV6:
                                dnsAAAARecords.Add(new DnsAAAARecordData(customAddress));
                                break;
                        }
                    }
                }

                _customBlockingARecords = dnsARecords;
                _customBlockingAAAARecords = dnsAAAARecords;
            }

            _blockingAnswerTtl = bR.ReadUInt32();

            //proxy & forwarders
            NetProxyType proxyType = (NetProxyType)bR.ReadByte();
            if (proxyType != NetProxyType.None)
            {
                string address = s.ReadShortString();
                int port = bR.ReadInt32();
                NetworkCredential credential = null;

                if (bR.ReadBoolean()) //credential set
                    credential = new NetworkCredential(s.ReadShortString(), s.ReadShortString());

                _proxy = NetProxy.CreateProxy(proxyType, address, port, credential);

                int count = bR.ReadByte();
                List<NetProxyBypassItem> bypassList = new List<NetProxyBypassItem>(count);

                for (int i = 0; i < count; i++)
                    bypassList.Add(new NetProxyBypassItem(s.ReadShortString()));

                _proxy.BypassList = bypassList;
            }
            else
            {
                _proxy = null;
            }

            {
                int count = bR.ReadByte();
                if (count > 0)
                {
                    NameServerAddress[] forwarders = new NameServerAddress[count];

                    List<NameServerAddress> normalizedForwarders = new List<NameServerAddress>(count);

                    for (int i = 0; i < count; i++)
                    {
                        //allowInsecureHttp:true so pre-v4 http:// DoH can deserialize; policy soft-skip decides keep/drop
                        try
                        {
                            NameServerAddress forwarder = new NameServerAddress(bR, allowInsecureHttp: true);

                            if (forwarder.Protocol == DnsTransportProtocol.HttpsJson)
                                forwarder = forwarder.Clone(DnsTransportProtocol.Https);

                            if (TryApplyInsecureDohPolicy(forwarder, _allowInsecureDohUpstreams, out NameServerAddress policyForwarder))
                                normalizedForwarders.Add(policyForwarder);
                        }
                        catch (ArgumentException)
                        {
                            //skip unreadable/rejected forwarder entry
                        }
                    }

                    _forwarders = normalizedForwarders.Count > 0 ? normalizedForwarders : null;
                }
                else
                {
                    _forwarders = null;
                }
            }

            _concurrentForwarding = bR.ReadBoolean();
            _forwarderRetries = bR.ReadInt32();
            _forwarderTimeout = bR.ReadInt32();
            _forwarderConcurrency = bR.ReadInt32();

            //logging
            bool ignoreResolverLogs = bR.ReadBoolean(); //ignore resolver logs
            if (!isConfigTransfer)
            {
                if (ignoreResolverLogs)
                    _resolverLog = null;
                else
                    _resolverLog = _log;
            }

            bool logQueries = bR.ReadBoolean(); //log all queries
            if (!isConfigTransfer)
            {
                if (logQueries)
                    _queryLog = _log;
                else
                    _queryLog = null;
            }

            bool enableInMemoryStats = bR.ReadBoolean();
            if (!isConfigTransfer)
                _statsManager.EnableInMemoryStats = enableInMemoryStats;

            int maxStatFileDays = bR.ReadInt32();
            if (!isConfigTransfer)
                _statsManager.MaxStatFileDays = maxStatFileDays;
        }

        private void WriteConfigTo(Stream s)
        {
            BinaryWriter bW = new BinaryWriter(s);

            bW.Write(Encoding.ASCII.GetBytes("DC")); //format
            bW.Write((byte)9); //version

            //general
            s.WriteShortString(_serverDomain);

            {
                bW.Write(Convert.ToByte(_localEndPoints.Count));

                foreach (IPEndPoint localEP in _localEndPoints)
                    localEP.WriteTo(bW);
            }

            AuthZoneInfo.WriteNetworkAddressesTo(DnsClientConnection.IPv4SourceAddresses, bW);
            AuthZoneInfo.WriteNetworkAddressesTo(DnsClientConnection.IPv6SourceAddresses, bW);

            bW.Write(_authZoneManager.DefaultRecordTtl);
            bW.Write(_authZoneManager.DefaultNsRecordTtl);
            bW.Write(_authZoneManager.DefaultSoaRecordTtl);

            if (_defaultResponsiblePerson is null)
                s.WriteShortString("");
            else
                s.WriteShortString(_defaultResponsiblePerson.Address);

            bW.Write(_authZoneManager.UseSoaSerialDateScheme);
            bW.Write(_authZoneManager.MinSoaRefresh);
            bW.Write(_authZoneManager.MinSoaRetry);

            AuthZoneInfo.WriteNetworkAddressesTo(_zoneTransferAllowedNetworks, bW);
            AuthZoneInfo.WriteNetworkAddressesTo(_notifyAllowedNetworks, bW);

            bW.Write(_enableCheckForUpdate);
            bW.Write(_dnsApplicationManager.EnableAutomaticUpdate);

            bW.Write((byte)_ipv6Mode);
            bW.Write(_enableUdpSocketPool);

            ushort[] socketPoolExcludedPorts = UdpClientConnection.SocketPoolExcludedPorts;
            if (socketPoolExcludedPorts is null)
            {
                bW.Write(ushort.MinValue);
            }
            else
            {
                bW.Write(Convert.ToUInt16(socketPoolExcludedPorts.Length));

                foreach (ushort excludedPort in socketPoolExcludedPorts)
                    bW.Write(excludedPort);
            }

            bW.Write(_udpPayloadSize);
            bW.Write(_dnssecValidation);

            bW.Write(_eDnsClientSubnet);
            bW.Write(_eDnsClientSubnetIPv4PrefixLength);
            bW.Write(_eDnsClientSubnetIPv6PrefixLength);

            if (_eDnsClientSubnetIpv4Override is null)
            {
                bW.Write(false);
            }
            else
            {
                bW.Write(true);
                _eDnsClientSubnetIpv4Override.WriteTo(bW);
            }

            if (_eDnsClientSubnetIpv6Override is null)
            {
                bW.Write(false);
            }
            else
            {
                bW.Write(true);
                _eDnsClientSubnetIpv6Override.WriteTo(bW);
            }

            if (_qpmPrefixLimitsIPv4.Count == 0)
            {
                bW.Write((byte)0);
            }
            else
            {
                bW.Write(Convert.ToByte(_qpmPrefixLimitsIPv4.Count));

                foreach (KeyValuePair<int, (int, int)> qpmPrefixLimit in _qpmPrefixLimitsIPv4)
                {
                    bW.Write(qpmPrefixLimit.Key);
                    bW.Write(qpmPrefixLimit.Value.Item1);
                    bW.Write(qpmPrefixLimit.Value.Item2);
                }
            }

            if (_qpmPrefixLimitsIPv6.Count == 0)
            {
                bW.Write((byte)0);
            }
            else
            {
                bW.Write(Convert.ToByte(_qpmPrefixLimitsIPv6.Count));

                foreach (KeyValuePair<int, (int, int)> qpmPrefixLimit in _qpmPrefixLimitsIPv6)
                {
                    bW.Write(qpmPrefixLimit.Key);
                    bW.Write(qpmPrefixLimit.Value.Item1);
                    bW.Write(qpmPrefixLimit.Value.Item2);
                }
            }

            bW.Write(_qpmLimitSampleMinutes);
            bW.Write(_qpmLimitUdpTruncationPercentage);

            AuthZoneInfo.WriteNetworkAddressesTo(_qpmLimitBypassList, bW);

            bW.Write(_clientTimeout);
            bW.Write(_tcpSendTimeout);
            bW.Write(_tcpReceiveTimeout);
            bW.Write(_quicIdleTimeout);
            bW.Write(_quicMaxInboundStreams);
            bW.Write(_listenBacklog);
            bW.Write(_udpSendBufferSizeKB);
            bW.Write(_udpReceiveBufferSizeKB);
            bW.Write(MaxConcurrentResolutionsPerCore);

            //optional protocols
            bW.Write(_enableEDnsClientSubnetSourceAddress);
            bW.Write(_enableDnsOverUdpProxy);
            bW.Write(_enableDnsOverTcpProxy);
            bW.Write(_enableDnsOverHttp);
            bW.Write(_enableDnsOverHttpUnixSocket);
            bW.Write(_enableDnsOverHttpsUnixSocket);
            bW.Write(_enableDnsOverTls);
            bW.Write(_enableDnsOverHttps);
            bW.Write(_enableDnsOverHttp3);
            bW.Write(_enableDnsOverQuic);

            bW.Write(_enableDnsOverHttpHelpRedirect);

            bW.Write(_dnsOverUdpProxyPort);
            bW.Write(_dnsOverTcpProxyPort);
            bW.Write(_dnsOverHttpPort);
            s.WriteShortString(_dnsOverHttpUnixSocket ?? "");
            s.WriteShortString(_dnsOverHttpsUnixSocket ?? "");
            bW.Write(_dnsOverTlsPort);
            bW.Write(_dnsOverHttpsPort);
            bW.Write(_dnsOverQuicPort);

            AuthZoneInfo.WriteNetworkACLTo(_dnsReverseProxyNetworkACL, bW);

            if (_dnsTlsCertificatePath == null)
                s.WriteShortString(string.Empty);
            else
                s.WriteShortString(_dnsTlsCertificatePath);

            if (_dnsTlsCertificatePassword == null)
                s.WriteShortString(string.Empty);
            else
                s.WriteShortString(_dnsTlsCertificatePassword);

            s.WriteShortString(_dnsOverHttpRealIpHeader);

            //tsig
            if (_tsigKeys is null)
            {
                bW.Write((byte)0);
            }
            else
            {
                bW.Write(Convert.ToByte(_tsigKeys.Count));

                foreach (KeyValuePair<string, TsigKey> tsigKey in _tsigKeys)
                {
                    s.WriteShortString(tsigKey.Key);
                    s.WriteShortString(tsigKey.Value.SharedSecret);
                    bW.Write((byte)tsigKey.Value.Algorithm);
                }
            }

            //recursion
            bW.Write((byte)_recursion);
            AuthZoneInfo.WriteNetworkACLTo(_recursionNetworkACL, bW);

            bW.Write(_randomizeName);
            bW.Write(_qnameMinimization);
            bW.Write(_locallyServedDnsZones);
            bW.Write(_allowPrivateNameServers);
            bW.Write(_allowInsecureDohUpstreams);

            bW.Write(_resolverRetries);
            bW.Write(_resolverTimeout);
            bW.Write(_resolverConcurrency);
            bW.Write(_resolverMaxStackCount);

            //cache
            bW.Write(_saveCacheToDisk);
            bW.Write(_serveStale);
            bW.Write(_cacheZoneManager.ServeStaleTtl);
            bW.Write(_cacheZoneManager.ServeStaleAnswerTtl);
            bW.Write(_cacheZoneManager.ServeStaleResetTtl);
            bW.Write(_serveStaleMaxWaitTime);

            bW.Write(_cacheZoneManager.MaximumEntries);
            bW.Write(_cacheZoneManager.MinimumRecordTtl);
            bW.Write(_cacheZoneManager.MaximumRecordTtl);
            bW.Write(_cacheZoneManager.NegativeRecordTtl);
            bW.Write(_cacheZoneManager.FailureRecordTtl);

            bW.Write(_enableCachePrefetch);
            bW.Write(_cachePrefetchEligibility);
            bW.Write(_cachePrefetchTrigger);

            //blocking
            bW.Write(_enableBlocking);
            bW.Write(_allowTxtBlockingReport);

            AuthZoneInfo.WriteNetworkAddressesTo(_blockingBypassList, bW);

            bW.Write((byte)_blockingType);

            {
                bW.Write(Convert.ToByte(_customBlockingARecords.Count + _customBlockingAAAARecords.Count));

                foreach (DnsARecordData record in _customBlockingARecords)
                    record.Address.WriteTo(bW);

                foreach (DnsAAAARecordData record in _customBlockingAAAARecords)
                    record.Address.WriteTo(bW);
            }

            bW.Write(_blockingAnswerTtl);

            //proxy & forwarders
            if (_proxy == null)
            {
                bW.Write((byte)NetProxyType.None);
            }
            else
            {
                bW.Write((byte)_proxy.Type);
                s.WriteShortString(_proxy.Address);
                bW.Write(_proxy.Port);

                NetworkCredential credential = _proxy.Credential;

                if (credential == null)
                {
                    bW.Write(false);
                }
                else
                {
                    bW.Write(true);
                    s.WriteShortString(credential.UserName);
                    s.WriteShortString(credential.Password);
                }

                //bypass list
                {
                    bW.Write(Convert.ToByte(_proxy.BypassList.Count));

                    foreach (NetProxyBypassItem item in _proxy.BypassList)
                        s.WriteShortString(item.Value);
                }
            }

            if (_forwarders == null)
            {
                bW.Write((byte)0);
            }
            else
            {
                bW.Write(Convert.ToByte(_forwarders.Count));

                foreach (NameServerAddress forwarder in _forwarders)
                    forwarder.WriteTo(bW);
            }

            bW.Write(_concurrentForwarding);
            bW.Write(_forwarderRetries);
            bW.Write(_forwarderTimeout);
            bW.Write(_forwarderConcurrency);

            //logging
            bW.Write(_resolverLog is null); //ignore resolver logs
            bW.Write(_queryLog is not null); //log all queries
            bW.Write(_statsManager.EnableInMemoryStats);
            bW.Write(_statsManager.MaxStatFileDays);
        }

        #endregion

        #region tls

        private void StartTlsCertificateUpdateTimer()
        {
            if (_tlsCertificateUpdateTimer is null)
            {
                _tlsCertificateUpdateTimer = new Timer(delegate (object state)
                {
                    if (!string.IsNullOrEmpty(_dnsTlsCertificatePath))
                    {
                        string dnsTlsCertificatePath = _log.ConvertToAbsolutePath(_dnsTlsCertificatePath);

                        try
                        {
                            FileInfo fileInfo = new FileInfo(dnsTlsCertificatePath);

                            if (fileInfo.Exists && (fileInfo.LastWriteTimeUtc != _dnsTlsCertificateLastModifiedOn))
                                LoadDnsTlsCertificate(dnsTlsCertificatePath, _dnsTlsCertificatePassword);
                        }
                        catch (Exception ex)
                        {
                            _log.Write("DNS Server encountered an error while updating DNS Server TLS Certificate: " + dnsTlsCertificatePath, ex);
                        }
                    }

                }, null, TLS_CERTIFICATE_UPDATE_TIMER_INITIAL_INTERVAL, TLS_CERTIFICATE_UPDATE_TIMER_INTERVAL);
            }
        }

        private void StopTlsCertificateUpdateTimer()
        {
            if (_tlsCertificateUpdateTimer is not null)
            {
                _tlsCertificateUpdateTimer.Dispose();
                _tlsCertificateUpdateTimer = null;
            }
        }

        private void LoadDnsTlsCertificate(string tlsCertificatePath, string tlsCertificatePassword)
        {
            FileInfo fileInfo = new FileInfo(tlsCertificatePath);

            if (!fileInfo.Exists)
                throw new ArgumentException("DNS Server TLS certificate file does not exists: " + tlsCertificatePath);

            switch (Path.GetExtension(tlsCertificatePath).ToLowerInvariant())
            {
                case ".pfx":
                case ".p12":
                    break;

                default:
                    throw new ArgumentException("DNS Server TLS certificate file must be PKCS #12 formatted with .pfx or .p12 extension: " + tlsCertificatePath);
            }

            X509Certificate2Collection certificateCollection = X509CertificateLoader.LoadPkcs12CollectionFromFile(tlsCertificatePath, tlsCertificatePassword, X509KeyStorageFlags.PersistKeySet);
            X509Certificate2 serverCertificate = null;

            foreach (X509Certificate2 certificate in certificateCollection)
            {
                if (certificate.HasPrivateKey)
                {
                    serverCertificate = certificate;
                    break;
                }
            }

            if (serverCertificate is null)
                throw new ArgumentException("DNS Server TLS certificate file must contain a certificate with private key.");

            SslStreamCertificateContext certificateContext = SslStreamCertificateContext.Create(serverCertificate, certificateCollection, false);

            _dotSslServerAuthenticationOptions = new SslServerAuthenticationOptions()
            {
                ServerCertificateContext = certificateContext
            };

            _doqSslServerAuthenticationOptions = new SslServerAuthenticationOptions()
            {
                ApplicationProtocols = _doqApplicationProtocols,
                ServerCertificateContext = certificateContext
            };

            List<SslApplicationProtocol> applicationProtocols = new List<SslApplicationProtocol>();

            if (_enableDnsOverHttp3)
                applicationProtocols.Add(new SslApplicationProtocol("h3"));

            if (IsHttp2Supported())
                applicationProtocols.Add(new SslApplicationProtocol("h2"));

            applicationProtocols.Add(new SslApplicationProtocol("http/1.1"));

            _dohSslServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ApplicationProtocols = applicationProtocols,
                ServerCertificateContext = certificateContext,
            };

            _dnsTlsCertificateLastModifiedOn = fileInfo.LastWriteTimeUtc;

            _log.Write("DNS Server TLS certificate was loaded: " + tlsCertificatePath);
        }

        public void RemoveDnsTlsCertificate()
        {
            _dotSslServerAuthenticationOptions = null;
            _doqSslServerAuthenticationOptions = null;
            _dohSslServerAuthenticationOptions = null;

            _dnsTlsCertificatePath = null;
            _dnsTlsCertificatePassword = null;

            StopTlsCertificateUpdateTimer();
        }

        public void SetDnsTlsCertificate(string dnsTlsCertificatePath, string dnsTlsCertificatePassword = null, bool throwException = false)
        {
            if (string.IsNullOrEmpty(dnsTlsCertificatePath))
                throw new ArgumentNullException(nameof(dnsTlsCertificatePath), "DNS optional protocols TLS certificate path cannot be null or empty.");

            if (dnsTlsCertificatePath.Length > 255)
                throw new ArgumentException("DNS optional protocols TLS certificate path length cannot exceed 255 characters.", nameof(dnsTlsCertificatePath));

            if (dnsTlsCertificatePassword?.Length > 255)
                throw new ArgumentException("DNS optional protocols TLS certificate password length cannot exceed 255 characters.", nameof(dnsTlsCertificatePassword));

            dnsTlsCertificatePath = _log.ConvertToAbsolutePath(dnsTlsCertificatePath);

            if (throwException)
            {
                LoadDnsTlsCertificate(dnsTlsCertificatePath, dnsTlsCertificatePassword);
            }
            else
            {
                try
                {
                    LoadDnsTlsCertificate(dnsTlsCertificatePath, dnsTlsCertificatePassword);
                }
                catch (Exception ex)
                {
                    _log.Write("DNS Server encountered an error while loading DNS Server TLS certificate: " + dnsTlsCertificatePath, ex);
                }
            }

            _dnsTlsCertificatePath = _log.ConvertToRelativePath(dnsTlsCertificatePath);
            _dnsTlsCertificatePassword = dnsTlsCertificatePassword;

            StartTlsCertificateUpdateTimer();
        }

        #endregion

        #region private

        private Socket GetUdpListenerSocket(AddressFamily addressFamily)
        {
            Socket udpListener = new Socket(addressFamily, SocketType.Dgram, ProtocolType.Udp);

            #region this code ignores ICMP port unreachable responses which creates SocketException in ReceiveFrom()

            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                const uint IOC_IN = 0x80000000;
                const uint IOC_VENDOR = 0x18000000;
                const uint SIO_UDP_CONNRESET = IOC_IN | IOC_VENDOR | 12;

                udpListener.IOControl((IOControlCode)SIO_UDP_CONNRESET, new byte[] { Convert.ToByte(false) }, null);
            }

            #endregion

            if (Environment.OSVersion.Platform == PlatformID.Unix)
                udpListener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, 1); //to allow binding to same port with different addresses

            udpListener.SendBufferSize = _udpSendBufferSizeKB * 1024;
            udpListener.ReceiveBufferSize = _udpReceiveBufferSizeKB * 1024;

            return udpListener;
        }

        private void SocketBindToDevice(Socket socket, InterfaceEndPoint intEP, DnsTransportProtocol protocol)
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                try
                {
                    socket.SetRawSocketOption(SOL_SOCKET, SO_BINDTODEVICE, Encoding.ASCII.GetBytes(intEP.InterfaceName));
                    _log.Write(intEP, protocol, $"Socket was bound to device '{intEP.InterfaceName}' successfully.");
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                try
                {
                    int? interfaceIndex = GetInterfaceIndex(intEP.InterfaceName);
                    if (interfaceIndex is not null)
                    {
                        byte[] interfaceIndexBytes = BitConverter.GetBytes(interfaceIndex.Value);

                        if (intEP.AddressFamily == AddressFamily.InterNetwork)
                            socket.SetRawSocketOption(IPPROTO_IP, IP_BOUND_IF, interfaceIndexBytes);
                        else
                            socket.SetRawSocketOption(IPPROTO_IPV6, IPV6_BOUND_IF, interfaceIndexBytes);

                        _log.Write(intEP, protocol, $"Socket was bound to device '{intEP.InterfaceName} ({interfaceIndex})' successfully.");
                    }
                    else
                    {
                        _log.Write(intEP, protocol, $"Socket failed to bind to device '{intEP.InterfaceName}': interface not found.");
                    }
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }
        }

        private static int? GetInterfaceIndex(string interfaceName)
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.Name.Equals(interfaceName, StringComparison.Ordinal))
                {
                    IPInterfaceProperties ipProps = ni.GetIPProperties();
                    return ipProps.GetIPv4Properties()?.Index ?? ipProps.GetIPv6Properties()?.Index;
                }
            }

            return null;
        }

        private async Task ReadUdpRequestAsync(Socket udpListener, DnsTransportProtocol protocol)
        {
            bool sendTruncationResponse;
            byte[] recvBuffer;

            if (protocol == DnsTransportProtocol.UdpProxy)
                recvBuffer = new byte[DnsDatagram.EDNS_MAX_UDP_PAYLOAD_SIZE + 256];
            else
                recvBuffer = new byte[DnsDatagram.EDNS_MAX_UDP_PAYLOAD_SIZE];

            using MemoryStream recvBufferStream = new MemoryStream(recvBuffer);

            try
            {
                IPEndPoint localEP = udpListener.LocalEndPoint as IPEndPoint;
                int localPort = localEP.Port;
                EndPoint epAny;
                bool enableSocketBindingToSourceEP;

                switch (udpListener.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        epAny = new IPEndPoint(IPAddress.Any, 0);
                        enableSocketBindingToSourceEP = localEP.Address.Equals(IPAddress.Any);
                        break;

                    case AddressFamily.InterNetworkV6:
                        epAny = new IPEndPoint(IPAddress.IPv6Any, 0);
                        enableSocketBindingToSourceEP = localEP.Address.Equals(IPAddress.IPv6Any);
                        break;

                    default:
                        throw new NotSupportedException("AddressFamily not supported.");
                }

                SocketReceiveMessageFromResult result;

                while (true)
                {
                    recvBufferStream.SetLength(DnsDatagram.EDNS_MAX_UDP_PAYLOAD_SIZE); //resetting length before using buffer

                    try
                    {
                        result = await udpListener.ReceiveMessageFromAsync(recvBuffer, SocketFlags.None, epAny);
                    }
                    catch (SocketException ex)
                    {
                        switch (ex.SocketErrorCode)
                        {
                            case SocketError.ConnectionReset:
                            case SocketError.HostUnreachable:
                            case SocketError.MessageSize:
                            case SocketError.NetworkReset:
                                result = default;
                                break;

                            default:
                                throw;
                        }
                    }

                    if (result.ReceivedBytes > 0)
                    {
                        if (result.RemoteEndPoint is not IPEndPoint remoteEP)
                            continue;

                        try
                        {
                            recvBufferStream.Position = 0;
                            recvBufferStream.SetLength(result.ReceivedBytes);

                            IPEndPoint returnEP = remoteEP;
                            IPAddress forwardedClient = null;

                            if (protocol == DnsTransportProtocol.UdpProxy)
                            {
                                if (!NetworkAccessControl.IsAddressAllowed(remoteEP.Address, _dnsReverseProxyNetworkACL))
                                {
                                    //this feature is intended to be used with a reverse proxy or load balancer on private network
                                    continue;
                                }

                                ProxyProtocolStream proxyStream = await ProxyProtocolStream.CreateAsServerAsync(recvBufferStream);

                                if (!proxyStream.IsLocal)
                                {
                                    IPAddress selected = SelectForwardedClientAddress(remoteEP.Address, proxyStream.SourceAddress, true);
                                    if (!SameAddress(remoteEP.Address, selected))
                                        forwardedClient = selected;
                                }

                                recvBufferStream.Position = proxyStream.DataOffset;
                            }

                            DnsDatagram request = DnsDatagram.ReadFrom(recvBufferStream);

                            IPEndPoint sourceEP = new IPEndPoint(result.PacketInformation.Address, localPort);

                            request.SetMetadata(new NameServerAddress(sourceEP, protocol));

                            if ((protocol == DnsTransportProtocol.Udp) && _enableEDnsClientSubnetSourceAddress && NetworkAccessControl.IsAddressAllowed(remoteEP.Address, _dnsReverseProxyNetworkACL))
                            {
                                //a full client prefix is logged; rate limits and access stay with the connection
                                IPAddress selected = SelectEcsClientAddress(remoteEP.Address, request.GetEDnsClientSubnetOption(true));
                                if (!SameAddress(remoteEP.Address, selected))
                                    forwardedClient = selected;
                            }

                            if (HasQpmLimitExceeded(remoteEP.Address, DnsTransportProtocol.Udp))
                            {
                                if (SendQpmLimitExceededTruncationResponse())
                                {
                                    sendTruncationResponse = true;
                                }
                                else
                                {
                                    _statsManager.QueueUpdate(null, remoteEP, protocol, null, true);
                                    continue;
                                }
                            }
                            else
                            {
                                sendTruncationResponse = false;
                            }

                            if (enableSocketBindingToSourceEP)
                            {
                                Socket newUdpListener = null;

                                try
                                {
                                    List<Socket> listeners;

                                    switch (protocol)
                                    {
                                        case DnsTransportProtocol.Udp:
                                            listeners = _udpListeners;
                                            break;

                                        case DnsTransportProtocol.UdpProxy:
                                            listeners = _udpProxyListeners;
                                            break;

                                        default:
                                            throw new InvalidOperationException();
                                    }

                                    lock (listeners)
                                    {
                                        if (_state == ServiceState.Running)
                                        {
                                            //check if socket already exists for source EP
                                            foreach (Socket socket in listeners)
                                            {
                                                if (socket.LocalEndPoint.Equals(sourceEP))
                                                {
                                                    //use existing socket
                                                    newUdpListener = socket;
                                                    break;
                                                }
                                            }

                                            if (newUdpListener is null)
                                            {
                                                //create new socket and bind socket to source EP
                                                newUdpListener = GetUdpListenerSocket(sourceEP.AddressFamily);

                                                newUdpListener.Bind(sourceEP);

                                                listeners.Add(newUdpListener);

                                                _log.Write(sourceEP, protocol, "DNS Server was bound successfully.");

                                                //start reading query packets
                                                int listenerTaskCount = Environment.ProcessorCount;

                                                for (int i = 0; i < listenerTaskCount; i++)
                                                {
                                                    _ = Task.Factory.StartNew(delegate ()
                                                    {
                                                        return ReadUdpRequestAsync(newUdpListener, protocol);
                                                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                                                }
                                            }
                                        }
                                    }
                                }
                                catch (Exception ex)
                                {
                                    enableSocketBindingToSourceEP = false; //stop this feature to prevent recurring exceptions

                                    _log.Write(sourceEP, protocol, "DNS Server failed to bind.", ex);
                                }

                                if (newUdpListener is not null)
                                {
                                    //respond via new socket
                                    _ = ProcessUdpRequestAsync(newUdpListener, remoteEP, returnEP, protocol, request, sendTruncationResponse, forwardedClient);

                                    //continue reading next request
                                    continue;
                                }
                            }

                            _ = ProcessUdpRequestAsync(udpListener, remoteEP, returnEP, protocol, request, sendTruncationResponse, forwardedClient);
                        }
                        catch (EndOfStreamException)
                        {
                            //ignore incomplete udp datagrams
                        }
                        catch (Exception ex)
                        {
                            _log.Write(remoteEP, protocol, ex);
                        }
                    }
                }
            }
            catch (ObjectDisposedException)
            {
                //server stopped
            }
            catch (SocketException ex)
            {
                switch (ex.SocketErrorCode)
                {
                    case SocketError.OperationAborted:
                    case SocketError.Interrupted:
                        break; //server stopping

                    default:
                        if ((_state == ServiceState.Stopping) || (_state == ServiceState.Stopped))
                            return; //server stopping

                        _log.Write(ex);
                        break;
                }
            }
            catch (Exception ex)
            {
                if ((_state == ServiceState.Stopping) || (_state == ServiceState.Stopped))
                    return; //server stopping

                _log.Write(ex);
            }
        }

        private async Task ProcessUdpRequestAsync(Socket udpListener, IPEndPoint remoteEP, IPEndPoint returnEP, DnsTransportProtocol protocol, DnsDatagram request, bool sendTruncationResponse, IPAddress forwardedClient)
        {
            byte[] sendBuffer = null;
            IPEndPoint logEP = LoggedEndPoint(remoteEP, forwardedClient);
            SetForwardedClient(request, forwardedClient);

            try
            {
                //QPM truncation must not answer QR=1 either — that path never reaches ProcessRequestAsync
                if (request.IsResponse)
                {
                    _statsManager.QueueUpdate(null, remoteEP, protocol, null, false);
                    return;
                }

                bool recursionAllowed = IsRecursionAllowed(remoteEP.Address, forwardedClient);
                DnsDatagram response;

                if (sendTruncationResponse)
                {
                    //RFC 7873 / RFC 8945: QPM UDP slip (TC) echoes COOKIE and keeps TSIG when signed
                    response = CreateQpmTruncationResponse(request, remoteEP, recursionAllowed);
                    response = TrySignUdpResponse(request, response);
                }
                else
                {
                    response = await ProcessRequestAsync(request, remoteEP, protocol, recursionAllowed);
                    if (response is null)
                    {
                        _statsManager.QueueUpdate(null, remoteEP, protocol, null, false);
                        return; //drop request
                    }
                }

                //send response
                int sendBufferSize;

                if ((request.EDNS is null) || (request.EDNS.UdpPayloadSize < 512))
                    sendBufferSize = 512;
                else if (request.EDNS.UdpPayloadSize > _udpPayloadSize)
                    sendBufferSize = _udpPayloadSize;
                else
                    sendBufferSize = request.EDNS.UdpPayloadSize;

                sendBuffer = ArrayPool<byte>.Shared.Rent(sendBufferSize);

                if ((response.NextDatagram is not null) && response.IsZoneTransfer)
                {
                    if ((response.Question.Count > 0) && (response.Question[0].Type == DnsResourceRecordType.IXFR))
                    {
                        //RFC 1995: multi-message IXFR over UDP → single SOA of the current version
                        response = CreateIxfrUdpOverflowResponse(request, response, _udpPayloadSize);
                        response = TrySignUdpResponse(request, response);
                    }
                    else
                    {
                        //a split zone transfer is more than one message; the first chunk can still compress into this buffer
                        DnsDatagram truncatedResponse = CreateUdpTruncatedResponse(request, response);
                        response = TrySignUdpResponse(request, truncatedResponse);
                    }
                }

                using (MemoryStream sendBufferStream = new MemoryStream(sendBuffer, 0, sendBufferSize))
                {
                    try
                    {
                        response.WriteTo(sendBufferStream);
                    }
                    catch (NotSupportedException)
                    {
                        if ((response.Question.Count > 0) && (response.Question[0].Type == DnsResourceRecordType.IXFR))
                        {
                            //RFC 1995 §2/§7 + RFC 8945: single current SOA, still signed when the request was
                            response = CreateIxfrUdpOverflowResponse(request, response, _udpPayloadSize);
                            response = TrySignUdpResponse(request, response);
                        }
                        else if (request.IsSigned)
                        {
                            //rfc8945 section 5.3: sign the truncated message; omit the TSIG when it does not fit
                            DnsDatagram truncatedResponse = CreateUdpTruncatedResponse(request, response);
                            response = TrySignUdpResponse(request, truncatedResponse);
                        }
                        else
                        {
                            switch (response.Question[0].Type)
                            {
                                case DnsResourceRecordType.MX:
                                case DnsResourceRecordType.SRV:
                                case DnsResourceRecordType.SVCB:
                                case DnsResourceRecordType.HTTPS:
                                    //removing glue records and trying again since some mail servers fail to fallback to TCP on truncation
                                    //removing glue records to prevent truncation for SRV/SVCB/HTTPS
                                    response = response.CloneWithoutGlueRecords();
                                    sendBufferStream.Position = 0;

                                    try
                                    {
                                        response.WriteTo(sendBufferStream);
                                        break;
                                    }
                                    catch (NotSupportedException)
                                    {
                                        //send TC since response is still big even after removing glue records
                                        response = CreateUdpTruncatedResponse(request, response);
                                    }
                                    break;

                                default:
                                    response = CreateUdpTruncatedResponse(request, response);
                                    break;
                            }
                        }

                        sendBufferStream.Position = 0;
                        response.WriteTo(sendBufferStream);
                    }

                    //send dns datagram async
                    await udpListener.SendToAsync(new ArraySegment<byte>(sendBuffer, 0, (int)sendBufferStream.Position), SocketFlags.None, returnEP);
                }

                _queryLog?.Write(logEP, protocol, request, response);
                _statsManager.QueueUpdate(request, remoteEP, protocol, response, false);
            }
            catch (ObjectDisposedException)
            {
                //ignore
            }
            catch (Exception ex)
            {
                if ((_state == ServiceState.Stopping) || (_state == ServiceState.Stopped))
                    return; //server stopping

                _queryLog?.Write(logEP, protocol, request, null);
                _log.Write(remoteEP, protocol, ex);
            }
            finally
            {
                if (sendBuffer is not null)
                    ArrayPool<byte>.Shared.Return(sendBuffer);
            }
        }


        //preserve DO and EDNS options (COOKIE/EDE/ECS) on truncated OPT (RFC 3225 / 7873)
        internal DnsDatagram CreateUdpTruncatedResponse(DnsDatagram request, DnsDatagram response)
        {
            IReadOnlyList<EDnsOption> options = (response.EDNS is null) || (response.EDNS.Options.Count == 0) ? null : response.EDNS.Options;
            //RFC 4035 §3.2.3: AD requires authentic Answer/Authority RRsets; a TC-only reply has neither
            return new DnsDatagram(response.Identifier, true, response.OPCODE, response.AuthoritativeAnswer, true, response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled, response.RCODE, response.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options) { Tag = DnsServerResponseType.Authoritative };
        }

        //RFC 9250 §4.2.1: DoQ clients must set the DNS Message ID to 0
        internal static bool IsValidDoqMessageId(DnsDatagram request)
        {
            return request.Identifier == 0;
        }

        //RFC 9250 §4.3.3 / §5.5.2: edns-tcp-keepalive on DoQ is a fatal protocol error
        internal static bool ContainsDoqForbiddenEdnsTcpKeepalive(DnsDatagram request)
        {
            if (request.EDNS?.Options is null)
                return false;

            foreach (EDnsOption option in request.EDNS.Options)
            {
                if (option.Code == EDnsOptionCode.EDNS_TCP_KEEPALIVE)
                    return true;
            }

            return false;
        }

        //RFC 8484 / HTTP content negotiation: treat common Accept forms as DoH-capable
        internal static bool AcceptsDnsMessageMediaType(string accept)
        {
            if (string.IsNullOrEmpty(accept))
                return true;

            foreach (string mediaType in accept.Split(','))
            {
                string type = mediaType.Trim();
                int semicolon = type.IndexOf(';');
                if (semicolon >= 0)
                    type = type.Substring(0, semicolon).Trim();

                if (type.Equals("application/dns-message", StringComparison.OrdinalIgnoreCase)
                    || type.Equals("*/*", StringComparison.OrdinalIgnoreCase)
                    || type.Equals("application/*", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        //RFC 8484: Content-Type is application/dns-message; HTTP parameters must not change the type
        internal static bool IsDnsMessageContentType(string contentType)
        {
            if (string.IsNullOrEmpty(contentType))
                return false;

            string type = contentType.Trim();
            int semicolon = type.IndexOf(';');
            if (semicolon >= 0)
                type = type.Substring(0, semicolon).Trim();

            return type.Equals("application/dns-message", StringComparison.OrdinalIgnoreCase);
        }

        //RFC 8467 recommends 468-octet response padding blocks on encrypted transports
        internal const int EdnsResponsePaddingBlockSize = 468;

        internal static bool IsEncryptedDnsTransport(DnsTransportProtocol protocol)
        {
            switch (protocol)
            {
                case DnsTransportProtocol.Tls:
                case DnsTransportProtocol.Https:
                case DnsTransportProtocol.HttpsJson:
                case DnsTransportProtocol.Quic:
                    return true;

                default:
                    return false;
            }
        }

        internal static bool RequestHasPaddingOption(DnsDatagram request)
        {
            if (request.EDNS?.Options is null)
                return false;

            foreach (EDnsOption option in request.EDNS.Options)
            {
                if (option.Code == EDnsOptionCode.PADDING)
                    return true;
            }

            return false;
        }

        //messageSize is the on-the-wire size before the Padding option is added;
        //reservedTrailerBytes covers bytes appended after OPT (e.g. TSIG) so the final message aligns
        internal static int GetEdnsPaddingLength(int messageSize, int blockSize = EdnsResponsePaddingBlockSize, int reservedTrailerBytes = 0)
        {
            if (blockSize <= 4)
                throw new ArgumentOutOfRangeException(nameof(blockSize));

            if (reservedTrailerBytes < 0)
                throw new ArgumentOutOfRangeException(nameof(reservedTrailerBytes));

            const int optionHeader = 4;
            int remainder = (messageSize + optionHeader + reservedTrailerBytes) % blockSize;
            if (remainder == 0)
                return 0;

            return blockSize - remainder;
        }

        //RFC 8945: TSIG is last in Additional; measure the on-wire trailer so padding-then-sign still aligns (RFC 7830).
        //Only the first datagram is written/padded; avoid SignResponse walking a full XFR _nextDatagram chain.
        internal static DnsDatagram FirstMessageOnly(DnsDatagram response)
        {
            if (response.NextDatagram is null)
                return response;

            return new DnsDatagram(response.Identifier, true, response.OPCODE, response.AuthoritativeAnswer, response.Truncation, response.RecursionDesired, response.RecursionAvailable, response.AuthenticData, response.CheckingDisabled, response.RCODE, response.Question, response.Answer, response.Authority, response.Additional) { Tag = response.Tag };
        }

        internal static int MeasureTsigResponseTrailerLength(DnsDatagram unsignedResponse, DnsDatagram signedRequest, IReadOnlyDictionary<string, TsigKey> tsigKeys)
        {
            DnsDatagram firstMessage = FirstMessageOnly(unsignedResponse);

            int unsignedSize;
            using (MemoryStream stream = new MemoryStream())
            {
                firstMessage.WriteTo(stream);
                unsignedSize = (int)stream.Length;
            }

            DnsDatagram signedProbe = firstMessage.SignResponse(signedRequest, tsigKeys);
            int signedSize;
            using (MemoryStream stream = new MemoryStream())
            {
                signedProbe.WriteTo(stream);
                signedSize = (int)stream.Length;
            }

            return Math.Max(0, signedSize - unsignedSize);
        }

        internal static DnsDatagram EnsureEdnsResponsePadding(DnsDatagram response, int blockSize = EdnsResponsePaddingBlockSize, int reservedTrailerBytes = 0)
        {
            if (response.EDNS is null)
                return response;

            int size;
            using (MemoryStream stream = new MemoryStream())
            {
                response.WriteTo(stream);
                size = (int)stream.Length;
            }

            int padLength = GetEdnsPaddingLength(size, blockSize, reservedTrailerBytes);
            List<EDnsOption> options = new List<EDnsOption>();

            if (response.EDNS.Options is not null)
            {
                foreach (EDnsOption option in response.EDNS.Options)
                {
                    if (option.Code == EDnsOptionCode.PADDING)
                        continue;

                    options.Add(option);
                }
            }

            options.Add(new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[padLength])));
            return response.CloneWithEDns(options);
        }

        internal static DnsDatagram MaybeApplyEdnsResponsePadding(DnsDatagram request, DnsDatagram response, DnsTransportProtocol protocol, int reservedTrailerBytes = 0)
        {
            if ((response is null) || !RequestHasPaddingOption(request) || !IsEncryptedDnsTransport(protocol))
                return response;

            return EnsureEdnsResponsePadding(response, EdnsResponsePaddingBlockSize, reservedTrailerBytes);
        }

        //RFC 7873 §5.2.3 / §5.3: early error replies must still echo COOKIE when the query carried a Client Cookie
        IReadOnlyList<EDnsOption> AppendResponseCookieOption(DnsDatagram request, IPEndPoint remoteEP, IReadOnlyList<EDnsOption> options = null)
        {
            if (request.EDNS is null)
                return options;

            switch (DnsCookies.Inspect(request.EDNS, remoteEP.Address, _dnsCookieSecret, out _, out byte[] cookieOption))
            {
                case DnsCookies.CookieCheck.ClientOnly:
                case DnsCookies.CookieCheck.Valid:
                case DnsCookies.CookieCheck.BadCookie:
                    if ((cookieOption is not null) && ((options is null) || !ContainsOption(options, EDnsOptionCode.COOKIE)))
                    {
                        List<EDnsOption> list = options is null ? new List<EDnsOption>(1) : new List<EDnsOption>(options);
                        list.Add(DnsCookies.ToOption(cookieOption));
                        return list;
                    }
                    break;
            }

            return options;
        }

        //RFC 7873: QPM UDP slip (TC=1) still echoes COOKIE / DO for EDNS clients
        internal DnsDatagram CreateQpmTruncationResponse(DnsDatagram request, IPEndPoint remoteEP, bool isRecursionAllowed)
        {
            IReadOnlyList<EDnsOption> options = AppendResponseCookieOption(request, remoteEP);
            return new DnsDatagram(request.Identifier, true, request.OPCODE, false, true, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options) { Tag = DnsServerResponseType.Authoritative };
        }

        DnsDatagram CreateEarlyExitResponse(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, DnsOpcode opcode, DnsResponseCode rcode, IReadOnlyList<EDnsOption> seedOptions = null)
        {
            ushort udpPayloadSize = request.EDNS is null ? ushort.MinValue : _udpPayloadSize;
            IReadOnlyList<EDnsOption> options = AppendResponseCookieOption(request, remoteEP, seedOptions);

            return MaybeApplyEdnsResponsePadding(request, new DnsDatagram(request.Identifier, true, opcode, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, rcode, request.Question, null, null, null, udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options) { Tag = DnsServerResponseType.Authoritative }, protocol);
        }

        //RFC 1995: when a UDP IXFR reply does not fit, return a single SOA of the current version
        //RFC 7873 / 7314: keep COOKIE / EXPIRE (and other) options from the oversized reply, like CreateUdpTruncatedResponse
        internal static DnsDatagram CreateIxfrUdpOverflowResponse(DnsDatagram request, DnsDatagram oversizedResponse, ushort udpPayloadSize)
        {
            DnsResourceRecord currentSoa = null;

            if (oversizedResponse?.Answer is not null)
            {
                foreach (DnsResourceRecord record in oversizedResponse.Answer)
                {
                    if (record.Type == DnsResourceRecordType.SOA)
                    {
                        currentSoa = record;
                        break;
                    }
                }
            }

            IReadOnlyList<DnsResourceRecord> answer = currentSoa is null ? null : [currentSoa];
            ushort payload = request.EDNS is null ? ushort.MinValue : udpPayloadSize;
            IReadOnlyList<EDnsOption> options = (oversizedResponse.EDNS is null) || (oversizedResponse.EDNS.Options.Count == 0) ? null : oversizedResponse.EDNS.Options;

            return new DnsDatagram(request.Identifier, true, request.OPCODE, oversizedResponse.AuthoritativeAnswer, false, request.RecursionDesired, oversizedResponse.RecursionAvailable, oversizedResponse.AuthenticData, request.CheckingDisabled, oversizedResponse.RCODE, request.Question, answer, null, null, payload, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options) { Tag = DnsServerResponseType.Authoritative };
        }

        //RFC 8945: keep TSIG on truncated/overflow UDP replies when the request was signed
        internal DnsDatagram TrySignUdpResponse(DnsDatagram request, DnsDatagram response)
        {
            if (!request.IsSigned)
                return response;

            try
            {
                return response.SignResponse(request, _tsigKeys);
            }
            catch (NotSupportedException)
            {
                return response; //omit TSIG when it does not fit
            }
            catch (InvalidOperationException)
            {
                return response;
            }
        }

        private async Task AcceptConnectionAsync(Socket tcpListener, DnsTransportProtocol protocol)
        {
            IPEndPoint localEP = tcpListener.LocalEndPoint as IPEndPoint;

            try
            {
                tcpListener.SendTimeout = _tcpSendTimeout;
                tcpListener.ReceiveTimeout = _tcpReceiveTimeout;
                tcpListener.NoDelay = true;

                while (true)
                {
                    Socket socket = await tcpListener.AcceptAsync();

                    _ = ProcessConnectionAsync(socket, protocol);
                }
            }
            catch (SocketException ex)
            {
                if (ex.SocketErrorCode == SocketError.OperationAborted)
                    return; //server stopping

                _log.Write(localEP, protocol, ex);
            }
            catch (ObjectDisposedException)
            {
                //server stopped
            }
            catch (Exception ex)
            {
                if ((_state == ServiceState.Stopping) || (_state == ServiceState.Stopped))
                    return; //server stopping

                _log.Write(localEP, protocol, ex);
            }
        }

        private async Task ProcessConnectionAsync(Socket socket, DnsTransportProtocol protocol)
        {
            IPEndPoint remoteEP = null;

            try
            {
                remoteEP = socket.RemoteEndPoint as IPEndPoint;

                switch (protocol)
                {
                    case DnsTransportProtocol.Tcp:
                        await ReadStreamRequestAsync(new NetworkStream(socket), remoteEP, new NameServerAddress(socket.LocalEndPoint, DnsTransportProtocol.Tcp), protocol);
                        break;

                    case DnsTransportProtocol.Tls:
                        SslStream tlsStream = new SslStream(new NetworkStream(socket));
                        string serverName = null;

                        await TechnitiumLibrary.TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                        {
                            return tlsStream.AuthenticateAsServerAsync(delegate (SslStream stream, SslClientHelloInfo clientHelloInfo, object state, CancellationToken cancellationToken)
                            {
                                serverName = clientHelloInfo.ServerName;
                                return ValueTask.FromResult(_dotSslServerAuthenticationOptions);
                            }, null, cancellationToken1);
                        }, _tcpReceiveTimeout);

                        NameServerAddress dnsEP;

                        if (string.IsNullOrEmpty(serverName))
                            dnsEP = new NameServerAddress(socket.LocalEndPoint, DnsTransportProtocol.Tls);
                        else
                            dnsEP = new NameServerAddress(serverName, socket.LocalEndPoint as IPEndPoint, DnsTransportProtocol.Tls);

                        await ReadStreamRequestAsync(tlsStream, remoteEP, dnsEP, protocol);
                        break;

                    case DnsTransportProtocol.TcpProxy:
                        if (!NetworkAccessControl.IsAddressAllowed(remoteEP.Address, _dnsReverseProxyNetworkACL))
                        {
                            //this feature is intended to be used with a reverse proxy or load balancer on private network
                            return;
                        }

                        ProxyProtocolStream proxyStream = await TechnitiumLibrary.TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                        {
                            return ProxyProtocolStream.CreateAsServerAsync(new NetworkStream(socket), cancellationToken1);
                        }, _tcpReceiveTimeout);

                        IPAddress forwardedClient = null;

                        if (!proxyStream.IsLocal)
                        {
                            IPAddress selected = SelectForwardedClientAddress(remoteEP.Address, proxyStream.SourceAddress, true);
                            if (!SameAddress(remoteEP.Address, selected))
                                forwardedClient = selected;
                        }

                        await ReadStreamRequestAsync(proxyStream, remoteEP, new NameServerAddress(socket.LocalEndPoint, DnsTransportProtocol.Tcp), protocol, forwardedClient);
                        break;

                    default:
                        throw new InvalidOperationException();
                }
            }
            catch (AuthenticationException)
            {
                //ignore TLS auth exception
            }
            catch (TimeoutException)
            {
                //ignore timeout exception on TLS auth
            }
            catch (IOException)
            {
                //ignore IO exceptions
            }
            catch (Exception ex)
            {
                _log.Write(remoteEP, protocol, ex);
            }
            finally
            {
                socket.Dispose();
            }
        }

        private async Task ReadStreamRequestAsync(Stream stream, IPEndPoint remoteEP, NameServerAddress dnsEP, DnsTransportProtocol protocol, IPAddress forwardedClient = null)
        {
            IPEndPoint connectionEP = remoteEP;

            try
            {
                using MemoryStream readBuffer = new MemoryStream(64);
                using MemoryStream writeBuffer = new MemoryStream(2048);
                using SemaphoreSlim writeSemaphore = new SemaphoreSlim(1, 1);

                while (true)
                {
                    DnsDatagram request;

                    //read dns datagram with timeout
                    using (CancellationTokenSource cancellationTokenSource = new CancellationTokenSource())
                    {
                        Task<DnsDatagram> task = DnsDatagram.ReadFromTcpAsync(stream, readBuffer, cancellationTokenSource.Token);

                        if ((await Task.WhenAny(task, Task.Delay(_tcpReceiveTimeout, cancellationTokenSource.Token)) != task) && (task.Status != TaskStatus.RanToCompletion))
                        {
                            //read timed out
                            await stream.DisposeAsync();
                            return;
                        }

                        cancellationTokenSource.Cancel(); //cancel delay task

                        request = await task;
                        request.SetMetadata(dnsEP);
                    }

                    IPAddress queryClient = forwardedClient;

                    if ((protocol == DnsTransportProtocol.Tcp) && _enableEDnsClientSubnetSourceAddress && NetworkAccessControl.IsAddressAllowed(connectionEP.Address, _dnsReverseProxyNetworkACL))
                    {
                        //a full client prefix is logged; rate limits and access stay with the connection
                        IPAddress selected = SelectEcsClientAddress(connectionEP.Address, request.GetEDnsClientSubnetOption(true));
                        queryClient = SameAddress(connectionEP.Address, selected) ? null : selected;
                    }

                    if (HasQpmLimitExceeded(connectionEP.Address, DnsTransportProtocol.Tcp))
                    {
                        _statsManager.QueueUpdate(null, connectionEP, protocol, null, true);
                        break;
                    }

                    //process request async
                    _ = ProcessStreamRequestAsync(stream, writeBuffer, writeSemaphore, connectionEP, request, protocol, queryClient);
                }
            }
            catch (ObjectDisposedException)
            {
                //ignore
            }
            catch (IOException)
            {
                //ignore IO exceptions
            }
            catch (Exception ex)
            {
                _log.Write(remoteEP, protocol, ex);
            }
        }

        private async Task ProcessStreamRequestAsync(Stream stream, MemoryStream writeBuffer, SemaphoreSlim writeSemaphore, IPEndPoint remoteEP, DnsDatagram request, DnsTransportProtocol protocol, IPAddress forwardedClient)
        {
            IPEndPoint logEP = LoggedEndPoint(remoteEP, forwardedClient);
            SetForwardedClient(request, forwardedClient);

            try
            {
                DnsDatagram response = await ProcessRequestAsync(request, remoteEP, protocol, IsRecursionAllowed(remoteEP.Address, forwardedClient));
                if (response is null)
                {
                    await stream.DisposeAsync();

                    _statsManager.QueueUpdate(null, remoteEP, protocol, null, false);
                    return; //drop request
                }

                //only a real multi-message XFR needs the long MaxDuration send budget; REFUSED/small AXFR replies stay on the normal TCP timeout
                int sendTimeout = ((response.NextDatagram is not null) && response.IsZoneTransfer)
                    ? (int)Math.Min(int.MaxValue, TechnitiumLibrary.Net.Dns.DnsZoneTransferLimits.Default.MaxDuration.TotalMilliseconds)
                    : _tcpSendTimeout;

                await writeSemaphore.WaitAsync();
                try
                {
                    await TechnitiumLibrary.TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                    {
                        if (request.IsSigned && !response.IsSigned && response.IsZoneTransfer && (response.NextDatagram is not null))
                            await response.WriteToTcpSignedAsync(stream, writeBuffer, request, _tsigKeys, cancellationToken1);
                        else
                            await response.WriteToTcpAsync(stream, writeBuffer, cancellationToken1);

                        await stream.FlushAsync(cancellationToken1);
                    }, sendTimeout);
                }
                catch (TimeoutException)
                {
                    //partial length-prefix must not be reused for later pipelined replies
                    await stream.DisposeAsync();
                    throw;
                }
                finally
                {
                    writeSemaphore.Release();
                }

                _queryLog?.Write(logEP, protocol, request, response);
                _statsManager.QueueUpdate(request, remoteEP, protocol, response, false);
            }
            catch (ObjectDisposedException)
            {
                //ignore
            }
            catch (IOException)
            {
                //ignore IO exceptions
            }
            catch (Exception ex)
            {
                if (request is not null)
                    _queryLog?.Write(logEP, protocol, request, null);

                _log.Write(remoteEP, protocol, ex);
            }
        }

        private async Task AcceptQuicConnectionAsync(QuicListener quicListener)
        {
            try
            {
                while (true)
                {
                    try
                    {
                        QuicConnection quicConnection = await quicListener.AcceptConnectionAsync();

                        _ = ProcessQuicConnectionAsync(quicConnection);
                    }
                    catch (AuthenticationException)
                    {
                        //Happens when the client and server fail to negotiate a connection, e.g. server has an invalid certificate and the client rejects it. https://github.com/dotnet/runtime/issues/75115
                        //ignore and continue to accept new connection
                    }
                    catch (QuicException)
                    {
                        //all QuicExceptions are retryable https://github.com/dotnet/runtime/issues/87259
                        //ignore and continue to accept new connection
                    }
                    catch (ArgumentException)
                    {
                        //happens when the options returned from the callback are invalid. e.g. a server certificate isn't configured in the callback. https://github.com/dotnet/runtime/issues/75115
                        //ignore and continue to accept new connection
                    }
                    catch (OperationCanceledException)
                    {
                        //ignore and continue to accept new connection
                    }
                }
            }
            catch (ObjectDisposedException)
            {
                //server stopped https://github.com/dotnet/runtime/issues/75115
            }
            catch (Exception ex)
            {
                if ((_state == ServiceState.Stopping) || (_state == ServiceState.Stopped))
                    return; //server stopping

                _log.Write(quicListener.LocalEndPoint, DnsTransportProtocol.Quic, ex);
            }
        }

        private async Task ProcessQuicConnectionAsync(QuicConnection quicConnection)
        {
            try
            {
                NameServerAddress dnsEP;

                if (string.IsNullOrEmpty(quicConnection.TargetHostName))
                    dnsEP = new NameServerAddress(quicConnection.LocalEndPoint, DnsTransportProtocol.Quic);
                else
                    dnsEP = new NameServerAddress(quicConnection.TargetHostName, quicConnection.LocalEndPoint, DnsTransportProtocol.Quic);

                while (true)
                {
                    if (HasQpmLimitExceeded(quicConnection.RemoteEndPoint.Address, DnsTransportProtocol.Tcp))
                    {
                        _statsManager.QueueUpdate(null, quicConnection.RemoteEndPoint, DnsTransportProtocol.Quic, null, true);
                        break;
                    }

                    QuicStream quicStream = await quicConnection.AcceptInboundStreamAsync();

                    _ = ProcessQuicStreamRequestAsync(quicStream, quicConnection.RemoteEndPoint, dnsEP);
                }
            }
            catch (QuicException ex)
            {
                switch (ex.QuicError)
                {
                    case QuicError.ConnectionIdle:
                    case QuicError.ConnectionAborted:
                    case QuicError.ConnectionTimeout:
                        break;

                    default:
                        _log.Write(quicConnection.RemoteEndPoint, DnsTransportProtocol.Quic, ex);
                        break;
                }
            }
            catch (OperationCanceledException)
            {
                //ignore exception
            }
            catch (Exception ex)
            {
                _log.Write(quicConnection.RemoteEndPoint, DnsTransportProtocol.Quic, ex);
            }
            finally
            {
                await quicConnection.DisposeAsync();
            }
        }

        private async Task ProcessQuicStreamRequestAsync(QuicStream quicStream, IPEndPoint remoteEP, NameServerAddress dnsEP)
        {
            MemoryStream sharedBuffer = new MemoryStream(512);
            DnsDatagram request = null;

            try
            {
                //read dns datagram with timeout
                using (CancellationTokenSource cancellationTokenSource = new CancellationTokenSource())
                {
                    Task<DnsDatagram> task = DnsDatagram.ReadFromTcpAsync(quicStream, sharedBuffer, cancellationTokenSource.Token);

                    if ((await Task.WhenAny(task, Task.Delay(_tcpReceiveTimeout, cancellationTokenSource.Token)) != task) && (task.Status != TaskStatus.RanToCompletion))
                    {
                        //read timed out
                        quicStream.Abort(QuicAbortDirection.Both, (long)DnsOverQuicErrorCodes.DOQ_UNSPECIFIED_ERROR);
                        return;
                    }

                    cancellationTokenSource.Cancel(); //cancel delay task

                    request = await task;
                    if (!IsValidDoqMessageId(request) || ContainsDoqForbiddenEdnsTcpKeepalive(request))
                    {
                        //RFC 9250 §4.2.1 / §4.3.3 / §5.5.2: non-zero Message ID or edns-tcp-keepalive is a protocol error
                        quicStream.Abort(QuicAbortDirection.Both, (long)DnsOverQuicErrorCodes.DOQ_PROTOCOL_ERROR);
                        return;
                    }

                    request.SetMetadata(dnsEP);
                }

                //process request async
                DnsDatagram response = await ProcessRequestAsync(request, remoteEP, DnsTransportProtocol.Quic, IsRecursionAllowed(remoteEP.Address));
                if (response is null)
                {
                    _statsManager.QueueUpdate(null, remoteEP, DnsTransportProtocol.Quic, null, false);
                    return; //drop request
                }

                //only a real multi-message XFR needs the long MaxDuration send budget; small replies stay on the normal TCP timeout
                int sendTimeout = ((response.NextDatagram is not null) && response.IsZoneTransfer)
                    ? (int)Math.Min(int.MaxValue, TechnitiumLibrary.Net.Dns.DnsZoneTransferLimits.Default.MaxDuration.TotalMilliseconds)
                    : _tcpSendTimeout;

                try
                {
                    await TechnitiumLibrary.TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                    {
                        //send response — multi-message TSIG XFR signs each message at send time
                        if (request.IsSigned && !response.IsSigned && response.IsZoneTransfer && (response.NextDatagram is not null))
                            await response.WriteToTcpSignedAsync(quicStream, sharedBuffer, request, _tsigKeys, cancellationToken1);
                        else
                            await response.WriteToTcpAsync(quicStream, sharedBuffer, cancellationToken1);
                    }, sendTimeout);
                }
                catch (TimeoutException)
                {
                    quicStream.Abort(QuicAbortDirection.Both, (long)DnsOverQuicErrorCodes.DOQ_UNSPECIFIED_ERROR);
                    throw;
                }

                _queryLog?.Write(remoteEP, DnsTransportProtocol.Quic, request, response);
                _statsManager.QueueUpdate(request, remoteEP, DnsTransportProtocol.Quic, response, false);
            }
            catch (IOException)
            {
                //ignore QuicException / IOException
            }
            catch (OperationCanceledException)
            {
                //ignore exception
            }
            catch (Exception ex)
            {
                if (request is not null)
                    _queryLog?.Write(remoteEP, DnsTransportProtocol.Quic, request, null);

                _log.Write(remoteEP, DnsTransportProtocol.Quic, ex);
            }
            finally
            {
                await sharedBuffer.DisposeAsync();
                await quicStream.DisposeAsync();
            }
        }

        internal static void SetForwardedClient(DnsDatagram request, IPAddress forwardedClient)
        {
            if ((request is null) || (forwardedClient is null))
                return;

            _forwardedClients.AddOrUpdate(request, forwardedClient);
        }

        internal static IPAddress GetForwardedClient(DnsDatagram request)
        {
            if ((request is not null) && _forwardedClients.TryGetValue(request, out IPAddress forwardedClient))
                return forwardedClient;

            return null;
        }

        internal static bool SameAddress(IPAddress left, IPAddress right)
        {
            if (ReferenceEquals(left, right))
                return true;

            if ((left is null) || (right is null))
                return false;

            if (left.IsIPv4MappedToIPv6)
                left = left.MapToIPv4();

            if (right.IsIPv4MappedToIPv6)
                right = right.MapToIPv4();

            return left.Equals(right);
        }

        //RFC 2136 §2.2: map known conflict/policy rejects; leave operational faults as SERVFAIL
        static DnsResponseCode GetUpdateExceptionResponseCode(Exception ex)
        {
            string message = ex.Message;

            if (ex is InvalidOperationException)
            {
                //RRset coexistence conflicts
                if (message.Contains("CNAME record cannot exists", StringComparison.Ordinal) ||
                    message.Contains("Cannot add record: a CNAME", StringComparison.Ordinal) ||
                    message.Contains("Cannot set CNAME record at zone apex", StringComparison.Ordinal) ||
                    message.Contains("record already exists for the same name", StringComparison.Ordinal) ||
                    message.Contains("DNAME record cannot exist with an NS", StringComparison.Ordinal) ||
                    message.Contains("NS record cannot exist with a DNAME", StringComparison.Ordinal))
                    return DnsResponseCode.YXRRSet;

                //policy / structural rejects (not YXRRSet)
                if (message.Contains("Cannot set DNSSEC records", StringComparison.Ordinal) ||
                    message.Contains("Cannot add DNSSEC record", StringComparison.Ordinal) ||
                    message.Contains("Cannot delete DNSSEC records", StringComparison.Ordinal) ||
                    message.Contains("Cannot delete SOA record", StringComparison.Ordinal) ||
                    message.Contains("Cannot add record: use SetRecords()", StringComparison.Ordinal) ||
                    message.Contains("Cannot add record in ", StringComparison.Ordinal) ||
                    message.Contains("Cannot set DS record at zone apex", StringComparison.Ordinal) ||
                    message.Contains("record at zone apex", StringComparison.Ordinal))
                    return DnsResponseCode.Refused;

                if (message.Contains("Invalid SOA record", StringComparison.Ordinal))
                    return DnsResponseCode.FormatError;

                return DnsResponseCode.ServerFailure;
            }

            if (ex is DnsServerException)
            {
                //signing / transient operational faults stay SERVFAIL (check before broad "not supported")
                if (message.Contains("Please try again", StringComparison.Ordinal) ||
                    message.Contains("Cannot sign RRSet", StringComparison.Ordinal) ||
                    message.Contains("no private key", StringComparison.OrdinalIgnoreCase))
                    return DnsResponseCode.ServerFailure;

                if (message.Contains("TTL cannot be greater than SOA EXPIRE", StringComparison.Ordinal) ||
                    message.Contains("SOA RETRY cannot be greater than SOA REFRESH", StringComparison.Ordinal) ||
                    message.Contains("SOA REFRESH cannot be greater than SOA EXPIRE", StringComparison.Ordinal) ||
                    message.Contains("The record type is not supported", StringComparison.Ordinal) ||
                    message.Contains("the record does not exists to be updated", StringComparison.Ordinal) ||
                    message.Contains("disabling records in a signed zones is not supported", StringComparison.Ordinal))
                    return DnsResponseCode.Refused;

                return DnsResponseCode.ServerFailure;
            }

            return DnsResponseCode.ServerFailure;
        }

        internal static IPEndPoint LoggedEndPoint(IPEndPoint connection, IPAddress forwardedClient)
        {
            if ((connection is null) || (forwardedClient is null) || SameAddress(connection.Address, forwardedClient))
                return connection;

            return new IPEndPoint(forwardedClient, connection.Port);
        }

        internal static IPAddress SelectEcsClientAddress(IPAddress connectionAddress, EDnsClientSubnetOptionData ecs)
        {
            if (ecs is null)
                return connectionAddress;

            IPAddress claimed = null;

            switch (ecs.SourcePrefixLength)
            {
                case 32:
                    if (ecs.Family == EDnsClientSubnetAddressFamily.IPv4)
                        claimed = ecs.Address;

                    break;

                case 128:
                    if (ecs.Family == EDnsClientSubnetAddressFamily.IPv6)
                        claimed = ecs.Address;

                    break;
            }

            if (claimed is null)
                return connectionAddress;

            return SelectForwardedClientAddress(connectionAddress, claimed, true);
        }

        internal static bool IsRecursionAllowedFor(IPAddress connectionAddress, IPAddress forwardedClient, Func<IPAddress, bool> isAllowed)
        {
            if (connectionAddress is null)
                return (forwardedClient is null) || isAllowed(forwardedClient);

            if (!isAllowed(connectionAddress))
                return false;

            if ((forwardedClient is null) || SameAddress(connectionAddress, forwardedClient))
                return true;

            return isAllowed(forwardedClient);
        }

        internal static IPAddress SelectForwardedClientAddress(IPAddress connectionAddress, IPAddress headerAddress, bool trustHeader)
        {
            if ((connectionAddress is not null) && connectionAddress.IsIPv4MappedToIPv6)
                connectionAddress = connectionAddress.MapToIPv4();

            if ((headerAddress is not null) && headerAddress.IsIPv4MappedToIPv6)
                headerAddress = headerAddress.MapToIPv4();

            if (!trustHeader || (headerAddress is null))
                return connectionAddress;

            //loopback and unspecified addresses would skip rate limits and zone query access
            bool privilegedHeader = IPAddress.IsLoopback(headerAddress) || headerAddress.Equals(IPAddress.Any) || headerAddress.Equals(IPAddress.IPv6Any);
            bool localConnection = (connectionAddress is null) || IPAddress.IsLoopback(connectionAddress);
            if (privilegedHeader && !localConnection)
                return connectionAddress;

            return headerAddress;
        }

        internal async Task ProcessDoHRequestAsync(HttpContext context, CancellationToken cancellationToken)
        {
            IPEndPoint remoteEP = null;
            {
                try
                {
                    IPAddress remoteIP = context.Connection.RemoteIpAddress; //will be null for unix socket
                    if (remoteIP is not null)
                    {
                        if (remoteIP.IsIPv4MappedToIPv6)
                            remoteIP = remoteIP.MapToIPv4();

                        remoteEP = new IPEndPoint(remoteIP, context.Connection.RemotePort);
                    }
                }
                catch
                { }
            }

            DnsDatagram dnsRequest = null;
            IPAddress forwardedClient = null;

            try
            {
                HttpRequest request = context.Request;
                HttpResponse response = context.Response;

                if ((remoteEP is null) || NetworkAccessControl.IsAddressAllowed(remoteEP.Address, _dnsReverseProxyNetworkACL))
                {
                    IPAddress headerAddress = null;

                    //try to get client's actual IP from X-Real-IP header, if any
                    if (!string.IsNullOrEmpty(_dnsOverHttpRealIpHeader))
                    {
                        string xRealIp = context.Request.Headers[_dnsOverHttpRealIpHeader];
                        if (IPAddress.TryParse(xRealIp, out IPAddress address))
                            headerAddress = address;
                    }

                    IPAddress selected = SelectForwardedClientAddress(remoteEP?.Address, headerAddress, true);
                    if (remoteEP is null)
                        remoteEP = (selected is null) ? IPENDPOINT_ANY_0 : new IPEndPoint(selected, 0);
                    else if ((selected is not null) && !SameAddress(remoteEP.Address, selected))
                        forwardedClient = selected;
                }
                else
                {
                    if (!request.IsHttps)
                    {
                        //DNS-over-HTTP insecure protocol is intended to be used with an SSL terminated reverse proxy like nginx on private network
                        response.StatusCode = 403;
                        await response.WriteAsync("DNS-over-HTTPS (DoH) queries are supported only on HTTPS.", cancellationToken);
                        return;
                    }
                }

                if (HasQpmLimitExceeded(remoteEP.Address, DnsTransportProtocol.Tcp))
                {
                    _statsManager.QueueUpdate(null, remoteEP, DnsTransportProtocol.Https, null, true);

                    response.StatusCode = 429;
                    await response.WriteAsync("Too Many Requests", cancellationToken);
                    return;
                }

                switch (request.Method)
                {
                    case "GET":
                        string dnsRequestBase64Url = request.Query["dns"];

                        //RFC 8484 §4.1: a valid dns= query must not be redirected away for Accept quirks
                        if (_enableDnsOverHttpHelpRedirect && string.IsNullOrEmpty(dnsRequestBase64Url) && !AcceptsDnsMessageMediaType(request.Headers.Accept))
                        {
                            response.Redirect((request.IsHttps ? "https://" : "http://") + request.Headers.Host);
                            return;
                        }

                        if (string.IsNullOrEmpty(dnsRequestBase64Url))
                        {
                            response.StatusCode = 400;
                            await response.WriteAsync("Bad Request", cancellationToken);
                            return;
                        }

                        //convert from base64url to base64
                        dnsRequestBase64Url = dnsRequestBase64Url.Replace('-', '+');
                        dnsRequestBase64Url = dnsRequestBase64Url.Replace('_', '/');

                        //add padding
                        int x = dnsRequestBase64Url.Length % 4;
                        if (x > 0)
                            dnsRequestBase64Url = dnsRequestBase64Url.PadRight(dnsRequestBase64Url.Length - x + 4, '=');

                        byte[] dnsRequestData;

                        try
                        {
                            dnsRequestData = Convert.FromBase64String(dnsRequestBase64Url);
                        }
                        catch (FormatException)
                        {
                            response.StatusCode = 400;
                            await response.WriteAsync("Bad Request", cancellationToken);
                            return;
                        }

                        using (MemoryStream mS = new MemoryStream(dnsRequestData))
                        {
                            dnsRequest = DnsDatagram.ReadFrom(mS);
                            if (dnsRequest.ParsingException is not null)
                            {
                                response.StatusCode = 400;
                                await response.WriteAsync("Bad Request", cancellationToken);
                                return;
                            }

                            //inbound listener metadata (not an upstream); allow cleartext when the request itself is http
                            dnsRequest.SetMetadata(new NameServerAddress(new Uri(context.Request.GetDisplayUrl()), context.GetLocalIpAddress(), allowInsecureHttp: !request.IsHttps));
                        }

                        break;

                    case "POST":
                        if (!IsDnsMessageContentType(request.Headers.ContentType))
                        {
                            response.StatusCode = 415;
                            await response.WriteAsync("Unsupported Media Type", cancellationToken);
                            return;
                        }

                        using (MemoryStream mS = new MemoryStream(32))
                        {
                            try
                            {
                                await TechnitiumLibrary.TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                                {
                                    return request.Body.CopyToAsync(mS, 32, cancellationToken1);
                                }, _tcpReceiveTimeout, cancellationToken);
                            }
                            catch (OperationCanceledException)
                            {
                                //do not log receive timeout exception
                                return;
                            }

                            mS.Position = 0;
                            dnsRequest = DnsDatagram.ReadFrom(mS);
                            if (dnsRequest.ParsingException is not null)
                            {
                                response.StatusCode = 400;
                                await response.WriteAsync("Bad Request", cancellationToken);
                                return;
                            }

                            //inbound listener metadata (not an upstream); allow cleartext when the request itself is http
                            dnsRequest.SetMetadata(new NameServerAddress(new Uri(context.Request.GetDisplayUrl()), context.GetLocalIpAddress(), allowInsecureHttp: !request.IsHttps));
                        }

                        break;

                    default:
                        throw new InvalidOperationException();
                }

                SetForwardedClient(dnsRequest, forwardedClient);
                DnsDatagram dnsResponse = await ProcessRequestAsync(dnsRequest, remoteEP, DnsTransportProtocol.Https, IsRecursionAllowed(remoteEP.Address, forwardedClient));
                if (dnsResponse is null)
                {
                    //drop request
                    context.Connection.RequestClose();

                    _statsManager.QueueUpdate(null, remoteEP, DnsTransportProtocol.Https, null, false);
                    return;
                }

                using (MemoryStream mS = new MemoryStream(512))
                {
                    dnsResponse.WriteTo(mS);

                    mS.Position = 0;
                    response.ContentType = "application/dns-message";
                    response.ContentLength = mS.Length;

                    try
                    {
                        await TechnitiumLibrary.TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                        {
                            await using (Stream s = response.Body)
                            {
                                await mS.CopyToAsync(s, 512, cancellationToken1);
                            }
                        }, _tcpSendTimeout, cancellationToken);
                    }
                    catch (OperationCanceledException)
                    {
                        //do not log send timeout exception
                        return;
                    }
                }

                _queryLog?.Write(LoggedEndPoint(remoteEP, forwardedClient), DnsTransportProtocol.Https, dnsRequest, dnsResponse);
                _statsManager.QueueUpdate(dnsRequest, remoteEP, DnsTransportProtocol.Https, dnsResponse, false);
            }
            catch (EndOfStreamException)
            {
                //RFC 8484 §4.2.1: truncated wire messages are malformed requests
                if (context.Response.HasStarted == false)
                    context.Response.StatusCode = 400;
            }
            catch (IOException)
            {
                //ignore IO exceptions
            }
            catch (Exception ex)
            {
                if (dnsRequest is not null)
                    _queryLog?.Write(LoggedEndPoint(remoteEP, forwardedClient), DnsTransportProtocol.Https, dnsRequest, null);

                //RFC 8484 §4.2.1: malformed DNS messages are HTTP 400, not an empty 200
                if (context.Response.HasStarted == false)
                    context.Response.StatusCode = 400;

                _log.Write(remoteEP, DnsTransportProtocol.Https, ex);
            }
        }

        private bool IsRecursionAllowed(IPAddress remoteIP)
        {
            switch (_recursion)
            {
                case DnsServerRecursion.Allow:
                    return true;

                case DnsServerRecursion.AllowOnlyForPrivateNetworks:
                    switch (remoteIP.AddressFamily)
                    {
                        case AddressFamily.InterNetwork:
                        case AddressFamily.InterNetworkV6:
                            return NetUtilities.IsPrivateIP(remoteIP);

                        default:
                            return false;
                    }

                case DnsServerRecursion.UseSpecifiedNetworkACL:
                    return NetworkAccessControl.IsAddressAllowed(remoteIP, _recursionNetworkACL, true);

                default:
                    return false;
            }
        }

        private bool IsRecursionAllowed(IPAddress connectionAddress, IPAddress forwardedClient)
        {
            return IsRecursionAllowedFor(connectionAddress, forwardedClient, IsRecursionAllowed);
        }

        internal async Task<DnsDatagram> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed)
        {
            //drop QR=1 before any reply path (FORMERR/BADCOOKIE/BADVERS/REFUSED) to avoid response-to-response loops
            if (request.IsResponse)
                return null;

            foreach (IDnsRequestController requestController in _dnsApplicationManager.DnsRequestControllers)
            {
                try
                {
                    DnsRequestControllerAction action = await requestController.GetRequestActionAsync(request, remoteEP, protocol);
                    switch (action)
                    {
                        case DnsRequestControllerAction.DropSilently:
                            return null; //drop request

                        case DnsRequestControllerAction.DropWithRefused:
                            return CreateEarlyExitResponse(request, remoteEP, protocol, isRecursionAllowed, DnsOpcode.StandardQuery, DnsResponseCode.Refused); //drop request with refused
                    }
                }
                catch (Exception ex)
                {
                    _log.Write(remoteEP, protocol, ex);
                }
            }

            if (request.ParsingException is not null)
            {
                //format error
                if (request.ParsingException is not IOException)
                    _log.Write(remoteEP, protocol, request.ParsingException);

                //format error response
                return CreateEarlyExitResponse(request, remoteEP, protocol, isRecursionAllowed, request.OPCODE, DnsResponseCode.FormatError);
            }

            //check for invalid domain name
            foreach (DnsQuestionRecord question in request.Question)
            {
                if (!DnsClient.IsDomainNameValid(question.Name))
                    return CreateEarlyExitResponse(request, remoteEP, protocol, isRecursionAllowed, request.OPCODE, DnsResponseCode.FormatError);
            }

            if (request.EDNS is not null)
            {
                if (request.EDNS.Version != 0)
                    return CreateEarlyExitResponse(request, remoteEP, protocol, isRecursionAllowed, request.OPCODE, DnsResponseCode.BADVERS);

                //COOKIE checks apply with or without TSIG (RFC 7873)
                switch (DnsCookies.Inspect(request.EDNS, remoteEP.Address, _dnsCookieSecret, out _, out byte[] cookieOption))
                {
                    case DnsCookies.CookieCheck.Malformed:
                        return CreateEarlyExitResponse(request, remoteEP, protocol, isRecursionAllowed, request.OPCODE, DnsResponseCode.FormatError);

                    case DnsCookies.CookieCheck.BadCookie:
                        //RFC 7873 §5.2.3: over TCP/DoT/DoH, process the query and return a fresh cookie
                        //UdpProxy is still UDP on the wire from the client's perspective
                        if ((protocol == DnsTransportProtocol.Udp) || (protocol == DnsTransportProtocol.UdpProxy))
                            return CreateEarlyExitResponse(request, remoteEP, protocol, isRecursionAllowed, request.OPCODE, DnsResponseCode.BADCOOKIE, [DnsCookies.ToOption(cookieOption)]);

                        break;
                }
            }

            if (request.IsSigned)
            {
                if (!request.VerifySignedRequest(_tsigKeys, out DnsDatagram unsignedRequest, out DnsDatagram errorResponse, out string verifiedKeyName))
                {
                    _log.Write(remoteEP, protocol, "DNS Server received a request that failed TSIG signature verification (RCODE: " + errorResponse.RCODE + "; TSIG Error: " + errorResponse.TsigError + ")");

                    errorResponse.Tag = DnsServerResponseType.Authoritative;
                    //already TSIG-signed error: cannot alter OPT without invalidating the MAC
                    return errorResponse;
                }

                DnsDatagram unsignedResponse = await ProcessQueryAsync(unsignedRequest, remoteEP, protocol, isRecursionAllowed, false, _clientTimeout, verifiedKeyName);
                if (unsignedResponse is null)
                    return null;

                unsignedResponse = await PostProcessQueryAsync(request, remoteEP, protocol, unsignedResponse);
                if (unsignedResponse is null)
                    return null;

                //pad before TSIG so the MAC covers the final OPT; reserve the on-wire TSIG trailer for 468-byte alignment
                int tsigTrailer = 0;
                if (RequestHasPaddingOption(request) && IsEncryptedDnsTransport(protocol))
                    tsigTrailer = MeasureTsigResponseTrailerLength(unsignedResponse, request, _tsigKeys);

                unsignedResponse = MaybeApplyEdnsResponsePadding(request, unsignedResponse, protocol, tsigTrailer);

                //multi-message XFR: defer TSIG to the stream writer so each Time Signed is fresh at send (RFC 8945 / MaxTsigFudge)
                if ((unsignedResponse.NextDatagram is not null) && unsignedResponse.IsZoneTransfer)
                    return unsignedResponse;

                return unsignedResponse.SignResponse(request, _tsigKeys);
            }

            DnsDatagram response = await ProcessQueryAsync(request, remoteEP, protocol, isRecursionAllowed, false, _clientTimeout, null);
            if (response is null)
                return null;

            response = await PostProcessQueryAsync(request, remoteEP, protocol, response);
            return MaybeApplyEdnsResponsePadding(request, response, protocol);
        }

        private async Task<DnsDatagram> PostProcessQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, DnsDatagram response)
        {
            foreach (IDnsPostProcessor postProcessor in _dnsApplicationManager.DnsPostProcessors)
            {
                try
                {
                    response = await postProcessor.PostProcessAsync(request, remoteEP, protocol, response);
                    if (response is null)
                        return null; //drop request
                }
                catch (Exception ex)
                {
                    _log.Write(remoteEP, protocol, ex);

                    //a failed filter must not return the records it was supposed to inspect
                    return ServerFailure(request, response.RecursionAvailable, ex, response.Tag);
                }
            }

            if (request.EDNS is null)
            {
                if (response.EDNS is not null)
                    response = WithoutEdnsKeepingFailureReason(response);

                return response;
            }

            //multi-message XFR: still attach COOKIE/DO on the first message (Clone preserves NextDatagram)

            List<EDnsOption> options = new List<EDnsOption>();

            if (response.EDNS?.Options is not null)
            {
                foreach (EDnsOption option in response.EDNS.Options)
                {
                    if ((option.Code == EDnsOptionCode.COOKIE) || (option.Code == EDnsOptionCode.PADDING))
                        continue;

                    options.Add(option);
                }
            }

            EDnsClientSubnetOptionData requestECS = request.GetEDnsClientSubnetOption(true);
            if ((requestECS is not null) && !ContainsOption(options, EDnsOptionCode.EDNS_CLIENT_SUBNET))
                options.Add(EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(requestECS.SourcePrefixLength, 0, requestECS.Address));

            DnsCookies.CookieCheck cookieCheck = DnsCookies.Inspect(request.EDNS, remoteEP.Address, _dnsCookieSecret, out _, out byte[] cookieOption);
            if ((cookieOption is not null) && ((cookieCheck == DnsCookies.CookieCheck.ClientOnly) || (cookieCheck == DnsCookies.CookieCheck.Valid) || (cookieCheck == DnsCookies.CookieCheck.BadCookie)))
                options.Add(DnsCookies.ToOption(cookieOption));

            IReadOnlyList<EDnsOption> finalOptions = options.Count == 0 ? null : options;
            ushort udpPayloadSize = response.EDNS is null ? _udpPayloadSize : response.EDNS.UdpPayloadSize;
            //RFC 3225: echo DO from the query; do not inherit a cleared DO from unsigned/app replies
            EDnsHeaderFlags ednsFlags = request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None;

            DnsDatagram ednsResponse;

            if (response.EDNS is not null)
            {
                ednsResponse = response.CloneWithEDns(udpPayloadSize, response.EDNS.ExtendedRCODE, response.EDNS.Version, ednsFlags, finalOptions);
            }
            else if (response.Additional.Count == 0)
            {
                ednsResponse = response.Clone(null, null, [DnsDatagramEdns.GetOPTFor(udpPayloadSize, response.RCODE, 0, ednsFlags, finalOptions)]);
            }
            else
            {
                DnsResourceRecord[] newAdditional = new DnsResourceRecord[response.Additional.Count + 1];

                for (int i = 0; i < response.Additional.Count; i++)
                    newAdditional[i] = response.Additional[i];

                newAdditional[response.Additional.Count] = DnsDatagramEdns.GetOPTFor(udpPayloadSize, response.RCODE, 0, ednsFlags, finalOptions);

                ednsResponse = response.Clone(null, null, newAdditional);
            }

            //padding is applied in ProcessRequestAsync after PostProcess (and before TSIG) so trailers stay aligned
            return ednsResponse;
        }

        static bool ContainsOption(IReadOnlyList<EDnsOption> options, EDnsOptionCode code)
        {
            foreach (EDnsOption option in options)
            {
                if (option.Code == code)
                    return true;
            }

            return false;
        }

        private async Task<DnsDatagram> ProcessQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, bool skipDnsAppAuthoritativeRequestHandlers, int clientTimeout, string tsigAuthenticatedKeyName)
        {
            if (request.IsResponse)
                return null; //drop response datagram to avoid loops in rare scenarios

            switch (request.OPCODE)
            {
                case DnsOpcode.StandardQuery:
                    if (request.Question.Count != 1)
                    {
                        //RFC 7873 §5.4: a query with QDCOUNT=0 and a client cookie gets NOERROR + server cookie
                        if ((request.Question.Count == 0) && (request.EDNS is not null))
                        {
                            DnsCookies.CookieCheck cookieCheck = DnsCookies.Inspect(request.EDNS, remoteEP.Address, _dnsCookieSecret, out _, out _);
                            if ((cookieCheck == DnsCookies.CookieCheck.ClientOnly) || (cookieCheck == DnsCookies.CookieCheck.Valid))
                                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, null, null, _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };
                        }

                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };
                    }

                    if (request.Question[0].Class != DnsClass.IN)
                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };

                    try
                    {
                        DnsQuestionRecord question = request.Question[0];

                        switch (question.Type)
                        {
                            case DnsResourceRecordType.AXFR:
                                //UDP/UdpProxy cannot stream AXFR; DoH WriteTo emits only the first message of a split chain
                                if ((protocol == DnsTransportProtocol.Udp) || (protocol == DnsTransportProtocol.UdpProxy) || (protocol == DnsTransportProtocol.Https) || (protocol == DnsTransportProtocol.HttpsJson))
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };

                                return await ProcessZoneTransferQueryAsync(request, remoteEP, protocol, tsigAuthenticatedKeyName);

                            case DnsResourceRecordType.IXFR:
                                if ((protocol == DnsTransportProtocol.Https) || (protocol == DnsTransportProtocol.HttpsJson))
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };

                                return await ProcessZoneTransferQueryAsync(request, remoteEP, protocol, tsigAuthenticatedKeyName);

                            case DnsResourceRecordType.FWD:
                            case DnsResourceRecordType.APP:
                            case DnsResourceRecordType.CHILD_NS:
                            case DnsResourceRecordType.PARENT_NS:
                                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NotSupported, null))]) { Tag = DnsServerResponseType.Authoritative };

                            case DnsResourceRecordType.OPT:
                            case DnsResourceRecordType.TSIG:
                            case DnsResourceRecordType.NXNAME:
                                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.InvalidQueryType, null))]) { Tag = DnsServerResponseType.Authoritative };
                        }

                        //query authoritative zone
                        DnsDatagram response = await ProcessAuthoritativeQueryAsync(request, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers);
                        if (response is not null)
                            return response;

                        if (!request.RecursionDesired || !isRecursionAllowed)
                            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };

                        //do recursive query
                        return await ProcessRecursiveQueryAsync(request, remoteEP, protocol, null, _dnssecValidation, skipDnsAppAuthoritativeRequestHandlers, clientTimeout);
                    }
                    catch (InvalidDomainNameException)
                    {
                        //format error response
                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };
                    }
                    catch (TimeoutException ex)
                    {
                        DnsDatagram response = ServerFailure(request, isRecursionAllowed, ex, DnsServerResponseType.Authoritative);

                        _log.Write(remoteEP, protocol, request, response);
                        _log.Write(remoteEP, protocol, ex);

                        return response;
                    }
                    catch (Exception ex)
                    {
                        _log.Write(remoteEP, protocol, ex);

                        return ServerFailure(request, isRecursionAllowed, ex, DnsServerResponseType.Authoritative);
                    }

                case DnsOpcode.Notify:
                    return await ProcessNotifyQueryAsync(request, remoteEP, protocol, tsigAuthenticatedKeyName);

                case DnsOpcode.Update:
                    try
                    {
                        return await ProcessUpdateQueryAsync(request, remoteEP, protocol, tsigAuthenticatedKeyName);
                    }
                    catch (Exception ex)
                    {
                        _log.Write(remoteEP, protocol, ex);

                        DnsResponseCode updateRcode = GetUpdateExceptionResponseCode(ex);
                        if (updateRcode != DnsResponseCode.ServerFailure)
                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, updateRcode, request.Question) { Tag = DnsServerResponseType.Authoritative };

                        return ServerFailure(request, false, ex, DnsServerResponseType.Authoritative);
                    }

                default:
                    return new DnsDatagram(request.Identifier, true, request.OPCODE, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NotImplemented, request.Question, null, null, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None) { Tag = DnsServerResponseType.Authoritative };
            }
        }

        internal static bool IsUpdatePolicyPermitted(string recordName, DnsResourceRecordType recordType, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>> policyMap)
        {
            if ((recordName is null) || (policyMap is null))
                return false;

            foreach (KeyValuePair<string, IReadOnlyList<DnsResourceRecordType>> policy in policyMap)
            {
                if (policy.Value is null)
                    continue;

                if (
                      recordName.Equals(policy.Key, StringComparison.OrdinalIgnoreCase) ||
                      (policy.Key.StartsWith("*.", StringComparison.Ordinal) && recordName.EndsWith(policy.Key.Substring(1), StringComparison.OrdinalIgnoreCase))
                   )
                {
                    foreach (DnsResourceRecordType allowedType in policy.Value)
                    {
                        if ((allowedType == DnsResourceRecordType.ANY) || (allowedType == recordType))
                            return true;
                    }
                }
            }

            return false;
        }

        internal static bool IsUpdateMessagePermitted(IReadOnlyList<DnsResourceRecord> prerequisites, IReadOnlyList<DnsResourceRecord> updates, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>> policyMap)
        {
            return SectionPermitted(prerequisites, policyMap) && SectionPermitted(updates, policyMap);

            static bool SectionPermitted(IReadOnlyList<DnsResourceRecord> records, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>> policyMap)
            {
                if (records is null)
                    return true;

                foreach (DnsResourceRecord record in records)
                {
                    if (!IsUpdatePolicyPermitted(record.Name, record.Type, policyMap))
                        return false;
                }

                return true;
            }
        }

        private async Task<DnsDatagram> ProcessNotifyQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, string tsigAuthenticatedKeyName)
        {
            if ((request.Question.Count != 1) || (request.Question[0].Type != DnsResourceRecordType.SOA))
                return new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

            AuthZoneInfo zoneInfo = _authZoneManager.GetAuthZoneInfo(request.Question[0].Name);
            if ((zoneInfo is null) || ((zoneInfo.Type != AuthZoneType.Secondary) && (zoneInfo.Type != AuthZoneType.SecondaryForwarder) && (zoneInfo.Type != AuthZoneType.SecondaryCatalog)) || zoneInfo.Disabled)
                return new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };

            SecondaryCatalogZone secondaryCatalogZone = zoneInfo.ApexZone.SecondaryCatalogZone;

            async Task<bool> RemoteVerifiedAsync(IPAddress remoteAddress)
            {
                if (_notifyAllowedNetworks is not null)
                {
                    foreach (NetworkAddress notifyAllowedNetwork in _notifyAllowedNetworks)
                    {
                        if (notifyAllowedNetwork.Contains(remoteAddress))
                            return true;
                    }
                }

                IReadOnlyList<NameServerAddress> primaryNameServerAddresses;

                if ((secondaryCatalogZone is not null) && !zoneInfo.OverrideCatalogPrimaryNameServers)
                    primaryNameServerAddresses = await zoneInfo.ApexZone.GetResolvedNameServerAddressesAsync(secondaryCatalogZone.PrimaryNameServerAddresses);
                else
                    primaryNameServerAddresses = await zoneInfo.ApexZone.GetResolvedPrimaryNameServerAddressesAsync();

                foreach (NameServerAddress primaryNameServer in primaryNameServerAddresses)
                {
                    if (SameAddress(primaryNameServer.IPEndPoint.Address, remoteAddress))
                        return true;
                }

                return false;
            }

            if (!await RemoteVerifiedAsync(remoteEP.Address))
            {
                _log.Write(remoteEP, protocol, "DNS Server refused a NOTIFY request since the request IP address was not recognized by the secondary zone: " + zoneInfo.DisplayName);

                return new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };
            }

            string expectedNotifyTsigKeyName;
            if ((secondaryCatalogZone is not null) && !zoneInfo.OverrideCatalogPrimaryNameServers)
                expectedNotifyTsigKeyName = secondaryCatalogZone.PrimaryZoneTransferTsigKeyName;
            else
                expectedNotifyTsigKeyName = zoneInfo.PrimaryZoneTransferTsigKeyName;

            if (!string.IsNullOrEmpty(expectedNotifyTsigKeyName))
            {
                expectedNotifyTsigKeyName = SecondaryZone.NormalizeZoneTransferTsigKeyName(expectedNotifyTsigKeyName);
                string actualNotifyTsigKeyName = string.IsNullOrEmpty(tsigAuthenticatedKeyName) ? null : SecondaryZone.NormalizeZoneTransferTsigKeyName(tsigAuthenticatedKeyName);

                if (string.IsNullOrEmpty(actualNotifyTsigKeyName) || !expectedNotifyTsigKeyName.Equals(actualNotifyTsigKeyName, StringComparison.Ordinal))
                {
                    _log.Write(remoteEP, protocol, "DNS Server refused a NOTIFY request due to TSIG authentication failure for secondary zone: " + zoneInfo.DisplayName);

                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NotAuth, request.Question) { Tag = DnsServerResponseType.Authoritative };
                }
            }

            _log.Write(remoteEP, protocol, "DNS Server received a NOTIFY request for secondary zone: " + zoneInfo.DisplayName);

            if ((request.Answer.Count > 0) && (request.Answer[0].Type == DnsResourceRecordType.SOA))
            {
                IReadOnlyList<DnsResourceRecord> localSoaRecords = zoneInfo.ApexZone.GetRecords(DnsResourceRecordType.SOA);
                uint localSerial = (localSoaRecords[0].RDATA as DnsSOARecordData).Serial;
                uint notifySerial = (request.Answer[0].RDATA as DnsSOARecordData).Serial;

                //expired / never-transferred secondary must still refresh; a live serial 0 uses RFC 1982
                bool forceRefresh = (zoneInfo.ApexZone is SecondaryZone secondaryZone) && secondaryZone.IsExpired;

                if (!forceRefresh && !DnsSOARecordData.IsZoneUpdateAvailable(localSerial, notifySerial))
                {
                    //no update was available
                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                }
            }

            zoneInfo.TriggerRefresh();
            return new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question) { Tag = DnsServerResponseType.Authoritative };
        }

        private async Task<DnsDatagram> ProcessUpdateQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, string tsigAuthenticatedKeyName)
        {
            if ((request.Question.Count != 1) || (request.Question[0].Type != DnsResourceRecordType.SOA))
                return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

            if (request.Question[0].Class != DnsClass.IN)
                return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NotAuth, request.Question) { Tag = DnsServerResponseType.Authoritative };

            //RFC 2136 §3.1.1 / §3.2.1: ZNAME must be the zone apex, not a name inside the zone
            AuthZoneInfo zoneInfo = _authZoneManager.GetAuthZoneInfo(request.Question[0].Name);
            if ((zoneInfo is null) || zoneInfo.Disabled)
                return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NotAuth, request.Question) { Tag = DnsServerResponseType.Authoritative };

            _log.Write(remoteEP, protocol, "DNS Server received a zone UPDATE request for zone: " + zoneInfo.DisplayName);

            async Task<bool> IsZoneNameServerAllowedAsync()
            {
                IPAddress remoteAddress = remoteEP.Address;
                IReadOnlyList<NameServerAddress> secondaryNameServers = await zoneInfo.ApexZone.GetResolvedSecondaryNameServerAddressesAsync();

                foreach (NameServerAddress secondaryNameServer in secondaryNameServers)
                {
                    if (SameAddress(secondaryNameServer.IPEndPoint.Address, remoteAddress))
                        return true;
                }

                return false;
            }

            async Task<bool> IsUpdatePermittedAsync()
            {
                bool isUpdateAllowed;

                switch (zoneInfo.Update)
                {
                    case AuthZoneUpdate.Allow:
                        isUpdateAllowed = true;
                        break;

                    case AuthZoneUpdate.AllowOnlyZoneNameServers:
                        isUpdateAllowed = await IsZoneNameServerAllowedAsync();
                        break;

                    case AuthZoneUpdate.UseSpecifiedNetworkACL:
                        isUpdateAllowed = NetworkAccessControl.IsAddressAllowed(remoteEP.Address, zoneInfo.UpdateNetworkACL);
                        break;

                    case AuthZoneUpdate.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                        isUpdateAllowed = NetworkAccessControl.IsAddressAllowed(remoteEP.Address, zoneInfo.UpdateNetworkACL) || await IsZoneNameServerAllowedAsync();
                        break;

                    case AuthZoneUpdate.Deny:
                    default:
                        isUpdateAllowed = false;
                        break;
                }

                if (!isUpdateAllowed)
                {
                    _log.Write(remoteEP, protocol, "DNS Server refused a zone UPDATE request since the request IP address is not allowed by the zone: " + zoneInfo.DisplayName);

                    return false;
                }

                //check security policies
                if ((zoneInfo.UpdateSecurityPolicies is not null) && (zoneInfo.UpdateSecurityPolicies.Count > 0))
                {
                    if ((tsigAuthenticatedKeyName is null) || !zoneInfo.UpdateSecurityPolicies.TryGetValue(tsigAuthenticatedKeyName.ToLowerInvariant(), out IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>> policyMap))
                    {
                        _log.Write(remoteEP, protocol, "DNS Server refused a zone UPDATE request since the request is missing TSIG auth required by the zone: " + zoneInfo.DisplayName);

                        return false;
                    }

                    //prerequisites can name other records, so they follow the same policy as the update
                    if (!IsSectionPermitted(request.Answer) || !IsSectionPermitted(request.Authority))
                        return false;

                    bool IsSectionPermitted(IReadOnlyList<DnsResourceRecord> records)
                    {
                        if (records is null)
                            return true;

                        foreach (DnsResourceRecord record in records)
                        {
                            if (IsUpdatePolicyPermitted(record.Name, record.Type, policyMap))
                                continue;

                            _log.Write(remoteEP, protocol, "DNS Server refused a zone UPDATE request [" + record.Name.ToLowerInvariant() + " " + record.Type.ToString() + " " + record.Class.ToString() + "] due to Dynamic Updates Security Policy for zone: " + zoneInfo.DisplayName);

                            return false;
                        }

                        return true;
                    }
                }

                return true;
            }

            switch (zoneInfo.Type)
            {
                case AuthZoneType.Primary:
                case AuthZoneType.Forwarder:
                    //update
                    {
                        //refuse before prerequisites so a denied client cannot learn which names exist
                        if (!await IsUpdatePermittedAsync())
                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };

                        //serialize zone UPDATEs so atomic serial/NOTIFY depth cannot interleave
                        await zoneInfo.ApexZone.EnterUpdateAsync();
                        try
                        {
                        //process prerequisite section
                        {
                            Dictionary<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> temp = new Dictionary<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>>();

                            foreach (DnsResourceRecord prRecord in request.Answer)
                            {
                                if (prRecord.TTL != 0)
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                AuthZoneInfo prAuthZoneInfo = _authZoneManager.FindAuthZoneInfo(prRecord.Name);
                                if ((prAuthZoneInfo is null) || !prAuthZoneInfo.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase))
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NotZone, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                if (prRecord.Class == DnsClass.ANY)
                                {
                                    if (prRecord.RDATA.RDLENGTH != 0)
                                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                    if (prRecord.Type == DnsResourceRecordType.ANY)
                                    {
                                        //check if name is in use
                                        if (!_authZoneManager.EnabledNameExists(zoneInfo.Name, prRecord.Name))
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NxDomain, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                    else
                                    {
                                        //check if RRSet exists (value independent)
                                        IReadOnlyList<DnsResourceRecord> rrset = _authZoneManager.GetEnabledRecords(zoneInfo.Name, prRecord.Name, prRecord.Type);
                                        if (rrset.Count == 0)
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NXRRSet, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                }
                                else if (prRecord.Class == DnsClass.NONE)
                                {
                                    if (prRecord.RDATA.RDLENGTH != 0)
                                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                    if (prRecord.Type == DnsResourceRecordType.ANY)
                                    {
                                        //check if name is not in use
                                        if (_authZoneManager.EnabledNameExists(zoneInfo.Name, prRecord.Name))
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.YXDomain, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                    else
                                    {
                                        //check if RRSet does not exists
                                        IReadOnlyList<DnsResourceRecord> rrset = _authZoneManager.GetEnabledRecords(zoneInfo.Name, prRecord.Name, prRecord.Type);
                                        if (rrset.Count > 0)
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.YXRRSet, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                }
                                else if (prRecord.Class == request.Question[0].Class)
                                {
                                    //check if RRSet exists (value dependent)
                                    //add to temp for later comparison
                                    string recordName = prRecord.Name.ToLowerInvariant();

                                    if (!temp.TryGetValue(recordName, out Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry))
                                    {
                                        rrsetEntry = new Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>();
                                        temp.Add(recordName, rrsetEntry);
                                    }

                                    if (!rrsetEntry.TryGetValue(prRecord.Type, out List<DnsResourceRecord> rrset))
                                    {
                                        rrset = new List<DnsResourceRecord>();
                                        rrsetEntry.Add(prRecord.Type, rrset);
                                    }

                                    rrset.Add(prRecord);
                                }
                                else
                                {
                                    //FORMERR
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                }
                            }

                            //compare collected RRSets in temp
                            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> zoneEntry in temp)
                            {
                                foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrsetEntry in zoneEntry.Value)
                                {
                                    List<DnsResourceRecord> prRRSet = rrsetEntry.Value;
                                    IReadOnlyList<DnsResourceRecord> rrset = _authZoneManager.GetEnabledRecords(zoneInfo.Name, zoneEntry.Key, rrsetEntry.Key);

                                    //check if RRSet exists (value dependent)
                                    //compare RRSets

                                    if (prRRSet.Count != rrset.Count)
                                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NXRRSet, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                    foreach (DnsResourceRecord prRecord in prRRSet)
                                    {
                                        bool found = false;

                                        foreach (DnsResourceRecord record in rrset)
                                        {
                                            if (
                                                prRecord.Name.Equals(record.Name, StringComparison.OrdinalIgnoreCase) &&
                                                (prRecord.Class == record.Class) &&
                                                (prRecord.Type == record.Type) &&
                                                prRecord.RDATA.Equals(record.RDATA)
                                               )
                                            {
                                                found = true;
                                                break;
                                            }
                                        }

                                        if (!found)
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NXRRSet, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                }
                            }
                        }

                        //process update section
                        {
                            //prescan
                            foreach (DnsResourceRecord uRecord in request.Authority)
                            {
                                AuthZoneInfo prAuthZoneInfo = _authZoneManager.FindAuthZoneInfo(uRecord.Name);
                                if ((prAuthZoneInfo is null) || !prAuthZoneInfo.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase))
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NotZone, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                if (uRecord.Class == request.Question[0].Class)
                                {
                                    if (uRecord.RDATA.RDLENGTH == 0) //RDATA must be present to add record
                                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                    switch (uRecord.Type)
                                    {
                                        case DnsResourceRecordType.ANY:
                                        case DnsResourceRecordType.AXFR:
                                        case DnsResourceRecordType.MAILA:
                                        case DnsResourceRecordType.MAILB:
                                        case DnsResourceRecordType.IXFR:
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                }
                                else if (uRecord.Class == DnsClass.ANY)
                                {
                                    if ((uRecord.TTL != 0) || (uRecord.RDATA.RDLENGTH != 0))
                                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                    switch (uRecord.Type)
                                    {
                                        case DnsResourceRecordType.AXFR:
                                        case DnsResourceRecordType.MAILA:
                                        case DnsResourceRecordType.MAILB:
                                        case DnsResourceRecordType.IXFR:
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                }
                                else if (uRecord.Class == DnsClass.NONE)
                                {
                                    if ((uRecord.TTL != 0) || (uRecord.RDATA.RDLENGTH == 0)) //RDATA must be present for deletion
                                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };

                                    switch (uRecord.Type)
                                    {
                                        case DnsResourceRecordType.ANY:
                                        case DnsResourceRecordType.AXFR:
                                        case DnsResourceRecordType.MAILA:
                                        case DnsResourceRecordType.MAILB:
                                        case DnsResourceRecordType.IXFR:
                                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                    }
                                }
                                else
                                {
                                    //FORMERR
                                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                                }
                            }

                            //update
                            Dictionary<string, Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> originalRRSets = new Dictionary<string, Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>>(StringComparer.OrdinalIgnoreCase);

                            void AddToOriginalRRSets(string domain, DnsResourceRecordType type, IReadOnlyList<DnsResourceRecord> existingRRSet)
                            {
                                if (!originalRRSets.TryGetValue(domain, out Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> originalRRSetEntries))
                                {
                                    originalRRSetEntries = new Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>();
                                    originalRRSets.Add(domain, originalRRSetEntries);
                                }

                                originalRRSetEntries.TryAdd(type, existingRRSet);
                            }

                            void RevertOriginalRRSets()
                            {
                                foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>>> originalRRSetEntries in originalRRSets)
                                {
                                    foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> originalRRSet in originalRRSetEntries.Value)
                                    {
                                        if (originalRRSet.Value.Count == 0)
                                            _authZoneManager.DeleteRecords(zoneInfo.Name, originalRRSetEntries.Key, originalRRSet.Key);
                                        else
                                            _authZoneManager.SetRecords(zoneInfo.Name, originalRRSet.Value);
                                    }
                                }
                            }

                            DnsDatagram FailUpdate(DnsResponseCode rcode)
                            {
                                RevertOriginalRRSets();
                                zoneInfo.ApexZone.AbortAtomicUpdate();
                                return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, rcode, request.Question) { Tag = DnsServerResponseType.Authoritative };
                            }

                            zoneInfo.ApexZone.BeginAtomicUpdate();

                            try
                            {
                                foreach (DnsResourceRecord uRecord in request.Authority)
                                {
                                    if (uRecord.Class == request.Question[0].Class)
                                    {
                                        //Add to an RRset
                                        if (uRecord.Type == DnsResourceRecordType.CNAME)
                                        {
                                            //include disabled RRsets — AuthZone.SetRecords rejects coexistence and would otherwise become SERVFAIL
                                            if (_authZoneManager.NameExists(zoneInfo.Name, uRecord.Name) && (_authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, DnsResourceRecordType.CNAME).Count == 0))
                                            {
                                                //current name exists and has non-CNAME records so cannot add CNAME record
                                                return FailUpdate(DnsResponseCode.YXRRSet);
                                            }

                                            IReadOnlyList<DnsResourceRecord> existingRRSet = _authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);
                                            AddToOriginalRRSets(uRecord.Name, uRecord.Type, existingRRSet);

                                            GenericRecordInfo recordInfo = uRecord.GetAuthGenericRecordInfo();
                                            recordInfo.LastModified = DateTime.UtcNow;
                                            recordInfo.Comments = "Via Dynamic Updates (RFC 2136)" + (string.IsNullOrEmpty(tsigAuthenticatedKeyName) ? "" : " using key '" + tsigAuthenticatedKeyName + "'") + " from '" + remoteEP.ToString() + "'";

                                            _authZoneManager.SetRecord(zoneInfo.Name, uRecord);
                                        }
                                        else if (uRecord.Type == DnsResourceRecordType.DNAME)
                                        {
                                            if (!uRecord.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase) && (_authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, DnsResourceRecordType.NS).Count > 0))
                                            {
                                                return FailUpdate(DnsResponseCode.YXRRSet);
                                            }

                                            if (_authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, DnsResourceRecordType.CNAME).Count > 0)
                                            {
                                                //CNAME exclusivity also covers DNAME (RFC 6672 section 2.3 / RFC 2136 YXRRSet); include disabled
                                                return FailUpdate(DnsResponseCode.YXRRSet);
                                            }

                                            IReadOnlyList<DnsResourceRecord> existingRRSet = _authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);
                                            AddToOriginalRRSets(uRecord.Name, uRecord.Type, existingRRSet);

                                            GenericRecordInfo recordInfo = uRecord.GetAuthGenericRecordInfo();
                                            recordInfo.LastModified = DateTime.UtcNow;
                                            recordInfo.Comments = "Via Dynamic Updates (RFC 2136)" + (string.IsNullOrEmpty(tsigAuthenticatedKeyName) ? "" : " using key '" + tsigAuthenticatedKeyName + "'") + " from '" + remoteEP.ToString() + "'";

                                            _authZoneManager.SetRecord(zoneInfo.Name, uRecord);
                                        }
                                        else if (uRecord.Type == DnsResourceRecordType.SOA)
                                        {
                                            //RFC 2136 §3.4.2.2: SOA updates are only valid at the zone apex
                                            if (!uRecord.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase))
                                                return FailUpdate(DnsResponseCode.FormatError);

                                            IReadOnlyList<DnsResourceRecord> existingRRSet = _authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);
                                            AddToOriginalRRSets(uRecord.Name, uRecord.Type, existingRRSet);

                                            SOARecordInfo recordInfo = uRecord.GetAuthSOARecordInfo();
                                            if (existingRRSet.Count > 0)
                                                recordInfo.UseSoaSerialDateScheme = existingRRSet[0].GetAuthSOARecordInfo().UseSoaSerialDateScheme;

                                            recordInfo.LastModified = DateTime.UtcNow;
                                            recordInfo.Comments = "Via Dynamic Updates (RFC 2136)" + (string.IsNullOrEmpty(tsigAuthenticatedKeyName) ? "" : " using key '" + tsigAuthenticatedKeyName + "'") + " from '" + remoteEP.ToString() + "'";

                                            _authZoneManager.SetRecord(zoneInfo.Name, uRecord);
                                        }
                                        else
                                        {
                                            if (_authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, DnsResourceRecordType.CNAME).Count > 0)
                                            {
                                                //current name contains CNAME (including disabled) so cannot add non-CNAME record
                                                return FailUpdate(DnsResponseCode.YXRRSet);
                                            }

                                            if ((uRecord.Type == DnsResourceRecordType.NS) && !uRecord.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase) && (_authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, DnsResourceRecordType.DNAME).Count > 0))
                                            {
                                                return FailUpdate(DnsResponseCode.YXRRSet);
                                            }

                                            IReadOnlyList<DnsResourceRecord> existingRRSet = _authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);
                                            AddToOriginalRRSets(uRecord.Name, uRecord.Type, existingRRSet);

                                            if (uRecord.Type == DnsResourceRecordType.NS)
                                                uRecord.SyncGlueRecords(request.Additional);

                                            GenericRecordInfo recordInfo = uRecord.GetAuthGenericRecordInfo();
                                            recordInfo.LastModified = DateTime.UtcNow;
                                            recordInfo.Comments = "Via Dynamic Updates (RFC 2136)" + (string.IsNullOrEmpty(tsigAuthenticatedKeyName) ? "" : " using key '" + tsigAuthenticatedKeyName + "'") + " from '" + remoteEP.ToString() + "'";

                                            _authZoneManager.AddRecord(zoneInfo.Name, uRecord);
                                        }
                                    }
                                    else if (uRecord.Class == DnsClass.ANY)
                                    {
                                        if (uRecord.Type == DnsResourceRecordType.ANY)
                                        {
                                            //Delete all RRsets from a name
                                            IReadOnlyDictionary<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> existingRRSets = _authZoneManager.GetEntriesFor(zoneInfo.Name, uRecord.Name);

                                            if (uRecord.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase))
                                            {
                                                foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> existingRRSet in existingRRSets)
                                                {
                                                    switch (existingRRSet.Key)
                                                    {
                                                        case DnsResourceRecordType.SOA:
                                                        case DnsResourceRecordType.NS:
                                                        case DnsResourceRecordType.DNSKEY:
                                                        case DnsResourceRecordType.RRSIG:
                                                        case DnsResourceRecordType.NSEC:
                                                        case DnsResourceRecordType.NSEC3PARAM:
                                                        case DnsResourceRecordType.NSEC3:
                                                            continue; //no apex SOA/NS can be deleted; skip DNSSEC rrsets
                                                    }

                                                    AddToOriginalRRSets(uRecord.Name, existingRRSet.Key, existingRRSet.Value);

                                                    _authZoneManager.DeleteRecords(zoneInfo.Name, uRecord.Name, existingRRSet.Key);
                                                }
                                            }
                                            else
                                            {
                                                foreach (KeyValuePair<DnsResourceRecordType, IReadOnlyList<DnsResourceRecord>> existingRRSet in existingRRSets)
                                                {
                                                    switch (existingRRSet.Key)
                                                    {
                                                        case DnsResourceRecordType.DNSKEY:
                                                        case DnsResourceRecordType.RRSIG:
                                                        case DnsResourceRecordType.NSEC:
                                                        case DnsResourceRecordType.NSEC3PARAM:
                                                        case DnsResourceRecordType.NSEC3:
                                                            continue; //skip DNSSEC rrsets
                                                    }

                                                    AddToOriginalRRSets(uRecord.Name, existingRRSet.Key, existingRRSet.Value);

                                                    _authZoneManager.DeleteRecords(zoneInfo.Name, uRecord.Name, existingRRSet.Key);
                                                }
                                            }
                                        }
                                        else
                                        {
                                            //Delete an RRset
                                            if (uRecord.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase))
                                            {
                                                switch (uRecord.Type)
                                                {
                                                    case DnsResourceRecordType.SOA:
                                                    case DnsResourceRecordType.NS:
                                                    case DnsResourceRecordType.DNSKEY:
                                                    case DnsResourceRecordType.RRSIG:
                                                    case DnsResourceRecordType.NSEC:
                                                    case DnsResourceRecordType.NSEC3PARAM:
                                                    case DnsResourceRecordType.NSEC3:
                                                        continue; //no apex SOA/NS can be deleted; skip DNSSEC rrsets
                                                }
                                            }

                                            IReadOnlyList<DnsResourceRecord> existingRRSet = _authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);
                                            AddToOriginalRRSets(uRecord.Name, uRecord.Type, existingRRSet);

                                            _authZoneManager.DeleteRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);
                                        }
                                    }
                                    else if (uRecord.Class == DnsClass.NONE)
                                    {
                                        //Delete an RR from an RRset

                                        switch (uRecord.Type)
                                        {
                                            case DnsResourceRecordType.SOA:
                                            case DnsResourceRecordType.DNSKEY:
                                            case DnsResourceRecordType.RRSIG:
                                            case DnsResourceRecordType.NSEC:
                                            case DnsResourceRecordType.NSEC3PARAM:
                                            case DnsResourceRecordType.NSEC3:
                                                continue; //no SOA can be deleted; skip DNSSEC rrsets
                                        }

                                        IReadOnlyList<DnsResourceRecord> existingRRSet = _authZoneManager.GetRecords(zoneInfo.Name, uRecord.Name, uRecord.Type);

                                        if ((uRecord.Type == DnsResourceRecordType.NS) && (existingRRSet.Count == 1) && uRecord.Name.Equals(zoneInfo.Name, StringComparison.OrdinalIgnoreCase))
                                            continue; //no apex NS can be deleted if only 1 NS exists

                                        AddToOriginalRRSets(uRecord.Name, uRecord.Type, existingRRSet);

                                        _authZoneManager.DeleteRecord(zoneInfo.Name, uRecord.Name, uRecord.Type, uRecord.RDATA);
                                    }
                                }
                            }
                            catch
                            {
                                //revert without advancing SOA (still inside atomic update)
                                RevertOriginalRRSets();
                                zoneInfo.ApexZone.AbortAtomicUpdate();

                                throw;
                            }

                            zoneInfo.ApexZone.CommitAtomicUpdate();
                        }

                        _authZoneManager.SaveZoneFile(zoneInfo.Name);

                        _log.Write(remoteEP, protocol, "DNS Server successfully processed a zone UPDATE request for zone: " + zoneInfo.DisplayName);

                        //NOERROR
                        return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                        }
                        finally
                        {
                            zoneInfo.ApexZone.ExitUpdate();
                        }
                    }

                case AuthZoneType.Secondary:
                case AuthZoneType.SecondaryForwarder:
                    //forward
                    {
                        //check for permissions
                        if (!await IsUpdatePermittedAsync())
                            return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };

                        //forward to primary
                        IReadOnlyList<NameServerAddress> primaryNameServerAddresses;
                        DnsTransportProtocol primaryZoneTransferProtocol;

                        SecondaryCatalogZone secondaryCatalogZone = zoneInfo.ApexZone.SecondaryCatalogZone;

                        if ((secondaryCatalogZone is not null) && !zoneInfo.OverrideCatalogPrimaryNameServers)
                        {
                            primaryNameServerAddresses = await zoneInfo.ApexZone.GetResolvedNameServerAddressesAsync(secondaryCatalogZone.PrimaryNameServerAddresses, forOutboundConnection: true);
                            primaryZoneTransferProtocol = secondaryCatalogZone.PrimaryZoneTransferProtocol;
                        }
                        else
                        {
                            primaryNameServerAddresses = await zoneInfo.ApexZone.GetResolvedPrimaryNameServerAddressesAsync(forOutboundConnection: true);
                            primaryZoneTransferProtocol = zoneInfo.PrimaryZoneTransferProtocol;
                        }

                        switch (primaryZoneTransferProtocol)
                        {
                            case DnsTransportProtocol.Tls:
                            case DnsTransportProtocol.Quic:
                                {
                                    //change name server protocol to TLS/QUIC
                                    List<NameServerAddress> updatedNameServers = new List<NameServerAddress>(primaryNameServerAddresses.Count);

                                    foreach (NameServerAddress primaryNameServer in primaryNameServerAddresses)
                                    {
                                        if (primaryNameServer.Protocol == primaryZoneTransferProtocol)
                                            updatedNameServers.Add(primaryNameServer);
                                        else
                                            updatedNameServers.Add(primaryNameServer.Clone(primaryZoneTransferProtocol));
                                    }

                                    primaryNameServerAddresses = updatedNameServers;
                                }
                                break;

                            default:
                                if (protocol == DnsTransportProtocol.Tcp)
                                {
                                    //change name server protocol to TCP
                                    List<NameServerAddress> updatedNameServers = new List<NameServerAddress>(primaryNameServerAddresses.Count);

                                    foreach (NameServerAddress primaryNameServer in primaryNameServerAddresses)
                                    {
                                        if (primaryNameServer.Protocol == DnsTransportProtocol.Tcp)
                                            updatedNameServers.Add(primaryNameServer);
                                        else
                                            updatedNameServers.Add(primaryNameServer.Clone(DnsTransportProtocol.Tcp));
                                    }

                                    primaryNameServerAddresses = updatedNameServers;
                                }
                                break;
                        }

                        //forward with the primary's transfer TSIG key, not the client's authenticated key
                        string primaryTsigKeyName;
                        if ((secondaryCatalogZone is not null) && !zoneInfo.OverrideCatalogPrimaryNameServers)
                            primaryTsigKeyName = secondaryCatalogZone.PrimaryZoneTransferTsigKeyName;
                        else
                            primaryTsigKeyName = zoneInfo.PrimaryZoneTransferTsigKeyName;

                        TsigKey key = null;

                        if (!string.IsNullOrEmpty(primaryTsigKeyName))
                        {
                            primaryTsigKeyName = SecondaryZone.NormalizeZoneTransferTsigKeyName(primaryTsigKeyName);
                            if ((_tsigKeys is null) || !_tsigKeys.TryGetValue(primaryTsigKeyName, out key))
                                throw new DnsServerException("DNS Server does not have TSIG key '" + primaryTsigKeyName + "' configured to forward dynamic updates for " + zoneInfo.TypeName + " zone: " + zoneInfo.DisplayName);
                        }

                        DnsClient dnsClient = new DnsClient(primaryNameServerAddresses);

                        dnsClient.Proxy = _proxy;
                        dnsClient.IPv6Mode = _ipv6Mode;
                        dnsClient.Retries = _forwarderRetries;
                        dnsClient.Timeout = _forwarderTimeout;
                        dnsClient.Concurrency = 1;
                        dnsClient.AllowPrivateNameServers = _allowPrivateNameServers;

                        DnsDatagram newRequest = request.Clone();
                        newRequest.SetRandomIdentifier();

                        DnsDatagram newResponse;

                        if (key is null)
                            newResponse = await dnsClient.RawResolveAsync(newRequest);
                        else
                            newResponse = await dnsClient.TsigResolveAsync(newRequest, key);

                        newResponse.SetIdentifier(request.Identifier);

                        return newResponse;
                    }

                default:
                    return new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NotAuth, request.Question) { Tag = DnsServerResponseType.Authoritative };
            }
        }

        private async Task<DnsDatagram> ProcessZoneTransferQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, string tsigAuthenticatedKeyName)
        {
            AuthZoneInfo zoneInfo = _authZoneManager.GetAuthZoneInfo(request.Question[0].Name);
            if ((zoneInfo is null) || !zoneInfo.ApexZone.IsActive)
                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };

            switch (zoneInfo.Type)
            {
                case AuthZoneType.Primary:
                case AuthZoneType.Secondary:
                case AuthZoneType.Forwarder:
                case AuthZoneType.Catalog:
                    break;

                default:
                    return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };
            }

            ApexZone memberApexZone = zoneInfo.ApexZone;

            async Task<bool> IsZoneNameServerAllowedAsync()
            {
                //NS allow-list is always the member zone's secondaries, not the catalog apex
                IPAddress remoteAddress = remoteEP.Address;
                IReadOnlyList<NameServerAddress> secondaryNameServers = await memberApexZone.GetResolvedSecondaryNameServerAddressesAsync();

                foreach (NameServerAddress secondaryNameServer in secondaryNameServers)
                {
                    if (SameAddress(secondaryNameServer.IPEndPoint.Address, remoteAddress))
                        return true;
                }

                return false;
            }

            async Task<bool> IsZoneTransferAllowed(ApexZone apexZone)
            {
                switch (apexZone.ZoneTransfer)
                {
                    case AuthZoneTransfer.Allow:
                        return true;

                    case AuthZoneTransfer.AllowOnlyZoneNameServers:
                        return await IsZoneNameServerAllowedAsync();

                    case AuthZoneTransfer.UseSpecifiedNetworkACL:
                        return NetworkAccessControl.IsAddressAllowed(remoteEP.Address, apexZone.ZoneTransferNetworkACL);

                    case AuthZoneTransfer.AllowZoneNameServersAndUseSpecifiedNetworkACL:
                        return NetworkAccessControl.IsAddressAllowed(remoteEP.Address, apexZone.ZoneTransferNetworkACL) || await IsZoneNameServerAllowedAsync();

                    case AuthZoneTransfer.Deny:
                    default:
                        return false;
                }
            }

            bool IsTsigAuthenticated(ApexZone apexZone)
            {
                if ((apexZone.ZoneTransferTsigKeyNames is null) || (apexZone.ZoneTransferTsigKeyNames.Count < 1))
                    return true; //no auth needed

                if ((tsigAuthenticatedKeyName is not null) && apexZone.ZoneTransferTsigKeyNames.Contains(tsigAuthenticatedKeyName.ToLowerInvariant()))
                    return true; //key matches

                return false;
            }

            bool isInZoneTransferAllowedList = false;

            if (_zoneTransferAllowedNetworks is not null)
            {
                IPAddress remoteAddress = remoteEP.Address;

                foreach (NetworkAddress networkAddress in _zoneTransferAllowedNetworks)
                {
                    if (networkAddress.Contains(remoteAddress))
                    {
                        isInZoneTransferAllowedList = true;
                        break;
                    }
                }
            }

            ApexZone apexZone = memberApexZone;

            CatalogZone catalogZone = apexZone.CatalogZone;
            if (catalogZone is not null)
            {
                if (!apexZone.OverrideCatalogZoneTransfer)
                    apexZone = catalogZone; //use catalog zone transfer options
            }
            else
            {
                SecondaryCatalogZone secondaryCatalogZone = apexZone.SecondaryCatalogZone;
                if (secondaryCatalogZone is not null)
                {
                    if (!apexZone.OverrideCatalogZoneTransfer)
                        apexZone = secondaryCatalogZone; //use secondary zone transfer options
                }
            }

            //the global allowlist may authorize the peer network, but per-zone TSIG is still required
            if (!isInZoneTransferAllowedList && !await IsZoneTransferAllowed(apexZone))
            {
                _log.Write(remoteEP, protocol, "DNS Server refused a zone transfer request since the request IP address is not allowed by the zone: " + zoneInfo.DisplayName);

                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };
            }

            if (!IsTsigAuthenticated(apexZone))
            {
                _log.Write(remoteEP, protocol, "DNS Server refused a zone transfer request since the request is missing TSIG auth required by the zone: " + zoneInfo.DisplayName);

                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.Refused, request.Question) { Tag = DnsServerResponseType.Authoritative };
            }

            _log.Write(remoteEP, protocol, "DNS Server received zone transfer request for zone: " + zoneInfo.DisplayName);

            IReadOnlyList<DnsResourceRecord> xfrRecords;

            if (request.Question[0].Type == DnsResourceRecordType.IXFR)
            {
                //RFC 1995 §2: Authority SOA owner must be the IXFR zone name
                if ((request.Authority.Count == 1) && (request.Authority[0].Type == DnsResourceRecordType.SOA) && request.Authority[0].Name.Equals(request.Question[0].Name, StringComparison.OrdinalIgnoreCase))
                    xfrRecords = _authZoneManager.QueryIncrementalZoneTransferRecords(request.Question[0].Name, request.Authority[0]);
                else
                    return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
            }
            else
            {
                xfrRecords = _authZoneManager.QueryZoneTransferRecords(request.Question[0].Name);
            }

            IReadOnlyList<EDnsOption> eDnsOptions = null;

            if (request.EDNS is not null)
            {
                //RFC 7314 EDNS EXPIRE option support
                if ((zoneInfo.ApexZone is PrimaryZone) || (zoneInfo.ApexZone is SecondaryZone) || (zoneInfo.ApexZone is ForwarderZone))
                {
                    foreach (EDnsOption option in request.EDNS.Options)
                    {
                        if ((option.Code == EDnsOptionCode.EDNS_EXPIRE) && (option.Data is EDnsExpireOptionData))
                        {
                            if (zoneInfo.ApexZone is PrimaryZone primaryZone)
                            {
                                DnsResourceRecord soaRecord = primaryZone.GetRecords(DnsResourceRecordType.SOA)[0];
                                DnsSOARecordData soa = soaRecord.RDATA as DnsSOARecordData;

                                eDnsOptions = [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(soa.Expire))];
                            }
                            else if (zoneInfo.ApexZone is ForwarderZone forwarderZone)
                            {
                                DnsResourceRecord soaRecord = forwarderZone.GetRecords(DnsResourceRecordType.SOA)[0];
                                DnsSOARecordData soa = soaRecord.RDATA as DnsSOARecordData;

                                eDnsOptions = [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(soa.Expire))];
                            }
                            else if (zoneInfo.ApexZone is SecondaryZone secondaryZone)
                            {
                                eDnsOptions = [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(secondaryZone.CurrentExpireValue))];
                            }

                            break;
                        }
                    }
                }
            }

            DnsDatagram xfrResponse = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, xfrRecords, udpPayloadSize: request.EDNS is null ? ushort.MinValue : _udpPayloadSize, options: eDnsOptions) { Tag = DnsServerResponseType.Authoritative };
            xfrResponse = xfrResponse.Split();

            //update notify failed list (hostname keys from zone NS; IP keys from specified notify targets)
            NameServerAddress allowedZoneNameServer = null;
            IReadOnlyList<NameServerAddress> notifySecondaryNameServers = await zoneInfo.ApexZone.GetResolvedSecondaryNameServerAddressesAsync();

            foreach (NameServerAddress secondaryNameServer in notifySecondaryNameServers)
            {
                if ((secondaryNameServer.IPEndPoint is not null) && SameAddress(secondaryNameServer.IPEndPoint.Address, remoteEP.Address))
                {
                    allowedZoneNameServer = secondaryNameServer;
                    break;
                }
            }

            zoneInfo.ApexZone.RemoveFromNotifyFailedList(allowedZoneNameServer, remoteEP.Address);

            return xfrResponse;
        }

        private async Task<DnsDatagram> ProcessAuthoritativeQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, bool skipDnsAppAuthoritativeRequestHandlers)
        {
            DnsDatagram response = await AuthoritativeQueryAsync(request, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, remoteEP);
            if (response is null)
                return null;

            DnsClient.ResolverContext context = null;

            bool reprocessResponse; //to allow resolving CNAME/ANAME in response
            do
            {
                reprocessResponse = false;

                if (response.RCODE == DnsResponseCode.NoError)
                {
                    if (response.Answer.Count > 0)
                    {
                        DnsResourceRecordType questionType = request.Question[0].Type;
                        DnsResourceRecord lastRR = response.GetLastAnswerRecord();
                        if (lastRR is null)
                            lastRR = FindAliasAnswerRecord(response); //GetLastAnswerRecord returns only the question type or a CNAME

                        if ((lastRR is not null) && (lastRR.Type != questionType) && (questionType != DnsResourceRecordType.ANY))
                        {
                            switch (lastRR.Type)
                            {
                                case DnsResourceRecordType.CNAME:
                                    response = await ProcessCNAMEAsync(request, response, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, _clientTimeout, context ?? CreateResolverContext());
                                    if (response is null)
                                        return null;

                                    return await ApplyCnameCloakingAsync(request, response, remoteEP, protocol);

                                case DnsResourceRecordType.ANAME:
                                case DnsResourceRecordType.ALIAS:
                                    DnsDatagram cloakedResponse = await ApplyCnameCloakingAsync(request, response, remoteEP, protocol);
                                    if (!ReferenceEquals(cloakedResponse, response))
                                        return cloakedResponse;

                                    return await ProcessANAMEAsync(request, response, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, _clientTimeout, context ?? CreateResolverContext());
                            }
                        }
                    }
                    else if (response.Authority.Count > 0)
                    {
                        DnsResourceRecord firstAuthority = response.FindFirstAuthorityRecord();
                        switch (firstAuthority.Type)
                        {
                            case DnsResourceRecordType.NS:
                                if (request.RecursionDesired && isRecursionAllowed)
                                {
                                    //do forced recursive resolution (with blocking support) using empty conditional forwarders; name servers will be provided via ResolverDnsCache
                                    return await ProcessRecursiveQueryAsync(request, remoteEP, protocol, [], _dnssecValidation, skipDnsAppAuthoritativeRequestHandlers, _clientTimeout);
                                }

                                break;

                            case DnsResourceRecordType.FWD:
                                //do conditional forwarding (with blocking support)
                                response = await ProcessRecursiveQueryAsync(request, remoteEP, protocol, response.Authority, _dnssecValidation, skipDnsAppAuthoritativeRequestHandlers, _clientTimeout);
                                if (response is null)
                                    return null; //drop request

                                if (_dnssecValidation && (response.EDNS is not null) && firstAuthority.RDATA is DnsForwarderRecordData fwd && !fwd.DnssecValidation)
                                {
                                    //Disclosure of Negative Trust Anchors in DNS Responses
                                    //https://datatracker.ietf.org/doc/draft-farrokhi-dnsop-ede-nta/

                                    EDnsOption edeNtaOption = new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NegativeTrustAnchor, firstAuthority.GetAuthGenericRecordInfo().Comments));
                                    List<EDnsOption> options = [.. response.EDNS.Options, edeNtaOption];

                                    response = response.CloneWithEDns(options);
                                }

                                return response;

                            case DnsResourceRecordType.APP:
                                if (context is null)
                                    context = CreateResolverContext();

                                response = await ProcessAPPAsync(request, response, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, _clientTimeout, context);
                                if (response is null)
                                    return null; //drop request

                                reprocessResponse = true;
                                break;
                        }
                    }
                }
            }
            while (reprocessResponse);

            return await ApplyCnameCloakingAsync(request, response, remoteEP, protocol);
        }

        internal async Task<DnsDatagram> AuthoritativeQueryAsync(DnsDatagram request, DnsTransportProtocol protocol, bool isRecursionAllowed, bool skipDnsAppAuthoritativeRequestHandlers, IPEndPoint remoteEP = null)
        {
            DnsDatagram authResponse;

            if (remoteEP is null)
                authResponse = _authZoneManager.Query(request, isRecursionAllowed);
            else
            {
                //the shared 0.0.0.0 endpoint is an internal query; a packet from that address is not
                IPAddress queryAccessAddress = ReferenceEquals(remoteEP, IPENDPOINT_ANY_0) ? IPAddress.Loopback : remoteEP.Address;
                authResponse = await _authZoneManager.QueryAsync(request, queryAccessAddress, isRecursionAllowed, GetForwardedClient(request));
            }

            if (request.RecursionDesired && isRecursionAllowed && _locallyServedDnsZones)
            {
                DnsDatagram splResponse = _specialZoneManager.Query(request);
                if (splResponse is not null)
                {
                    if (!skipDnsAppAuthoritativeRequestHandlers)
                    {
                        //give a chance to DNS Apps to respond for special zones
                        DnsDatagram appSplResponse = await AppAuthoritativeQueryAsync(request, protocol, isRecursionAllowed, remoteEP);
                        if (appSplResponse is not null)
                            return appSplResponse;
                    }

                    splResponse.Tag = DnsServerResponseType.Authoritative;

                    if (authResponse is null)
                        return splResponse;

                    if (request.Question.Count > 0)
                    {
                        ApexZone apexZone = _authZoneManager.FindApexZone(request.Question[0].Name);
                        if ((apexZone is null) || apexZone.Disabled || (apexZone.Name.Length == 0))
                            return splResponse; //zone does not exist or is disabled or is a root zone
                    }
                }
            }

            if (authResponse is not null)
            {
                authResponse.Tag = DnsServerResponseType.Authoritative;

                if ((authResponse.RCODE != DnsResponseCode.NoError) || (authResponse.Answer.Count > 0) || (authResponse.Authority.Count == 0) || authResponse.IsFirstAuthoritySOAOrFWDOrAPP())
                    return authResponse;
            }

            if (skipDnsAppAuthoritativeRequestHandlers)
                return authResponse;

            DnsDatagram appResponse = await AppAuthoritativeQueryAsync(request, protocol, isRecursionAllowed, remoteEP);
            if (appResponse is not null)
            {
                if ((appResponse.RCODE != DnsResponseCode.NoError) || (appResponse.Answer.Count > 0) || (appResponse.Authority.Count == 0) || appResponse.IsFirstAuthoritySOAOrFWD())
                    return appResponse;
            }

            if ((authResponse is not null) && (authResponse.Authority.Count > 0))
            {
                if ((appResponse is not null) && (appResponse.Authority.Count > 0))
                {
                    DnsResourceRecord authResponseFirstAuthority = authResponse.FindFirstAuthorityRecord();
                    DnsResourceRecord appResponseFirstAuthority = appResponse.FindFirstAuthorityRecord();

                    if (appResponseFirstAuthority.Name.Length > authResponseFirstAuthority.Name.Length)
                        return appResponse;
                }

                return authResponse;
            }
            else
            {
                return appResponse;
            }
        }

        private async Task<DnsDatagram> AppAuthoritativeQueryAsync(DnsDatagram request, DnsTransportProtocol protocol, bool isRecursionAllowed, IPEndPoint remoteEP = null)
        {
            DnsDatagram lastAppResponse = null;

            if (remoteEP is null)
                remoteEP = IPENDPOINT_ANY_0;

            foreach (IDnsAuthoritativeRequestHandler requestHandler in _dnsApplicationManager.DnsAuthoritativeRequestHandlers)
            {
                try
                {
                    DnsDatagram appResponse = await requestHandler.ProcessRequestAsync(request, remoteEP, protocol, isRecursionAllowed);
                    if (appResponse is not null)
                    {
                        if (appResponse.Tag is null)
                            appResponse.Tag = DnsServerResponseType.Authoritative;

                        if ((appResponse.RCODE != DnsResponseCode.NoError) || (appResponse.Answer.Count > 0) || (appResponse.Authority.Count == 0) || appResponse.IsFirstAuthoritySOA())
                            return appResponse;

                        if (lastAppResponse is null)
                        {
                            //keep last non-null app response to return later
                            lastAppResponse = appResponse;
                        }
                        else
                        {
                            //compare last app response and current app response and select more specific response
                            DnsResourceRecord appResponseFirstAuthority = appResponse.FindFirstAuthorityRecord();
                            DnsResourceRecord lastAppResponseFirstAuthority = lastAppResponse.FindFirstAuthorityRecord();

                            if (appResponseFirstAuthority.Name.Length > lastAppResponseFirstAuthority.Name.Length)
                                lastAppResponse = appResponse;
                        }
                    }
                }
                catch (Exception ex)
                {
                    _log.Write(remoteEP, protocol, ex);
                }
            }

            return lastAppResponse;
        }

        private async Task<DnsDatagram> ProcessAPPAsync(DnsDatagram request, DnsDatagram response, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, bool skipDnsAppAuthoritativeRequestHandlers, int clientTimeout, DnsClient.ResolverContext context)
        {
            DnsResourceRecord appResourceRecord = response.Authority[0];
            DnsApplicationRecordData appRecord = appResourceRecord.RDATA as DnsApplicationRecordData;

            if (_dnsApplicationManager.Applications.TryGetValue(appRecord.AppName, out DnsApplication application))
            {
                if (application.DnsAppRecordRequestHandlers.TryGetValue(appRecord.ClassPath, out IDnsAppRecordRequestHandler appRecordRequestHandler))
                {
                    AuthZoneInfo zoneInfo = _authZoneManager.FindAuthZoneInfo(appResourceRecord.Name);

                    DnsDatagram appResponse = await appRecordRequestHandler.ProcessRequestAsync(request, remoteEP, protocol, isRecursionAllowed, zoneInfo.Name, appResourceRecord.Name, appResourceRecord.TTL, appRecord.Data);
                    if (appResponse is null)
                    {
                        DnsResponseCode rcode;
                        IReadOnlyList<DnsResourceRecord> authority = null;
                        bool authoritativeAnswer = false;

                        if ((zoneInfo.Type == AuthZoneType.Forwarder) || (zoneInfo.Type == AuthZoneType.SecondaryForwarder))
                        {
                            //process FWD record if exists
                            if (!zoneInfo.Name.Equals(appResourceRecord.Name, StringComparison.OrdinalIgnoreCase))
                            {
                                AuthZone authZone = _authZoneManager.GetAuthZone(zoneInfo.Name, appResourceRecord.Name);
                                if (authZone is not null)
                                    authority = authZone.QueryRecords(DnsResourceRecordType.FWD, false);
                            }

                            if ((authority is null) || (authority.Count == 0))
                                authority = zoneInfo.ApexZone.QueryRecords(DnsResourceRecordType.FWD, false);

                            if (authority.Count > 0)
                                return await RecursiveResolveAsync(request, remoteEP, authority, _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);

                            rcode = DnsResponseCode.NoError;
                        }
                        else
                        {
                            //return NODATA/NXDOMAIN response
                            if ((request.Question[0].Name.Length == appResourceRecord.Name.Length) || appResourceRecord.Name.StartsWith('*'))
                                rcode = DnsResponseCode.NoError;
                            else
                                rcode = DnsResponseCode.NxDomain;

                            authority = AuthZoneManager.WithNegativeCacheTtl(zoneInfo.ApexZone.GetRecords(DnsResourceRecordType.SOA));
                            authoritativeAnswer = true;
                        }

                        return new DnsDatagram(request.Identifier, true, request.OPCODE, authoritativeAnswer, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, rcode, request.Question, null, authority) { Tag = DnsServerResponseType.Authoritative };
                    }
                    else
                    {
                        if (appResponse.AuthoritativeAnswer)
                            appResponse.Tag = DnsServerResponseType.Authoritative;

                        return appResponse; //return app response
                    }
                }
                else
                {
                    _log.Write(remoteEP, protocol, "DNS request handler '" + appRecord.ClassPath + "' was not found in the application '" + appRecord.AppName + "': " + appResourceRecord.Name);
                }
            }
            else
            {
                _log.Write(remoteEP, protocol, "DNS application '" + appRecord.AppName + "' was not found: " + appResourceRecord.Name);
            }

            //return server failure response with SOA
            {
                AuthZoneInfo zoneInfo = _authZoneManager.FindAuthZoneInfo(request.Question[0].Name);
                IReadOnlyList<DnsResourceRecord> authority = zoneInfo.ApexZone.GetRecords(DnsResourceRecordType.SOA);

                return new DnsDatagram(request.Identifier, true, request.OPCODE, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.ServerFailure, request.Question, null, authority) { Tag = DnsServerResponseType.Authoritative };
            }
        }

        private async Task<DnsDatagram> ProcessCNAMEAsync(DnsDatagram request, DnsDatagram response, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, bool skipDnsAppAuthoritativeRequestHandlers, int clientTimeout, DnsClient.ResolverContext context)
        {
            bool authenticData = response.AuthenticData;

            List<DnsResourceRecord> newAnswer = new List<DnsResourceRecord>(response.Answer.Count + 4);
            newAnswer.AddRange(response.Answer);

            //copying NSEC/NSEC3 for for wildcard answers
            List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(2);

            foreach (DnsResourceRecord record in response.Authority)
            {
                switch (record.Type)
                {
                    case DnsResourceRecordType.NSEC:
                    case DnsResourceRecordType.NSEC3:
                        newAuthority.Add(record);
                        break;

                    case DnsResourceRecordType.RRSIG:
                        switch ((record.RDATA as DnsRRSIGRecordData).TypeCovered)
                        {
                            case DnsResourceRecordType.NSEC:
                            case DnsResourceRecordType.NSEC3:
                                newAuthority.Add(record);
                                break;
                        }
                        break;
                }
            }

            DnsDatagram lastResponse = response;
            bool isAuthoritativeAnswer = response.AuthoritativeAnswer;
            DnsResourceRecord lastRR = response.GetLastAnswerRecord();
            EDnsOption[] eDnsClientSubnetOption = null;
            DnsDatagram newResponse = null;
            string cnameLoopDetectedDomain = null;
            double responseRtt = 0.0;

            if (response.Metadata is not null)
                responseRtt = response.Metadata.RoundTripTime;

            if (_eDnsClientSubnet)
            {
                EDnsClientSubnetOptionData requestECS = request.GetEDnsClientSubnetOption();
                if (requestECS is not null)
                    eDnsClientSubnetOption = [new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, requestECS)];
            }

            int queryCount = 0;
            do
            {
                bool resolvedAlias = false;
                string cnameDomain = (lastRR.RDATA as DnsCNAMERecordData).Domain;
                if (lastRR.Name.Equals(cnameDomain, StringComparison.OrdinalIgnoreCase))
                {
                    cnameLoopDetectedDomain = cnameDomain;
                    break; //loop detected
                }

                if (!DnsClient.IsDomainNameValid(cnameDomain))
                {
                    //do not resolve invalid domain name
                    newResponse = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question);
                    break;
                }

                DnsDatagram newRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, new DnsQuestionRecord[] { new DnsQuestionRecord(cnameDomain, request.Question[0].Type, request.Question[0].Class) }, null, null, null, _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, eDnsClientSubnetOption);
                SetForwardedClient(newRequest, GetForwardedClient(request));

                //query authoritative zone first
                newResponse = await AuthoritativeQueryAsync(newRequest, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, remoteEP);
                if (newResponse is null)
                {
                    //not found in auth zone
                    if (newRequest.RecursionDesired && isRecursionAllowed)
                    {
                        //do recursion
                        newResponse = await RecursiveResolveAsync(newRequest, remoteEP, null, _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context); //CNAME expansion does not need to use cache refresh operation and should use data from cache instead
                        if (newResponse is null)
                            return null; //drop request

                        isAuthoritativeAnswer = false;
                    }
                    else
                    {
                        //break since no recursion allowed/desired
                        break;
                    }
                }
                else if ((newResponse.Answer.Count > 0) && IsAliasAnswer(newResponse))
                {
                    newResponse = await ProcessANAMEAsync(request, newResponse, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                    if (newResponse is null)
                        return null; //drop request

                    resolvedAlias = true; //synthesized addresses are owned by the alias name, not the question
                }
                else if ((newResponse.Answer.Count == 0) && (newResponse.Authority.Count > 0))
                {
                    //found delegated/forwarded zone
                    DnsResourceRecord firstAuthority = newResponse.FindFirstAuthorityRecord();
                    switch (firstAuthority.Type)
                    {
                        case DnsResourceRecordType.NS:
                            if (newRequest.RecursionDesired && isRecursionAllowed)
                            {
                                //do forced recursive resolution using empty conditional forwarders; name servers will be provided via ResolveDnsCache
                                newResponse = await RecursiveResolveAsync(newRequest, remoteEP, [], _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                                if (newResponse is null)
                                    return null; //drop request

                                isAuthoritativeAnswer = false;
                            }

                            break;

                        case DnsResourceRecordType.FWD:
                            //do conditional forwarding
                            newResponse = await RecursiveResolveAsync(newRequest, remoteEP, newResponse.Authority, _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                            if (newResponse is null)
                                return null; //drop request

                            isAuthoritativeAnswer = false;
                            break;

                        case DnsResourceRecordType.APP:
                            newResponse = await ProcessAPPAsync(newRequest, newResponse, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                            if (newResponse is null)
                                return null; //drop request

                            break;
                    }
                }

                if (newResponse.Metadata is not null)
                    responseRtt += newResponse.Metadata.RoundTripTime;

                authenticData &= newResponse.AuthenticData;

                //check last response
                if (newResponse.Answer.Count == 0)
                    break; //cannot proceed to resolve further

                lastRR = newResponse.GetLastAnswerRecord();
                if (resolvedAlias || (lastRR is null) || (lastRR.Type != DnsResourceRecordType.CNAME))
                {
                    if (resolvedAlias ? (newResponse.Answer.Count > 0) : (lastRR is not null))
                        newAnswer.AddRange(newResponse.Answer);

                    break; //cname was resolved, or the answer does not continue this name
                }

                foreach (DnsResourceRecord newResponseAnswerRecord in newResponse.Answer)
                {
                    if ((newResponseAnswerRecord.Type == DnsResourceRecordType.CNAME) || (newResponseAnswerRecord.Type == DnsResourceRecordType.DNAME))
                    {
                        foreach (DnsResourceRecord answerRecord in newAnswer)
                        {
                            if (newResponseAnswerRecord.Equals(answerRecord))
                            {
                                cnameLoopDetectedDomain = newResponseAnswerRecord.RDATA switch
                                {
                                    DnsCNAMERecordData cnameRData => cnameRData.Domain,
                                    DnsDNAMERecordData dnameRData => dnameRData.Domain,
                                    _ => null
                                };

                                break;
                            }
                        }

                        if (cnameLoopDetectedDomain is not null)
                            break;
                    }

                    newAnswer.Add(newResponseAnswerRecord);
                }

                if (cnameLoopDetectedDomain is not null)
                    break; //loop detected

                lastResponse = newResponse;
            }
            while (++queryCount < MAX_CNAME_HOPS);

            DnsDatagram finalResponse;

            if (newResponse is null)
            {
                //no recursion available
                DnsResponseCode rcode = DnsResponseCode.NoError;
                IReadOnlyList<DnsResourceRecord> authority;
                IReadOnlyList<DnsResourceRecord> additional;

                if (newAuthority.Count == 0)
                {
                    authority = lastResponse.Authority;
                }
                else
                {
                    newAuthority.AddRange(lastResponse.Authority);
                    authority = newAuthority;
                }

                additional = lastResponse.Additional;

                finalResponse = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, isAuthoritativeAnswer, false, request.RecursionDesired, isRecursionAllowed, authenticData, request.CheckingDisabled, rcode, request.Question, newAnswer, authority, additional) { Tag = response.Tag };
            }
            else
            {
                DnsResponseCode rcode;
                IReadOnlyList<DnsResourceRecord> authority;
                IReadOnlyList<DnsResourceRecord> additional;
                List<EDnsOption> options = null;

                if (cnameLoopDetectedDomain is not null)
                {
                    rcode = DnsResponseCode.ServerFailure;

                    options = new List<EDnsOption>(4)
                    {
                        new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Other, "CNAME loop detected at " + cnameLoopDetectedDomain + "."))
                    };
                }
                else if (queryCount >= MAX_CNAME_HOPS)
                {
                    rcode = DnsResponseCode.ServerFailure;
                    options = new List<EDnsOption>(4)
                    {
                        new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Other, "CNAME/DNAME hop limit exceeded."))
                    };
                }
                else
                {
                    rcode = newResponse.RCODE;
                }

                if (newAuthority.Count == 0)
                {
                    authority = newResponse.Authority;
                }
                else
                {
                    newAuthority.AddRange(newResponse.Authority);
                    authority = newAuthority;
                }

                if (options is null)
                {
                    additional = newResponse.Additional;

                    finalResponse = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, isAuthoritativeAnswer, false, request.RecursionDesired, isRecursionAllowed, authenticData, request.CheckingDisabled, rcode, request.Question, newAnswer, authority, additional) { Tag = response.Tag };
                }
                else
                {
                    if (newResponse.Additional.Count == 0)
                    {
                        additional = newResponse.Additional;
                    }
                    else if ((newResponse.Additional.Count == 1) && (newResponse.Additional[0].RDATA is DnsOPTRecordData opt))
                    {
                        options.AddRange(opt.Options);
                        additional = [];
                    }
                    else
                    {
                        List<DnsResourceRecord> newAdditional = new List<DnsResourceRecord>();

                        foreach (DnsResourceRecord additionalRecord in newResponse.Additional)
                        {
                            if (additionalRecord.Type == DnsResourceRecordType.OPT)
                            {
                                options.AddRange((additionalRecord.RDATA as DnsOPTRecordData).Options);
                                continue;
                            }

                            newAdditional.Add(additionalRecord);
                        }

                        additional = newAdditional;
                    }

                    finalResponse = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, isAuthoritativeAnswer, false, request.RecursionDesired, isRecursionAllowed, authenticData, request.CheckingDisabled, rcode, request.Question, newAnswer, authority, additional, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options) { Tag = response.Tag };
                }
            }

            finalResponse.SetMetadata(null, responseRtt);

            return finalResponse;
        }

        private static DnsResourceRecord FindAliasAnswerRecord(DnsDatagram response)
        {
            if ((response.Question.Count == 0) || (response.Answer.Count == 0))
                return null;

            string name = response.Question[0].Name;
            DnsResourceRecord alias = null;

            foreach (DnsResourceRecord record in response.Answer)
            {
                if (!record.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (record.Type == DnsResourceRecordType.CNAME)
                {
                    name = (record.RDATA as DnsCNAMERecordData).Domain;
                    alias = null;
                }
                else if ((record.Type == DnsResourceRecordType.ANAME) || (record.Type == DnsResourceRecordType.ALIAS))
                {
                    alias = record;
                }
            }

            return alias;
        }

        private static bool IsAliasAnswer(DnsDatagram response)
        {
            DnsResourceRecord lastAnswer = response.GetLastAnswerRecord();
            if (lastAnswer is null)
                lastAnswer = FindAliasAnswerRecord(response);

            return (lastAnswer is not null) && ((lastAnswer.Type == DnsResourceRecordType.ANAME) || (lastAnswer.Type == DnsResourceRecordType.ALIAS));
        }

        private async Task<DnsDatagram> ProcessANAMEAsync(DnsDatagram request, DnsDatagram response, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, bool skipDnsAppAuthoritativeRequestHandlers, int clientTimeout, DnsClient.ResolverContext context)
        {
            EDnsOption[] eDnsClientSubnetOption = null;

            if (_eDnsClientSubnet)
            {
                EDnsClientSubnetOptionData requestECS = request.GetEDnsClientSubnetOption();
                if (requestECS is not null)
                    eDnsClientSubnetOption = [new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, requestECS)];
            }

            ConcurrentQueue<Task<IReadOnlyList<DnsResourceRecord>>> resolveQueue = new ConcurrentQueue<Task<IReadOnlyList<DnsResourceRecord>>>(); //concurrent: ResolveANAMEAsync tasks enqueue from thread pool threads while this method dequeues
            bool queryIsAllowed = await IsAllowedAsync(request, remoteEP, protocol);
            DnsDatagram blockedAliasResponse = null;

            async Task<DnsDatagram> GetBlockedAliasResponseAsync(string domain)
            {
                if (queryIsAllowed || string.IsNullOrEmpty(domain) || !DnsClient.IsDomainNameValid(domain))
                    return null;

                DnsDatagram aliasRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, request.CheckingDisabled, DnsResponseCode.NoError, [new DnsQuestionRecord(domain, request.Question[0].Type, request.Question[0].Class)], null, null, null, _udpPayloadSize);

                if (request.Metadata is not null)
                    aliasRequest.SetMetadata(request.Metadata.NameServer);

                if (await IsAllowedAsync(aliasRequest, remoteEP, protocol))
                    return null; //alias target is in an allowed zone

                return await ProcessBlockedQueryAsync(aliasRequest, remoteEP, protocol);
            }

            async Task<IReadOnlyList<DnsResourceRecord>> ResolveANAMEAsync(DnsResourceRecord anameRR, int queryCount = 0)
            {
                string lastDomain = (anameRR.RDATA as DnsANAMERecordData).Domain;
                if (anameRR.Name.Equals(lastDomain, StringComparison.OrdinalIgnoreCase))
                    return null; //loop detected

                do
                {
                    DnsDatagram blockedResponse = await GetBlockedAliasResponseAsync(lastDomain);
                    if (blockedResponse is not null)
                    {
                        if ((blockedResponse.Answer is not null) && (blockedResponse.Answer.Count > 0))
                        {
                            DnsResourceRecord[] rewrittenAnswer = new DnsResourceRecord[blockedResponse.Answer.Count];

                            for (int i = 0; i < blockedResponse.Answer.Count; i++)
                            {
                                DnsResourceRecord blockedRecord = blockedResponse.Answer[i];
                                rewrittenAnswer[i] = new DnsResourceRecord(anameRR.Name, blockedRecord.Type, blockedRecord.Class, blockedRecord.TTL, blockedRecord.RDATA);
                            }

                            return rewrittenAnswer;
                        }

                        blockedAliasResponse = blockedResponse;
                        return Array.Empty<DnsResourceRecord>();
                    }

                    DnsDatagram newRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, request.CheckingDisabled, DnsResponseCode.NoError, new DnsQuestionRecord[] { new DnsQuestionRecord(lastDomain, request.Question[0].Type, request.Question[0].Class) }, null, null, null, _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, eDnsClientSubnetOption);
                    SetForwardedClient(newRequest, GetForwardedClient(request));

                    //query authoritative zone first
                    DnsDatagram newResponse = await AuthoritativeQueryAsync(newRequest, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, remoteEP);
                    if (newResponse is null)
                    {
                        //not found in auth zone; do recursion
                        newResponse = await RecursiveResolveAsync(newRequest, remoteEP, null, _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                        if (newResponse is null)
                            return null; //drop request
                    }
                    else if ((newResponse.Answer.Count == 0) && (newResponse.Authority.Count > 0))
                    {
                        //found delegated/forwarded zone
                        DnsResourceRecord firstAuthority = newResponse.FindFirstAuthorityRecord();
                        switch (firstAuthority.Type)
                        {
                            case DnsResourceRecordType.NS:
                                //do forced recursive resolution using empty conditional forwarders; name servers will be provided via ResolverDnsCache
                                newResponse = await RecursiveResolveAsync(newRequest, remoteEP, [], _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                                if (newResponse is null)
                                    return null; //drop request

                                break;

                            case DnsResourceRecordType.FWD:
                                //do conditional forwarding
                                newResponse = await RecursiveResolveAsync(newRequest, remoteEP, newResponse.Authority, _dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                                if (newResponse is null)
                                    return null; //drop request

                                break;

                            case DnsResourceRecordType.APP:
                                newResponse = await ProcessAPPAsync(newRequest, newResponse, remoteEP, protocol, isRecursionAllowed, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                                if (newResponse is null)
                                    return null; //drop request

                                break;
                        }
                    }

                    //check new response
                    if (newResponse.RCODE == DnsResponseCode.NxDomain)
                        return Array.Empty<DnsResourceRecord>(); //the alias name exists

                    if (newResponse.RCODE != DnsResponseCode.NoError)
                        return null; //cannot proceed to resolve further

                    if (newResponse.Answer.Count == 0)
                        return Array.Empty<DnsResourceRecord>(); //NO DATA

                    DnsResourceRecordType questionType = request.Question[0].Type;
                    DnsResourceRecord lastRR = newResponse.GetLastAnswerRecord();
                    if (lastRR is null)
                        lastRR = FindAliasAnswerRecord(newResponse); //an alias is not a CNAME, so the library helper does not return it

                    if (lastRR is null)
                        return Array.Empty<DnsResourceRecord>(); //answer does not continue this name

                    if (lastRR.Type == questionType)
                    {
                        //found final answer
                        List<DnsResourceRecord> answers = new List<DnsResourceRecord>();

                        foreach (DnsResourceRecord answer in newResponse.Answer)
                        {
                            if (answer.Type != questionType)
                                continue;

                            if (anameRR.TTL < answer.TTL)
                                answers.Add(new DnsResourceRecord(anameRR.Name, answer.Type, answer.Class, anameRR.TTL, answer.RDATA));
                            else
                                answers.Add(new DnsResourceRecord(anameRR.Name, answer.Type, answer.Class, answer.TTL, answer.RDATA));
                        }

                        return answers;
                    }

                    switch (lastRR.Type)
                    {
                        case DnsResourceRecordType.ANAME:
                        case DnsResourceRecordType.ALIAS:
                            if (newResponse.Answer.Count == 1)
                            {
                                lastDomain = (lastRR.RDATA as DnsANAMERecordData).Domain;
                            }
                            else
                            {
                                //resolve multiple ANAME records async
                                queryCount++; //increment since one query was done already

                                foreach (DnsResourceRecord newAnswer in newResponse.Answer)
                                    resolveQueue.Enqueue(ResolveANAMEAsync(newAnswer, queryCount));

                                return Array.Empty<DnsResourceRecord>();
                            }
                            break;

                        case DnsResourceRecordType.CNAME:
                            lastDomain = (lastRR.RDATA as DnsCNAMERecordData).Domain;
                            break;

                        default:
                            //aname/cname was resolved, but no answer found
                            return Array.Empty<DnsResourceRecord>();
                    }
                }
                while (++queryCount < MAX_CNAME_HOPS);

                //max hops limit crossed
                return null;
            }

            List<DnsResourceRecord> responseAnswer = new List<DnsResourceRecord>();

            foreach (DnsResourceRecord answer in response.Answer)
            {
                switch (answer.Type)
                {
                    case DnsResourceRecordType.ANAME:
                    case DnsResourceRecordType.ALIAS:
                        resolveQueue.Enqueue(ResolveANAMEAsync(answer));
                        break;

                    default:
                        if (resolveQueue.IsEmpty)
                            responseAnswer.Add(answer);

                        break;
                }
            }

            bool foundErrors = false;

            while (resolveQueue.TryDequeue(out Task<IReadOnlyList<DnsResourceRecord>> resolveTask))
            {
                IReadOnlyList<DnsResourceRecord> records = await resolveTask;
                if (records is null)
                    foundErrors = true;
                else if (records.Count > 0)
                    responseAnswer.AddRange(records);
            }

            if ((blockedAliasResponse is not null) && (responseAnswer.Count == 0) && !foundErrors)
            {
                string queryName = (request.Question.Count > 0) ? request.Question[0].Name : null;

                foreach (DnsResourceRecord aliasRecord in response.Answer)
                {
                    if ((aliasRecord.Type == DnsResourceRecordType.ANAME) || (aliasRecord.Type == DnsResourceRecordType.ALIAS))
                    {
                        queryName = aliasRecord.Name;
                        break;
                    }
                }

                // the alias name exists, so an empty block must not negative-cache it
                IReadOnlyList<DnsResourceRecord> blockedAuthority = (queryName is null) ? null : GetAliasNodataAuthority(queryName, response.Authority);
                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, blockedAuthority, blockedAliasResponse.Additional) { Tag = blockedAliasResponse.Tag };
            }

            DnsResponseCode rcode = DnsResponseCode.NoError;
            IReadOnlyList<DnsResourceRecord> authority = null;

            if (responseAnswer.Count == 0)
            {
                if (foundErrors)
                {
                    rcode = DnsResponseCode.ServerFailure;
                }
                else
                {
                    authority = response.Authority;

                    //update last used on
                    DateTime utcNow = DateTime.UtcNow;

                    foreach (DnsResourceRecord record in authority)
                        record.GetAuthGenericRecordInfo().TouchLastUsedOn(utcNow);
                }
            }

            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, rcode, request.Question, responseAnswer, authority) { Tag = response.Tag };
        }

        private async Task<bool> IsAllowedAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol)
        {
            if (request.Question.Count > 0)
            {
                DnsQuestionRecord question = request.Question[0];
                if (question.Type == DnsResourceRecordType.DS)
                {
                    //DS is at parent zone which causes IsAllowed() to return null; change QTYPE to A to fix this issue that causes allowed domains to fail DNSSEC validation at downstream
                    DnsQuestionRecord newQuestion = new DnsQuestionRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN);
                    request = new DnsDatagram(request.Identifier, request.IsResponse, request.OPCODE, request.AuthoritativeAnswer, request.Truncation, request.RecursionDesired, request.RecursionAvailable, request.AuthenticData, request.CheckingDisabled, request.RCODE, [newQuestion], request.Answer, request.Authority, request.Additional);
                }
            }

            if (_enableBlocking)
            {
                if (_blockingBypassList is not null)
                {
                    IPAddress remoteIP = remoteEP.Address;

                    foreach (NetworkAddress network in _blockingBypassList)
                    {
                        if (network.Contains(remoteIP))
                            return true;
                    }
                }

                if (_allowedZoneManager.IsAllowed(request) || _blockListZoneManager.IsAllowed(request))
                    return true;
            }

            foreach (IDnsRequestBlockingHandler blockingHandler in _dnsApplicationManager.DnsRequestBlockingHandlers)
            {
                try
                {
                    if (await blockingHandler.IsAllowedAsync(request, remoteEP))
                        return true;
                }
                catch (Exception ex)
                {
                    _log.Write(remoteEP, protocol, ex);
                }
            }

            return false;
        }

        private async Task<DnsDatagram> ProcessBlockedQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol)
        {
            bool recursionAvailable = IsRecursionAllowed(remoteEP.Address);

            if (_enableBlocking)
            {
                DnsDatagram response = _blockedZoneManager.Query(request);
                if (response is null)
                {
                    //domain not blocked in blocked zone
                    response = _blockListZoneManager.Query(request, recursionAvailable); //check in block list zone
                    if (response is not null)
                    {
                        //domain is blocked in block list zone
                        response.Tag = DnsServerResponseType.Blocked;
                        return response;
                    }

                    //domain not blocked in block list zone; continue to check app blocking handlers
                }
                else
                {
                    //domain is blocked in blocked zone
                    DnsQuestionRecord question = request.Question[0];

                    string GetBlockedDomain()
                    {
                        DnsResourceRecord firstAuthority = response.FindFirstAuthorityRecord();
                        if ((firstAuthority is not null) && (firstAuthority.Type == DnsResourceRecordType.SOA))
                            return firstAuthority.Name;
                        else
                            return question.Name;
                    }

                    if (_allowTxtBlockingReport && (question.Type == DnsResourceRecordType.TXT))
                    {
                        //return meta data
                        string blockedDomain = GetBlockedDomain();

                        IReadOnlyList<DnsResourceRecord> answer = [new DnsResourceRecord(question.Name, DnsResourceRecordType.TXT, question.Class, _blockingAnswerTtl, new DnsTXTRecordData("source=blocked-zone; domain=" + blockedDomain))];

                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, recursionAvailable, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, answer) { Tag = DnsServerResponseType.Blocked };
                    }
                    else
                    {
                        string blockedDomain = null;
                        EDnsOption[] options = null;

                        if (_allowTxtBlockingReport && (request.EDNS is not null))
                        {
                            blockedDomain = GetBlockedDomain();
                            options = [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Blocked, "source=blocked-zone; domain=" + blockedDomain))];
                        }

                        IReadOnlyCollection<DnsARecordData> aRecords;
                        IReadOnlyCollection<DnsAAAARecordData> aaaaRecords;

                        switch (_blockingType)
                        {
                            case DnsServerBlockingType.AnyAddress:
                                aRecords = _aRecords;
                                aaaaRecords = _aaaaRecords;
                                break;

                            case DnsServerBlockingType.CustomAddress:
                                aRecords = _customBlockingARecords;
                                aaaaRecords = _customBlockingAAAARecords;
                                break;

                            case DnsServerBlockingType.NxDomain:
                                if (blockedDomain is null)
                                    blockedDomain = GetBlockedDomain();

                                string parentDomain = AuthZoneManager.GetParentZone(blockedDomain);
                                if (parentDomain is null)
                                    parentDomain = string.Empty;

                                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, recursionAvailable, false, request.CheckingDisabled, DnsResponseCode.NxDomain, request.Question, null, [new DnsResourceRecord(parentDomain, DnsResourceRecordType.SOA, question.Class, _blockingAnswerTtl, _blockedZoneManager.DnsSOARecord)], null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, EDnsHeaderFlags.None, options) { Tag = DnsServerResponseType.Blocked };

                            default:
                                throw new InvalidOperationException();
                        }

                        IReadOnlyList<DnsResourceRecord> answer;
                        IReadOnlyList<DnsResourceRecord> authority = null;

                        switch (question.Type)
                        {
                            case DnsResourceRecordType.A:
                                {
                                    if (aRecords.Count > 0)
                                    {
                                        DnsResourceRecord[] rrList = new DnsResourceRecord[aRecords.Count];
                                        int i = 0;

                                        foreach (DnsARecordData record in aRecords)
                                            rrList[i++] = new DnsResourceRecord(question.Name, DnsResourceRecordType.A, question.Class, _blockingAnswerTtl, record);

                                        answer = rrList;
                                    }
                                    else
                                    {
                                        answer = null;
                                        authority = response.Authority;
                                    }
                                }
                                break;

                            case DnsResourceRecordType.AAAA:
                                {
                                    if (aaaaRecords.Count > 0)
                                    {
                                        DnsResourceRecord[] rrList = new DnsResourceRecord[aaaaRecords.Count];
                                        int i = 0;

                                        foreach (DnsAAAARecordData record in aaaaRecords)
                                            rrList[i++] = new DnsResourceRecord(question.Name, DnsResourceRecordType.AAAA, question.Class, _blockingAnswerTtl, record);

                                        answer = rrList;
                                    }
                                    else
                                    {
                                        answer = null;
                                        authority = response.Authority;
                                    }
                                }
                                break;

                            default:
                                answer = response.Answer;
                                authority = response.Authority;
                                break;
                        }

                        return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, recursionAvailable, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, answer, authority, null, request.EDNS is null ? ushort.MinValue : _udpPayloadSize, EDnsHeaderFlags.None, options) { Tag = DnsServerResponseType.Blocked };
                    }
                }
            }

            foreach (IDnsRequestBlockingHandler blockingHandler in _dnsApplicationManager.DnsRequestBlockingHandlers)
            {
                try
                {
                    DnsDatagram appBlockedResponse = await blockingHandler.ProcessRequestAsync(request, remoteEP);
                    if (appBlockedResponse is not null)
                    {
                        if (appBlockedResponse.RecursionAvailable != recursionAvailable)
                            appBlockedResponse = new DnsDatagram(appBlockedResponse.Identifier, true, appBlockedResponse.OPCODE, appBlockedResponse.AuthoritativeAnswer, appBlockedResponse.Truncation, appBlockedResponse.RecursionDesired, recursionAvailable, appBlockedResponse.AuthenticData, appBlockedResponse.CheckingDisabled, appBlockedResponse.RCODE, appBlockedResponse.Question, appBlockedResponse.Answer, appBlockedResponse.Authority, appBlockedResponse.Additional);

                        if (appBlockedResponse.Tag is null)
                            appBlockedResponse.Tag = DnsServerResponseType.Blocked;

                        return appBlockedResponse;
                    }
                }
                catch (Exception ex)
                {
                    _log.Write(remoteEP, protocol, ex);
                }
            }

            return null;
        }

        private IReadOnlyList<DnsResourceRecord> GetAliasNodataAuthority(string ownerName, IReadOnlyList<DnsResourceRecord> existingAuthority)
        {
            if (existingAuthority is not null)
            {
                foreach (DnsResourceRecord record in existingAuthority)
                {
                    if ((record.Type == DnsResourceRecordType.SOA) && (ownerName.Equals(record.Name, StringComparison.OrdinalIgnoreCase) || ownerName.EndsWith("." + record.Name, StringComparison.OrdinalIgnoreCase)))
                        return AuthZoneManager.WithNegativeCacheTtl(existingAuthority);
                }
            }

            AuthZoneInfo zoneInfo = _authZoneManager.FindAuthZoneInfo(ownerName);
            if (zoneInfo?.ApexZone is not null)
            {
                IReadOnlyList<DnsResourceRecord> soaRecords = zoneInfo.ApexZone.GetRecords(DnsResourceRecordType.SOA);
                if (soaRecords.Count > 0)
                    return AuthZoneManager.WithNegativeCacheTtl(soaRecords);
            }

            return null;
        }

        private async Task<DnsDatagram> ApplyCnameCloakingAsync(DnsDatagram request, DnsDatagram response, IPEndPoint remoteEP, DnsTransportProtocol protocol)
        {
            if ((response is null) || (response.Answer is null) || (response.Answer.Count == 0) || !AnswerContainsAlias(response.Answer))
                return response;

            return await ApplyCnameCloakingAsync(request, response, remoteEP, protocol, await IsAllowedAsync(request, remoteEP, protocol));
        }

        private async Task<DnsDatagram> ApplyCnameCloakingAsync(DnsDatagram request, DnsDatagram response, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool queryIsAllowed)
        {
            if (queryIsAllowed || (response is null) || (response.Answer is null) || (response.Answer.Count == 0) || !AnswerContainsAlias(response.Answer))
                return response;

            for (int i = 0; i < response.Answer.Count; i++)
            {
                DnsResourceRecord record = response.Answer[i];
                string aliasDomain;

                switch (record.Type)
                {
                    case DnsResourceRecordType.RRSIG:
                    case DnsResourceRecordType.DNAME:
                        continue;

                    case DnsResourceRecordType.CNAME:
                        aliasDomain = (record.RDATA as DnsCNAMERecordData).Domain;
                        break;

                    case DnsResourceRecordType.ANAME:
                    case DnsResourceRecordType.ALIAS:
                        // address synthesis owns blocking so one blocked target does not drop the others
                        continue;

                    default:
                        return response;
                }

                if (string.IsNullOrEmpty(aliasDomain) || !DnsClient.IsDomainNameValid(aliasDomain))
                    continue;

                DnsDatagram newRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, request.CheckingDisabled, DnsResponseCode.NoError, [new DnsQuestionRecord(aliasDomain, request.Question[0].Type, request.Question[0].Class)], null, null, null, _udpPayloadSize);

                if (request.Metadata is not null)
                    newRequest.SetMetadata(request.Metadata.NameServer);

                //check allowed zone
                if (await IsAllowedAsync(newRequest, remoteEP, protocol))
                    return response; //alias target is in an allowed zone

                //check blocked zone and block list zone
                DnsDatagram blockedResponse = await ProcessBlockedQueryAsync(newRequest, remoteEP, protocol);
                if (blockedResponse is null)
                    continue;

                //found cname cloaking
                IReadOnlyList<DnsResourceRecord> blockedAnswer = blockedResponse.Answer;

                int blockedCount = blockedAnswer is null ? 0 : blockedAnswer.Count;
                List<DnsResourceRecord> answer = new List<DnsResourceRecord>(i + 1 + blockedCount);

                //copy current and previous records, including a leading DNAME or signature
                for (int j = 0; j <= i; j++)
                    answer.Add(response.Answer[j]);

                if (blockedAnswer is not null)
                    answer.AddRange(blockedAnswer);

                //include blocked response additional section to pass on Extended DNS Errors
                return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, response.RecursionDesired, response.RecursionAvailable, false, request.CheckingDisabled, blockedResponse.RCODE, request.Question, answer, blockedResponse.Authority, blockedResponse.Additional) { Tag = blockedResponse.Tag };
            }

            return response;
        }

        private static bool AnswerContainsAlias(IReadOnlyList<DnsResourceRecord> answer)
        {
            foreach (DnsResourceRecord record in answer)
            {
                switch (record.Type)
                {
                    case DnsResourceRecordType.CNAME:
                    case DnsResourceRecordType.DNAME:
                    case DnsResourceRecordType.ANAME:
                    case DnsResourceRecordType.ALIAS:
                        return true;
                }
            }

            return false;
        }

        private async Task<DnsDatagram> ProcessRecursiveQueryAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, IReadOnlyList<DnsResourceRecord> conditionalForwarders, bool dnssecValidation, bool skipDnsAppAuthoritativeRequestHandlers, int clientTimeout)
        {
            bool isAllowed = await IsAllowedAsync(request, remoteEP, protocol);
            if (!isAllowed)
            {
                DnsDatagram blockedResponse = await ProcessBlockedQueryAsync(request, remoteEP, protocol);
                if (blockedResponse is not null)
                    return blockedResponse;
            }

            DnsClient.ResolverContext context = CreateResolverContext();

            DnsDatagram response = await RecursiveResolveAsync(request, remoteEP, conditionalForwarders, dnssecValidation, false, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
            if (response is null)
                return null; //drop request

            if (response.Answer.Count > 0)
            {
                DnsResourceRecordType questionType = request.Question[0].Type;
                DnsResourceRecord lastRR = response.GetLastAnswerRecord();

                if ((lastRR is not null) && (lastRR.Type != questionType) && (lastRR.Type == DnsResourceRecordType.CNAME) && (questionType != DnsResourceRecordType.ANY))
                {
                    response = await ProcessCNAMEAsync(request, response, remoteEP, protocol, true, skipDnsAppAuthoritativeRequestHandlers, clientTimeout, context);
                    if (response is null)
                        return null; //drop request
                }

                if (!isAllowed)
                    response = await ApplyCnameCloakingAsync(request, response, remoteEP, protocol, false);
            }

            if (response.Tag is null)
            {
                if (response.IsBlockedResponse())
                    response.Tag = DnsServerResponseType.UpstreamBlocked;
            }
            else if ((DnsServerResponseType)response.Tag == DnsServerResponseType.Cached)
            {
                if (response.IsBlockedResponse())
                    response.Tag = DnsServerResponseType.UpstreamBlockedCached;
            }

            return response;
        }

        //Config/UI load must keep HMAC-MD5/SHA1 keys working; new keys can still opt in via allowLegacyAlgorithms.
        internal static bool TryCreateConfiguredTsigKey(string keyName, string sharedSecret, TsigAlgorithm algorithm, out TsigKey key, out Exception error)
        {
            try
            {
                key = new TsigKey(keyName, sharedSecret, algorithm, allowLegacyAlgorithms: true);
                error = null;
                return true;
            }
            catch (Exception ex)
            {
                key = null;
                error = ex;
                return false;
            }
        }

        internal static bool IsLegacyTsigAlgorithmName(string algorithmName)
        {
            if (string.IsNullOrWhiteSpace(algorithmName))
                return false;

            if (algorithmName.Equals("hmac-md5", StringComparison.OrdinalIgnoreCase))
                return true;

            return algorithmName.Equals(DnsTSIGRecordData.ALGORITHM_NAME_HMAC_MD5, StringComparison.OrdinalIgnoreCase)
                || algorithmName.Equals(DnsTSIGRecordData.ALGORITHM_NAME_HMAC_SHA1, StringComparison.OrdinalIgnoreCase);
        }

        internal DnsClient.ResolverContext CreateResolverContext()
        {
            return new DnsClient.ResolverContext { AllowPrivateNameServers = _allowPrivateNameServers };
        }

        internal static bool TryApplyInsecureDohPolicy(NameServerAddress forwarder, bool allowInsecureDohUpstreams, out NameServerAddress policyForwarder)
        {
            try
            {
                policyForwarder = forwarder.ApplyInsecureHttpPolicy(allowInsecureDohUpstreams);
                return true;
            }
            catch (ArgumentException)
            {
                policyForwarder = null;
                return false;
            }
        }

        internal static IReadOnlyList<NameServerAddress> NormalizeNameServerAddresses(IReadOnlyList<NameServerAddress> nameServers, bool allowInsecureDohUpstreams)
        {
            if ((nameServers is null) || (nameServers.Count == 0))
                return null;

            List<NameServerAddress> normalized = new List<NameServerAddress>(nameServers.Count);

            foreach (NameServerAddress nameServer in nameServers)
            {
                if (TryApplyInsecureDohPolicy(nameServer, allowInsecureDohUpstreams, out NameServerAddress policyNameServer))
                    normalized.Add(policyNameServer);
            }

            return normalized.Count > 0 ? normalized : null;
        }

        static IReadOnlyList<NameServerAddress> NormalizeForwarders(IReadOnlyList<NameServerAddress> forwarders, bool allowInsecureDohUpstreams)
        {
            return NormalizeNameServerAddresses(forwarders, allowInsecureDohUpstreams);
        }

        void ConfigureDnsClient(DnsClient dnsClient, IDnsCache dnsCache, bool dnssecValidation, NetworkAddress eDnsClientSubnet, string conditionalForwardingZoneCut)
        {
            dnsClient.Cache = dnsCache;
            dnsClient.Proxy = _proxy;
            dnsClient.IPv6Mode = _ipv6Mode;
            dnsClient.RandomizeName = _randomizeName;
            dnsClient.Retries = _forwarderRetries;
            dnsClient.Timeout = _forwarderTimeout;
            dnsClient.Concurrency = _forwarderConcurrency;
            dnsClient.UdpPayloadSize = _udpPayloadSize;
            dnsClient.DnssecValidation = dnssecValidation;
            dnsClient.EDnsClientSubnet = eDnsClientSubnet;
            dnsClient.ConditionalForwardingZoneCut = conditionalForwardingZoneCut;
            dnsClient.AllowPrivateNameServers = _allowPrivateNameServers;
        }

        //RFC 8767: try stale after waiting up to maxWait, leaving ~200ms before the client timeout when possible.
        //Clamp so a short clientTimeout never yields a negative wait that then inflates the second wait.
        internal static void GetServeStaleWaitIntervals(int clientTimeout, int serveStaleMaxWaitTime, out int waitTimeout, out int remainingTimeout)
        {
            if (clientTimeout < 0)
                clientTimeout = 0;

            if (serveStaleMaxWaitTime < 0)
                serveStaleMaxWaitTime = 0;

            waitTimeout = Math.Min(serveStaleMaxWaitTime, Math.Max(0, clientTimeout - SERVE_STALE_TIME_DIFFERENCE));
            remainingTimeout = Math.Max(0, clientTimeout - waitTimeout);
        }

        internal static NetworkAddress SelectClientSubnet(IPAddress clientAddress, IPAddress ecsAddress, byte ecsPrefixLength, byte maximumPrefixLength)
        {
            if ((clientAddress is null) || (ecsAddress is null) || (ecsPrefixLength == 0) || (maximumPrefixLength == 0))
                return null;

            if (clientAddress.IsIPv4MappedToIPv6)
                clientAddress = clientAddress.MapToIPv4();

            if (ecsAddress.IsIPv4MappedToIPv6)
                ecsAddress = ecsAddress.MapToIPv4();

            if (clientAddress.AddressFamily != ecsAddress.AddressFamily)
                return null;

            NetworkAddress stated = new NetworkAddress(ecsAddress, ecsPrefixLength);
            if (!stated.Contains(clientAddress))
                return null;

            byte prefixLength = Math.Min(ecsPrefixLength, maximumPrefixLength);
            if (prefixLength == ecsPrefixLength)
                return stated;

            return new NetworkAddress(ecsAddress, prefixLength);
        }

        //RFC 7871 §7.1.3/§7.3: client SourcePrefixLength must match the query; keep upstream SCOPE
        internal static EDnsOption RebuildResponseClientSubnet(EDnsClientSubnetOptionData requestEcs, EDnsClientSubnetOptionData responseEcs)
        {
            ArgumentNullException.ThrowIfNull(requestEcs);
            ArgumentNullException.ThrowIfNull(responseEcs);

            return new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(requestEcs.SourcePrefixLength, responseEcs.ScopePrefixLength, requestEcs.Address));
        }

        private async Task<DnsDatagram> RecursiveResolveAsync(DnsDatagram request, IPEndPoint remoteEP, IReadOnlyList<DnsResourceRecord> conditionalForwarders, bool dnssecValidation, bool cachePrefetchOperation, bool skipDnsAppAuthoritativeRequestHandlers, int clientTimeout, DnsClient.ResolverContext context)
        {
            DnsQuestionRecord question = request.Question[0];
            NetworkAddress eDnsClientSubnet = null;
            bool advancedForwardingClientSubnet = false; //this feature is used by Advanced Forwarding app to cache response per network group

            if (_eDnsClientSubnet)
            {
                EDnsClientSubnetOptionData requestECS = request.GetEDnsClientSubnetOption();
                if (requestECS is null)
                {
                    if ((_eDnsClientSubnetIpv4Override is not null) && (remoteEP.AddressFamily == AddressFamily.InterNetwork))
                    {
                        //set ipv4 override shadow ECS option
                        eDnsClientSubnet = _eDnsClientSubnetIpv4Override;
                        request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                    }
                    else if ((_eDnsClientSubnetIpv6Override is not null) && (remoteEP.AddressFamily == AddressFamily.InterNetworkV6))
                    {
                        //set ipv6 override shadow ECS option
                        eDnsClientSubnet = _eDnsClientSubnetIpv6Override;
                        request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                    }
                    else if (!NetUtilities.IsPrivateIP(remoteEP.Address))
                    {
                        //set shadow ECS option
                        switch (remoteEP.AddressFamily)
                        {
                            case AddressFamily.InterNetwork:
                                eDnsClientSubnet = new NetworkAddress(remoteEP.Address, _eDnsClientSubnetIPv4PrefixLength);
                                request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                                break;

                            case AddressFamily.InterNetworkV6:
                                eDnsClientSubnet = new NetworkAddress(remoteEP.Address, _eDnsClientSubnetIPv6PrefixLength);
                                request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                                break;

                            default:
                                request.ShadowHideEDnsClientSubnetOption();
                                break;
                        }
                    }
                }
                else if ((requestECS.Family != EDnsClientSubnetAddressFamily.IPv4) && (requestECS.Family != EDnsClientSubnetAddressFamily.IPv6))
                {
                    return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, request.CheckingDisabled, DnsResponseCode.FormatError, request.Question) { Tag = DnsServerResponseType.Authoritative };
                }
                else if (requestECS.AdvancedForwardingClientSubnet)
                {
                    //request from Advanced Forwarding app
                    advancedForwardingClientSubnet = true;
                    eDnsClientSubnet = new NetworkAddress(requestECS.Address, requestECS.SourcePrefixLength);
                }
                else if ((requestECS.SourcePrefixLength == 0) || NetUtilities.IsPrivateIP(requestECS.Address))
                {
                    //disable ECS option
                    request.ShadowHideEDnsClientSubnetOption();
                }
                else if ((_eDnsClientSubnetIpv4Override is not null) && (remoteEP.AddressFamily == AddressFamily.InterNetwork))
                {
                    //set ipv4 override shadow ECS option
                    eDnsClientSubnet = _eDnsClientSubnetIpv4Override;
                    request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                }
                else if ((_eDnsClientSubnetIpv6Override is not null) && (remoteEP.AddressFamily == AddressFamily.InterNetworkV6))
                {
                    //set ipv6 override shadow ECS option
                    eDnsClientSubnet = _eDnsClientSubnetIpv6Override;
                    request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                }
                else
                {
                    IPAddress clientAddress = remoteEP.Address;
                    if (clientAddress.IsIPv4MappedToIPv6)
                        clientAddress = clientAddress.MapToIPv4();

                    byte maximumPrefixLength = clientAddress.AddressFamily == AddressFamily.InterNetwork ? _eDnsClientSubnetIPv4PrefixLength : _eDnsClientSubnetIPv6PrefixLength;
                    eDnsClientSubnet = SelectClientSubnet(clientAddress, requestECS.Address, requestECS.SourcePrefixLength, maximumPrefixLength);
                    if (eDnsClientSubnet is not null)
                    {
                        request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                    }
                    else if (!NetUtilities.IsPrivateIP(clientAddress))
                    {
                        switch (clientAddress.AddressFamily)
                        {
                            case AddressFamily.InterNetwork:
                                eDnsClientSubnet = new NetworkAddress(clientAddress, _eDnsClientSubnetIPv4PrefixLength);
                                request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                                break;

                            case AddressFamily.InterNetworkV6:
                                eDnsClientSubnet = new NetworkAddress(clientAddress, _eDnsClientSubnetIPv6PrefixLength);
                                request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet);
                                break;

                            default:
                                request.ShadowHideEDnsClientSubnetOption();
                                break;
                        }
                    }
                    else
                    {
                        request.ShadowHideEDnsClientSubnetOption();
                    }
                }
            }
            else
            {
                //ECS feature disabled
                EDnsClientSubnetOptionData requestECS = request.GetEDnsClientSubnetOption();
                if (requestECS is not null)
                {
                    advancedForwardingClientSubnet = requestECS.AdvancedForwardingClientSubnet;
                    if (advancedForwardingClientSubnet)
                        eDnsClientSubnet = new NetworkAddress(requestECS.Address, requestECS.SourcePrefixLength); //request from Advanced Forwarding app
                    else
                        request.ShadowHideEDnsClientSubnetOption(); //hide ECS option
                }
            }

            if (!cachePrefetchOperation)
            {
                //query cache zone to see if answer available
                DnsDatagram cacheResponse = QueryCache(request, false, false);
                if (cacheResponse is not null)
                {
                    if (_enableCachePrefetch)
                    {
                        //inspect response TTL values to decide if prefetch trigger is needed
                        foreach (DnsResourceRecord answer in cacheResponse.Answer)
                        {
                            if ((answer.OriginalTtlValue >= _cachePrefetchEligibility) && ((answer.TTL <= _cachePrefetchTrigger) || answer.IsStale))
                            {
                                if ((conditionalForwarders is not null) && (conditionalForwarders.Count > 0))
                                {
                                    string conditionalForwardingZoneCut = conditionalForwarders[0].Name;

                                    if (!answer.Name.Equals(conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase) && !answer.Name.EndsWith("." + conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase))
                                        break; //dont prefetch stale answer record since its not in zone cut
                                }

                                //trigger prefetch async for this specific answer record
                                DnsQuestionRecord triggerQuestion = new DnsQuestionRecord(answer.Name, question.Type, question.Class);

                                if (!_resolverTasks.ContainsKey(GetResolverQueryKey(triggerQuestion, eDnsClientSubnet))) //check if prefetch is already triggered
                                    _ = PrefetchCacheAsync(triggerQuestion, remoteEP, conditionalForwarders, dnssecValidation, eDnsClientSubnet, advancedForwardingClientSubnet);

                                break;
                            }
                        }
                    }

                    return cacheResponse;
                }
            }

            //recursion with locking
            TaskCompletionSource<RecursiveResolveResponse> resolverTaskCompletionSource = new TaskCompletionSource<RecursiveResolveResponse>();
            Task<RecursiveResolveResponse> resolverTask = _resolverTasks.GetOrAdd(GetResolverQueryKey(question, eDnsClientSubnet), resolverTaskCompletionSource.Task);

            if (resolverTask.Equals(resolverTaskCompletionSource.Task))
            {
                //got new resolver task added so question is not being resolved; do recursive resolution in another task on resolver thread pool
                if (!_resolverTaskPool.TryQueueTask(delegate (object state)
                {
                    return RecursiveResolverBackgroundTaskAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, conditionalForwarders, dnssecValidation, cachePrefetchOperation, skipDnsAppAuthoritativeRequestHandlers, resolverTaskCompletionSource, context);
                })
                )
                {
                    //resolver queue full
                    if (!_resolverTasks.TryRemove(GetResolverQueryKey(question, eDnsClientSubnet), out _)) //remove recursion lock entry
                        throw new InvalidOperationException();

                    return null; //drop request
                }
            }

            //request is being recursively resolved by another thread

            if (cachePrefetchOperation)
                return null; //return null as prefetch worker thread does not need valid response and thus does not need to wait

            if (_serveStale)
            {
                GetServeStaleWaitIntervals(clientTimeout, _serveStaleMaxWaitTime, out int waitTimeout, out int remainingTimeout); //200ms before client timeout or max 1800ms [RFC 8767]
                using CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource();

                //wait till short timeout for response
                if ((waitTimeout > 0) && ((await Task.WhenAny(resolverTask, Task.Delay(waitTimeout, timeoutCancellationTokenSource.Token)) == resolverTask) || (resolverTask.Status == TaskStatus.RanToCompletion)))
                {
                    //resolver signaled
                    timeoutCancellationTokenSource.Cancel(); //to stop delay task

                    RecursiveResolveResponse response = await resolverTask;

                    if (response is not null)
                        return PrepareRecursiveResolveResponse(request, response);

                    //resolver had exception
                }
                else
                {
                    //wait timed out

                    //query cache zone to return stale answer (if available) as per RFC 8767
                    DnsDatagram staleResponse = QueryCache(request, true, false);
                    if (staleResponse is not null)
                        return staleResponse;

                    //no stale record was found
                    //wait till full timeout before responding as ServerFailure
                    if ((remainingTimeout > 0) && ((await Task.WhenAny(resolverTask, Task.Delay(remainingTimeout, timeoutCancellationTokenSource.Token)) == resolverTask) || (resolverTask.Status == TaskStatus.RanToCompletion)))
                    {
                        //resolver signaled
                        timeoutCancellationTokenSource.Cancel(); //to stop delay task

                        RecursiveResolveResponse response = await resolverTask;

                        if (response is not null)
                            return PrepareRecursiveResolveResponse(request, response);

                        //resolver had exception
                    }
                }
            }
            else
            {
                using CancellationTokenSource timeoutCancellationTokenSource = new CancellationTokenSource();

                //wait till full client timeout for response
                if ((await Task.WhenAny(resolverTask, Task.Delay(clientTimeout, timeoutCancellationTokenSource.Token)) == resolverTask) || (resolverTask.Status == TaskStatus.RanToCompletion))
                {
                    //resolver signaled
                    timeoutCancellationTokenSource.Cancel(); //to stop delay task

                    RecursiveResolveResponse response = await resolverTask;

                    if (response is not null)
                        return PrepareRecursiveResolveResponse(request, response);

                    //resolver had exception
                }
            }

            //no response available; respond with ServerFailure
            EDnsOption[] options = [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Other, "Waiting for resolver. Please try again."))];
            DnsDatagram waiting = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, request.CheckingDisabled, DnsResponseCode.ServerFailure, request.Question, null, null, null, request.EDNS is null ? (ushort)512 : _udpPayloadSize, request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options);

            if (request.EDNS is null)
                return WithoutEdnsKeepingFailureReason(waiting);

            return waiting;
        }

        private async Task RecursiveResolverBackgroundTaskAsync(DnsQuestionRecord question, NetworkAddress eDnsClientSubnet, bool advancedForwardingClientSubnet, IReadOnlyList<DnsResourceRecord> conditionalForwarders, bool dnssecValidation, bool cachePrefetchOperation, bool skipDnsAppAuthoritativeRequestHandlers, TaskCompletionSource<RecursiveResolveResponse> taskCompletionSource, DnsClient.ResolverContext context)
        {
            try
            {
                //recursive resolve and update cache
                IDnsCache dnsCache;

                if (cachePrefetchOperation)
                    dnsCache = new ResolverPrefetchDnsCache(this, skipDnsAppAuthoritativeRequestHandlers, question);
                else if (skipDnsAppAuthoritativeRequestHandlers || advancedForwardingClientSubnet)
                    dnsCache = _dnsCacheSkipDnsApps; //to prevent request reaching apps again
                else
                    dnsCache = _dnsCache;

                DnsDatagram response;

                if (conditionalForwarders is not null)
                {
                    if (conditionalForwarders.Count > 0)
                    {
                        //do priority based conditional forwarding
                        response = await PriorityConditionalForwarderResolveAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, dnsCache, skipDnsAppAuthoritativeRequestHandlers, conditionalForwarders, context);
                    }
                    else
                    {
                        //do force recursive resolution
                        response = await TechnitiumLibrary.TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                        {
                            Stopwatch stopwatch = Stopwatch.StartNew();

                            DnsDatagram response = await DnsClient.RecursiveResolveAsync(question, dnsCache, _proxy, _ipv6Mode, _udpPayloadSize, _randomizeName, _qnameMinimization, dnssecValidation, eDnsClientSubnet, _resolverRetries, _resolverTimeout, _resolverConcurrency, _resolverMaxStackCount, true, true, null, context, cancellationToken1);

                            stopwatch.Stop();
                            response = response.CloneWithMetadata(response.Metadata?.NameServer, stopwatch.Elapsed.TotalMilliseconds);

                            return response;
                        }, RECURSIVE_RESOLUTION_TIMEOUT);
                    }
                }
                else
                {
                    //do default recursive resolution
                    response = await DefaultRecursiveResolveAsync(question, eDnsClientSubnet, dnsCache, dnssecValidation, skipDnsAppAuthoritativeRequestHandlers, context);
                }

                switch (response.RCODE)
                {
                    case DnsResponseCode.NoError:
                    case DnsResponseCode.NxDomain:
                    case DnsResponseCode.YXDomain:
                        taskCompletionSource.SetResult(new RecursiveResolveResponse(response, response));
                        break;

                    default:
                        throw new DnsServerException("All name servers failed to answer the request '" + question.ToString() + "'. Received last response with RCODE=" + response.RCODE.ToString() + (response.Metadata is null ? "." : " from: " + response.Metadata.NameServer));
                }
            }
            catch (Exception ex)
            {
                if (_resolverLog is not null)
                {
                    string strForwarders = null;

                    if (conditionalForwarders is not null)
                    {
                        //empty conditional forwarder array is used to force recursive resolution
                        if (conditionalForwarders.Count > 0)
                        {
                            foreach (DnsResourceRecord conditionalForwarder in conditionalForwarders)
                            {
                                if (!(conditionalForwarder.RDATA as DnsForwarderRecordData).TryGetNameServer(_allowInsecureDohUpstreams, out NameServerAddress nameServer))
                                    continue;

                                if (strForwarders is null)
                                    strForwarders = nameServer.ToString();
                                else
                                    strForwarders += ", " + nameServer.ToString();
                            }
                        }
                    }
                    else if ((_forwarders is not null) && (_forwarders.Count > 0))
                    {
                        foreach (NameServerAddress nameServer in _forwarders)
                        {
                            if (strForwarders is null)
                                strForwarders = nameServer.ToString();
                            else
                                strForwarders += ", " + nameServer.ToString();
                        }
                    }

                    _resolverLog.Write("DNS Server failed to resolve the request '" + question.ToString() + "'" + (strForwarders is null ? "" : " using forwarders: " + strForwarders) + ".", ex);
                }

                //fetch failure/stale response to signal; reset stale records
                IReadOnlyList<EDnsOption> cacheEcsOptions = eDnsClientSubnet is null ? null : [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(eDnsClientSubnet)];
                DnsDatagram cacheRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, dnssecValidation, DnsResponseCode.NoError, [question], null, null, null, _udpPayloadSize, dnssecValidation ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, cacheEcsOptions);
                DnsDatagram cacheResponse = QueryCache(cacheRequest, _serveStale, _serveStale);
                if (cacheResponse is not null)
                {
                    //signal failure/stale response
                    if (!dnssecValidation || cacheResponse.AuthenticData)
                    {
                        //no dnssec validation enabled OR cache response is validated data
                        taskCompletionSource.SetResult(new RecursiveResolveResponse(cacheResponse, cacheResponse));
                    }
                    else
                    {
                        //dnssec validation enabled; cache response may be a bogus/failure response

                        static bool HasBogusRecords(IReadOnlyList<DnsResourceRecord> records)
                        {
                            foreach (DnsResourceRecord record in records)
                            {
                                switch (record.DnssecStatus)
                                {
                                    case DnssecStatus.Disabled:
                                    case DnssecStatus.Secure:
                                    case DnssecStatus.Insecure:
                                    case DnssecStatus.Indeterminate:
                                        break;

                                    default:
                                        return true;
                                }
                            }

                            return false;
                        }

                        bool isFailureResponse = false;

                        switch (cacheResponse.RCODE)
                        {
                            case DnsResponseCode.NoError:
                            case DnsResponseCode.NxDomain:
                            case DnsResponseCode.YXDomain:
                                isFailureResponse = HasBogusRecords(cacheResponse.Answer);
                                if (!isFailureResponse)
                                    isFailureResponse = HasBogusRecords(cacheResponse.Authority);

                                break;

                            default:
                                isFailureResponse = true;
                                break;
                        }

                        if (isFailureResponse)
                        {
                            //return failure response
                            List<EDnsOption> options;

                            if ((cacheResponse.EDNS is not null) && (cacheResponse.EDNS.Options.Count > 0))
                            {
                                options = new List<EDnsOption>(cacheResponse.EDNS.Options.Count);

                                foreach (EDnsOption option in cacheResponse.EDNS.Options)
                                {
                                    if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                                        options.Add(option);
                                }
                            }
                            else
                            {
                                options = null;
                            }

                            DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, dnssecValidation, DnsResponseCode.ServerFailure, [question], null, null, null, _udpPayloadSize, dnssecValidation ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options);

                            taskCompletionSource.SetResult(new RecursiveResolveResponse(failureResponse, cacheResponse));
                        }
                        else
                        {
                            //return cached stale answer
                            taskCompletionSource.SetResult(new RecursiveResolveResponse(cacheResponse, cacheResponse));
                        }
                    }
                }
                else
                {
                    IReadOnlyList<EDnsOption> options = [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Other, QueryFailureReason(ex)))];
                    DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, dnssecValidation, DnsResponseCode.ServerFailure, [question], null, null, null, _udpPayloadSize, dnssecValidation ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options);

                    taskCompletionSource.SetResult(new RecursiveResolveResponse(failureResponse, failureResponse));
                }
            }
            finally
            {
                _resolverTasks.TryRemove(GetResolverQueryKey(question, eDnsClientSubnet), out _);
            }
        }

        private async Task<DnsDatagram> DefaultRecursiveResolveAsync(DnsQuestionRecord question, NetworkAddress eDnsClientSubnet, IDnsCache dnsCache, bool dnssecValidation, bool skipDnsAppAuthoritativeRequestHandlers, DnsClient.ResolverContext context, CancellationToken cancellationToken = default)
        {
            IReadOnlyList<NameServerAddress> forwarders = _forwarders;

            if ((forwarders is not null) && (forwarders.Count > 0))
            {
                //use forwarders
                if (_concurrentForwarding)
                {
                    if (_proxy is null)
                    {
                        //recursive resolve forwarders only when proxy is null else let proxy resolve it to allow using .onion or private domains
                        bool foundStaleEP = false;

                        foreach (NameServerAddress forwarder in forwarders)
                        {
                            if (forwarder.IsIPEndPointStale)
                            {
                                foundStaleEP = true;
                                break;
                            }
                        }

                        if (foundStaleEP)
                        {
                            List<NameServerAddress> newForwarders = new List<NameServerAddress>(forwarders.Count);
                            List<Task<NameServerAddress>> resolveTasks = new List<Task<NameServerAddress>>(forwarders.Count);

                            foreach (NameServerAddress forwarder in forwarders)
                            {
                                if (forwarder.IsIPEndPointStale)
                                {
                                    //refresh forwarder IPEndPoint if stale
                                    resolveTasks.Add(TechnitiumLibrary.TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                                    {
                                        await forwarder.RecursiveResolveIPAddressAsync(dnsCache, null, _ipv6Mode, _udpPayloadSize, _randomizeName, _resolverRetries, _resolverTimeout, _resolverConcurrency, _resolverMaxStackCount, cancellationToken1, _allowPrivateNameServers);
                                        return forwarder;
                                    }, RECURSIVE_RESOLUTION_TIMEOUT, cancellationToken));
                                }
                                else
                                {
                                    newForwarders.Add(forwarder);
                                }
                            }

                            Exception lastException = null;

                            foreach (Task<NameServerAddress> resolveTask in resolveTasks)
                            {
                                try
                                {
                                    newForwarders.Add(await resolveTask);
                                }
                                catch (Exception ex)
                                {
                                    lastException = ex;
                                    _resolverLog?.Write(ex);
                                }
                            }

                            if (newForwarders.Count < 1)
                                throw new DnsServerException("Failed to resolve forwarder domain name for all forwarders: " + forwarders.Join(), lastException);

                            forwarders = newForwarders;
                        }
                    }

                    //query forwarders and update cache
                    DnsClient dnsClient = new DnsClient(forwarders);
                    ConfigureDnsClient(dnsClient, dnsCache, dnssecValidation, eDnsClientSubnet, question.Name);

                    return await dnsClient.ResolveAsync(question, cancellationToken);
                }
                else
                {
                    //do sequentially ordered forwarding
                    DnsDatagram lastResponse = null;
                    Exception lastException = null;

                    foreach (NameServerAddress forwarder in forwarders)
                    {
                        if (_proxy is null)
                        {
                            //recursive resolve forwarder only when proxy is null else let proxy resolve it to allow using .onion or private domains
                            if (forwarder.IsIPEndPointStale)
                            {
                                try
                                {
                                    //refresh forwarder IPEndPoint if stale
                                    await TechnitiumLibrary.TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                                    {
                                        return forwarder.RecursiveResolveIPAddressAsync(dnsCache, null, _ipv6Mode, _udpPayloadSize, _randomizeName, _resolverRetries, _resolverTimeout, _resolverConcurrency, _resolverMaxStackCount, cancellationToken1, _allowPrivateNameServers);
                                    }, RECURSIVE_RESOLUTION_TIMEOUT, cancellationToken);
                                }
                                catch (Exception ex)
                                {
                                    //failed to refresh forwarder IP address; try next forwarder
                                    lastException = ex;
                                    _resolverLog?.Write(ex);
                                    continue;
                                }
                            }
                        }

                        //query forwarder and update cache
                        DnsClient dnsClient = new DnsClient(forwarder);
                        ConfigureDnsClient(dnsClient, dnsCache, dnssecValidation, eDnsClientSubnet, question.Name);

                        try
                        {
                            DnsDatagram response = await dnsClient.ResolveAsync(question, cancellationToken);

                            switch (response.RCODE)
                            {
                                case DnsResponseCode.NoError:
                                case DnsResponseCode.NxDomain:
                                case DnsResponseCode.YXDomain:
                                    return response;

                                default:
                                    //copy EDE from last response
                                    if (lastResponse is not null)
                                        response = response.CloneAndAddDnsClientExtendedErrorsFrom(lastResponse);

                                    //keep response
                                    lastResponse = response;
                                    break;
                            }
                        }
                        catch (OperationCanceledException)
                        {
                            throw;
                        }
                        catch (Exception ex)
                        {
                            lastException = ex;
                        }

                        if (dnsCache is not ResolverPrefetchDnsCache)
                            dnsCache = new ResolverPrefetchDnsCache(this, skipDnsAppAuthoritativeRequestHandlers, question); //to prevent low priority tasks to read failure response from cache
                    }

                    if (lastResponse is not null)
                        return lastResponse; //return last response

                    if (lastException is not null)
                        ExceptionDispatchInfo.Capture(lastException).Throw();

                    throw new InvalidOperationException();
                }
            }
            else
            {
                //do recursive resolution
                return await TechnitiumLibrary.TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                {
                    Stopwatch stopwatch = Stopwatch.StartNew();

                    DnsDatagram response = await DnsClient.RecursiveResolveAsync(question, dnsCache, _proxy, _ipv6Mode, _udpPayloadSize, _randomizeName, _qnameMinimization, dnssecValidation, eDnsClientSubnet, _resolverRetries, _resolverTimeout, _resolverConcurrency, _resolverMaxStackCount, true, true, null, context, cancellationToken1);

                    stopwatch.Stop();
                    response = response.CloneWithMetadata(response.Metadata?.NameServer, stopwatch.Elapsed.TotalMilliseconds);

                    return response;
                }, RECURSIVE_RESOLUTION_TIMEOUT, cancellationToken);
            }
        }

        internal async Task<DnsDatagram> PriorityConditionalForwarderResolveAsync(DnsQuestionRecord question, NetworkAddress eDnsClientSubnet, bool advancedForwardingClientSubnet, IDnsCache dnsCache, bool skipDnsAppAuthoritativeRequestHandlers, IReadOnlyList<DnsResourceRecord> conditionalForwarders, DnsClient.ResolverContext context)
        {
            if (conditionalForwarders.Count == 1)
            {
                DnsResourceRecord conditionalForwarder = conditionalForwarders[0];
                return await ConditionalForwarderResolveAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, dnsCache, conditionalForwarder.RDATA as DnsForwarderRecordData, conditionalForwarder.Name, skipDnsAppAuthoritativeRequestHandlers, context);
            }

            //check for forwarder name server resolution
            List<Task> resolveTasks = new List<Task>(conditionalForwarders.Count);

            foreach (DnsResourceRecord conditionalForwarder in conditionalForwarders)
            {
                if (conditionalForwarder.Type != DnsResourceRecordType.FWD)
                    continue;

                DnsForwarderRecordData forwarder = conditionalForwarder.RDATA as DnsForwarderRecordData;

                if (forwarder.Forwarder.Equals("this-server", StringComparison.OrdinalIgnoreCase))
                    continue; //skip resolving

                if (!forwarder.TryGetNameServer(_allowInsecureDohUpstreams, out NameServerAddress nameServer))
                    continue; //cleartext DoH rejected by policy

                NetProxy proxy = forwarder.GetProxy(_proxy);
                if (proxy is null)
                {
                    //recursive resolve forwarder only when proxy is null else let proxy resolve it to allow using .onion or private domains
                    if (nameServer.IsIPEndPointStale)
                    {
                        //refresh forwarder IPEndPoint if stale
                        resolveTasks.Add(TechnitiumLibrary.TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
                        {
                            return nameServer.RecursiveResolveIPAddressAsync(dnsCache, null, _ipv6Mode, _udpPayloadSize, _randomizeName, _resolverRetries, _resolverTimeout, _resolverConcurrency, _resolverMaxStackCount, cancellationToken1, _allowPrivateNameServers);
                        }, RECURSIVE_RESOLUTION_TIMEOUT));
                    }
                }
            }

            Exception lastResolverException = null;

            foreach (Task resolverTask in resolveTasks)
            {
                try
                {
                    await resolverTask;
                }
                catch (Exception ex)
                {
                    lastResolverException = ex;
                    _resolverLog?.Write(ex);
                }
            }

            //group by priority
            Dictionary<byte, List<DnsResourceRecord>> conditionalForwarderGroups = new Dictionary<byte, List<DnsResourceRecord>>(conditionalForwarders.Count);
            {
                foreach (DnsResourceRecord conditionalForwarder in conditionalForwarders)
                {
                    if (conditionalForwarder.Type != DnsResourceRecordType.FWD)
                        continue;

                    DnsForwarderRecordData forwarder = conditionalForwarder.RDATA as DnsForwarderRecordData;

                    if (!forwarder.TryGetNameServer(_allowInsecureDohUpstreams, out NameServerAddress nameServer))
                        continue; //cleartext DoH rejected by policy

                    if (nameServer.IsIPEndPointStale && !forwarder.Forwarder.Equals("this-server", StringComparison.OrdinalIgnoreCase))
                        continue; //skip stale forwarders since they failed to resolve

                    if (conditionalForwarderGroups.TryGetValue(forwarder.Priority, out List<DnsResourceRecord> conditionalForwardersEntry))
                    {
                        conditionalForwardersEntry.Add(conditionalForwarder);
                    }
                    else
                    {
                        conditionalForwardersEntry = new List<DnsResourceRecord>(2)
                        {
                            conditionalForwarder
                        };

                        conditionalForwarderGroups[forwarder.Priority] = conditionalForwardersEntry;
                    }
                }
            }

            if (conditionalForwarderGroups.Count < 1)
            {
                int fwdCount = 0;
                int rejectedByPolicy = 0;
                List<NameServerAddress> forwarders = new List<NameServerAddress>(conditionalForwarders.Count);

                foreach (DnsResourceRecord conditionalForwarder in conditionalForwarders)
                {
                    if (conditionalForwarder.Type != DnsResourceRecordType.FWD)
                        continue;

                    fwdCount++;

                    if ((conditionalForwarder.RDATA as DnsForwarderRecordData).TryGetNameServer(_allowInsecureDohUpstreams, out NameServerAddress nameServer))
                        forwarders.Add(nameServer);
                    else
                        rejectedByPolicy++;
                }

                if ((fwdCount > 0) && (rejectedByPolicy == fwdCount))
                    throw new DnsServerException("Conditional forwarders are not permitted by the cleartext DoH upstream policy.");

                throw new DnsServerException("Failed to resolve forwarder domain name for all conditional forwarders: " + forwarders.Join(), lastResolverException);
            }

            if (conditionalForwarderGroups.Count == 1)
            {
                foreach (KeyValuePair<byte, List<DnsResourceRecord>> conditionalForwardersEntry in conditionalForwarderGroups)
                    return await ConcurrentConditionalForwarderResolveAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, dnsCache, conditionalForwardersEntry.Value, skipDnsAppAuthoritativeRequestHandlers, context);
            }

            List<byte> priorities = new List<byte>(conditionalForwarderGroups.Keys);
            priorities.Sort();

            using (CancellationTokenSource cancellationTokenSource = new CancellationTokenSource())
            {
                CancellationToken currentCancellationToken = cancellationTokenSource.Token;

                DnsDatagram lastResponse = null;
                Exception lastException = null;

                foreach (byte priority in priorities)
                {
                    if (!conditionalForwarderGroups.TryGetValue(priority, out List<DnsResourceRecord> conditionalForwardersEntry))
                        continue;

                    Task<DnsDatagram> priorityTask = ConcurrentConditionalForwarderResolveAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, dnsCache, conditionalForwardersEntry, skipDnsAppAuthoritativeRequestHandlers, context, currentCancellationToken);

                    try
                    {
                        DnsDatagram priorityTaskResponse = await priorityTask; //await to get response

                        switch (priorityTaskResponse.RCODE)
                        {
                            case DnsResponseCode.NoError:
                            case DnsResponseCode.NxDomain:
                            case DnsResponseCode.YXDomain:
                                cancellationTokenSource.Cancel(); //to stop other priority resolver tasks
                                return priorityTaskResponse;

                            default:
                                //keep response
                                lastResponse = priorityTaskResponse;
                                break;
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        lastException = ex;

                        if (lastException is AggregateException)
                            lastException = lastException.InnerException;
                    }

                    if (dnsCache is not ResolverPrefetchDnsCache)
                        dnsCache = new ResolverPrefetchDnsCache(this, skipDnsAppAuthoritativeRequestHandlers, question); //to prevent low priority tasks to read failure response from cache
                }

                if (lastResponse is not null)
                    return lastResponse;

                if (lastException is not null)
                    ExceptionDispatchInfo.Capture(lastException).Throw();

                throw new InvalidOperationException();
            }
        }

        private async Task<DnsDatagram> ConcurrentConditionalForwarderResolveAsync(DnsQuestionRecord question, NetworkAddress eDnsClientSubnet, bool advancedForwardingClientSubnet, IDnsCache dnsCache, List<DnsResourceRecord> conditionalForwarders, bool skipDnsAppAuthoritativeRequestHandlers, DnsClient.ResolverContext context, CancellationToken cancellationToken = default)
        {
            if (conditionalForwarders.Count == 1)
            {
                DnsResourceRecord conditionalForwarder = conditionalForwarders[0];
                return await ConditionalForwarderResolveAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, dnsCache, conditionalForwarder.RDATA as DnsForwarderRecordData, conditionalForwarder.Name, skipDnsAppAuthoritativeRequestHandlers, context, cancellationToken);
            }

            using (CancellationTokenSource cancellationTokenSource = new CancellationTokenSource())
            {
                using CancellationTokenRegistration r = cancellationToken.Register(cancellationTokenSource.Cancel);

                CancellationToken currentCancellationToken = cancellationTokenSource.Token;
                List<Task<DnsDatagram>> tasks = new List<Task<DnsDatagram>>(conditionalForwarders.Count);

                //start worker tasks
                foreach (DnsResourceRecord conditionalForwarder in conditionalForwarders)
                {
                    if (conditionalForwarder.Type != DnsResourceRecordType.FWD)
                        continue;

                    DnsForwarderRecordData forwarder = conditionalForwarder.RDATA as DnsForwarderRecordData;

                    tasks.Add(Task.Factory.StartNew(delegate ()
                    {
                        return ConditionalForwarderResolveAsync(question, eDnsClientSubnet, advancedForwardingClientSubnet, dnsCache, forwarder, conditionalForwarder.Name, skipDnsAppAuthoritativeRequestHandlers, context, currentCancellationToken);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current).Unwrap());
                }

                //wait for first positive response, or for all tasks to fault
                DnsDatagram lastResponse = null;
                Exception lastException = null;

                while (tasks.Count > 0)
                {
                    Task<DnsDatagram> completedTask = await Task.WhenAny(tasks);

                    try
                    {
                        DnsDatagram taskResponse = await completedTask; //await to get response

                        switch (taskResponse.RCODE)
                        {
                            case DnsResponseCode.NoError:
                            case DnsResponseCode.NxDomain:
                            case DnsResponseCode.YXDomain:
                                cancellationTokenSource.Cancel(); //to stop other resolver tasks
                                return taskResponse;

                            default:
                                //copy EDE from last response
                                if (lastResponse is not null)
                                    taskResponse = taskResponse.CloneAndAddDnsClientExtendedErrorsFrom(lastResponse);

                                //keep response
                                lastResponse = taskResponse;
                                break;
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        lastException = ex;

                        if (lastException is AggregateException)
                            lastException = lastException.InnerException;
                    }

                    tasks.Remove(completedTask);
                }

                if (lastResponse is not null)
                    return lastResponse;

                if (lastException is not null)
                    ExceptionDispatchInfo.Capture(lastException).Throw();

                throw new InvalidOperationException();
            }
        }

        private Task<DnsDatagram> ConditionalForwarderResolveAsync(DnsQuestionRecord question, NetworkAddress eDnsClientSubnet, bool advancedForwardingClientSubnet, IDnsCache dnsCache, DnsForwarderRecordData forwarder, string conditionalForwardingZoneCut, bool skipDnsAppAuthoritativeRequestHandlers, DnsClient.ResolverContext context, CancellationToken cancellationToken = default)
        {
            if (forwarder.Forwarder.Equals("this-server", StringComparison.OrdinalIgnoreCase))
            {
                //resolve via default recursive resolver with DNSSEC validation preference
                return DefaultRecursiveResolveAsync(question, eDnsClientSubnet, dnsCache, forwarder.DnssecValidation, skipDnsAppAuthoritativeRequestHandlers, context, cancellationToken);
            }
            else
            {
                //resolve via conditional forwarder
                if (!forwarder.TryGetNameServer(_allowInsecureDohUpstreams, out NameServerAddress nameServer))
                    throw new DnsServerException("Conditional forwarder '" + forwarder.Forwarder + "' is not permitted by the cleartext DoH upstream policy.");

                DnsClient dnsClient = new DnsClient(nameServer);

                dnsClient.Cache = dnsCache;
                dnsClient.Proxy = forwarder.GetProxy(_proxy);
                dnsClient.IPv6Mode = _ipv6Mode;
                dnsClient.RandomizeName = _randomizeName;
                dnsClient.Retries = _forwarderRetries;
                dnsClient.Timeout = _forwarderTimeout;
                dnsClient.Concurrency = _forwarderConcurrency;
                dnsClient.UdpPayloadSize = _udpPayloadSize;
                dnsClient.DnssecValidation = forwarder.DnssecValidation;
                dnsClient.EDnsClientSubnet = eDnsClientSubnet;
                dnsClient.AdvancedForwardingClientSubnet = advancedForwardingClientSubnet;
                dnsClient.ConditionalForwardingZoneCut = conditionalForwardingZoneCut;
                dnsClient.AllowPrivateNameServers = _allowPrivateNameServers;

                return dnsClient.ResolveAsync(question, cancellationToken);
            }
        }

        //RFC 8767: stale / expiry-reset answers must not claim AD even when DnssecStatus is Secure
        //RFC 4035 §3.2.3: RRSIG status does not affect AD; only non-RRSIG RRsets must be Secure
        internal static bool AreRecordsSecureAndFresh(IReadOnlyList<DnsResourceRecord> records)
        {
            if ((records is null) || (records.Count == 0))
                return false;

            bool sawNonRrsig = false;

            foreach (DnsResourceRecord record in records)
            {
                if (record.IsStale || record.WasExpiryReset)
                    return false;

                if (record.Type == DnsResourceRecordType.RRSIG)
                    continue;

                if (record.DnssecStatus != DnssecStatus.Secure)
                    return false;

                sawNonRrsig = true;
            }

            return sawNonRrsig;
        }

        //RFC 4035 §3.2.3: AD requires all RRsets in Answer and Authority to be authentic (empty section is OK)
        internal static bool AreResponseSectionsSecureAndFresh(IReadOnlyList<DnsResourceRecord> answer, IReadOnlyList<DnsResourceRecord> authority)
        {
            bool hasAnswer = (answer is not null) && (answer.Count > 0);
            bool hasAuthority = (authority is not null) && (authority.Count > 0);

            if (!hasAnswer && !hasAuthority)
                return false;

            if (hasAnswer && !AreRecordsSecureAndFresh(answer))
                return false;

            if (hasAuthority && !AreRecordsSecureAndFresh(authority))
                return false;

            return true;
        }

        internal DnsDatagram PrepareRecursiveResolveResponse(DnsDatagram request, RecursiveResolveResponse resolveResponse)
        {
            //get a tailored response for the request
            DnsDatagram response;

            bool checkingDisabled = request.CheckingDisabled;
            if (checkingDisabled)
                response = resolveResponse.CheckingDisabledResponse;
            else
                response = resolveResponse.Response;

            DnsResponseCode rCode;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                case DnsResponseCode.NxDomain:
                case DnsResponseCode.YXDomain:
                    rCode = response.RCODE;
                    break;

                default:
                    rCode = DnsResponseCode.ServerFailure;
                    break;
            }

            bool dnssecOk = _dnssecValidation && request.DnssecOk;
            IReadOnlyList<DnsResourceRecord> answer;
            IReadOnlyList<DnsResourceRecord> authority;

            if (dnssecOk)
            {
                answer = response.Answer;
                authority = response.Authority;
            }
            else
            {
                answer = TechnitiumLibrary.Net.Dns.DnsCache.DnsSpecialCacheRecordData.FilterDnssecAnswerRecords(response.Answer);
                authority = TechnitiumLibrary.Net.Dns.DnsCache.DnsSpecialCacheRecordData.FilterDnssecAuthorityRecords(response.Authority);
            }

            IReadOnlyList<DnsResourceRecord> additional = response.Additional;
            if (additional.Count > 0)
            {
                List<DnsResourceRecord> RemoveOPTFromAdditional()
                {
                    if ((additional.Count == 1) && (additional[0].Type == DnsResourceRecordType.OPT))
                        return [];

                    //keep records other than OPT, RRSIG, & DNSKEY
                    List<DnsResourceRecord> newAdditional = new List<DnsResourceRecord>(additional.Count);

                    foreach (DnsResourceRecord record in additional)
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.OPT:
                                continue;

                            case DnsResourceRecordType.RRSIG:
                            case DnsResourceRecordType.DNSKEY:
                                if (dnssecOk)
                                    break;

                                continue;
                        }

                        newAdditional.Add(record);
                    }

                    return newAdditional;
                }

                List<EDnsOption> FilterEDnsOptions()
                {
                    //copy EDE & ECS options
                    List<EDnsOption> newOptions = new List<EDnsOption>(response.EDNS.Options.Count + response.DnsClientExtendedErrors.Count);
                    bool foundECS = false;
                    EDnsClientSubnetOptionData requestECS = request.GetEDnsClientSubnetOption(true);

                    foreach (EDnsOption option in response.EDNS.Options)
                    {
                        switch (option.Code)
                        {
                            case EDnsOptionCode.EXTENDED_DNS_ERROR:
                                newOptions.Add(option);
                                break;

                            case EDnsOptionCode.EDNS_CLIENT_SUBNET:
                                //RFC 7871 §7.1.3/§7.3: echo the client's SourcePrefixLength; keep upstream scope
                                if (requestECS is not null)
                                    newOptions.Add(RebuildResponseClientSubnet(requestECS, (EDnsClientSubnetOptionData)option.Data));

                                foundECS = true;
                                break;
                        }
                    }

                    if (!foundECS && (requestECS is not null))
                        newOptions.Add(new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(requestECS.SourcePrefixLength, 0, requestECS.Address))); //request has ECS; add ECS in response

                    //copy dns client extended errors as options
                    foreach (EDnsExtendedDnsErrorOptionData ee in response.DnsClientExtendedErrors)
                        newOptions.Add(new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, ee));

                    return newOptions;
                }

                if (request.EDNS is null)
                {
                    //request does not have OPT
                    if (response.EDNS is not null)
                    {
                        //remove OPT from additional
                        //this is optimization step to avoid request object cloning at PostProcessQueryAsync()
                        additional = RemoveOPTFromAdditional();
                    }
                }
                else
                {
                    //request has OPT
                    if (response.EDNS is null)
                    {
                        //add OPT to additional
                        additional = RemoveOPTFromAdditional(); //remove any invalid OPT

                        //this is optimization step to avoid request object cloning at PostProcessQueryAsync()
                        DnsResourceRecord optRecord = DnsDatagramEdns.GetOPTFor(_udpPayloadSize, rCode, 0, dnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, null);

                        if (additional.Count == 0)
                            additional = [optRecord];
                        else
                            additional = [.. additional, optRecord];
                    }
                    else
                    {
                        //update OPT with filtered EDNS options
                        List<DnsResourceRecord> newAdditional = RemoveOPTFromAdditional();

                        IReadOnlyList<EDnsOption> options = FilterEDnsOptions();
                        newAdditional.Add(DnsDatagramEdns.GetOPTFor(_udpPayloadSize, rCode, 0, dnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options));

                        additional = newAdditional;
                    }
                }
            }

            //RFC 4035 §3.2.3 / RFC 8767: AD only when Answer and Authority are Secure and fresh
            bool authenticData = AreResponseSectionsSecureAndFresh(response.Answer, response.Authority);

            DnsDatagram finalResponse = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, true, true, authenticData, checkingDisabled, rCode, request.Question, answer, authority, additional);
            DnsDatagramMetadata metadata = response.Metadata;
            if (metadata is not null)
                finalResponse.SetMetadata(metadata.NameServer, metadata.RoundTripTime);

            // The OPT record is removed for a client that did not send EDNS. Keep the failure text for the query log.
            // A Blocked code stays off this copy so the response type is chosen the same way as before.
            if (request.EDNS is null)
                finalResponse = CopyFailureReasons(finalResponse, response);

            return finalResponse;
        }

        static DnsDatagram CopyFailureReasons(DnsDatagram destination, DnsDatagram source)
        {
            List<EDnsOption> options = null;

            void Add(EDnsExtendedDnsErrorOptionData ede)
            {
                if ((ede is null) || (ede.InfoCode == EDnsExtendedDnsErrorCode.Blocked))
                    return;

                if (options is null)
                    options = new List<EDnsOption>(2);

                options.Add(new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, ede));
            }

            if (source.EDNS is not null)
            {
                foreach (EDnsOption option in source.EDNS.Options)
                {
                    if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                        Add(option.Data as EDnsExtendedDnsErrorOptionData);
                }
            }

            foreach (EDnsExtendedDnsErrorOptionData ede in source.DnsClientExtendedErrors)
                Add(ede);

            if (options is null)
                return destination;

            DnsDatagram carrier = new DnsDatagram(destination.Identifier, true, destination.OPCODE, false, false, destination.RecursionDesired, destination.RecursionAvailable, false, destination.CheckingDisabled, destination.RCODE, destination.Question, null, null, null, 512, EDnsHeaderFlags.None, options);
            return destination.CloneAndAddDnsClientExtendedErrorsFrom(carrier);
        }

        DnsDatagram ServerFailure(DnsDatagram request, bool recursionAvailable, Exception ex, object tag)
        {
            EDnsHeaderFlags flags = request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None;
            ushort payload = request.EDNS is null ? (ushort)512 : _udpPayloadSize;
            IReadOnlyList<EDnsOption> options = [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Other, QueryFailureReason(ex)))];
            DnsDatagram failure = new DnsDatagram(request.Identifier, true, request.OPCODE, false, false, request.RecursionDesired, recursionAvailable, false, request.CheckingDisabled, DnsResponseCode.ServerFailure, request.Question, null, null, null, payload, flags, options) { Tag = tag };

            if (request.EDNS is null)
                return WithoutEdnsKeepingFailureReason(failure);

            return failure;
        }

        internal static DnsDatagram WithoutEdnsKeepingFailureReason(DnsDatagram response)
        {
            if (response.EDNS is null)
                return response;

            DnsDatagram stripped = response.CloneWithoutEDns();

            if (!HasExtendedDnsError(response))
                return stripped;

            return stripped.CloneAndAddDnsClientExtendedErrorsFrom(response);
        }

        static bool HasExtendedDnsError(DnsDatagram response)
        {
            if (response.DnsClientExtendedErrors.Count > 0)
                return true;

            if (response.EDNS is null)
                return false;

            foreach (EDnsOption option in response.EDNS.Options)
            {
                if (option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR)
                    return true;
            }

            return false;
        }

        static string QueryFailureReason(Exception ex)
        {
            string reason = ex.Message;

            if (string.IsNullOrEmpty(reason))
                reason = ex.GetType().Name;

            reason = reason.Replace('\r', ' ').Replace('\n', ' ');

            if (reason.Length > 200)
                reason = reason.Substring(0, 197) + "...";

            return reason;
        }

        private static string GetResolverQueryKey(DnsQuestionRecord question, NetworkAddress eDnsClientSubnet)
        {
            if (eDnsClientSubnet is null)
                return question.ToString();

            return question.ToString() + " " + eDnsClientSubnet.ToString();
        }

        private DnsDatagram QueryCache(DnsDatagram request, bool serveStale, bool resetExpiry)
        {
            DnsDatagram cacheResponse = _cacheZoneManager.Query(request, serveStale, false, resetExpiry);
            if (cacheResponse is not null)
            {
                if ((cacheResponse.RCODE != DnsResponseCode.NoError) || (cacheResponse.Answer.Count > 0) || (cacheResponse.Authority.Count == 0) || cacheResponse.IsFirstAuthoritySOA())
                {
                    cacheResponse.Tag = DnsServerResponseType.Cached;

                    return cacheResponse;
                }
            }

            return null;
        }

        private async Task PrefetchCacheAsync(DnsQuestionRecord question, IPEndPoint remoteEP, IReadOnlyList<DnsResourceRecord> conditionalForwarders, bool dnssecValidation, NetworkAddress eDnsClientSubnet, bool advancedForwardingClientSubnet)
        {
            try
            {
                DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]);

                if (eDnsClientSubnet is not null)
                    request.SetShadowEDnsClientSubnetOption(eDnsClientSubnet, advancedForwardingClientSubnet);

                _ = await RecursiveResolveAsync(request, remoteEP, conditionalForwarders, dnssecValidation, true, false, _clientTimeout, CreateResolverContext());
            }
            catch (Exception ex)
            {
                _resolverLog?.Write(ex);
            }
        }

        private bool IsQpmLimitBypassed(IPAddress remoteIP)
        {
            if (IPAddress.IsLoopback(remoteIP))
                return true;

            if (_qpmLimitBypassList is not null)
            {
                foreach (NetworkAddress networkAddress in _qpmLimitBypassList)
                {
                    if (networkAddress.Contains(remoteIP))
                        return true;
                }
            }

            return false;
        }

        private bool HasQpmLimitExceeded(NetworkAddress clientSubnet, DnsTransportProtocol protocol, (int, int) qpmLimits, IReadOnlyDictionary<NetworkAddress, (long, long)> qpmLimitClientSubnetStats, out int qpmLimit, out int currentQpm)
        {
            qpmLimit = protocol == DnsTransportProtocol.Udp ? qpmLimits.Item1 : qpmLimits.Item2;

            if ((qpmLimit > 0) && qpmLimitClientSubnetStats.TryGetValue(clientSubnet, out (long, long) countPerSampleTuple))
            {
                long countPerSample = protocol == DnsTransportProtocol.Udp ? countPerSampleTuple.Item1 : countPerSampleTuple.Item2;

                long averageCountPerMinute = countPerSample / _qpmLimitSampleMinutes;
                if (averageCountPerMinute >= qpmLimit)
                {
                    currentQpm = (int)averageCountPerMinute;
                    return true;
                }
            }

            currentQpm = 0;
            return false;
        }

        internal bool HasQpmLimitExceeded(IPAddress remoteIP, DnsTransportProtocol protocol)
        {
            if (_qpmLimitClientSubnetStats is null)
                return false;

            if ((_qpmPrefixLimitsIPv4.Count < 1) && (_qpmPrefixLimitsIPv6.Count < 1))
                return false;

            if (IsQpmLimitBypassed(remoteIP))
                return false;

            switch (remoteIP.AddressFamily)
            {
                case AddressFamily.InterNetwork:
                    foreach (KeyValuePair<int, (int, int)> qpmPrefixLimit in _qpmPrefixLimitsIPv4)
                    {
                        if (HasQpmLimitExceeded(new NetworkAddress(remoteIP, (byte)qpmPrefixLimit.Key), protocol, qpmPrefixLimit.Value, _qpmLimitClientSubnetStats, out _, out _))
                            return true;
                    }

                    break;

                case AddressFamily.InterNetworkV6:
                    foreach (KeyValuePair<int, (int, int)> qpmPrefixLimit in _qpmPrefixLimitsIPv6)
                    {
                        if (HasQpmLimitExceeded(new NetworkAddress(remoteIP, (byte)qpmPrefixLimit.Key), protocol, qpmPrefixLimit.Value, _qpmLimitClientSubnetStats, out _, out _))
                            return true;
                    }

                    break;

                default:
                    throw new NotSupportedException("AddressFamily not supported.");
            }

            return false;
        }

        private void QpmLimitSamplingTimerCallback(object state)
        {
            try
            {
                Dictionary<NetworkAddress, (long, long)> qpmLimitClientSubnetStats = _statsManager.GetLatestClientSubnetStats(_qpmLimitSampleMinutes, _qpmPrefixLimitsIPv4.Keys, _qpmPrefixLimitsIPv6.Keys);

                WriteClientSubnetRateLimitLog(_qpmLimitClientSubnetStats, qpmLimitClientSubnetStats);

                _qpmLimitClientSubnetStats = qpmLimitClientSubnetStats;
            }
            catch (Exception ex)
            {
                _log.Write(ex);
            }
            finally
            {
                lock (_qpmLimitSamplingTimerLock)
                {
                    _qpmLimitSamplingTimer?.Change(QPM_LIMIT_SAMPLING_TIMER_INTERVAL, Timeout.Infinite);
                }
            }
        }

        private void WriteClientSubnetRateLimitLog(IReadOnlyDictionary<NetworkAddress, (long, long)> oldQpmLimitClientSubnetStats, Dictionary<NetworkAddress, (long, long)> newQpmLimitClientSubnetStats)
        {
            if (oldQpmLimitClientSubnetStats is not null)
            {
                foreach (KeyValuePair<NetworkAddress, (long, long)> sampleEntry in oldQpmLimitClientSubnetStats)
                {
                    if (IsQpmLimitBypassed(sampleEntry.Key.GetLastAddress()))
                        continue; //network bypassed

                    IReadOnlyDictionary<int, (int, int)> qpmPrefixLimits;

                    switch (sampleEntry.Key.AddressFamily)
                    {
                        case AddressFamily.InterNetwork:
                            qpmPrefixLimits = _qpmPrefixLimitsIPv4;
                            break;

                        case AddressFamily.InterNetworkV6:
                            qpmPrefixLimits = _qpmPrefixLimitsIPv6;
                            break;

                        default:
                            continue;
                    }

                    if (qpmPrefixLimits.TryGetValue(sampleEntry.Key.PrefixLength, out (int, int) qpmPrefixLimitValue))
                    {
                        //for udp
                        if (HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Udp, qpmPrefixLimitValue, oldQpmLimitClientSubnetStats, out _, out _))
                        {
                            //previously over limit
                            if (!HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Udp, qpmPrefixLimitValue, newQpmLimitClientSubnetStats, out int qpmLimitUdp, out int currentQpmUdp))
                            {
                                //currently under limit
                                _log.Write("Client subnet '" + sampleEntry.Key + "' is no longer being rate limited for UDP services since current query rate (" + currentQpmUdp + " qpm) is below " + qpmLimitUdp + " qpm limit.");
                            }
                        }

                        //for tcp
                        if (HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Tcp, qpmPrefixLimitValue, oldQpmLimitClientSubnetStats, out _, out _))
                        {
                            //previously over limit
                            if (!HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Tcp, qpmPrefixLimitValue, newQpmLimitClientSubnetStats, out int qpmLimitTcp, out int currentQpmTcp))
                            {
                                //currently under limit
                                _log.Write("Client subnet '" + sampleEntry.Key + "' is no longer being rate limited for TCP services since current query rate (" + currentQpmTcp + " qpm) is below " + qpmLimitTcp + " qpm limit.");
                            }
                        }
                    }
                }
            }

            foreach (KeyValuePair<NetworkAddress, (long, long)> sampleEntry in newQpmLimitClientSubnetStats)
            {
                if (IsQpmLimitBypassed(sampleEntry.Key.GetLastAddress()))
                    continue; //network bypassed

                IReadOnlyDictionary<int, (int, int)> qpmPrefixLimits;

                switch (sampleEntry.Key.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        qpmPrefixLimits = _qpmPrefixLimitsIPv4;
                        break;

                    case AddressFamily.InterNetworkV6:
                        qpmPrefixLimits = _qpmPrefixLimitsIPv6;
                        break;

                    default:
                        continue;
                }

                if (qpmPrefixLimits.TryGetValue(sampleEntry.Key.PrefixLength, out (int, int) qpmPrefixLimitValue))
                {
                    //for udp
                    if (HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Udp, qpmPrefixLimitValue, newQpmLimitClientSubnetStats, out int qpmLimitUdp, out int currentQpmUdp))
                    {
                        //currently over limit
                        if ((oldQpmLimitClientSubnetStats is null) || !HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Udp, qpmPrefixLimitValue, oldQpmLimitClientSubnetStats, out _, out _))
                        {
                            //previously under limit
                            _log.Write("Client subnet '" + sampleEntry.Key + "' is being rate limited for UDP services till the current query rate (" + currentQpmUdp + " qpm) falls below " + qpmLimitUdp + " qpm limit.");
                        }
                    }

                    //for tcp
                    if (HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Tcp, qpmPrefixLimitValue, newQpmLimitClientSubnetStats, out int qpmLimitTcp, out int currentQpmTcp))
                    {
                        //currently over limit
                        if ((oldQpmLimitClientSubnetStats is null) || !HasQpmLimitExceeded(sampleEntry.Key, DnsTransportProtocol.Tcp, qpmPrefixLimitValue, oldQpmLimitClientSubnetStats, out _, out _))
                        {
                            //previously under limit
                            _log.Write("Client subnet '" + sampleEntry.Key + "' is being rate limited for TCP services till the current query rate (" + currentQpmTcp + " qpm) falls below " + qpmLimitTcp + " qpm limit.");
                        }
                    }
                }
            }
        }

        private bool SendQpmLimitExceededTruncationResponse()
        {
            switch (_qpmLimitUdpTruncationPercentage)
            {
                case 0:
                    return false;

                case 100:
                    return true;

                default:
                    int p = RandomNumberGenerator.GetInt32(100);
                    return p < _qpmLimitUdpTruncationPercentage;
            }
        }

        private void ResetQpsLimitTimer()
        {
            if ((_qpmPrefixLimitsIPv4.Count < 1) && (_qpmPrefixLimitsIPv6.Count < 1))
            {
                lock (_qpmLimitSamplingTimerLock)
                {
                    _qpmLimitSamplingTimer?.Change(Timeout.Infinite, Timeout.Infinite);

                    _qpmLimitClientSubnetStats = null;
                }
            }
            else if (_state == ServiceState.Running)
            {
                lock (_qpmLimitSamplingTimerLock)
                {
                    _qpmLimitSamplingTimer?.Change(1000, Timeout.Infinite);
                }
            }
        }

        private void UpdateThisServer()
        {
            foreach (IPEndPoint localEndPoint in _localEndPoints)
            {
                if (localEndPoint.Address.Equals(IPAddress.Any) || localEndPoint.Address.Equals(IPAddress.Loopback))
                {
                    _thisServer = new NameServerAddress(_serverDomain, new IPEndPoint(IPAddress.Loopback, localEndPoint.Port));
                    return;
                }

                if (localEndPoint.Address.Equals(IPAddress.IPv6Any) || localEndPoint.Address.Equals(IPAddress.IPv6Loopback))
                {
                    _thisServer = new NameServerAddress(_serverDomain, new IPEndPoint(IPAddress.IPv6Loopback, localEndPoint.Port));
                    return;
                }
            }

            _thisServer = new NameServerAddress(_serverDomain, _localEndPoints[0]);
        }

        #endregion

        #region resolver task pool

        internal bool TryQueueResolverTask(Func<object, Task> task, object state = null)
        {
            return _resolverTaskPool.TryQueueTask(task, state);
        }

        private void ReconfigureResolverTaskPool(ushort maxConcurrentResolutionsPerCore)
        {
            TaskPool previousResolverTaskPool = _resolverTaskPool;

            int maxConcurrentResolutions = Environment.ProcessorCount * maxConcurrentResolutionsPerCore;
            int resolverQueueSize = maxConcurrentResolutions * 5 * 10; //assuming 5 qps average resolution rate for 10 sec
            _resolverTaskPool = new TaskPool(resolverQueueSize, maxConcurrentResolutions, _resolverTaskScheduler);

            previousResolverTaskPool?.Dispose(); //stop previous task pool from queuing new tasks and complete reading
        }

        #endregion

        #region doh web service

        private async Task StartDoHAsync(bool throwIfBindFails)
        {
            IReadOnlyList<IPAddress> localAddresses = WebUtilities.GetValidKestrelLocalAddresses(_localEndPoints.Convert(delegate (IPEndPoint ep) { return ep.Address; }));

            try
            {
                WebApplicationBuilder builder = WebApplication.CreateBuilder();

                builder.Environment.ContentRootFileProvider = new PhysicalFileProvider(Path.GetDirectoryName(_dohwwwFolder))
                {
                    UseActivePolling = true,
                    UsePollingFileWatcher = true
                };

                builder.Environment.WebRootFileProvider = new PhysicalFileProvider(_dohwwwFolder)
                {
                    UseActivePolling = true,
                    UsePollingFileWatcher = true
                };

                builder.WebHost.ConfigureKestrel(delegate (WebHostBuilderContext context, KestrelServerOptions serverOptions)
                {
                    //bind to http port
                    if (_enableDnsOverHttp)
                    {
                        foreach (IPAddress localAddress in localAddresses)
                            serverOptions.Listen(localAddress, _dnsOverHttpPort);
                    }

                    //bind to http unix socket
                    if (_enableDnsOverHttpUnixSocket && (_dnsOverHttpUnixSocket is not null))
                    {
                        try
                        {
                            if (File.Exists(_dnsOverHttpUnixSocket))
                                File.Delete(_dnsOverHttpUnixSocket);
                        }
                        catch (Exception ex)
                        {
                            _log.Write(ex);
                        }

                        serverOptions.ListenUnixSocket(_dnsOverHttpUnixSocket);
                    }

                    //bind to https unix socket
                    if (_enableDnsOverHttpsUnixSocket && (_dnsOverHttpsUnixSocket is not null) && (_dohSslServerAuthenticationOptions is not null))
                    {
                        try
                        {
                            if (File.Exists(_dnsOverHttpsUnixSocket))
                                File.Delete(_dnsOverHttpsUnixSocket);
                        }
                        catch (Exception ex)
                        {
                            _log.Write(ex);
                        }

                        serverOptions.ListenUnixSocket(_dnsOverHttpsUnixSocket, delegate (ListenOptions listenOptions)
                        {
                            if (IsHttp2Supported())
                                listenOptions.Protocols = HttpProtocols.Http1AndHttp2;
                            else
                                listenOptions.Protocols = HttpProtocols.Http1;

                            listenOptions.UseHttps(delegate (SslStream stream, SslClientHelloInfo clientHelloInfo, object state, CancellationToken cancellationToken)
                            {
                                return ValueTask.FromResult(_dohSslServerAuthenticationOptions);
                            }, null);
                        });
                    }

                    //bind to https port
                    if (_enableDnsOverHttps && (_dohSslServerAuthenticationOptions is not null))
                    {
                        foreach (IPAddress localAddress in localAddresses)
                        {
                            serverOptions.Listen(localAddress, _dnsOverHttpsPort, delegate (ListenOptions listenOptions)
                            {
                                if (_enableDnsOverHttp3)
                                    listenOptions.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
                                else if (IsHttp2Supported())
                                    listenOptions.Protocols = HttpProtocols.Http1AndHttp2;
                                else
                                    listenOptions.Protocols = HttpProtocols.Http1;

                                listenOptions.UseHttps(delegate (SslStream stream, SslClientHelloInfo clientHelloInfo, object state, CancellationToken cancellationToken)
                                {
                                    return ValueTask.FromResult(_dohSslServerAuthenticationOptions);
                                }, null);
                            });
                        }
                    }

                    serverOptions.AddServerHeader = false;
                    serverOptions.Limits.RequestHeadersTimeout = TimeSpan.FromMilliseconds(_tcpReceiveTimeout);
                    serverOptions.Limits.KeepAliveTimeout = TimeSpan.FromMilliseconds(_tcpReceiveTimeout);
                    serverOptions.Limits.MaxRequestHeadersTotalSize = 4096;
                    serverOptions.Limits.MaxRequestLineSize = 4096;
                    serverOptions.Limits.MaxRequestBufferSize = 4096;
                    serverOptions.Limits.MaxRequestBodySize = 64 * 1024;
                    serverOptions.Limits.MaxResponseBufferSize = 4096;
                });

                builder.Logging.ClearProviders();

                _dohWebService = builder.Build();

                _dohWebService.UseDefaultFiles();
                _dohWebService.UseStaticFiles(new StaticFileOptions()
                {
                    OnPrepareResponse = delegate (StaticFileResponseContext ctx)
                    {
                        ctx.Context.Response.Headers["X-Robots-Tag"] = "noindex, nofollow";
                        ctx.Context.Response.Headers.CacheControl = "no-cache";
                    },
                    ServeUnknownFileTypes = true
                });

                _dohWebService.UseRouting();
                _dohWebService.MapGet("/dns-query", ProcessDoHRequestAsync);
                _dohWebService.MapPost("/dns-query", ProcessDoHRequestAsync);

                await _dohWebService.StartAsync();

                foreach (IPAddress localAddress in localAddresses)
                {
                    if (_enableDnsOverHttp)
                        _log.Write(new IPEndPoint(localAddress, _dnsOverHttpPort), "Http", "DNS Server was bound successfully.");

                    if (_enableDnsOverHttps && (_dohSslServerAuthenticationOptions is not null))
                        _log.Write(new IPEndPoint(localAddress, _dnsOverHttpsPort), "Https", "DNS Server was bound successfully.");
                }

                if (_enableDnsOverHttpUnixSocket && (_dnsOverHttpUnixSocket is not null))
                    _log.Write(new UnixDomainSocketEndPoint(_dnsOverHttpUnixSocket), "HttpUnix", "DNS Server was bound successfully.");

                if (_enableDnsOverHttpsUnixSocket && (_dnsOverHttpsUnixSocket is not null) && (_dohSslServerAuthenticationOptions is not null))
                    _log.Write(new UnixDomainSocketEndPoint(_dnsOverHttpsUnixSocket), "HttpsUnix", "DNS Server was bound successfully.");
            }
            catch (Exception ex)
            {
                await StopDoHAsync();

                foreach (IPAddress localAddress in localAddresses)
                {
                    if (_enableDnsOverHttp)
                        _log.Write(new IPEndPoint(localAddress, _dnsOverHttpPort), "Http", "DNS Server failed to bind.");

                    if (_enableDnsOverHttps && (_dohSslServerAuthenticationOptions is not null))
                        _log.Write(new IPEndPoint(localAddress, _dnsOverHttpsPort), "Https", "DNS Server failed to bind.");
                }

                if (_enableDnsOverHttpUnixSocket && (_dnsOverHttpUnixSocket is not null))
                    _log.Write(new UnixDomainSocketEndPoint(_dnsOverHttpUnixSocket), "HttpUnix", "DNS Server failed to bind.");

                if (_enableDnsOverHttpsUnixSocket && (_dnsOverHttpsUnixSocket is not null) && (_dohSslServerAuthenticationOptions is not null))
                    _log.Write(new UnixDomainSocketEndPoint(_dnsOverHttpsUnixSocket), "HttpsUnix", "DNS Server failed to bind.");

                _log.Write(ex);

                if (throwIfBindFails)
                    throw;
            }
        }

        private async Task StopDoHAsync()
        {
            if (_dohWebService is not null)
            {
                try
                {
                    await _dohWebService.DisposeAsync();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }

                _dohWebService = null;
            }
        }

        private bool IsHttp2Supported()
        {
            if (_enableDnsOverHttp3)
                return true;

            switch (Environment.OSVersion.Platform)
            {
                case PlatformID.Win32NT:
                    return Environment.OSVersion.Version.Major >= 10; //http/2 supported on Windows Server 2016, Windows 10, or later

                case PlatformID.Unix:
                    return true; //http/2 supported on Linux with OpenSSL 1.0.2 or later (for example, Ubuntu 16.04, or later)

                default:
                    return false;
            }
        }

        internal static bool IsUnixDomainSocketSupported()
        {
            switch (Environment.OSVersion.Platform)
            {
                case PlatformID.Unix:
                    return true;

                case PlatformID.Win32NT:
                    return Environment.OSVersion.Version.Major >= 10; //unix sockets are supported on Windows Server 2019 (oct update 1809), Windows 10 (Insider Build 17063), or later

                default:
                    return false;
            }
        }

        #endregion

        #region quic

        internal static void ValidateQuicSupport(string protocolName = "DNS-over-QUIC")
        {
            if (!QuicConnection.IsSupported)
            {
                if (!Socket.OSSupportsIPv6)
                    throw new DnsServerException(protocolName + " requires IPv6 support on the system to work.");

                throw new DnsServerException(protocolName + " is supported only on Windows 11 (build 22000 and later), Windows Server 2022 (and later), and Linux. On Linux, you must install 'libmsquic' manually.");
            }
        }

        #endregion

        #region public

        public async Task StartAsync(bool throwIfBindFails = false)
        {
            if (_disposed)
                ObjectDisposedException.ThrowIf(_disposed, this);

            if (_state != ServiceState.Stopped)
                throw new InvalidOperationException("DNS Server is already running.");

            _state = ServiceState.Starting;

            //bind on all local end points
            foreach (IPEndPoint localEP in _localEndPoints)
            {
                Socket udpListener = null;

                try
                {
                    udpListener = GetUdpListenerSocket(localEP.AddressFamily);

                    if (localEP is InterfaceEndPoint intEP && intEP.InterfaceName is not null)
                        SocketBindToDevice(udpListener, intEP, DnsTransportProtocol.Udp);

                    try
                    {
                        udpListener.Bind(localEP);
                    }
                    catch (SocketException ex1)
                    {
                        switch (ex1.ErrorCode)
                        {
                            case 99: //SocketException (99): Cannot assign requested address
                                await Task.Delay(10000); //wait for address to be available before retrying
                                udpListener.Bind(localEP);
                                break;

                            default:
                                throw;
                        }
                    }

                    _udpListeners.Add(udpListener);

                    _log.Write(localEP, DnsTransportProtocol.Udp, "DNS Server was bound successfully.");
                }
                catch (Exception ex)
                {
                    _log.Write(localEP, DnsTransportProtocol.Udp, "DNS Server failed to bind.", ex);

                    udpListener?.Dispose();

                    if (throwIfBindFails)
                        throw;
                }

                if (_enableDnsOverUdpProxy)
                {
                    IPEndPoint udpProxyEP = new IPEndPoint(localEP.Address, _dnsOverUdpProxyPort);
                    Socket udpProxyListener = null;

                    try
                    {
                        udpProxyListener = GetUdpListenerSocket(udpProxyEP.AddressFamily);

                        if (localEP is InterfaceEndPoint intEP && intEP.InterfaceName is not null)
                            SocketBindToDevice(udpProxyListener, intEP, DnsTransportProtocol.UdpProxy);

                        udpProxyListener.Bind(udpProxyEP);

                        _udpProxyListeners.Add(udpProxyListener);

                        _log.Write(udpProxyEP, DnsTransportProtocol.UdpProxy, "DNS Server was bound successfully.");
                    }
                    catch (Exception ex)
                    {
                        _log.Write(udpProxyEP, DnsTransportProtocol.UdpProxy, "DNS Server failed to bind.", ex);

                        udpProxyListener?.Dispose();

                        if (throwIfBindFails)
                            throw;
                    }
                }

                Socket tcpListener = null;

                try
                {
                    tcpListener = new Socket(localEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                    if (localEP is InterfaceEndPoint intEP && intEP.InterfaceName is not null)
                        SocketBindToDevice(tcpListener, intEP, DnsTransportProtocol.Tcp);

                    if (Environment.OSVersion.Platform == PlatformID.Unix)
                        tcpListener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, 1); //to allow binding to same port with different addresses

                    tcpListener.Bind(localEP);
                    tcpListener.Listen(_listenBacklog);

                    _tcpListeners.Add(tcpListener);

                    _log.Write(localEP, DnsTransportProtocol.Tcp, "DNS Server was bound successfully.");
                }
                catch (Exception ex)
                {
                    _log.Write(localEP, DnsTransportProtocol.Tcp, "DNS Server failed to bind.", ex);

                    tcpListener?.Dispose();

                    if (throwIfBindFails)
                        throw;
                }

                if (_enableDnsOverTcpProxy)
                {
                    IPEndPoint tcpProxyEP = new IPEndPoint(localEP.Address, _dnsOverTcpProxyPort);
                    Socket tcpProxyListner = null;

                    try
                    {
                        tcpProxyListner = new Socket(tcpProxyEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                        if (localEP is InterfaceEndPoint intEP && intEP.InterfaceName is not null)
                            SocketBindToDevice(tcpProxyListner, intEP, DnsTransportProtocol.TcpProxy);

                        if (Environment.OSVersion.Platform == PlatformID.Unix)
                            tcpProxyListner.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, 1); //to allow binding to same port with different addresses

                        tcpProxyListner.Bind(tcpProxyEP);
                        tcpProxyListner.Listen(_listenBacklog);

                        _tcpProxyListeners.Add(tcpProxyListner);

                        _log.Write(tcpProxyEP, DnsTransportProtocol.TcpProxy, "DNS Server was bound successfully.");
                    }
                    catch (Exception ex)
                    {
                        _log.Write(tcpProxyEP, DnsTransportProtocol.TcpProxy, "DNS Server failed to bind.", ex);

                        tcpProxyListner?.Dispose();

                        if (throwIfBindFails)
                            throw;
                    }
                }

                if (_enableDnsOverTls && (_dotSslServerAuthenticationOptions is not null))
                {
                    IPEndPoint tlsEP = new IPEndPoint(localEP.Address, _dnsOverTlsPort);
                    Socket tlsListener = null;

                    try
                    {
                        tlsListener = new Socket(tlsEP.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                        if (localEP is InterfaceEndPoint intEP && intEP.InterfaceName is not null)
                            SocketBindToDevice(tlsListener, intEP, DnsTransportProtocol.Tls);

                        if (Environment.OSVersion.Platform == PlatformID.Unix)
                            tlsListener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, 1); //to allow binding to same port with different addresses

                        tlsListener.Bind(tlsEP);
                        tlsListener.Listen(_listenBacklog);

                        _tlsListeners.Add(tlsListener);

                        _log.Write(tlsEP, DnsTransportProtocol.Tls, "DNS Server was bound successfully.");
                    }
                    catch (Exception ex)
                    {
                        _log.Write(tlsEP, DnsTransportProtocol.Tls, "DNS Server failed to bind.", ex);

                        tlsListener?.Dispose();

                        if (throwIfBindFails)
                            throw;
                    }
                }

                if (_enableDnsOverQuic && (_doqSslServerAuthenticationOptions is not null))
                {
                    IPEndPoint quicEP = new IPEndPoint(localEP.Address, _dnsOverQuicPort);
                    QuicListener quicListener = null;

                    try
                    {
                        QuicListenerOptions listenerOptions = new QuicListenerOptions()
                        {
                            ListenEndPoint = quicEP,
                            ListenBacklog = _listenBacklog,
                            ApplicationProtocols = _doqApplicationProtocols,
                            ConnectionOptionsCallback = delegate (QuicConnection quicConnection, SslClientHelloInfo sslClientHello, CancellationToken cancellationToken)
                            {
                                QuicServerConnectionOptions serverConnectionOptions = new QuicServerConnectionOptions()
                                {
                                    DefaultCloseErrorCode = (long)DnsOverQuicErrorCodes.DOQ_NO_ERROR,
                                    DefaultStreamErrorCode = (long)DnsOverQuicErrorCodes.DOQ_UNSPECIFIED_ERROR,
                                    MaxInboundUnidirectionalStreams = 0,
                                    MaxInboundBidirectionalStreams = _quicMaxInboundStreams,
                                    IdleTimeout = TimeSpan.FromMilliseconds(_quicIdleTimeout),
                                    ServerAuthenticationOptions = _doqSslServerAuthenticationOptions
                                };

                                return ValueTask.FromResult(serverConnectionOptions);
                            }
                        };

                        quicListener = await QuicListener.ListenAsync(listenerOptions);

                        _quicListeners.Add(quicListener);

                        _log.Write(quicEP, DnsTransportProtocol.Quic, "DNS Server was bound successfully.");
                    }
                    catch (Exception ex)
                    {
                        _log.Write(quicEP, DnsTransportProtocol.Quic, "DNS Server failed to bind.", ex);

                        if (quicListener is not null)
                            await quicListener.DisposeAsync();

                        if (throwIfBindFails)
                            throw;
                    }
                }
            }

            //start reading query packets
            int listenerTaskCount = Environment.ProcessorCount;

            Socket[] udpListeners;

            lock (_udpListeners)
                udpListeners = _udpListeners.ToArray();

            foreach (Socket udpListener in udpListeners)
            {
                for (int i = 0; i < listenerTaskCount; i++)
                {
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        return ReadUdpRequestAsync(udpListener, DnsTransportProtocol.Udp);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                }
            }

            foreach (Socket udpProxyListener in _udpProxyListeners)
            {
                for (int i = 0; i < listenerTaskCount; i++)
                {
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        return ReadUdpRequestAsync(udpProxyListener, DnsTransportProtocol.UdpProxy);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                }
            }

            foreach (Socket tcpListener in _tcpListeners)
            {
                for (int i = 0; i < listenerTaskCount; i++)
                {
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        return AcceptConnectionAsync(tcpListener, DnsTransportProtocol.Tcp);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                }
            }

            foreach (Socket tcpProxyListener in _tcpProxyListeners)
            {
                for (int i = 0; i < listenerTaskCount; i++)
                {
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        return AcceptConnectionAsync(tcpProxyListener, DnsTransportProtocol.TcpProxy);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                }
            }

            foreach (Socket tlsListener in _tlsListeners)
            {
                for (int i = 0; i < listenerTaskCount; i++)
                {
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        return AcceptConnectionAsync(tlsListener, DnsTransportProtocol.Tls);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                }
            }

            foreach (QuicListener quicListener in _quicListeners)
            {
                for (int i = 0; i < listenerTaskCount; i++)
                {
                    _ = Task.Factory.StartNew(delegate ()
                    {
                        return AcceptQuicConnectionAsync(quicListener);
                    }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, _queryTaskScheduler);
                }
            }

            if (_enableDnsOverHttp || _enableDnsOverHttpUnixSocket || ((_enableDnsOverHttps || _enableDnsOverHttpsUnixSocket) && (_dohSslServerAuthenticationOptions is not null)))
                await StartDoHAsync(throwIfBindFails);

            _qpmLimitSamplingTimer = new Timer(QpmLimitSamplingTimerCallback, null, Timeout.Infinite, Timeout.Infinite);

            _state = ServiceState.Running;

            UpdateThisServer();
            ResetQpsLimitTimer();
        }

        public async Task StopAsync()
        {
            if (_state != ServiceState.Running)
                return;

            _state = ServiceState.Stopping;

            lock (_qpmLimitSamplingTimerLock)
            {
                if (_qpmLimitSamplingTimer is not null)
                {
                    _qpmLimitSamplingTimer.Dispose();
                    _qpmLimitSamplingTimer = null;
                }
            }

            Socket[] udpListeners;

            lock (_udpListeners)
            {
                udpListeners = _udpListeners.ToArray();
                _udpListeners.Clear();
            }

            foreach (Socket udpListener in udpListeners)
            {
                try
                {
                    udpListener.Dispose();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            foreach (Socket udpProxyListener in _udpProxyListeners)
            {
                try
                {
                    udpProxyListener.Dispose();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            foreach (Socket tcpListener in _tcpListeners)
            {
                try
                {
                    tcpListener.Dispose();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            foreach (Socket tcpProxyListener in _tcpProxyListeners)
            {
                try
                {
                    tcpProxyListener.Dispose();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            foreach (Socket tlsListener in _tlsListeners)
            {
                try
                {
                    tlsListener.Dispose();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            foreach (QuicListener quicListener in _quicListeners)
            {
                try
                {
                    await quicListener.DisposeAsync();
                }
                catch (Exception ex)
                {
                    _log.Write(ex);
                }
            }

            _udpProxyListeners.Clear();
            _tcpListeners.Clear();
            _tcpProxyListeners.Clear();
            _tlsListeners.Clear();
            _quicListeners.Clear();

            await StopDoHAsync();

            _state = ServiceState.Stopped;
        }

        public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, bool skipDnsAppAuthoritativeRequestHandlers = false, CancellationToken cancellationToken = default)
        {
            return DirectQueryAsync(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question]), IPENDPOINT_ANY_0, timeout, skipDnsAppAuthoritativeRequestHandlers, cancellationToken);
        }

        public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, bool skipDnsAppAuthoritativeRequestHandlers = false, CancellationToken cancellationToken = default)
        {
            return DirectQueryAsync(request, IPENDPOINT_ANY_0, timeout, skipDnsAppAuthoritativeRequestHandlers, cancellationToken);
        }

        public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, bool skipDnsAppAuthoritativeRequestHandlers = false, CancellationToken cancellationToken = default)
        {
            return TechnitiumLibrary.TaskExtensions.TimeoutAsync(delegate (CancellationToken cancellationToken1)
            {
                return ProcessQueryAsync(request, remoteEP, DnsTransportProtocol.Tcp, true, skipDnsAppAuthoritativeRequestHandlers, timeout, null);
            }, timeout, cancellationToken);
        }

        Task<DnsDatagram> IDnsClient.ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken)
        {
            return DirectQueryAsync(question, cancellationToken: cancellationToken);
        }

        #endregion

        #region properties

        public string ServerDomain
        {
            get { return _serverDomain; }
            set
            {
                if (!_serverDomain.Equals(value, StringComparison.Ordinal))
                {
                    if (DnsClient.IsDomainNameUnicode(value))
                        value = DnsClient.ConvertDomainNameToAscii(value);

                    DnsClient.IsDomainNameValid(value, true);

                    if (IPAddress.TryParse(value, out _))
                        throw new DnsServerException("Invalid domain name [" + value + "]: IP address cannot be used for DNS server domain name.");

                    _serverDomain = value.ToLowerInvariant();
                    _fallbackResponsiblePerson = new MailAddress("hostadmin@" + _serverDomain);

                    _authZoneManager.TriggerUpdateServerDomain();
                    _allowedZoneManager.UpdateServerDomain();
                    _blockedZoneManager.UpdateServerDomain();
                    _blockListZoneManager.UpdateServerDomain();

                    UpdateThisServer();
                }
            }
        }

        public string ConfigFolder
        { get { return _configFolder; } }

        public IReadOnlyList<IPEndPoint> LocalEndPoints
        {
            get { return _localEndPoints; }
            set
            {
                if ((value is null) || (value.Count == 0))
                {
                    _localEndPoints = [new IPEndPoint(IPAddress.Any, 53), new IPEndPoint(IPAddress.IPv6Any, 53)];
                }
                else
                {
                    foreach (IPEndPoint ep in value)
                    {
                        if (ep.Port == 853)
                            throw new ArgumentException("Port 853 is reserved for DNS-over-TLS service. Please use a different port for DNS Server Local End Points.", nameof(LocalEndPoints));
                    }

                    _localEndPoints = value;
                }
            }
        }

        public LogManager LogManager
        { get { return _log; } }

        internal MailAddress DefaultResponsiblePerson
        {
            get { return _defaultResponsiblePerson; }
            set { _defaultResponsiblePerson = value; }
        }

        public MailAddress ResponsiblePerson
        {
            get
            {
                if (_defaultResponsiblePerson is not null)
                    return _defaultResponsiblePerson;

                if (_fallbackResponsiblePerson is null)
                    _fallbackResponsiblePerson = new MailAddress("hostadmin@" + _serverDomain);

                return _fallbackResponsiblePerson;
            }
        }

        public NameServerAddress ThisServer
        { get { return _thisServer; } }

        public AuthZoneManager AuthZoneManager
        { get { return _authZoneManager; } }

        public SpecialZoneManager SpecialZoneManager
        { get { return _specialZoneManager; } }

        public AllowedZoneManager AllowedZoneManager
        { get { return _allowedZoneManager; } }

        public BlockedZoneManager BlockedZoneManager
        { get { return _blockedZoneManager; } }

        public BlockListZoneManager BlockListZoneManager
        { get { return _blockListZoneManager; } }

        public CacheZoneManager CacheZoneManager
        { get { return _cacheZoneManager; } }

        public DnsApplicationManager DnsApplicationManager
        { get { return _dnsApplicationManager; } }

        public IDnsCache DnsCache
        { get { return _dnsCache; } }

        public StatsManager StatsManager
        { get { return _statsManager; } }

        public IReadOnlyCollection<NetworkAddress> ZoneTransferAllowedNetworks
        {
            get { return _zoneTransferAllowedNetworks; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _zoneTransferAllowedNetworks = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(ZoneTransferAllowedNetworks), "Networks cannot have more than 255 entries.");
                else
                    _zoneTransferAllowedNetworks = value;
            }
        }

        public IReadOnlyCollection<NetworkAddress> NotifyAllowedNetworks
        {
            get { return _notifyAllowedNetworks; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _notifyAllowedNetworks = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(NotifyAllowedNetworks), "Networks cannot have more than 255 entries.");
                else
                    _notifyAllowedNetworks = value;
            }
        }

        public bool EnableCheckForUpdate
        {
            get { return _enableCheckForUpdate; }
            set { _enableCheckForUpdate = value; }
        }

        public IPv6Mode IPv6Mode
        {
            get { return _ipv6Mode; }
            set
            {
                if (_ipv6Mode != value)
                {
                    _ipv6Mode = value;

                    //init udp socket pool async for port randomization
                    ThreadPool.QueueUserWorkItem(delegate (object state)
                    {
                        try
                        {
                            if (_enableUdpSocketPool)
                                UdpClientConnection.CreateSocketPool(_ipv6Mode != IPv6Mode.Disabled);
                        }
                        catch (Exception ex)
                        {
                            _log.Write(ex);
                        }
                    });
                }
            }
        }

        public bool EnableUdpSocketPool
        {
            get { return _enableUdpSocketPool; }
            set
            {
                if (_enableUdpSocketPool != value)
                {
                    _enableUdpSocketPool = value;

                    //init udp socket pool async for port randomization
                    ThreadPool.QueueUserWorkItem(delegate (object state)
                    {
                        try
                        {
                            if (_enableUdpSocketPool)
                                UdpClientConnection.CreateSocketPool(_ipv6Mode != IPv6Mode.Disabled);
                            else
                                UdpClientConnection.DisposeSocketPool();
                        }
                        catch (Exception ex)
                        {
                            _log.Write(ex);
                        }
                    });
                }
            }
        }

        public ushort UdpPayloadSize
        {
            get { return _udpPayloadSize; }
            set
            {
                if ((value < 512) || (value > 4096))
                    throw new ArgumentOutOfRangeException(nameof(UdpPayloadSize), "Invalid EDNS UDP payload size: valid range is 512-4096 bytes.");

                _udpPayloadSize = value;
            }
        }

        public bool DnssecValidation
        {
            get { return _dnssecValidation; }
            set
            {
                if (_dnssecValidation != value)
                {
                    if (!_dnssecValidation)
                        _cacheZoneManager.Flush(); //flush cache to remove non validated data

                    _dnssecValidation = value;
                }
            }
        }

        public bool EDnsClientSubnet
        {
            get { return _eDnsClientSubnet; }
            set
            {
                if (_eDnsClientSubnet != value)
                {
                    _eDnsClientSubnet = value;

                    if (!_eDnsClientSubnet)
                    {
                        ThreadPool.QueueUserWorkItem(delegate (object state)
                        {
                            try
                            {
                                _cacheZoneManager.DeleteEDnsClientSubnetData();
                            }
                            catch (Exception ex)
                            {
                                _log.Write(ex);
                            }
                        });
                    }
                }
            }
        }

        public byte EDnsClientSubnetIPv4PrefixLength
        {
            get { return _eDnsClientSubnetIPv4PrefixLength; }
            set
            {
                if (value > 32)
                    throw new ArgumentOutOfRangeException(nameof(EDnsClientSubnetIPv4PrefixLength), "EDNS Client Subnet IPv4 prefix length cannot be greater than 32.");

                _eDnsClientSubnetIPv4PrefixLength = value;
            }
        }

        public byte EDnsClientSubnetIPv6PrefixLength
        {
            get { return _eDnsClientSubnetIPv6PrefixLength; }
            set
            {
                if (value > 64)
                    throw new ArgumentOutOfRangeException(nameof(EDnsClientSubnetIPv6PrefixLength), "EDNS Client Subnet IPv6 prefix length cannot be greater than 64.");

                _eDnsClientSubnetIPv6PrefixLength = value;
            }
        }

        public NetworkAddress EDnsClientSubnetIpv4Override
        {
            get { return _eDnsClientSubnetIpv4Override; }
            set
            {
                if (value is not null)
                {
                    if (value.AddressFamily != AddressFamily.InterNetwork)
                        throw new ArgumentException("EDNS Client Subnet IPv4 Override must be an IPv4 network address.", nameof(EDnsClientSubnetIpv4Override));

                    if (value.IsHostAddress)
                        value = new NetworkAddress(value.Address, _eDnsClientSubnetIPv4PrefixLength);
                }

                _eDnsClientSubnetIpv4Override = value;
            }
        }

        public NetworkAddress EDnsClientSubnetIpv6Override
        {
            get { return _eDnsClientSubnetIpv6Override; }
            set
            {
                if (value is not null)
                {
                    if (value.AddressFamily != AddressFamily.InterNetworkV6)
                        throw new ArgumentException("EDNS Client Subnet IPv6 Override must be an IPv6 network address.", nameof(EDnsClientSubnetIpv6Override));

                    if (value.IsHostAddress)
                        value = new NetworkAddress(value.Address, _eDnsClientSubnetIPv6PrefixLength);
                }

                _eDnsClientSubnetIpv6Override = value;
            }
        }

        public IReadOnlyDictionary<int, (int, int)> QpmPrefixLimitsIPv4
        {
            get { return _qpmPrefixLimitsIPv4; }
            set
            {
                if (value is null)
                {
                    _qpmPrefixLimitsIPv4 = new Dictionary<int, (int, int)>();
                }
                else if (value.Count > byte.MaxValue)
                {
                    throw new ArgumentOutOfRangeException(nameof(QpmPrefixLimitsIPv4), "QPM Prefix Limits for IPv4 cannot have more than 255 entries.");
                }
                else
                {
                    foreach (KeyValuePair<int, (int, int)> qpmPrefixLimit in value)
                    {
                        if ((qpmPrefixLimit.Key < 0) || (qpmPrefixLimit.Key > 32))
                            throw new ArgumentOutOfRangeException(nameof(QpmPrefixLimitsIPv4), "QPM limit IPv4 prefix valid range is between 0 and 32.");

                        if ((qpmPrefixLimit.Value.Item1 < 0) || (qpmPrefixLimit.Value.Item2 < 0))
                            throw new ArgumentOutOfRangeException(nameof(QpmPrefixLimitsIPv4), "QPM limit value cannot be less than 0.");
                    }

                    _qpmPrefixLimitsIPv4 = value;
                }

                ResetQpsLimitTimer();
            }
        }

        public IReadOnlyDictionary<int, (int, int)> QpmPrefixLimitsIPv6
        {
            get { return _qpmPrefixLimitsIPv6; }
            set
            {
                if (value is null)
                {
                    _qpmPrefixLimitsIPv6 = new Dictionary<int, (int, int)>();
                }
                else if (value.Count > byte.MaxValue)
                {
                    throw new ArgumentOutOfRangeException(nameof(QpmPrefixLimitsIPv6), "QPM Prefix Limits for IPv6 cannot have more than 255 entries.");
                }
                else
                {
                    foreach (KeyValuePair<int, (int, int)> qpmPrefixLimit in value)
                    {
                        if ((qpmPrefixLimit.Key < 0) || (qpmPrefixLimit.Key > 128))
                            throw new ArgumentOutOfRangeException(nameof(QpmPrefixLimitsIPv6), "QPM limit IPv6 prefix valid range is between 0 and 128.");

                        if ((qpmPrefixLimit.Value.Item1 < 0) || (qpmPrefixLimit.Value.Item2 < 0))
                            throw new ArgumentOutOfRangeException(nameof(QpmPrefixLimitsIPv6), "QPM limit value cannot be less than 0.");
                    }

                    _qpmPrefixLimitsIPv6 = value;
                }

                ResetQpsLimitTimer();
            }
        }

        public int QpmLimitSampleMinutes
        {
            get { return _qpmLimitSampleMinutes; }
            set
            {
                if ((value < 1) || (value > 60))
                    throw new ArgumentOutOfRangeException(nameof(QpmLimitSampleMinutes), "Valid range is between 1 and 60 minutes.");

                _qpmLimitSampleMinutes = value;
            }
        }

        public int QpmLimitUdpTruncationPercentage
        {
            get { return _qpmLimitUdpTruncationPercentage; }
            set
            {
                if ((value < 0) || (value > 100))
                    throw new ArgumentOutOfRangeException(nameof(QpmLimitUdpTruncationPercentage), "Percentage value valid range is between 0 and 100.");

                _qpmLimitUdpTruncationPercentage = value;
            }
        }

        public IReadOnlyCollection<NetworkAddress> QpmLimitBypassList
        {
            get { return _qpmLimitBypassList; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _qpmLimitBypassList = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(QpmLimitBypassList), "Networks cannot have more than 255 entries.");
                else
                    _qpmLimitBypassList = value;
            }
        }

        public int ClientTimeout
        {
            get { return _clientTimeout; }
            set
            {
                if ((value < 1000) || (value > 10000))
                    throw new ArgumentOutOfRangeException(nameof(ClientTimeout), "Valid range is from 1000 to 10000.");

                _clientTimeout = value;
            }
        }

        public int TcpSendTimeout
        {
            get { return _tcpSendTimeout; }
            set
            {
                if ((value < 1000) || (value > 90000))
                    throw new ArgumentOutOfRangeException(nameof(TcpSendTimeout), "Valid range is from 1000 to 90000.");

                _tcpSendTimeout = value;
            }
        }

        public int TcpReceiveTimeout
        {
            get { return _tcpReceiveTimeout; }
            set
            {
                if ((value < 1000) || (value > 90000))
                    throw new ArgumentOutOfRangeException(nameof(TcpReceiveTimeout), "Valid range is from 1000 to 90000.");

                _tcpReceiveTimeout = value;
            }
        }

        public int QuicIdleTimeout
        {
            get { return _quicIdleTimeout; }
            set
            {
                if ((value < 1000) || (value > 90000))
                    throw new ArgumentOutOfRangeException(nameof(QuicIdleTimeout), "Valid range is from 1000 to 90000.");

                _quicIdleTimeout = value;
            }
        }

        public int QuicMaxInboundStreams
        {
            get { return _quicMaxInboundStreams; }
            set
            {
                if ((value < 1) || (value > 1000))
                    throw new ArgumentOutOfRangeException(nameof(QuicMaxInboundStreams), "Valid range is from 1 to 1000.");

                _quicMaxInboundStreams = value;
            }
        }

        public int ListenBacklog
        {
            get { return _listenBacklog; }
            set { _listenBacklog = value; }
        }

        public int UdpSendBufferSizeKB
        {
            get { return _udpSendBufferSizeKB; }
            set
            {
                if ((value < 8) || (value > 65536))
                    throw new ArgumentOutOfRangeException(nameof(UdpSendBufferSizeKB), "Valid range is from 8 KB to 65536 KB.");

                _udpSendBufferSizeKB = value;
            }
        }

        public int UdpReceiveBufferSizeKB
        {
            get { return _udpReceiveBufferSizeKB; }
            set
            {
                if ((value < 8) || (value > 65536))
                    throw new ArgumentOutOfRangeException(nameof(UdpReceiveBufferSizeKB), "Valid range is from 8 KB to 65536 KB.");

                _udpReceiveBufferSizeKB = value;
            }
        }

        public ushort MaxConcurrentResolutionsPerCore
        {
            get { return Convert.ToUInt16(_resolverTaskPool.MaximumConcurrencyLevel / Environment.ProcessorCount); }
            set
            {
                if (value < 1)
                    throw new ArgumentOutOfRangeException(nameof(MaxConcurrentResolutionsPerCore), "Value cannot be less than 1.");

                if (MaxConcurrentResolutionsPerCore != value)
                    ReconfigureResolverTaskPool(value);
            }
        }

        public bool EnableEDnsClientSubnetSourceAddress
        {
            get { return _enableEDnsClientSubnetSourceAddress; }
            set { _enableEDnsClientSubnetSourceAddress = value; }
        }

        public bool EnableDnsOverUdpProxy
        {
            get { return _enableDnsOverUdpProxy; }
            set { _enableDnsOverUdpProxy = value; }
        }

        public bool EnableDnsOverTcpProxy
        {
            get { return _enableDnsOverTcpProxy; }
            set { _enableDnsOverTcpProxy = value; }
        }

        public bool EnableDnsOverHttp
        {
            get { return _enableDnsOverHttp; }
            set { _enableDnsOverHttp = value; }
        }

        public bool EnableDnsOverHttpUnixSocket
        {
            get { return _enableDnsOverHttpUnixSocket; }
            set
            {
                if (value)
                {
                    if (!IsUnixDomainSocketSupported())
                        throw new ArgumentException("Unix Domain Sockets (UDS) are supported only on Linux, Windows 10 (build 17063 and later), and Windows Server 2019 (update 1809 and later).", nameof(EnableDnsOverHttpUnixSocket));
                }

                _enableDnsOverHttpUnixSocket = value;
            }
        }

        public bool EnableDnsOverHttpsUnixSocket
        {
            get { return _enableDnsOverHttpsUnixSocket; }
            set
            {
                if (value)
                {
                    if (!IsUnixDomainSocketSupported())
                        throw new ArgumentException("Unix Domain Sockets (UDS) are supported only on Linux, Windows 10 (build 17063 and later), and Windows Server 2019 (update 1809 and later).", nameof(EnableDnsOverHttpsUnixSocket));
                }

                _enableDnsOverHttpsUnixSocket = value;
            }
        }

        public bool EnableDnsOverTls
        {
            get { return _enableDnsOverTls; }
            set { _enableDnsOverTls = value; }
        }

        public bool EnableDnsOverHttps
        {
            get { return _enableDnsOverHttps; }
            set { _enableDnsOverHttps = value; }
        }

        public bool EnableDnsOverHttp3
        {
            get { return _enableDnsOverHttp3; }
            set
            {
                if (value)
                    ValidateQuicSupport("DNS-over-HTTP/3");

                _enableDnsOverHttp3 = value;
            }
        }

        public bool EnableDnsOverQuic
        {
            get { return _enableDnsOverQuic; }
            set
            {
                if (value)
                    ValidateQuicSupport();

                _enableDnsOverQuic = value;
            }
        }

        public bool EnableDnsOverHttpHelpRedirect
        {
            get { return _enableDnsOverHttpHelpRedirect; }
            set { _enableDnsOverHttpHelpRedirect = value; }
        }

        public int DnsOverUdpProxyPort
        {
            get { return _dnsOverUdpProxyPort; }
            set
            {
                if ((value < ushort.MinValue) || (value > ushort.MaxValue))
                    throw new ArgumentOutOfRangeException(nameof(DnsOverUdpProxyPort), "Port number valid range is from 0 to 65535.");

                _dnsOverUdpProxyPort = value;
            }
        }

        public int DnsOverTcpProxyPort
        {
            get { return _dnsOverTcpProxyPort; }
            set
            {
                if ((value < ushort.MinValue) || (value > ushort.MaxValue))
                    throw new ArgumentOutOfRangeException(nameof(DnsOverTcpProxyPort), "Port number valid range is from 0 to 65535.");

                _dnsOverTcpProxyPort = value;
            }
        }

        public int DnsOverHttpPort
        {
            get { return _dnsOverHttpPort; }
            set
            {
                if ((value < ushort.MinValue) || (value > ushort.MaxValue))
                    throw new ArgumentOutOfRangeException(nameof(DnsOverHttpPort), "Port number valid range is from 0 to 65535.");

                if (value == 53)
                    throw new ArgumentOutOfRangeException(nameof(DnsOverHttpPort), "Port 53 cannot be used for DNS-over-HTTP service. Please use a different port.");

                if (value == 853)
                    throw new ArgumentOutOfRangeException(nameof(DnsOverHttpPort), "Port 853 is reserved for DNS-over-TLS service. Please use a different port for DNS-over-HTTP service.");

                _dnsOverHttpPort = value;
            }
        }

        public string DnsOverHttpUnixSocket
        {
            get { return _dnsOverHttpUnixSocket; }
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                    value = null;

                _dnsOverHttpUnixSocket = value;
            }
        }

        public string DnsOverHttpsUnixSocket
        {
            get { return _dnsOverHttpsUnixSocket; }
            set
            {
                if (string.IsNullOrWhiteSpace(value))
                    value = null;

                _dnsOverHttpsUnixSocket = value;
            }
        }

        public int DnsOverTlsPort
        {
            get { return _dnsOverTlsPort; }
            set
            {
                if ((value < ushort.MinValue) || (value > ushort.MaxValue))
                    throw new ArgumentOutOfRangeException(nameof(DnsOverTlsPort), "Port number valid range is from 0 to 65535.");

                if (value == 53)
                    throw new ArgumentOutOfRangeException(nameof(DnsOverTlsPort), "Port 53 cannot be used for DNS-over-TLS service. Please use a different port.");

                _dnsOverTlsPort = value;
            }
        }

        public int DnsOverHttpsPort
        {
            get { return _dnsOverHttpsPort; }
            set
            {
                if ((value < ushort.MinValue) || (value > ushort.MaxValue))
                    throw new ArgumentOutOfRangeException(nameof(DnsOverHttpsPort), "Port number valid range is from 0 to 65535.");

                if (value == 53)
                    throw new ArgumentOutOfRangeException(nameof(DnsOverHttpsPort), "Port 53 cannot be used for DNS-over-HTTPS service. Please use a different port.");

                if (value == 853)
                    throw new ArgumentOutOfRangeException(nameof(DnsOverHttpsPort), "Port 853 is reserved for DNS-over-TLS service. Please use a different port for DNS-over-HTTPS service.");

                _dnsOverHttpsPort = value;
            }
        }

        public int DnsOverQuicPort
        {
            get { return _dnsOverQuicPort; }
            set
            {
                if ((value < ushort.MinValue) || (value > ushort.MaxValue))
                    throw new ArgumentOutOfRangeException(nameof(DnsOverQuicPort), "Port number valid range is from 0 to 65535.");

                if (value == 53)
                    throw new ArgumentOutOfRangeException(nameof(DnsOverQuicPort), "Port 53 cannot be used for DNS-over-QUIC service. Please use a different port.");

                _dnsOverQuicPort = value;
            }
        }

        public IReadOnlyCollection<NetworkAccessControl> DnsReverseProxyNetworkACL
        {
            get { return _dnsReverseProxyNetworkACL; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _dnsReverseProxyNetworkACL = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(DnsReverseProxyNetworkACL), "Network Access Control List cannot have more than 255 entries.");
                else
                    _dnsReverseProxyNetworkACL = value;
            }
        }

        public string DnsTlsCertificatePath
        { get { return _dnsTlsCertificatePath; } }

        public string DnsTlsCertificatePassword
        { get { return _dnsTlsCertificatePassword; } }

        public string DnsOverHttpRealIpHeader
        {
            get { return _dnsOverHttpRealIpHeader; }
            set
            {
                if (string.IsNullOrEmpty(value))
                    _dnsOverHttpRealIpHeader = "X-Real-IP";
                else if (value.Length > 255)
                    throw new ArgumentException("DNS-over-HTTP Real IP header name cannot exceed 255 characters.", nameof(DnsOverHttpRealIpHeader));
                else if (value.Contains(' '))
                    throw new ArgumentException("DNS-over-HTTP Real IP header name cannot contain invalid characters.", nameof(DnsOverHttpRealIpHeader));
                else
                    _dnsOverHttpRealIpHeader = value;
            }
        }

        public IReadOnlyDictionary<string, TsigKey> TsigKeys
        {
            get { return _tsigKeys; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _tsigKeys = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(TsigKeys), "TSIG keys cannot have more than 255 entries.");
                else
                    _tsigKeys = value;
            }
        }

        public DnsServerRecursion Recursion
        {
            get { return _recursion; }
            set { _recursion = value; }
        }

        public IReadOnlyCollection<NetworkAccessControl> RecursionNetworkACL
        {
            get { return _recursionNetworkACL; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _recursionNetworkACL = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(RecursionNetworkACL), "Network Access Control List cannot have more than 255 entries.");
                else
                    _recursionNetworkACL = value;
            }
        }

        public bool RandomizeName
        {
            get { return _randomizeName; }
            set { _randomizeName = value; }
        }

        public bool QnameMinimization
        {
            get { return _qnameMinimization; }
            set { _qnameMinimization = value; }
        }

        public bool LocallyServedDnsZones
        {
            get { return _locallyServedDnsZones; }
            set { _locallyServedDnsZones = value; }
        }

        public bool AllowPrivateNameServers
        {
            get { return _allowPrivateNameServers; }
            set
            {
                _allowPrivateNameServers = value;
                _cacheZoneManager.AllowPrivateGlue = value;
            }
        }

        public bool AllowInsecureDohUpstreams
        {
            get { return _allowInsecureDohUpstreams; }
            set
            {
                _allowInsecureDohUpstreams = value;
                _forwarders = NormalizeForwarders(_forwarders, value);
            }
        }

        public int ResolverRetries
        {
            get { return _resolverRetries; }
            set
            {
                if ((value < 1) || (value > 10))
                    throw new ArgumentOutOfRangeException(nameof(ResolverRetries), "Valid range is from 1 to 10.");

                _resolverRetries = value;
            }
        }

        public int ResolverTimeout
        {
            get { return _resolverTimeout; }
            set
            {
                if ((value < 1000) || (value > 10000))
                    throw new ArgumentOutOfRangeException(nameof(ResolverTimeout), "Valid range is from 1000 to 10000.");

                _resolverTimeout = value;
            }
        }

        public int ResolverConcurrency
        {
            get { return _resolverConcurrency; }
            set
            {
                if ((value < 1) || (value > 4))
                    throw new ArgumentOutOfRangeException(nameof(ResolverConcurrency), "Valid range is from 1 to 4.");

                _resolverConcurrency = value;
            }
        }

        public int ResolverMaxStackCount
        {
            get { return _resolverMaxStackCount; }
            set
            {
                if ((value < 10) || (value > 30))
                    throw new ArgumentOutOfRangeException(nameof(ResolverMaxStackCount), "Valid range is from 10 to 30.");

                _resolverMaxStackCount = value;
            }
        }

        public bool SaveCacheToDisk
        {
            get { return _saveCacheToDisk; }
            set
            {
                _saveCacheToDisk = value;

                if (!_saveCacheToDisk)
                {
                    try
                    {
                        _cacheZoneManager.DeleteCacheZoneFile();
                    }
                    catch (Exception ex)
                    {
                        _log.Write(ex);
                    }
                }
            }
        }

        public bool ServeStale
        {
            get { return _serveStale; }
            set { _serveStale = value; }
        }

        public int ServeStaleMaxWaitTime
        {
            get { return _serveStaleMaxWaitTime; }
            set
            {
                if ((value < 0) || (value > 1800))
                    throw new ArgumentOutOfRangeException(nameof(ServeStaleMaxWaitTime), "Serve stale max wait time valid range is 0 to 1800 milliseconds. Default value is 1800 milliseconds.");

                _serveStaleMaxWaitTime = value;
            }
        }

        public bool EnableCachePrefetch
        {
            get { return _enableCachePrefetch; }
            set
            {
                _enableCachePrefetch = value;

                if (_enableCachePrefetch && (_cachePrefetchTrigger < 1))
                    _cachePrefetchTrigger = 9;
            }
        }

        public int CachePrefetchEligibility
        {
            get { return _cachePrefetchEligibility; }
            set
            {
                if (value < 2)
                    throw new ArgumentOutOfRangeException(nameof(CachePrefetchEligibility), "Valid value is greater that or equal to 2.");

                _cachePrefetchEligibility = value;
            }
        }

        public int CachePrefetchTrigger
        {
            get { return _cachePrefetchTrigger; }
            set
            {
                if (value < 0)
                    throw new ArgumentOutOfRangeException(nameof(CachePrefetchTrigger), "Valid value is greater that or equal to 0.");

                _cachePrefetchTrigger = value;

                if (_cachePrefetchTrigger < 1)
                    _enableCachePrefetch = false;
            }
        }

        public bool EnableBlocking
        {
            get { return _enableBlocking; }
            set
            {
                _enableBlocking = value;

                if (_enableBlocking)
                    _blockListZoneManager.StopTemporaryDisableBlockingTimer();
            }
        }

        public bool AllowTxtBlockingReport
        {
            get { return _allowTxtBlockingReport; }
            set { _allowTxtBlockingReport = value; }
        }

        public IReadOnlyCollection<NetworkAddress> BlockingBypassList
        {
            get { return _blockingBypassList; }
            set
            {
                if ((value is null) || (value.Count == 0))
                    _blockingBypassList = null;
                else if (value.Count > byte.MaxValue)
                    throw new ArgumentOutOfRangeException(nameof(BlockingBypassList), "Networks cannot have more than 255 entries.");
                else
                    _blockingBypassList = value;
            }
        }

        public DnsServerBlockingType BlockingType
        {
            get { return _blockingType; }
            set { _blockingType = value; }
        }

        public uint BlockingAnswerTtl
        {
            get { return _blockingAnswerTtl; }
            set
            {
                if (_blockingAnswerTtl != value)
                {
                    _blockingAnswerTtl = value;

                    //update SOA MINIMUM values
                    _blockedZoneManager.UpdateServerDomain();
                    _blockListZoneManager.UpdateServerDomain();
                }
            }
        }

        public IReadOnlyCollection<DnsARecordData> CustomBlockingARecords
        {
            get { return _customBlockingARecords; }
            set
            {
                if (value is null)
                    value = [];

                _customBlockingARecords = value;
            }
        }

        public IReadOnlyCollection<DnsAAAARecordData> CustomBlockingAAAARecords
        {
            get { return _customBlockingAAAARecords; }
            set
            {
                if (value is null)
                    value = [];

                _customBlockingAAAARecords = value;
            }
        }

        public NetProxy Proxy
        {
            get { return _proxy; }
            set { _proxy = value; }
        }

        public IReadOnlyList<NameServerAddress> Forwarders
        {
            get { return _forwarders; }
            set { _forwarders = NormalizeForwarders(value, _allowInsecureDohUpstreams); }
        }

        public bool ConcurrentForwarding
        {
            get { return _concurrentForwarding; }
            set { _concurrentForwarding = value; }
        }

        public int ForwarderRetries
        {
            get { return _forwarderRetries; }
            set
            {
                if ((value < 1) || (value > 10))
                    throw new ArgumentOutOfRangeException(nameof(ForwarderRetries), "Valid range is from 1 to 10.");

                _forwarderRetries = value;
            }
        }

        public int ForwarderTimeout
        {
            get { return _forwarderTimeout; }
            set
            {
                if ((value < 1000) || (value > 10000))
                    throw new ArgumentOutOfRangeException(nameof(ForwarderTimeout), "Valid range is from 1000 to 10000.");

                _forwarderTimeout = value;
            }
        }

        public int ForwarderConcurrency
        {
            get { return _forwarderConcurrency; }
            set
            {
                if ((value < 1) || (value > 10))
                    throw new ArgumentOutOfRangeException(nameof(ForwarderConcurrency), "Valid range is from 1 to 10.");

                _forwarderConcurrency = value;
            }
        }

        public LogManager ResolverLogManager
        {
            get { return _resolverLog; }
            set { _resolverLog = value; }
        }

        public LogManager QueryLogManager
        {
            get { return _queryLog; }
            set { _queryLog = value; }
        }

        #endregion

        class CacheRefreshNeeded
        {
            public CacheRefreshNeeded(DnsQuestionRecord question, IReadOnlyList<DnsResourceRecord> conditionalForwarders)
            {
                Question = question;
                ConditionalForwarders = conditionalForwarders;
            }

            public DnsQuestionRecord Question { get; }

            public IReadOnlyList<DnsResourceRecord> ConditionalForwarders { get; }
        }

        internal class RecursiveResolveResponse
        {
            public RecursiveResolveResponse(DnsDatagram response, DnsDatagram checkingDisabledResponse)
            {
                Response = response;
                CheckingDisabledResponse = checkingDisabledResponse;
            }

            public DnsDatagram Response { get; }

            public DnsDatagram CheckingDisabledResponse { get; }
        }
    }

#pragma warning restore CA1416 // Validate platform compatibility
}
