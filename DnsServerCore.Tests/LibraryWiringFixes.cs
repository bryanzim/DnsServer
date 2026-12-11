using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class LibraryWiringFixes : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public LibraryWiringFixes(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void TryCreateConfiguredTsigKeyAllowsLegacyHmacMd5()
        {
            Assert.False(DnsServer.TryCreateConfiguredTsigKey("legacy.md5", Convert.ToBase64String(new byte[8]), TsigAlgorithm.HMAC_MD5, out _, out Exception shortSecretError));
            Assert.Contains("16", shortSecretError.Message);

            Assert.ThrowsAny<Exception>(() => new TsigKey("legacy.md5", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_MD5));

            Assert.True(DnsServer.TryCreateConfiguredTsigKey("legacy.md5", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_MD5, out TsigKey key, out Exception error));
            Assert.Null(error);
            Assert.Equal(TsigAlgorithm.HMAC_MD5, key.Algorithm);
        }

        [Fact]
        public void AllowPrivateNameServersMirrorsCacheAllowPrivateGlue()
        {
            bool previous = _dns.Server.AllowPrivateNameServers;
            try
            {
                _dns.Server.AllowPrivateNameServers = false;
                Assert.False(_dns.Server.CacheZoneManager.AllowPrivateGlue);

                _dns.Server.AllowPrivateNameServers = true;
                Assert.True(_dns.Server.CacheZoneManager.AllowPrivateGlue);
                Assert.True(_dns.Server.CreateResolverContext().AllowPrivateNameServers);
            }
            finally
            {
                _dns.Server.AllowPrivateNameServers = previous;
            }
        }

        [Fact]
        public void CleartextDohUpstreamRequiresOptIn()
        {
            bool previous = _dns.Server.AllowInsecureDohUpstreams;
            IReadOnlyList<NameServerAddress> previousForwarders = _dns.Server.Forwarders;
            try
            {
                _dns.Server.AllowInsecureDohUpstreams = false;
                Assert.ThrowsAny<Exception>(() => NameServerAddress.Parse("http://127.0.0.1:8053/dns-query", _dns.Server.AllowInsecureDohUpstreams));

                _dns.Server.AllowInsecureDohUpstreams = true;
                NameServerAddress ns = NameServerAddress.Parse("http://127.0.0.1:8053/dns-query", _dns.Server.AllowInsecureDohUpstreams);
                Assert.True(ns.AllowInsecureHttp);

                _dns.Server.Forwarders = [ns];
                Assert.Single(_dns.Server.Forwarders);
                Assert.True(_dns.Server.Forwarders[0].AllowInsecureHttp);

                _dns.Server.AllowInsecureDohUpstreams = false;
                Assert.Null(_dns.Server.Forwarders);

                DnsForwarderRecordData fwd = new DnsForwarderRecordData(DnsTransportProtocol.Https, "http://127.0.0.1:8053/dns-query", false, DnsForwarderRecordProxyType.NoProxy, null, 0, null, null, 0, true);
                Assert.True(fwd.GetNameServer(true).AllowInsecureHttp);
                Assert.False(fwd.TryGetNameServer(false, out _));
                Assert.ThrowsAny<Exception>(() => fwd.GetNameServer(false));
            }
            finally
            {
                _dns.Server.AllowInsecureDohUpstreams = previous;
                _dns.Server.Forwarders = previousForwarders;
            }
        }

        [Fact]
        public void StubPrimaryNormalizeFiltersPortProtocolAndCleartextDoh()
        {
            NameServerAddress udp53 = new NameServerAddress(IPAddress.Parse("192.0.2.1"));
            NameServerAddress tcp53 = new NameServerAddress(IPAddress.Parse("192.0.2.2"), DnsTransportProtocol.Tcp);
            NameServerAddress udp853 = NameServerAddress.Parse("192.0.2.3:853");
            NameServerAddress cleartextDoh = NameServerAddress.Parse("http://192.0.2.4/dns-query", allowInsecureHttp: true);
            NameServerAddress httpsDoh = NameServerAddress.Parse("https://doh.example/dns-query");

            //non-UDP transports Clone to UDP/53 (DoT :853 remaps to 53); only keep port 53 after that
            NameServerAddress weirdPort = NameServerAddress.Parse("udp://192.0.2.5:5353");

            IReadOnlyList<NameServerAddress> allowed = StubZone.NormalizePrimaryNameServerAddresses(
                [udp53, tcp53, udp853, cleartextDoh, httpsDoh, weirdPort], allowInsecureDohUpstreams: true);

            Assert.Equal(5, allowed.Count);
            Assert.All(allowed, ns => Assert.Equal(53, ns.Port));
            Assert.All(allowed, ns => Assert.Equal(DnsTransportProtocol.Udp, ns.Protocol));
            Assert.DoesNotContain(allowed, ns => ns.IPEndPoint is not null && ns.IPEndPoint.Address.Equals(IPAddress.Parse("192.0.2.5")));

            IReadOnlyList<NameServerAddress> denied = StubZone.NormalizePrimaryNameServerAddresses(
                [udp53, cleartextDoh, httpsDoh], allowInsecureDohUpstreams: false);

            Assert.Equal(2, denied.Count);
            Assert.DoesNotContain(denied, ns => ns.IPEndPoint is not null && ns.IPEndPoint.Address.Equals(IPAddress.Parse("192.0.2.4")));
        }

        [Fact]
        public void NormalizeNameServerAddressesDropsCleartextDohWhenPolicyOff()
        {
            NameServerAddress cleartext = NameServerAddress.Parse("http://192.0.2.10/dns-query", allowInsecureHttp: true);
            NameServerAddress https = NameServerAddress.Parse("https://doh.example/dns-query");

            Assert.Null(DnsServer.NormalizeNameServerAddresses([cleartext], allowInsecureDohUpstreams: false));
            Assert.Single(DnsServer.NormalizeNameServerAddresses([cleartext, https], allowInsecureDohUpstreams: false));
            Assert.Equal(2, DnsServer.NormalizeNameServerAddresses([cleartext, https], allowInsecureDohUpstreams: true).Count);
        }

        [Fact]
        public void ParseCatalogMemberZoneTypeSoftDefaultsUnknownValues()
        {
            Assert.Equal(AuthZoneType.Primary, SecondaryCatalogZone.ParseCatalogMemberZoneType("Primary"));
            Assert.Equal(AuthZoneType.Stub, SecondaryCatalogZone.ParseCatalogMemberZoneType("stub"));
            Assert.Equal(AuthZoneType.Primary, SecondaryCatalogZone.ParseCatalogMemberZoneType("not-a-type"));
            Assert.Equal(AuthZoneType.Primary, SecondaryCatalogZone.ParseCatalogMemberZoneType("300"));
            Assert.Equal(AuthZoneType.Primary, SecondaryCatalogZone.ParseCatalogMemberZoneType("Catalog"));
        }

        [Fact]
        public void NameServerAddressParseWrapsMalformedPortAsArgumentException()
        {
            Assert.Throws<ArgumentException>(() => NameServerAddress.Parse("192.0.2.1:abc"));
            Assert.Throws<ArgumentException>(() => NameServerAddress.Parse("http://[::1/dns-query", allowInsecureHttp: true));
        }

        [Fact]
        public void NameServerAddressIpCtorUsesProtocolDefaultPort()
        {
            NameServerAddress tls = new NameServerAddress(IPAddress.Parse("192.0.2.50"), DnsTransportProtocol.Tls);
            Assert.Equal(853, tls.Port);
            Assert.Equal(DnsTransportProtocol.Tls, tls.Protocol);

            NameServerAddress tcp = new NameServerAddress(IPAddress.Parse("192.0.2.51"), DnsTransportProtocol.Tcp);
            Assert.Equal(53, tcp.Port);
        }

        [Fact]
        public void ZoneTransferTrackerCompletesOnErrorRcode()
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example", DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);
            DnsDatagram refused = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.Refused, request.Question);

            Assert.True(tracker.Add(refused));
        }

        [Fact]
        public void ZoneTransferTrackerFailsWhenFirstMessageLacksSoa()
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example", DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsZoneTransferTracker tracker = new DnsZoneTransferTracker(request);
            DnsDatagram empty = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question);

            Assert.Throws<DnsClientException>(() => tracker.Add(empty));
        }

        [Fact]
        public void PlaceholderSerialZeroIsNeverSkippedAsCurrentAgainstHighSerial()
        {
            //RFC 1982: serial 0 vs serial >= 2^31 is "not newer"; secondaries with placeholder 0 must still force transfer
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(0u, (1u << 31) + 10u));
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(0u, 1u));
        }

        [Fact]
        public void ChangeCatalogMemberZoneOwnershipRejectsSelfAndNonCatalog()
        {
            const string catalog = "own-validate.catalog.example";
            const string member = "own-validate-member.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(catalog));
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            _dns.Server.AuthZoneManager.AddCatalogMemberZone(catalog, memberInfo);

            Assert.Throws<DnsServerException>(() => _dns.Server.AuthZoneManager.ChangeCatalogMemberZoneOwnership(memberInfo, catalog));
            Assert.Throws<DnsServerException>(() => _dns.Server.AuthZoneManager.ChangeCatalogMemberZoneOwnership(memberInfo, member));
        }

        [Fact]
        public void DnsDatagramMetadataLoadAllowsLegacyCleartextDoh()
        {
            NameServerAddress cleartext = NameServerAddress.Parse("http://192.0.2.20/dns-query", allowInsecureHttp: true);
            DnsDatagramMetadata written = new DnsDatagramMetadata(cleartext, 512, 1.25);

            using MemoryStream ms = new MemoryStream();
            using (BinaryWriter bW = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
                written.WriteTo(bW);

            ms.Position = 0;
            using BinaryReader bR = new BinaryReader(ms);
            DnsDatagramMetadata loaded = new DnsDatagramMetadata(bR);

            Assert.NotNull(loaded.NameServer);
            Assert.True(loaded.NameServer.AllowInsecureHttp);
            Assert.Equal(512, loaded.DatagramSize);
            Assert.Equal(1.25, loaded.RoundTripTime);
        }

        [Fact]
        public async Task ZoneTransferUsesVerifiedTsigKeyNameNotWireNameCasing()
        {
            const string zone = "verified-tsig-xfr.example";
            const string configuredKeyName = "Transfer-Key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.AllowOnlyZoneNameServers;
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { configuredKeyName.ToLowerInvariant() };

            //Dictionary lookup is case-insensitive; KeyName keeps configured casing for authorization.
            TsigKey key = new TsigKey(configuredKeyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [configuredKeyName] = key };

            IPAddress peer = IPAddress.Parse("192.0.2.61");
            IReadOnlyCollection<TechnitiumLibrary.Net.NetworkAddress> previousAcl = _dns.Server.ZoneTransferAllowedNetworks;
            _dns.Server.ZoneTransferAllowedNetworks = [TechnitiumLibrary.Net.NetworkAddress.Parse("192.0.2.61/32")];
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            try
            {
                DnsDatagram unsigned = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);
                DnsDatagram signed = DnsTest.RoundTrip(unsigned.SignRequest(key, 300));

                Assert.True(signed.VerifySignedRequest(_dns.Server.TsigKeys, out _, out _, out string verifiedKeyName));
                Assert.Equal(configuredKeyName, verifiedKeyName);

                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(peer, 53), DnsTransportProtocol.Tcp, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.True(response.IsSigned);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
                _dns.Server.ZoneTransferAllowedNetworks = previousAcl;
            }
        }
    }
}
