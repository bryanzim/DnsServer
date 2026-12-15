using DnsServerCore.Dns;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7871: Client Subnet in DNS Queries
    // https://www.rfc-editor.org/rfc/rfc7871
    public sealed class Rfc7871ClientSubnet : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc7871ClientSubnet(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void CacheKeepsEachClientSubnetSeparate()
        {
            const string name = "www.ecs.example";
            Cache(name, "192.0.2.1", "192.0.2.10");
            Cache(name, "198.51.100.1", "198.51.100.10");

            AssertAddress(name, "192.0.2.50", "192.0.2.10");
            AssertAddress(name, "198.51.100.50", "198.51.100.10");
        }

        [Fact]
        public async Task AuthoritativeAnswerEchoesTheClientSubnetOption()
        {
            const string zone = "ecs-auth.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.72")));

            EDnsOption ecs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("203.0.113.10")));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [ecs]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(response.EDNS);

            EDnsClientSubnetOptionData echoed = FindEcs(response);
            Assert.NotNull(echoed);
            Assert.Equal(24, echoed.SourcePrefixLength);
            Assert.Equal(0, echoed.ScopePrefixLength);
            Assert.Equal(IPAddress.Parse("203.0.113.10"), echoed.Address);
        }

        [Fact]
        public void CachedAnswerMergesRequestSourceWithCachedScopePrefix()
        {
            const string name = "www.ecs-scope.example";
            EDnsOption cacheEcs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 24, IPAddress.Parse("203.0.113.0")));
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.73")));
            DnsDatagram cachedResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address], udpPayloadSize: 1232, options: [cacheEcs]);
            _dns.Server.CacheZoneManager.CacheResponse(cachedResponse);

            EDnsOption queryEcs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("203.0.113.50")));
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [queryEcs]);
            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(request, false);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            EDnsClientSubnetOptionData merged = FindEcs(cached);
            Assert.NotNull(merged);
            Assert.Equal(24, merged.SourcePrefixLength);
            Assert.Equal(24, merged.ScopePrefixLength);
            Assert.Equal(IPAddress.Parse("203.0.113.50"), merged.Address);
        }

        [Fact]
        public void RecursiveAnswerRebuildsClientSourcePrefixLengthFromTheRequest()
        {
            // After SelectClientSubnet caps /32→/24 upstream, the recursive reply still has SOURCE=24.
            // The client asked for SOURCE=32; RFC 7871 §7.3 requires echoing that SOURCE with upstream SCOPE.
            EDnsClientSubnetOptionData requestEcs = new EDnsClientSubnetOptionData(32, 0, IPAddress.Parse("203.0.113.50"));
            EDnsClientSubnetOptionData upstreamEcs = new EDnsClientSubnetOptionData(24, 24, IPAddress.Parse("203.0.113.0"));

            EDnsClientSubnetOptionData rebuilt = Assert.IsType<EDnsClientSubnetOptionData>(DnsServer.RebuildResponseClientSubnet(requestEcs, upstreamEcs).Data);

            Assert.Equal(32, rebuilt.SourcePrefixLength);
            Assert.Equal(24, rebuilt.ScopePrefixLength);
            Assert.Equal(IPAddress.Parse("203.0.113.50"), rebuilt.Address);
        }

        void Cache(string name, string client, string answer)
        {
            EDnsOption ecs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 24, IPAddress.Parse(client)));
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(answer)));
            DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address], udpPayloadSize: 1232, options: [ecs]);
            _dns.Server.CacheZoneManager.CacheResponse(response);
        }

        void AssertAddress(string name, string client, string expected)
        {
            EDnsOption ecs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse(client)));
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [ecs]);
            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(request, false);

            Assert.NotNull(cached);
            DnsResourceRecord answer = DnsTest.Find(cached.Answer, DnsResourceRecordType.A, name);
            Assert.NotNull(answer);
            Assert.Equal(IPAddress.Parse(expected), ((DnsARecordData)answer.RDATA).Address);
        }

        [Fact]
        public async Task AuthoritativeAnswerWithoutEcsDoesNotInventClientSubnet()
        {
            const string zone = "ecs-none.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.75")));

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Null(FindEcs(response));
        }

        [Fact]
        public async Task AuthoritativeNodataEchoesEcsWithScopeZero()
        {
            const string zone = "ecs-nodata.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.AAAA, new DnsAAAARecordData(IPAddress.Parse("2001:db8::75")));

            EDnsOption ecs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("203.0.113.20")));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [ecs]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            EDnsClientSubnetOptionData echoed = FindEcs(response);
            Assert.NotNull(echoed);
            Assert.Equal(24, echoed.SourcePrefixLength);
            Assert.Equal(0, echoed.ScopePrefixLength);
            Assert.Equal(IPAddress.Parse("203.0.113.20"), echoed.Address);
        }

        [Fact]
        public async Task AuthoritativeNxDomainEchoesEcsWithScopeZero()
        {
            const string zone = "ecs-nxdomain.example";
            _dns.CreateZone(zone);

            EDnsOption ecs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("203.0.113.21")));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("gone." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [ecs]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);
            EDnsClientSubnetOptionData echoed = FindEcs(response);
            Assert.NotNull(echoed);
            Assert.Equal(0, echoed.ScopePrefixLength);
        }

        [Fact]
        public async Task ReferralEchoesEcsWithScopeZero()
        {
            const string zone = "ecs-referral.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "delegated." + zone, DnsResourceRecordType.NS, new DnsNSRecordData("ns1.example.net"));

            EDnsOption ecs = new EDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET, new EDnsClientSubnetOptionData(24, 0, IPAddress.Parse("203.0.113.22")));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("host.delegated." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [ecs]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.False(response.AuthoritativeAnswer);
            EDnsClientSubnetOptionData echoed = FindEcs(response);
            Assert.NotNull(echoed);
            Assert.Equal(0, echoed.ScopePrefixLength);
        }

        static EDnsClientSubnetOptionData FindEcs(DnsDatagram message)
        {
            if (message.EDNS?.Options is null)
                return null;

            foreach (EDnsOption option in message.EDNS.Options)
            {
                if (option.Data is EDnsClientSubnetOptionData data)
                    return data;
            }

            return null;
        }
    }
}
