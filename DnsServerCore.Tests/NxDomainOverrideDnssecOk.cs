using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // NxDomainOverride must not forge unsigned answers for DNSSEC-aware (DO) clients.
    public sealed class NxDomainOverrideDnssecOk
    {
        static readonly IPEndPoint _client = new IPEndPoint(IPAddress.Loopback, 5353);

        const string Config = """
            {
              "enableOverride": true,
              "defaultTtl": 60,
              "domainSetMap": {
                "blocked.example": [ "set1" ]
              },
              "sets": [
                {
                  "name": "set1",
                  "addresses": [ "192.0.2.10" ]
                }
              ]
            }
            """;

        [Fact]
        public async Task RequestDnssecOkSkipsOverrideEvenWhenResponseOptClearedDo()
        {
            NxDomainOverride.App app = new NxDomainOverride.App();
            await app.InitializeAsync(null, Config);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            Assert.True(request.DnssecOk);

            //simulate AdvancedBlocking-style reply: NXDOMAIN without DO on the response OPT
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NxDomain, request.Question, null, [new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 600, 86400, 60))], null, udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.None);
            Assert.False(response.DnssecOk);

            DnsDatagram processed = await app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, response);

            Assert.Same(response, processed);
            Assert.Equal(DnsResponseCode.NxDomain, processed.RCODE);
        }

        [Fact]
        public async Task NonDnssecOkRequestStillOverrides()
        {
            NxDomainOverride.App app = new NxDomainOverride.App();
            await app.InitializeAsync(null, Config);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("blocked.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, false, false, DnsResponseCode.NxDomain, request.Question, null, [new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 600, 86400, 60))]);

            DnsDatagram processed = await app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, response);

            Assert.Equal(DnsResponseCode.NoError, processed.RCODE);
            Assert.NotNull(DnsTest.Find(processed.Answer, DnsResourceRecordType.A, "blocked.example"));
        }
    }
}
