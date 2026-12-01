using System;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace DnsServerCore.Tests
{
    // DefaultRecords must not forge unsigned answers for DNSSEC-aware (DO) clients.
    public sealed class DefaultRecordsDnssecOk
    {
        static readonly IPEndPoint _client = new IPEndPoint(IPAddress.Loopback, 5353);

        const string Config = """
            {
              "enableDefaultRecords": true,
              "defaultTtl": 60,
              "zoneSetMap": {
                "example.org": [ "set1" ]
              },
              "sets": [
                {
                  "name": "set1",
                  "enable": true,
                  "records": [
                    "@ 60 IN A 192.0.2.50"
                  ]
                }
              ]
            }
            """;

        [Fact]
        public async Task RequestDnssecOkSkipsSynthesis()
        {
            DefaultRecords.App app = new DefaultRecords.App();
            await app.InitializeAsync(StubDns.Instance, Config);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example.org", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, DnsResponseCode.NxDomain, request.Question, null, [new DnsResourceRecord("example.org", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example.org", "hostmaster.example.org", 1, 3600, 600, 86400, 60))]);

            DnsDatagram processed = await app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, response);

            Assert.Same(response, processed);
            Assert.Equal(DnsResponseCode.NxDomain, processed.RCODE);
            Assert.True(processed.AuthenticData);
        }

        [Fact]
        public async Task NonDnssecOkSynthesisClearsAuthenticData()
        {
            DefaultRecords.App app = new DefaultRecords.App();
            await app.InitializeAsync(StubDns.Instance, Config);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("example.org", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, DnsResponseCode.NxDomain, request.Question, null, [new DnsResourceRecord("example.org", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example.org", "hostmaster.example.org", 1, 3600, 600, 86400, 60))]);

            DnsDatagram processed = await app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, response);

            Assert.Equal(DnsResponseCode.NoError, processed.RCODE);
            Assert.False(processed.AuthenticData);
            Assert.True(processed.CheckingDisabled);
            Assert.NotNull(DnsTest.Find(processed.Answer, DnsResourceRecordType.A, "example.org"));
        }

        sealed class StubDns : IDnsServer
        {
            public static readonly StubDns Instance = new StubDns();

            public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public bool IsLocallyServedZone(string domain) => false;
            public void WriteLog(string message) { }
            public void WriteLog(Exception ex) { }
            public void WriteLog(string message, Exception ex) { }
            public string ApplicationName => "default-records-test";
            public string ApplicationFolder => "";
            public string ServerDomain => "ns.example.org";
            public MailAddress ResponsiblePerson => null;
            public IDnsCache DnsCache => null;
            public NetProxy Proxy => null;
            public IPv6Mode IPv6Mode => IPv6Mode.Enabled;
            public ushort UdpPayloadSize => 1232;
            public bool AllowInsecureDohUpstreams => false;
        }
    }
}
