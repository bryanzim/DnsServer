using System;
using System.IO;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace DnsServerCore.Tests
{
    // DnsRebindingProtection must clear AD when it mutates answers (RFC 4035).
    public sealed class DnsRebindingAdClear : IDisposable
    {
        static readonly IPEndPoint _client = new IPEndPoint(IPAddress.Parse("203.0.113.50"), 5353);

        readonly string _folder;
        readonly DnsRebindingProtection.App _app;

        public DnsRebindingAdClear()
        {
            _folder = Path.Combine(Path.GetTempPath(), "dns-rebinding-test-" + Guid.NewGuid().ToString("n"));
            Directory.CreateDirectory(_folder);

            const string config = """
                {
                  "enableProtection": true,
                  "enableEdeReport": true,
                  "rebindingNetworkRevision": 1,
                  "bypassNetworks": [],
                  "privateNetworks": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "127.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10"
                  ],
                  "privateDomains": [
                    "home.arpa"
                  ]
                }
                """;

            _app = new DnsRebindingProtection.App();
            _app.InitializeAsync(new StubDns(_folder), config).GetAwaiter().GetResult();
        }

        public void Dispose()
        {
            _app.Dispose();
            if (Directory.Exists(_folder))
                Directory.Delete(_folder, true);
        }

        [Fact]
        public async Task FilteredPrivateAddressClearsAuthenticData()
        {
            DnsResourceRecord privateAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.168.1.10")));
            DnsResourceRecord publicAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("198.51.100.10")));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);
            DnsDatagram upstream = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [privateAddress, publicAddress], null, null, 1232, EDnsHeaderFlags.None);

            DnsDatagram response = await _app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, upstream);

            Assert.False(response.AuthenticData);
            Assert.True(response.CheckingDisabled);
            DnsResourceRecord answer = Assert.Single(response.Answer);
            Assert.Equal(IPAddress.Parse("198.51.100.10"), ((DnsARecordData)answer.RDATA).Address);
            EDnsExtendedDnsErrorOptionData ede = Assert.IsType<EDnsExtendedDnsErrorOptionData>(Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR).Data);
            Assert.Equal(EDnsExtendedDnsErrorCode.Filtered, ede.InfoCode);
        }

        [Fact]
        public async Task UntouchedAnswerKeepsAuthenticData()
        {
            DnsResourceRecord publicAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("198.51.100.10")));
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram upstream = new DnsDatagram(2, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [publicAddress]);

            DnsDatagram response = await _app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, upstream);

            Assert.Same(upstream, response);
            Assert.True(response.AuthenticData);
        }

        [Fact]
        public async Task FilteringAllAddressesSynthesizesNodataWithSoa()
        {
            DnsResourceRecord privateAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("10.0.0.8")));
            DnsResourceRecord soa = new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 900, 86400, 60));
            DnsDatagram request = new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);
            DnsDatagram upstream = new DnsDatagram(3, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [privateAddress], [soa], null, 1232, EDnsHeaderFlags.None);

            DnsDatagram response = await _app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, upstream);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Empty(response.Answer);
            Assert.False(response.AuthenticData);
            Assert.True(response.CheckingDisabled);
            DnsResourceRecord authority = Assert.Single(response.Authority);
            Assert.Equal(DnsResourceRecordType.SOA, authority.Type);
            Assert.Equal(60u, authority.TTL); //RFC 2308: min(SOA TTL, MINIMUM)
            Assert.Contains(response.EDNS.Options, option => option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR);
        }

        [Fact]
        public async Task FilteringPrivateAddressUnderDoDropsCoveringRrSigAndKeepsPublic()
        {
            DnsResourceRecord privateAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.168.1.10")));
            DnsResourceRecord publicAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("198.51.100.10")));
            DnsResourceRecord signature = new DnsResourceRecord("www.example", DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ns.example", new byte[64]));
            DnsDatagram request = new DnsDatagram(4, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram upstream = new DnsDatagram(4, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [privateAddress, publicAddress, signature], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);

            DnsDatagram response = await _app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, upstream);

            Assert.False(response.AuthenticData);
            DnsResourceRecord answer = Assert.Single(response.Answer);
            Assert.Equal(DnsResourceRecordType.A, answer.Type);
            Assert.Equal(IPAddress.Parse("198.51.100.10"), ((DnsARecordData)answer.RDATA).Address);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.RRSIG);
        }

        [Fact]
        public async Task FilteringAllAddressesUnderDoSynthesizesNodataDespiteRrSig()
        {
            DnsResourceRecord privateAddress = new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("10.0.0.9")));
            DnsResourceRecord signature = new DnsResourceRecord("www.example", DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ns.example", new byte[64]));
            DnsResourceRecord soa = new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 3600, 900, 86400, 60));
            DnsDatagram request = new DnsDatagram(5, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram upstream = new DnsDatagram(5, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [privateAddress, signature], [soa], null, 1232, EDnsHeaderFlags.DNSSEC_OK);

            DnsDatagram response = await _app.PostProcessAsync(request, _client, DnsTransportProtocol.Udp, upstream);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Empty(response.Answer);
            Assert.False(response.AuthenticData);
            Assert.Equal(DnsResourceRecordType.SOA, Assert.Single(response.Authority).Type);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.RRSIG);
        }

        sealed class StubDns : IDnsServer
        {
            public StubDns(string folder)
            {
                ApplicationFolder = folder;
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public bool IsLocallyServedZone(string domain) => false;
            public void WriteLog(string message) { }
            public void WriteLog(Exception ex) { }
            public void WriteLog(string message, Exception ex) { }
            public string ApplicationName => "dns-rebinding-test";
            public string ApplicationFolder { get; }
            public string ServerDomain => "ns.example";
            public MailAddress ResponsiblePerson => new MailAddress("hostadmin@ns.example");
            public IDnsCache DnsCache => null;
            public NetProxy Proxy => null;
            public IPv6Mode IPv6Mode => IPv6Mode.Enabled;
            public ushort UdpPayloadSize => 1232;
            public bool AllowInsecureDohUpstreams => false;
        }
    }
}
