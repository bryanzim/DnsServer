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
    public sealed class SplitHorizonAddressTranslation
    {
        const string Config = """
{
    "enableAddressTranslation": true,
    "domainGroupMap": {
        "translate.example": "local"
    },
    "networkGroupMap": {},
    "groups": [
        {
            "name": "local",
            "enabled": true,
            "translateReverseLookups": false,
            "externalToInternalTranslation": {
                "192.0.2.10": "10.0.0.10"
            }
        }
    ]
}
""";

        [Fact]
        public async Task TranslatedAnswerDropsRrSigAndClearsAuthenticData()
        {
            SplitHorizon.AddressTranslation app = new SplitHorizon.AddressTranslation();
            await app.InitializeAsync(StubDns.Instance, Config);

            DnsResourceRecord address = new DnsResourceRecord("www.translate.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsResourceRecord signature = new DnsResourceRecord("www.translate.example", DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ns.translate.example", new byte[64]));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.translate.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram upstream = new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [address, signature]);

            DnsDatagram response = await app.PostProcessAsync(request, new IPEndPoint(IPAddress.Parse("203.0.113.50"), 5353), DnsTransportProtocol.Udp, upstream);

            Assert.False(response.AuthenticData);
            DnsResourceRecord answer = Assert.Single(response.Answer);
            Assert.Equal(DnsResourceRecordType.A, answer.Type);
            Assert.Equal(IPAddress.Parse("10.0.0.10"), ((DnsARecordData)answer.RDATA).Address);
        }

        [Fact]
        public async Task UntouchedAnswerKeepsAuthenticDataAndRrSig()
        {
            SplitHorizon.AddressTranslation app = new SplitHorizon.AddressTranslation();
            await app.InitializeAsync(StubDns.Instance, Config);

            DnsResourceRecord address = new DnsResourceRecord("www.translate.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("198.51.100.10")));
            DnsResourceRecord signature = new DnsResourceRecord("www.translate.example", DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ns.translate.example", new byte[64]));
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.translate.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram upstream = new DnsDatagram(2, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [address, signature]);

            DnsDatagram response = await app.PostProcessAsync(request, new IPEndPoint(IPAddress.Parse("203.0.113.50"), 5353), DnsTransportProtocol.Udp, upstream);

            Assert.True(response.AuthenticData);
            Assert.Equal(2, response.Answer.Count);
            Assert.Contains(response.Answer, record => record.Type == DnsResourceRecordType.RRSIG);
        }

        sealed class StubDns : IDnsServer
        {
            public static readonly StubDns Instance = new StubDns();

            public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default)
                => throw new NotSupportedException();

            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default)
                => throw new NotSupportedException();

            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default)
                => throw new NotSupportedException();

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
                => throw new NotSupportedException();

            public bool IsLocallyServedZone(string domain) => false;

            public void WriteLog(string message) { }
            public void WriteLog(Exception ex) { }
            public void WriteLog(string message, Exception ex) { }

            public string ApplicationName => "split-horizon-test";
            public string ApplicationFolder => "";
            public string ServerDomain => "ns.example";
            public MailAddress ResponsiblePerson => null;
            public IDnsCache DnsCache => null;
            public NetProxy Proxy => null;
            public IPv6Mode IPv6Mode => IPv6Mode.Enabled;
            public ushort UdpPayloadSize => 1232;
            public bool AllowInsecureDohUpstreams => false;
        }
    }
}
