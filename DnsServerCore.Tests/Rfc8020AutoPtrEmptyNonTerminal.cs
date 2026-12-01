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
    // RFC 8020: NXDOMAIN means nothing exists at or below the name.
    public sealed class Rfc8020AutoPtrEmptyNonTerminal
    {
        [Fact]
        public void PartialReversePrefixIsRecognized()
        {
            Assert.True(AutoPtr.App.IsValidReversePrefix("1.168.192.in-addr.arpa", "168.192.in-addr.arpa"));
            Assert.True(AutoPtr.App.IsValidReversePrefix("168.192.in-addr.arpa", "168.192.in-addr.arpa"));
            Assert.False(AutoPtr.App.IsValidReversePrefix("x.1.168.192.in-addr.arpa", "168.192.in-addr.arpa"));
            Assert.False(AutoPtr.App.IsValidReversePrefix("1.2.3.4.ptr.example", "ptr.example"));
        }

        [Fact]
        public async Task PartialReversePtrIsNodataNotNxDomain()
        {
            AutoPtr.App app = new AutoPtr.App();
            await app.InitializeAsync(new ZoneSoaServer("168.192.in-addr.arpa"), "");

            DnsDatagram response = await app.ProcessRequestAsync(
                Question("1.168.192.in-addr.arpa", DnsResourceRecordType.PTR),
                Endpoint(),
                DnsTransportProtocol.Udp,
                false,
                "168.192.in-addr.arpa",
                "168.192.in-addr.arpa",
                30,
                """{ "suffix": ".example.com" }""");

            Assert.NotNull(response);
            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.AuthoritativeAnswer);
            Assert.True((response.Answer is null) || (response.Answer.Count == 0));
            Assert.NotNull(DnsTest.Find(response.Authority, DnsResourceRecordType.SOA, "168.192.in-addr.arpa"));
        }

        [Fact]
        public async Task InvalidReverseLabelIsNxDomainForEveryType()
        {
            AutoPtr.App app = new AutoPtr.App();
            await app.InitializeAsync(new ZoneSoaServer("168.192.in-addr.arpa"), "");

            Assert.Null(await app.ProcessRequestAsync(
                Question("x.1.168.192.in-addr.arpa", DnsResourceRecordType.PTR),
                Endpoint(),
                DnsTransportProtocol.Udp,
                false,
                "168.192.in-addr.arpa",
                "168.192.in-addr.arpa",
                30,
                """{ "suffix": ".example.com" }"""));

            Assert.Null(await app.ProcessRequestAsync(
                Question("x.1.168.192.in-addr.arpa", DnsResourceRecordType.A),
                Endpoint(),
                DnsTransportProtocol.Udp,
                false,
                "168.192.in-addr.arpa",
                "168.192.in-addr.arpa",
                30,
                """{ "suffix": ".example.com" }"""));
        }

        [Fact]
        public async Task CompleteReverseAddressStillSynthesizesPtr()
        {
            AutoPtr.App app = new AutoPtr.App();
            await app.InitializeAsync(new ZoneSoaServer("168.192.in-addr.arpa"), "");

            DnsDatagram response = await app.ProcessRequestAsync(
                Question("5.1.168.192.in-addr.arpa", DnsResourceRecordType.PTR),
                Endpoint(),
                DnsTransportProtocol.Udp,
                false,
                "168.192.in-addr.arpa",
                "168.192.in-addr.arpa",
                30,
                """{ "suffix": ".example.com", "ipSeparator": "-" }""");

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Single(response.Answer);
            Assert.Equal("192-168-1-5.example.com", ((DnsPTRRecordData)response.Answer[0].RDATA).Domain);
        }

        static DnsDatagram Question(string name, DnsResourceRecordType type)
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)]);
        }

        static IPEndPoint Endpoint()
        {
            return new IPEndPoint(IPAddress.Loopback, 5353);
        }

        sealed class ZoneSoaServer : IDnsServer
        {
            readonly string _zone;

            public ZoneSoaServer(string zone)
            {
                _zone = zone;
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord soa = new DnsResourceRecord(_zone, DnsResourceRecordType.SOA, DnsClass.IN, 7200, new DnsSOARecordData("ns." + _zone, "hostmaster." + _zone, 1, 3600, 600, 86400, 60));
                return Task.FromResult(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, true, false, false, DnsResponseCode.NoError, [question], [soa]));
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                throw new NotSupportedException();
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                throw new NotSupportedException();
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                throw new NotSupportedException();
            }

            public bool IsLocallyServedZone(string domain)
            {
                return false;
            }

            public void WriteLog(string message)
            { }

            public void WriteLog(Exception ex)
            { }

            public void WriteLog(string message, Exception ex)
            { }

            public string ApplicationName
            { get { return "autoptr-test"; } }

            public string ApplicationFolder { get; set; }

            public string ServerDomain
            { get { return "ns." + _zone; } }

            public MailAddress ResponsiblePerson
            { get { return null; } }

            public IDnsCache DnsCache
            { get { return null; } }

            public NetProxy Proxy
            { get { return null; } }

            public IPv6Mode IPv6Mode
            { get { return IPv6Mode.Enabled; } }

            public ushort UdpPayloadSize
            { get { return 1232; } }

            public bool AllowInsecureDohUpstreams
            { get { return false; } }
        }
    }
}
