using DnsServerCore.ApplicationCommon;
using System;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace DnsServerCore.Tests
{
    // APP record handlers must echo the request CD bit (RFC 4035 section 3.2.2).
    public sealed class AppCheckingDisabledEcho
    {
        static readonly IPEndPoint _client = new IPEndPoint(IPAddress.Loopback, 5353);

        [Fact]
        public async Task WeightedRoundRobinAddressEchoesCheckingDisabled()
        {
            WeightedRoundRobin.Address app = new WeightedRoundRobin.Address();
            await app.InitializeAsync(StubDns.Instance, "");

            DnsDatagram response = await app.ProcessRequestAsync(CdQuery("www.wrr.example", DnsResourceRecordType.A), _client, DnsTransportProtocol.Udp, true, "wrr.example", "www.wrr.example", 60, """{ "ipv4Addresses": [ { "address": "192.0.2.10", "weight": 1 } ] }""");

            Assert.NotNull(response);
            Assert.True(response.CheckingDisabled);
            Assert.False(response.AuthenticData);
        }

        [Fact]
        public async Task WeightedRoundRobinCnameEchoesCheckingDisabled()
        {
            WeightedRoundRobin.CNAME app = new WeightedRoundRobin.CNAME();
            await app.InitializeAsync(StubDns.Instance, "");

            DnsDatagram response = await app.ProcessRequestAsync(CdQuery("www.wrr.example", DnsResourceRecordType.CNAME), _client, DnsTransportProtocol.Udp, true, "wrr.example", "www.wrr.example", 60, """{ "cnames": [ { "domain": "target.example", "weight": 1 } ] }""");

            Assert.NotNull(response);
            Assert.True(response.CheckingDisabled);
            Assert.False(response.AuthenticData);
        }

        [Fact]
        public async Task SplitHorizonAddressEchoesCheckingDisabled()
        {
            SplitHorizon.SimpleAddress app = new SplitHorizon.SimpleAddress();
            await app.InitializeAsync(StubDns.Instance, "");

            DnsDatagram response = await app.ProcessRequestAsync(CdQuery("www.split.example", DnsResourceRecordType.A), _client, DnsTransportProtocol.Udp, true, "split.example", "www.split.example", 60, """{ "private": [ "192.0.2.20" ] }""");

            Assert.NotNull(response);
            Assert.True(response.CheckingDisabled);
            Assert.False(response.AuthenticData);
        }

        [Fact]
        public async Task SplitHorizonCnameEchoesCheckingDisabled()
        {
            SplitHorizon.SimpleCNAME app = new SplitHorizon.SimpleCNAME();
            await app.InitializeAsync(StubDns.Instance, "");

            DnsDatagram response = await app.ProcessRequestAsync(CdQuery("www.split.example", DnsResourceRecordType.A), _client, DnsTransportProtocol.Udp, true, "split.example", "www.split.example", 60, """{ "private": "target.example" }""");

            Assert.NotNull(response);
            Assert.True(response.CheckingDisabled);
            Assert.False(response.AuthenticData);
        }

        [Fact]
        public async Task FailoverServerDownAddressEchoesCheckingDisabled()
        {
            Failover.Address app = new Failover.Address();
            await app.InitializeAsync(StubDns.Instance, """{ "emailAlerts": [], "webHooks": [], "healthChecks": [] }""");

            try
            {
                DnsDatagram response = await app.ProcessRequestAsync(CdQuery("www.fail.example", DnsResourceRecordType.A), _client, DnsTransportProtocol.Udp, true, "fail.example", "www.fail.example", 60, """{ "healthCheck": "unused", "serverDown": [ "192.0.2.30" ] }""");

                Assert.NotNull(response);
                Assert.True(response.CheckingDisabled);
                Assert.False(response.AuthenticData);
            }
            finally
            {
                app.Dispose();
            }
        }

        static DnsDatagram CdQuery(string name, DnsResourceRecordType type)
        {
            return new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)]);
        }

        sealed class StubDns : IDnsServer
        {
            public static readonly StubDns Instance = new StubDns();

            public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                throw new NotSupportedException();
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
            { get { return "cd-echo-test"; } }

            public string ApplicationFolder
            { get { return ""; } }

            public string ServerDomain
            { get { return "ns.example"; } }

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
