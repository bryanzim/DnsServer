using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Zones;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using DnsClient = TechnitiumLibrary.Net.Dns.DnsClient;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035: CD from the request is copied into the response
    // https://www.rfc-editor.org/rfc/rfc4035
    public sealed class CheckingDisabledEcho : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public CheckingDisabledEcho(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task AuthoritativeAnswerEchoesCheckingDisabled()
        {
            const string zone = "cd-echo.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.91")));

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.CheckingDisabled);
            Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.A, "www." + zone));
        }

        [Fact]
        public async Task AuthoritativeNodataEchoesCheckingDisabled()
        {
            const string zone = "cd-nodata.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.92")));

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.AAAA, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.CheckingDisabled);
            Assert.Empty(response.Answer);
        }

        [Fact]
        public async Task AxfrAnswerEchoesCheckingDisabled()
        {
            const string zone = "cd-axfr.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            DnsDatagram request = new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.CheckingDisabled);
            Assert.Equal(DnsResourceRecordType.SOA, DnsTest.AllAnswers(response)[0].Type);
        }

        [Fact]
        public async Task AxfrRefusedEchoesCheckingDisabled()
        {
            const string zone = "cd-axfr-deny.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Deny;

            DnsDatagram request = new DnsDatagram(4, false, DnsOpcode.StandardQuery, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp, true);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.True(response.CheckingDisabled);
        }

        [Fact]
        public async Task AxfrForUnknownZoneEchoesCheckingDisabled()
        {
            DnsDatagram request = new DnsDatagram(8, false, DnsOpcode.StandardQuery, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("missing-cd-axfr.example", DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp, true);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.True(response.CheckingDisabled);
        }

        [Fact]
        public void LocallyServedNonExistentZoneEchoesCheckingDisabledAndRd()
        {
            DnsDatagram request = new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("test.invalid", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = _dns.Server.SpecialZoneManager.Query(request);

            Assert.NotNull(response);
            Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);
            Assert.True(response.CheckingDisabled);
            Assert.False(response.RecursionDesired);
        }

        [Fact]
        public async Task BlockedAnswerEchoesCheckingDisabled()
        {
            const string name = "ads.cd-block.example";
            bool previous = _dns.Server.EnableBlocking;
            _dns.Server.EnableBlocking = true;
            _dns.Server.BlockedZoneManager.BlockZone(name);

            try
            {
                DnsDatagram request = new DnsDatagram(5, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)]);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsServerResponseType.Blocked, response.Tag);
                Assert.True(response.CheckingDisabled);
            }
            finally
            {
                _dns.Server.EnableBlocking = previous;
            }
        }

        [Fact]
        public async Task InvalidCnameFollowFormatErrorEchoesCheckingDisabled()
        {
            const string zone = "cd-cname-formerr.example";
            string invalidTarget = new string('x', 64) + ".example";
            Assert.False(DnsClient.IsDomainNameValid(invalidTarget));

            _dns.CreateZone(zone);
            DnsCNAMERecordData cname = new DnsCNAMERecordData("placeholder.example");
            FieldInfo domain = typeof(DnsCNAMERecordData).GetField("_domain", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(domain);
            domain.SetValue(cname, invalidTarget);
            _dns.Set(zone, "alias." + zone, DnsResourceRecordType.CNAME, cname);

            DnsDatagram request = new DnsDatagram(6, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("alias." + zone, DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
            Assert.True(response.CheckingDisabled);
        }

        [Fact]
        public async Task UpdateAnswerEchoesCheckingDisabled()
        {
            const string zone = "cd-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord update = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.93")));
            DnsDatagram request = DnsTest.RoundTrip(new DnsDatagram(8, false, DnsOpcode.Update, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], null, [update]));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.CheckingDisabled);
        }

        [Fact]
        public async Task NotifyRefusedEchoesCheckingDisabled()
        {
            const string zone = "cd-notify.example";
            _dns.CreateZone(zone); // primary refuses NOTIFY

            DnsDatagram request = new DnsDatagram(9, false, DnsOpcode.Notify, false, false, false, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.True(response.CheckingDisabled);
        }

        [Fact]
        public async Task BlockedCnameTargetEchoesCheckingDisabled()
        {
            const string zone = "cd-cname-block.example";
            const string target = "blocked-target.cd-cname-block.example";
            bool previous = _dns.Server.EnableBlocking;
            _dns.Server.EnableBlocking = true;
            _dns.CreateZone(zone);
            _dns.Set(zone, "www." + zone, DnsResourceRecordType.CNAME, new DnsCNAMERecordData(target));
            _dns.Server.BlockedZoneManager.BlockZone(target);

            try
            {
                DnsDatagram request = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)]);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.True(response.CheckingDisabled);
                Assert.Equal(DnsServerResponseType.Blocked, response.Tag);
            }
            finally
            {
                _dns.Server.EnableBlocking = previous;
            }
        }
    }
}
