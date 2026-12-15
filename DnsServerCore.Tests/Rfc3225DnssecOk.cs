using DnsServerCore.Dns.Dnssec;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 3225: Indicating Resolver Support of DNSSEC
    // https://www.rfc-editor.org/rfc/rfc3225
    public sealed class Rfc3225DnssecOk : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc3225DnssecOk(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task AuthoritativeResponseEchoesDoWhenValidationIsOff()
        {
            const string zone = "do-echo.example";
            _dns.CreateZone(zone);

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = false;
                DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("missing." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);
                Assert.NotNull(response.EDNS);
                Assert.True(response.DnssecOk);
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
        }

        [Fact]
        public async Task UnsignedZonePositiveAnswerEchoesDo()
        {
            const string zone = "do-positive.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.80")));

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = false;
                DnsDatagram request = new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.A, "www." + zone));
                Assert.NotNull(response.EDNS);
                Assert.True(response.DnssecOk);
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
        }

        [Fact]
        public async Task UnsignedZoneNodataEchoesDo()
        {
            const string zone = "do-nodata.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.81")));

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = false;
                DnsDatagram request = new DnsDatagram(4, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.AAAA, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.Null(DnsTest.Find(response.Answer, DnsResourceRecordType.AAAA));
                Assert.NotNull(response.EDNS);
                Assert.True(response.DnssecOk);
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
        }

        [Fact]
        public async Task SignedAuthoritativeAnswerOmitsDnssecRecordsWithoutDo()
        {
            const string zone = "do-signed-omit.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.79")));
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = true;
                DnsDatagram request = new DnsDatagram(5, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.None);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.NotNull(response.EDNS);
                Assert.False(response.DnssecOk);
                Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.RRSIG);
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
        }

        [Fact]
        public async Task SignedDelegationReferralUnderDoIncludesDsOrNsec()
        {
            const string zone = "do-referral.parent.example";
            const string child = "child." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, child, DnsResourceRecordType.NS, new DnsNSRecordData("ns." + child));
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);

            DnsDatagram request = new DnsDatagram(6, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + child, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.DnssecOk);
            Assert.False(response.AuthoritativeAnswer);
            bool hasDs = DnsTest.Find(response.Authority, DnsResourceRecordType.DS, child) is not null;
            bool hasNsec = DnsTest.ContainsType(response.Authority, DnsResourceRecordType.NSEC);
            Assert.True(hasDs || hasNsec, DnsTest.Describe(response));
        }

        [Fact]
        public async Task AuthoritativeResponseClearsDoWhenQueryOmitsIt()
        {
            const string zone = "do-clear.example";
            _dns.CreateZone(zone);

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = true;
                DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("missing." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.None);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);
                Assert.NotNull(response.EDNS);
                Assert.False(response.DnssecOk);
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
        }
    }
}
