using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class SignedCnameChaseDnssecOk : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public SignedCnameChaseDnssecOk(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task SignedCnameToMissingKeepsDenialProofWhenValidationIsOff()
        {
            const string zone = "cname-do.example";
            _dns.CreateZone(zone);
            _dns.Set(zone, "www." + zone, DnsResourceRecordType.CNAME, new DnsCNAMERecordData("missing." + zone));
            Sign(zone);

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = false;
                DnsDatagram response = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.A, true);

                Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);
                Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.CNAME, "www." + zone));
                Assert.True(DnsTest.ContainsType(response.Authority, DnsResourceRecordType.NSEC) || DnsTest.ContainsType(response.Authority, DnsResourceRecordType.NSEC3), DnsTest.Describe(response));
                Assert.True(DnsTest.ContainsType(response.Authority, DnsResourceRecordType.RRSIG), DnsTest.Describe(response));
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
        }

        void Sign(string zone)
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);
        }
    }
}
