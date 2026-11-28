using DnsServerCore.Dns.Dnssec;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 8482: Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY
    // https://www.rfc-editor.org/rfc/rfc8482
    public sealed class Rfc8482Any : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc8482Any(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task AnyReturnsASingleHinfoInsteadOfEveryRrset()
        {
            const string zone = "any-hinfo.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.80")));
            _dns.Add(zone, name, DnsResourceRecordType.AAAA, new DnsAAAARecordData(IPAddress.Parse("2001:db8::80")));
            _dns.Add(zone, name, DnsResourceRecordType.TXT, new DnsTXTRecordData("hello"));

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.ANY);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.AuthoritativeAnswer);
            Assert.False(response.Truncation);
            Assert.Single(response.Answer);
            Assert.Equal(DnsResourceRecordType.HINFO, response.Answer[0].Type);
            Assert.Equal(name, response.Answer[0].Name, ignoreCase: true);

            DnsHINFORecordData hinfo = Assert.IsType<DnsHINFORecordData>(response.Answer[0].RDATA);
            Assert.Equal("RFC8482", hinfo.CPU);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.A);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.AAAA);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.TXT);
        }

        [Fact]
        public async Task AnyForAMissingNameIsNxDomain()
        {
            const string zone = "any-missing.example";
            _dns.CreateZone(zone);

            DnsDatagram response = await _dns.QueryAsync("missing." + zone, DnsResourceRecordType.ANY);

            Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);
            Assert.True((response.Answer is null) || (response.Answer.Count == 0));
        }

        [Fact]
        public async Task UdpAnyDoesNotForceTruncation()
        {
            const string zone = "any-udp.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.81")));

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.ANY, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.AuthoritativeQueryAsync(request, DnsTransportProtocol.Udp, false, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.False(response.Truncation);
            Assert.Single(response.Answer);
            Assert.Equal(DnsResourceRecordType.HINFO, response.Answer[0].Type);
        }

        [Fact]
        public async Task DnssecAwareAnyReturnsOneSignedRrsetInsteadOfUnsignedHinfo()
        {
            const string zone = "any-dnssec.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.82")));
            _dns.Add(zone, name, DnsResourceRecordType.TXT, new DnsTXTRecordData("signed"));

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.ANY, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.HINFO);
            Assert.Contains(response.Answer, record => (record.Type == DnsResourceRecordType.A) || (record.Type == DnsResourceRecordType.TXT));
            Assert.Contains(response.Answer, record => record.Type == DnsResourceRecordType.RRSIG);

            int dataTypes = response.Answer.Count(record => (record.Type != DnsResourceRecordType.RRSIG) && (record.Type != DnsResourceRecordType.NSEC) && (record.Type != DnsResourceRecordType.NSEC3));
            Assert.Equal(1, dataTypes);
        }
    }
}
