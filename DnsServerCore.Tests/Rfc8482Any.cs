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
            Assert.Equal("", hinfo.OS);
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
        public async Task ApexAnyReturnsASingleHinfo()
        {
            const string zone = "any-apex.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, zone, DnsResourceRecordType.TXT, new DnsTXTRecordData("apex"));

            DnsDatagram response = await _dns.QueryAsync(zone, DnsResourceRecordType.ANY);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Single(response.Answer);
            Assert.Equal(DnsResourceRecordType.HINFO, response.Answer[0].Type);
            Assert.Equal(zone, response.Answer[0].Name, ignoreCase: true);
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
        public void CachedAnyReturnsHinfoInsteadOfEveryRrset()
        {
            const string name = "www.any-cache.example";
            DnsResourceRecord a = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.83")));
            DnsResourceRecord aaaa = new DnsResourceRecord(name, DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(IPAddress.Parse("2001:db8::83")));
            DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [a, aaaa]);
            _dns.Server.CacheZoneManager.CacheResponse(response);

            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.ANY, DnsClass.IN)]), false);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            Assert.Single(cached.Answer);
            Assert.Equal(DnsResourceRecordType.HINFO, cached.Answer[0].Type);
        }

        [Fact]
        public void CachedNxDomainIsServedForAny()
        {
            const string name = "gone.any-negative.example";
            DnsResourceRecord soa = new DnsResourceRecord("any-negative.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostadmin.any-negative.example", 1, 900, 300, 86400, 60));
            DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, true, false, false, DnsResponseCode.NxDomain, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], null, [soa]);
            _dns.Server.CacheZoneManager.CacheResponse(response);

            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.ANY, DnsClass.IN)]), false);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NxDomain, cached.RCODE);
        }

        [Fact]
        public void CachedAnyDoesNotPreferNodataOverARealRrset()
        {
            const string name = "www.any-nodata.example";
            DnsResourceRecord a = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.85")));
            DnsResourceRecord soa = new DnsResourceRecord("any-nodata.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostadmin.any-nodata.example", 1, 900, 300, 86400, 60));
            _dns.Server.CacheZoneManager.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [a]));
            _dns.Server.CacheZoneManager.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.AAAA, DnsClass.IN)], null, [soa]));

            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.ANY, DnsClass.IN)]), false);

            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
            Assert.Single(cached.Answer);
            Assert.Equal(DnsResourceRecordType.HINFO, cached.Answer[0].Type);
        }

        [Fact]
        public void CachedDnssecAwareAnyReturnsOneRealRrsetInsteadOfHinfo()
        {
            const string name = "www.any-cache-do.example";
            DnsResourceRecord a = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.84")));
            DnsResourceRecord aaaa = new DnsResourceRecord(name, DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(IPAddress.Parse("2001:db8::84")));
            _dns.Server.CacheZoneManager.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [a, aaaa]));

            bool previous = _dns.Server.DnssecValidation;
            try
            {
                _dns.Server.DnssecValidation = true;
                DnsDatagram cached = _dns.Server.CacheZoneManager.Query(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.ANY, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK), false);

                Assert.NotNull(cached);
                Assert.Equal(DnsResponseCode.NoError, cached.RCODE);
                Assert.DoesNotContain(cached.Answer, record => record.Type == DnsResourceRecordType.HINFO);
                Assert.Contains(cached.Answer, record => (record.Type == DnsResourceRecordType.A) || (record.Type == DnsResourceRecordType.AAAA));
                int dataTypes = cached.Answer.Count(record => (record.Type != DnsResourceRecordType.RRSIG) && (record.Type != DnsResourceRecordType.NSEC) && (record.Type != DnsResourceRecordType.NSEC3));
                Assert.Equal(1, dataTypes);
            }
            finally
            {
                _dns.Server.DnssecValidation = previous;
            }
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

        [Fact]
        public async Task AnyBelowADelegationIsAReferral()
        {
            const string zone = "any-delegation.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "delegated." + zone, DnsResourceRecordType.NS, new DnsNSRecordData("ns1.example.net"));

            DnsDatagram response = await _dns.QueryAsync("host.delegated." + zone, DnsResourceRecordType.ANY);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.False(response.AuthoritativeAnswer);
            Assert.Empty(response.Answer);
            Assert.DoesNotContain(response.Answer ?? [], record => record.Type == DnsResourceRecordType.HINFO);
            Assert.NotNull(DnsTest.Find(response.Authority, DnsResourceRecordType.NS, "delegated." + zone));
        }

        [Fact(Skip = "Unsigned authoritative ANY under DO still returns synthetic HINFO until DNSSEC-aware ANY selection is extended to unsigned zones.")]
        public async Task DnssecOkOnAnUnsignedZoneReturnsOneRrsetNotHinfo()
        {
            const string zone = "any-do-unsigned.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.86")));
            _dns.Add(zone, name, DnsResourceRecordType.TXT, new DnsTXTRecordData("two-types"));

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.ANY, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.DoesNotContain(response.Answer, record => record.Type == DnsResourceRecordType.HINFO);
            int dataTypes = response.Answer.Count(record => (record.Type != DnsResourceRecordType.RRSIG) && (record.Type != DnsResourceRecordType.NSEC) && (record.Type != DnsResourceRecordType.NSEC3));
            Assert.Equal(1, dataTypes);
        }
    }
}
