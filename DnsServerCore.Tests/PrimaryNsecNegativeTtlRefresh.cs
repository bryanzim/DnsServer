using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 2308 §3 / RFC 9077: changing SOA TTL alone must refresh NSEC/NSEC3 to the new negative TTL.
    public sealed class PrimaryNsecNegativeTtlRefresh : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public PrimaryNsecNegativeTtlRefresh(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task SoaTtlOnlyChangeRefreshesNsecTtl()
        {
            const string zone = "soa-ttl-nsec.example";
            _dns.CreateZone(zone);
            SetSoa(zone, 7200, 3600);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.83")));
            Sign(zone, false);

            Assert.All(GetDenialRecords(zone, DnsResourceRecordType.NSEC), record => Assert.Equal(3600u, record.OriginalTtlValue));

            SetSoa(zone, 60, 3600); //TTL alone changes GetZoneNegativeCacheTtl; MINIMUM unchanged

            Assert.All(GetDenialRecords(zone, DnsResourceRecordType.NSEC), record => Assert.Equal(60u, record.OriginalTtlValue));

            DnsDatagram missing = await _dns.QueryAsync("gone." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NxDomain, missing.RCODE);
            Assert.Equal(60u, DnsTest.Find(missing.Authority, DnsResourceRecordType.SOA, zone).TTL);
            Assert.All(missing.Authority, record =>
            {
                if ((record.Type == DnsResourceRecordType.NSEC)
                    || ((record.Type == DnsResourceRecordType.RRSIG) && (record.RDATA is DnsRRSIGRecordData sig) && (sig.TypeCovered == DnsResourceRecordType.NSEC)))
                {
                    Assert.Equal(60u, record.TTL);
                }
            });
        }

        [Fact]
        public async Task SoaTtlOnlyChangeRefreshesNsec3Ttl()
        {
            const string zone = "soa-ttl-nsec3.example";
            _dns.CreateZone(zone);
            SetSoa(zone, 7200, 3600);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.84")));
            Sign(zone, true);

            Assert.All(GetDenialRecords(zone, DnsResourceRecordType.NSEC3), record => Assert.Equal(3600u, record.OriginalTtlValue));

            SetSoa(zone, 60, 3600);

            Assert.All(GetDenialRecords(zone, DnsResourceRecordType.NSEC3), record => Assert.Equal(60u, record.OriginalTtlValue));

            DnsDatagram nodata = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.AAAA, true);
            Assert.Equal(DnsResponseCode.NoError, nodata.RCODE);
            Assert.Equal(60u, DnsTest.Find(nodata.Authority, DnsResourceRecordType.SOA, zone).TTL);
            Assert.All(nodata.Authority, record =>
            {
                if ((record.Type == DnsResourceRecordType.NSEC3)
                    || ((record.Type == DnsResourceRecordType.RRSIG) && (record.RDATA is DnsRRSIGRecordData sig) && (sig.TypeCovered == DnsResourceRecordType.NSEC3)))
                {
                    Assert.Equal(60u, record.TTL);
                }
            });
        }

        List<DnsResourceRecord> GetDenialRecords(string zone, DnsResourceRecordType denialType)
        {
            List<DnsResourceRecord> all = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(zone, [denialType], all);
            Assert.NotEmpty(all);
            return all;
        }

        void SetSoa(string zone, uint ttl, uint minimum)
        {
            DnsSOARecordData current = (DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA;
            _dns.Set(zone, zone, DnsResourceRecordType.SOA, new DnsSOARecordData(current.PrimaryNameServer, current.ResponsiblePerson, current.Serial, current.Refresh, current.Retry, current.Expire, minimum), ttl);
        }

        void Sign(string zone, bool nsec3)
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, nsec3);
        }
    }
}
