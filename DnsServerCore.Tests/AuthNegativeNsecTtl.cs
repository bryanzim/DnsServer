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
    // RFC 2308 §3 / RFC 9077: auth NXDOMAIN/NODATA must clamp NSEC/NSEC3 and covering RRSIGs with the SOA.
    public sealed class AuthNegativeNsecTtl : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public AuthNegativeNsecTtl(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task NxDomainClampsInflatedNsecAndCoveringRrSigTtl()
        {
            const string zone = "auth-nsec-clamp.example";
            _dns.CreateZone(zone);
            SetSoa(zone, 7200, 60);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.81")));
            Sign(zone, false);

            InflateDenialProofTtls(zone, DnsResourceRecordType.NSEC);

            DnsDatagram missing = await _dns.QueryAsync("gone." + zone, DnsResourceRecordType.A, true);

            Assert.Equal(DnsResponseCode.NxDomain, missing.RCODE);
            Assert.Equal(60u, DnsTest.Find(missing.Authority, DnsResourceRecordType.SOA, zone).TTL);
            Assert.Contains(missing.Authority, record => record.Type == DnsResourceRecordType.NSEC);
            AssertAuthorityDenialUsesNegativeTtl(missing.Authority, DnsResourceRecordType.NSEC, 60u);
        }

        [Fact]
        public async Task NodataClampsInflatedNsec3AndCoveringRrSigTtl()
        {
            const string zone = "auth-nsec3-clamp.example";
            _dns.CreateZone(zone);
            SetSoa(zone, 7200, 60);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.82")));
            Sign(zone, true);

            InflateDenialProofTtls(zone, DnsResourceRecordType.NSEC3);

            DnsDatagram nodata = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.AAAA, true);

            Assert.Equal(DnsResponseCode.NoError, nodata.RCODE);
            Assert.Empty(nodata.Answer);
            Assert.Equal(60u, DnsTest.Find(nodata.Authority, DnsResourceRecordType.SOA, zone).TTL);
            Assert.Contains(nodata.Authority, record => record.Type == DnsResourceRecordType.NSEC3);
            AssertAuthorityDenialUsesNegativeTtl(nodata.Authority, DnsResourceRecordType.NSEC3, 60u);
        }

        static void AssertAuthorityDenialUsesNegativeTtl(IReadOnlyList<DnsResourceRecord> authority, DnsResourceRecordType denialType, uint negativeTtl)
        {
            Assert.All(authority, record =>
            {
                if ((record.Type == denialType)
                    || ((record.Type == DnsResourceRecordType.RRSIG) && (record.RDATA is DnsRRSIGRecordData sig) && ((sig.TypeCovered == denialType) || (sig.TypeCovered == DnsResourceRecordType.SOA))))
                {
                    Assert.Equal(negativeTtl, record.TTL);
                }
            });
        }

        void InflateDenialProofTtls(string zone, DnsResourceRecordType denialType)
        {
            List<DnsResourceRecord> all = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(zone, all);

            Dictionary<string, List<DnsResourceRecord>> byOwner = new Dictionary<string, List<DnsResourceRecord>>(System.StringComparer.OrdinalIgnoreCase);
            foreach (DnsResourceRecord record in all)
            {
                if (record.Type != denialType)
                    continue;

                if (!byOwner.TryGetValue(record.Name, out List<DnsResourceRecord> list))
                {
                    list = new List<DnsResourceRecord>();
                    byOwner[record.Name] = list;
                }

                list.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, 7200, record.RDATA) { Tag = record.Tag });
            }

            foreach (KeyValuePair<string, List<DnsResourceRecord>> entry in byOwner)
                _dns.Server.AuthZoneManager.GetAuthZone(zone, entry.Key).LoadRecords(denialType, entry.Value);

            Dictionary<string, List<DnsResourceRecord>> rrsigByOwner = new Dictionary<string, List<DnsResourceRecord>>(System.StringComparer.OrdinalIgnoreCase);
            foreach (DnsResourceRecord record in all)
            {
                if ((record.Type != DnsResourceRecordType.RRSIG) || (record.RDATA is not DnsRRSIGRecordData sig) || (sig.TypeCovered != denialType))
                    continue;

                if (!rrsigByOwner.TryGetValue(record.Name, out List<DnsResourceRecord> list))
                {
                    list = new List<DnsResourceRecord>();
                    rrsigByOwner[record.Name] = list;
                }

                list.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, 7200, record.RDATA) { Tag = record.Tag });
            }

            foreach (KeyValuePair<string, List<DnsResourceRecord>> entry in rrsigByOwner)
            {
                //Keep non-denial RRSIGs at this owner while inflating denial covering RRSIGs
                List<DnsResourceRecord> existing = new List<DnsResourceRecord>(_dns.Server.AuthZoneManager.GetRecords(zone, entry.Key, DnsResourceRecordType.RRSIG));
                List<DnsResourceRecord> merged = new List<DnsResourceRecord>();
                foreach (DnsResourceRecord record in existing)
                {
                    if ((record.RDATA is DnsRRSIGRecordData sig) && (sig.TypeCovered == denialType))
                        continue;

                    merged.Add(record);
                }

                merged.AddRange(entry.Value);
                _dns.Server.AuthZoneManager.GetAuthZone(zone, entry.Key).LoadRecords(DnsResourceRecordType.RRSIG, merged);
            }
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
