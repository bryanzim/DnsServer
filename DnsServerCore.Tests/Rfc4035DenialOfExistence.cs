using DnsServerCore.Dns.Dnssec;
using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class Rfc4035DenialOfExistence : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc4035DenialOfExistence(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task NsecProvesNxDomainNodataAndAnEmptyNonTerminal()
        {
            const string zone = "nsec.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.50")));
            _dns.Add(zone, "a.b." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.51")));
            Sign(zone, false);

            DnsDatagram missing = await _dns.QueryAsync("gone." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NxDomain, missing.RCODE);
            Assert.True(DnsTest.ContainsType(missing.Authority, DnsResourceRecordType.NSEC), DnsTest.Describe(missing));

            DnsDatagram nodata = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.AAAA, true);
            Assert.Equal(DnsResponseCode.NoError, nodata.RCODE);
            Assert.Null(DnsTest.Find(nodata.Answer, DnsResourceRecordType.AAAA));
            Assert.True(DnsTest.ContainsType(nodata.Authority, DnsResourceRecordType.NSEC), DnsTest.Describe(nodata));

            DnsDatagram empty = await _dns.QueryAsync("b." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NoError, empty.RCODE);
            Assert.Null(DnsTest.Find(empty.Answer, DnsResourceRecordType.A));
            Assert.True(DnsTest.ContainsType(empty.Authority, DnsResourceRecordType.NSEC), DnsTest.Describe(empty));
        }

        [Fact]
        public async Task Nsec3ProvesNxDomainAndAnEmptyNonTerminal()
        {
            const string zone = "nsec3.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.52")));
            _dns.Add(zone, "a.b." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.53")));
            Sign(zone, true);

            DnsDatagram missing = await _dns.QueryAsync("gone." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NxDomain, missing.RCODE);
            Assert.True(DnsTest.ContainsType(missing.Authority, DnsResourceRecordType.NSEC3), DnsTest.Describe(missing));

            DnsDatagram empty = await _dns.QueryAsync("b." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NoError, empty.RCODE);
            Assert.Null(DnsTest.Find(empty.Answer, DnsResourceRecordType.A));
            Assert.True(DnsTest.ContainsType(empty.Authority, DnsResourceRecordType.NSEC3), DnsTest.Describe(empty));
        }

        [Fact]
        public async Task NameThatMovesToAChildZoneIsNotProvenByTheParent()
        {
            await AssertChildZoneDropsTheParentProof("parent-nsec.example", false);
            await AssertChildZoneDropsTheParentProof("parent-nsec3.example", true);
        }

        async Task AssertChildZoneDropsTheParentProof(string zone, bool nsec3)
        {
            _dns.CreateZone(zone);
            _dns.Add(zone, "www.child." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.54")));
            Sign(zone, nsec3);

            Assert.NotNull(_dns.CreateZone("child." + zone));

            DnsDatagram moved = await _dns.QueryAsync("www.child." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NoError, moved.RCODE);
            DnsResourceRecord address = DnsTest.Find(moved.Answer, DnsResourceRecordType.A, "www.child." + zone);
            Assert.NotNull(address);
            Assert.Equal(IPAddress.Parse("192.0.2.54"), ((DnsARecordData)address.RDATA).Address);

            DnsDatagram gone = await _dns.QueryAsync("gone.child." + zone, DnsResourceRecordType.A, true);
            Assert.Equal(DnsResponseCode.NxDomain, gone.RCODE);
            Assert.NotNull(DnsTest.Find(gone.Authority, DnsResourceRecordType.SOA, "child." + zone));
            Assert.Null(DnsTest.Find(gone.Authority, DnsResourceRecordType.SOA, zone));
        }

        [Fact]
        public async Task WildcardNodataIncludesTheCoveringNsec()
        {
            const string zone = "wild-nsec.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "*." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.55")));
            _dns.Add(zone, "m." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.56")));
            Sign(zone, false);

            DnsDatagram nodata = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.AAAA, true);

            Assert.Equal(DnsResponseCode.NoError, nodata.RCODE);
            Assert.Null(DnsTest.Find(nodata.Answer, DnsResourceRecordType.AAAA));
            Assert.NotNull(DnsTest.Find(nodata.Authority, DnsResourceRecordType.NSEC, "*." + zone));
            Assert.NotNull(DnsTest.Find(nodata.Authority, DnsResourceRecordType.NSEC, "m." + zone));
        }

        [Fact]
        public async Task Nsec3WildcardNodataCoversTheNextCloserName()
        {
            const string zone = "wild-nsec3-next.example";
            _dns.CreateZone(zone);
            SetSoa(zone, 7200, 60);
            _dns.Add(zone, "*." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.59")));
            _dns.Add(zone, "m." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.60")));
            Sign(zone, true);

            string qname = "a.b." + zone;
            DnsDatagram nodata = await _dns.QueryAsync(qname, DnsResourceRecordType.AAAA, true);

            Assert.Equal(DnsResponseCode.NoError, nodata.RCODE);
            Assert.Null(DnsTest.Find(nodata.Answer, DnsResourceRecordType.AAAA));
            Assert.True(CountType(nodata.Authority, DnsResourceRecordType.NSEC3) >= 2, DnsTest.Describe(nodata));

            DnsResourceRecord nsec3Param = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.NSEC3PARAM));
            DnsNSEC3PARAMRecordData param = (DnsNSEC3PARAMRecordData)nsec3Param.RDATA;
            string nextCloser = DnsNSEC3RecordData.GetNextCloserName(qname, zone);
            Assert.Equal("b." + zone, nextCloser, ignoreCase: true);

            string nextCloserHash = param.ComputeHashedOwnerNameBase32HexString(nextCloser) + "." + zone;
            Assert.True(AuthorityCovers(nodata.Authority, nextCloserHash), "expected cover of next-closer " + nextCloserHash + "; " + DnsTest.Describe(nodata));

            Assert.Equal(60u, DnsTest.Find(nodata.Authority, DnsResourceRecordType.SOA, zone).TTL);
            Assert.All(nodata.Authority, record =>
            {
                if ((record.Type == DnsResourceRecordType.NSEC3) || ((record.Type == DnsResourceRecordType.RRSIG) && (record.RDATA is DnsRRSIGRecordData sig) && (sig.TypeCovered == DnsResourceRecordType.NSEC3)))
                    Assert.Equal(60u, record.TTL);
            });
        }

        static bool AuthorityCovers(IReadOnlyList<DnsResourceRecord> authority, string hashedOwnerName)
        {
            foreach (DnsResourceRecord record in authority)
            {
                if (record.Type != DnsResourceRecordType.NSEC3)
                    continue;

                DnsNSEC3RecordData nsec3 = (DnsNSEC3RecordData)record.RDATA;
                string next = nsec3.NextHashedOwnerName + "." + zoneNameFrom(record.Name);
                if (DnsNSECRecordData.IsDomainCovered(record.Name, next, hashedOwnerName))
                    return true;
            }

            return false;
        }

        static string zoneNameFrom(string nsec3OwnerName)
        {
            int dot = nsec3OwnerName.IndexOf('.');
            return dot < 0 ? "" : nsec3OwnerName[(dot + 1)..];
        }

        void SetSoa(string zone, uint ttl, uint minimum)
        {
            DnsSOARecordData current = (DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA;
            _dns.Set(zone, zone, DnsResourceRecordType.SOA, new DnsSOARecordData(current.PrimaryNameServer, current.ResponsiblePerson, current.Serial, current.Refresh, current.Retry, current.Expire, minimum), ttl);
        }

        [Fact]
        public async Task RootWildcardNodataIncludesTheCoveringProof()
        {
            try
            {
                await AssertRootWildcardNodataAsync(false, DnsResourceRecordType.NSEC);
                _dns.Server.AuthZoneManager.DeleteZone("");
                await AssertRootWildcardNodataAsync(true, DnsResourceRecordType.NSEC3);
            }
            finally
            {
                _dns.Server.AuthZoneManager.DeleteZone("");
            }
        }

        async Task AssertRootWildcardNodataAsync(bool nsec3, DnsResourceRecordType proofType)
        {
            Assert.NotNull(_dns.CreateZone(""));
            _dns.Add("", "*", DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.57")));
            _dns.Add("", "a", DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.58")));
            Sign("", nsec3);

            DnsDatagram nodata = await _dns.QueryAsync("www", DnsResourceRecordType.AAAA, true);

            Assert.Equal(DnsResponseCode.NoError, nodata.RCODE);
            Assert.Null(DnsTest.Find(nodata.Answer, DnsResourceRecordType.AAAA));
            Assert.True(CountType(nodata.Authority, proofType) >= 2, DnsTest.Describe(nodata));
        }

        static int CountType(IReadOnlyList<DnsResourceRecord> records, DnsResourceRecordType type)
        {
            if (records is null)
                return 0;

            int count = 0;

            foreach (DnsResourceRecord record in records)
            {
                if (record.Type == type)
                    count++;
            }

            return count;
        }

        [Fact]
        public async Task SignedPositiveAnswerWithoutDoOmitsDnssecRecords()
        {
            const string zone = "signed-no-do.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.77")));
            Sign(zone, false);

            DnsDatagram withDo = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.A, true);
            Assert.NotNull(DnsTest.Find(withDo.Answer, DnsResourceRecordType.RRSIG, "www." + zone));

            DnsDatagram withoutDo = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.A, false);
            Assert.Equal(DnsResponseCode.NoError, withoutDo.RCODE);
            Assert.NotNull(DnsTest.Find(withoutDo.Answer, DnsResourceRecordType.A, "www." + zone));
            Assert.DoesNotContain(withoutDo.Answer, record => record.Type == DnsResourceRecordType.RRSIG);
            Assert.DoesNotContain(withoutDo.Authority ?? [], record => record.Type == DnsResourceRecordType.NSEC);
        }

        [Fact]
        public async Task SignedDelegationReferralWithDoIncludesDsOrNsecProof()
        {
            const string zone = "signed-ref.parent.example";
            const string child = "delegated." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, child, DnsResourceRecordType.NS, new DnsNSRecordData("ns." + child));
            Sign(zone, false);

            DnsDatagram response = await _dns.QueryAsync("www." + child, DnsResourceRecordType.A, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.False(response.AuthoritativeAnswer, DnsTest.Describe(response));
            bool hasDs = DnsTest.Find(response.Authority, DnsResourceRecordType.DS, child) is not null;
            bool hasNsec = DnsTest.ContainsType(response.Authority, DnsResourceRecordType.NSEC);
            Assert.True(hasDs || hasNsec, DnsTest.Describe(response));
            if (hasDs)
                Assert.NotNull(DnsTest.Find(response.Authority, DnsResourceRecordType.RRSIG, child));
        }

        [Fact]
        public async Task SignedNsecNxDomainProofIncludesCoveringRecords()
        {
            const string zone = "signed-proof-shape.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "m." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.78")));
            Sign(zone, false);

            DnsDatagram missing = await _dns.QueryAsync("gone." + zone, DnsResourceRecordType.A, true);

            Assert.Equal(DnsResponseCode.NxDomain, missing.RCODE);
            Assert.True(CountType(missing.Authority, DnsResourceRecordType.NSEC) >= 1, DnsTest.Describe(missing));
        }

        [Fact]
        public async Task SignedReferralNameServerIsUnsignedUnderDo()
        {
            const string zone = "signed-ns-cut.parent.example";
            const string child = "child." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, child, DnsResourceRecordType.NS, new DnsNSRecordData("ns." + child));
            Sign(zone, false);

            DnsDatagram response = await _dns.QueryAsync("www." + child, DnsResourceRecordType.A, true);

            DnsResourceRecord ns = Assert.IsType<DnsResourceRecord>(DnsTest.Find(response.Authority, DnsResourceRecordType.NS, child));
            Assert.DoesNotContain(response.Authority, record => (record.Type == DnsResourceRecordType.RRSIG) && record.Name.Equals(ns.Name, StringComparison.OrdinalIgnoreCase) && ((DnsRRSIGRecordData)record.RDATA).TypeCovered == DnsResourceRecordType.NS);
        }

        void Sign(string zone, bool nsec3)
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, nsec3);
        }
    }
}
