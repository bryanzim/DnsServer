using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.Zones;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class Rfc2136Update : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc2136Update(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task DeniedUpdateIsRefused()
        {
            const string zone = "deny-update.example";
            _dns.CreateZone(zone);

            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, AddA("www." + zone, "192.0.2.30")));

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.A);
            Assert.Equal(DnsResponseCode.NxDomain, lookup.RCODE);
        }

        [Fact]
        public async Task PrerequisiteMatchAddsTheRecord()
        {
            const string zone = "allow-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.31")));

            DnsResourceRecord prerequisite = DnsTest.Record("www." + zone, DnsResourceRecordType.ANY, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsResourceRecord added = DnsTest.Record("www." + zone, DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(IPAddress.Parse("2001:db8::31")));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, added));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync("www." + zone, DnsResourceRecordType.AAAA);
            DnsResourceRecord answer = DnsTest.Find(lookup.Answer, DnsResourceRecordType.AAAA, "www." + zone);
            Assert.NotNull(answer);
            Assert.Equal(IPAddress.Parse("2001:db8::31"), ((DnsAAAARecordData)answer.RDATA).Address);
        }

        [Fact]
        public async Task MissingNamePrerequisiteRejectsTheUpdate()
        {
            const string zone = "prereq-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord prerequisite = DnsTest.Record("missing." + zone, DnsResourceRecordType.ANY, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA("missing." + zone, "192.0.2.32")));

            Assert.Equal(DnsResponseCode.NxDomain, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync("missing." + zone, DnsResourceRecordType.A);
            Assert.Equal(DnsResponseCode.NxDomain, lookup.RCODE);
        }

        [Fact]
        public async Task CnameBesideAnotherTypeIsYxRrSet()
        {
            const string zone = "yxrrset-update.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.33")));

            DnsResourceRecord cname = DnsTest.Record(name, DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("other.example"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, cname));

            Assert.Equal(DnsResponseCode.YXRRSet, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync(name, DnsResourceRecordType.A);
            Assert.NotNull(DnsTest.Find(lookup.Answer, DnsResourceRecordType.A, name));
            Assert.Null(DnsTest.Find(lookup.Answer, DnsResourceRecordType.CNAME));
        }

        [Fact]
        public async Task MissingRrSetPrerequisiteIsNxRrSet()
        {
            const string zone = "nxrrset-update.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.34")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.AAAA, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA(name, "192.0.2.35")));

            Assert.Equal(DnsResponseCode.NXRRSet, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync(name, DnsResourceRecordType.A);
            Assert.Equal(IPAddress.Parse("192.0.2.34"), ((DnsARecordData)DnsTest.Find(lookup.Answer, DnsResourceRecordType.A, name).RDATA).Address);
        }

        [Fact]
        public async Task NameInUsePrerequisiteIsYxDomain()
        {
            const string zone = "yxdomain-update.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.36")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.ANY, DnsClass.NONE, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA("other." + zone, "192.0.2.37")));

            Assert.Equal(DnsResponseCode.YXDomain, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync("other." + zone, DnsResourceRecordType.A);
            Assert.Equal(DnsResponseCode.NxDomain, lookup.RCODE);
        }

        [Fact]
        public async Task ClassNoneNameAbsentPrerequisiteAllowsTheUpdate()
        {
            //RFC 2136 §2.4.2: Class NONE + TYPE ANY succeeds when the name is not in use
            const string zone = "none-name-absent.example";
            const string name = "missing." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.ANY, DnsClass.NONE, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA(name, "192.0.2.100")));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task ClassNoneTypedRrSetAbsentPrerequisiteAllowsTheUpdate()
        {
            //RFC 2136 §2.4.3: Class NONE + typed RRset succeeds when that RRset is absent
            const string zone = "none-rrset-absent.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.101")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.AAAA, DnsClass.NONE, 0, new DnsUnknownRecordData([]));
            DnsResourceRecord added = DnsTest.Record(name, DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("ok"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, added));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.TXT));
        }

        [Fact]
        public async Task ClassNoneTypedRrSetPresentIsYxRrSet()
        {
            //RFC 2136 §2.4.3: Class NONE + typed RRset fails with YXRRSet when the RRset exists
            const string zone = "none-rrset-yx.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.102")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.NONE, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA("other." + zone, "192.0.2.103")));

            Assert.Equal(DnsResponseCode.YXRRSet, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "other." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task ClassAnyTypedRrSetExistsPrerequisiteAllowsTheUpdate()
        {
            //RFC 2136 §2.4.1: Class ANY + typed RRset succeeds when that RRset exists (value independent)
            const string zone = "any-typed-prereq.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.104")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsResourceRecord added = DnsTest.Record(name, DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("typed-ok"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, added));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.TXT));
        }

        [Fact]
        public async Task ClassAnyTypeAnyDeletesAllRrSetsAtANonApexName()
        {
            //RFC 2136 §2.5.2: Class ANY + TYPE ANY deletes all RRsets at a non-apex name
            const string zone = "delete-all-name.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.105")));
            _dns.Add(zone, name, DnsResourceRecordType.TXT, new DnsTXTRecordData("gone"));

            DnsResourceRecord delete = DnsTest.Record(name, DnsResourceRecordType.ANY, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, delete));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.TXT));
        }

        [Fact]
        public async Task ClassAnyTypeAnyAtApexKeepsSoaAndNs()
        {
            //RFC 2136 §2.5.2: apex Class ANY + TYPE ANY keeps SOA and NS
            const string zone = "delete-all-apex.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, zone, DnsResourceRecordType.TXT, new DnsTXTRecordData("apex-txt"));
            _dns.Add(zone, zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.106")));

            DnsResourceRecord delete = DnsTest.Record(zone, DnsResourceRecordType.ANY, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, delete));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA));
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.NS));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.TXT));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task UpdateWithQdCountNotOneIsFormatError()
        {
            //RFC 2136 §3.1.1: QDCOUNT must be exactly 1
            const string zone = "qdcount-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsDatagram emptyQuestion = DnsTest.RoundTrip(new DnsDatagram(1, false, DnsOpcode.Update, false, false, false, false, false, false, DnsResponseCode.NoError, Array.Empty<DnsQuestionRecord>(), null, [AddA("www." + zone, "192.0.2.107")]));
            Assert.Equal(DnsResponseCode.FormatError, (await _dns.QueryAsync(emptyQuestion)).RCODE);

            DnsDatagram twoQuestions = DnsTest.RoundTrip(new DnsDatagram(1, false, DnsOpcode.Update, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN), new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], null, [AddA("www." + zone, "192.0.2.107")]));
            Assert.Equal(DnsResponseCode.FormatError, (await _dns.QueryAsync(twoQuestions)).RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task UpdateWithQtypeNotSoaIsFormatError()
        {
            //RFC 2136 §3.1.1: QTYPE must be SOA
            const string zone = "qtype-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsDatagram request = DnsTest.RoundTrip(new DnsDatagram(1, false, DnsOpcode.Update, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.A, DnsClass.IN)], null, [AddA("www." + zone, "192.0.2.108")]));
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task DeletingAnRrSetRemovesTheName()
        {
            const string zone = "delete-rrset.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.38")));

            DnsResourceRecord delete = DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, delete));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            DnsDatagram lookup = await _dns.QueryAsync(name, DnsResourceRecordType.A);
            Assert.Equal(DnsResponseCode.NxDomain, lookup.RCODE);
        }

        [Fact]
        public async Task DeletingTheOnlyApexNameServerIsIgnored()
        {
            const string zone = "keep-ns.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsDatagram before = await _dns.QueryAsync(zone, DnsResourceRecordType.NS);
            DnsResourceRecord ns = DnsTest.Find(before.Answer, DnsResourceRecordType.NS, zone);
            Assert.NotNull(ns);

            DnsResourceRecord delete = DnsTest.Record(zone, DnsResourceRecordType.NS, DnsClass.NONE, 0, ns.RDATA);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, delete));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            DnsDatagram after = await _dns.QueryAsync(zone, DnsResourceRecordType.NS);
            Assert.NotNull(DnsTest.Find(after.Answer, DnsResourceRecordType.NS, zone));
        }

        [Fact]
        public async Task DeletingTheSoaIsIgnored()
        {
            const string zone = "keep-soa.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsDatagram before = await _dns.QueryAsync(zone, DnsResourceRecordType.SOA);
            DnsResourceRecord soa = DnsTest.Find(before.Answer, DnsResourceRecordType.SOA, zone);
            Assert.NotNull(soa);

            DnsResourceRecord delete = DnsTest.Record(zone, DnsResourceRecordType.SOA, DnsClass.NONE, 0, soa.RDATA);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, delete));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            DnsDatagram after = await _dns.QueryAsync(zone, DnsResourceRecordType.SOA);
            Assert.NotNull(DnsTest.Find(after.Answer, DnsResourceRecordType.SOA, zone));
        }

        [Fact]
        public async Task DnameBesideANameServerIsYxRrSet()
        {
            const string zone = "dname-ns-update.example";
            const string name = "del." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.NS, new DnsNSRecordData("ns1.example.net"));

            DnsResourceRecord dname = DnsTest.Record(name, DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("dst.example.net"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, dname));

            Assert.Equal(DnsResponseCode.YXRRSet, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.NS));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.DNAME));
        }

        [Fact]
        public async Task SoaUpdateUsesSequenceSpaceArithmeticForANewerSerial()
        {
            const string zone = "soa-wrap-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData currentSoa = (DnsSOARecordData)current.RDATA;
            DnsSOARecordData wrapped = new DnsSOARecordData(currentSoa.PrimaryNameServer, currentSoa.ResponsiblePerson, 0xfffffff0u, currentSoa.Refresh, currentSoa.Retry, currentSoa.Expire, currentSoa.Minimum);
            _dns.Server.AuthZoneManager.SetRecords(zone, [DnsTest.Record(zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, wrapped)]);

            DnsSOARecordData updateSoa = new DnsSOARecordData(currentSoa.PrimaryNameServer, currentSoa.ResponsiblePerson, 0x10u, currentSoa.Refresh, currentSoa.Retry, currentSoa.Expire, currentSoa.Minimum);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, DnsTest.Record(zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, updateSoa)));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(0x10u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
        }

        [Fact]
        public async Task SoaUpdateIgnoresASerialThatIsNotGreaterAndIncrements()
        {
            const string zone = "soa-ignore-serial.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData currentSoa = (DnsSOARecordData)current.RDATA;
            uint serial = currentSoa.Serial;
            DnsSOARecordData stale = new DnsSOARecordData(currentSoa.PrimaryNameServer, currentSoa.ResponsiblePerson, serial == 0 ? uint.MaxValue : serial - 1u, 1800, currentSoa.Retry, currentSoa.Expire, currentSoa.Minimum);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, DnsTest.Record(zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, stale)));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            DnsSOARecordData after = (DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA;
            Assert.Equal(serial + 1u, after.Serial);
            Assert.Equal(1800u, after.Refresh);
        }

        [Fact]
        public async Task DnameBesideACnameIsYxRrSet()
        {
            const string zone = "dname-cname-update.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Set(zone, name, DnsResourceRecordType.CNAME, new DnsCNAMERecordData("other.example"));

            DnsResourceRecord dname = DnsTest.Record(name, DnsResourceRecordType.DNAME, DnsClass.IN, 300, new DnsDNAMERecordData("dst.example.net"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, dname));

            Assert.Equal(DnsResponseCode.YXRRSet, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.CNAME));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.DNAME));
        }

        [Fact]
        public async Task MultiRrUpdateBumpsSoaSerialOnce()
        {
            const string zone = "atomic-serial.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            uint before = Serial(zone);

            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, [
                AddA("a." + zone, "192.0.2.40"),
                AddA("b." + zone, "192.0.2.41")
            ]));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(before + 1u, Serial(zone));
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, "a." + zone, DnsResourceRecordType.A));
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, "b." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public void NonSoaSerialBumpDoesNotCollapseAHighSerialToZero()
        {
            //null updateSerial means bump-only and must not feed RFC 1982 wrap against serial 0
            Assert.Equal(0x80000002u, ApexZone.GetNewSerialForTests(0x80000001u, null, false));
            Assert.Equal(0x10u, ApexZone.GetNewSerialForTests(0xfffffff0u, 0x10u, false));
            //an explicit SOA update may still adopt serial 0 when it is newer in sequence space
            Assert.Equal(0u, ApexZone.GetNewSerialForTests(0x80000001u, 0u, false));
        }

        [Fact]
        public void DateSchemeSerialUsesYyyyMmDdCounter()
        {
            string today = System.DateTime.UtcNow.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
            uint fromLegacy = ApexZone.GetNewSerialForTests(42u, null, true);
            Assert.Equal(uint.Parse(today + "00"), fromLegacy);

            uint sameDay = ApexZone.GetNewSerialForTests(uint.Parse(today + "05"), null, true);
            Assert.Equal(uint.Parse(today + "06"), sameDay);

            uint laterDay = ApexZone.GetNewSerialForTests(uint.Parse("20000101" + "99"), null, true);
            Assert.Equal(uint.Parse(today + "00"), laterDay);
        }

        [Fact]
        public async Task UpdateWithANonApexZnameIsNotAuth()
        {
            const string zone = "zname-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsDatagram response = await _dns.QueryAsync(new DnsDatagram(1, false, DnsOpcode.Update, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.SOA, DnsClass.IN)], null, [AddA("www." + zone, "192.0.2.50")]));

            Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task FailedMultiRrUpdateLeavesSerialAndPartialAddsUnchanged()
        {
            const string zone = "atomic-revert.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.42")));
            uint before = Serial(zone);

            DnsResourceRecord aaaa = DnsTest.Record(name, DnsResourceRecordType.AAAA, DnsClass.IN, 300, new DnsAAAARecordData(IPAddress.Parse("2001:db8::42")));
            DnsResourceRecord cname = DnsTest.Record(name, DnsResourceRecordType.CNAME, DnsClass.IN, 300, new DnsCNAMERecordData("other.example"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, [aaaa, cname]));

            Assert.Equal(DnsResponseCode.YXRRSet, response.RCODE);
            Assert.Equal(before, Serial(zone));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.AAAA));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.CNAME));
            Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task NonApexSoaUpdateIsFormatError()
        {
            const string zone = "non-apex-soa.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            uint before = Serial(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord nonApexSoa = DnsTest.Record("www." + zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, soa);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, nonApexSoa));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
            Assert.Equal(before, Serial(zone));
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.SOA));
        }

        [Fact]
        public async Task OutOfZoneUpdateIsNotZone()
        {
            const string zone = "notzone-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            uint before = Serial(zone);

            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, AddA("www.other.example", "192.0.2.60")));

            Assert.Equal(DnsResponseCode.NotZone, response.RCODE);
            Assert.Equal(before, Serial(zone));
        }

        [Fact]
        public async Task TtlGreaterThanSoaExpireIsRefused()
        {
            const string zone = "ttl-expire-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint expire = ((DnsSOARecordData)current.RDATA).Expire;
            DnsResourceRecord oversized = DnsTest.Record("www." + zone, DnsResourceRecordType.A, DnsClass.IN, expire + 1, new DnsARecordData(IPAddress.Parse("192.0.2.61")));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, oversized));

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task AddingADnssecRecordIsRefused()
        {
            const string zone = "dnssec-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            DnsResourceRecord dnskey = DnsTest.Record(zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, 300, zsk.DnsKey);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, dnskey));

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.DNSKEY));
        }

        [Fact]
        public async Task AddingDsAtTheApexIsRefused()
        {
            const string zone = "ds-apex-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord ds = DnsTest.Record(zone, DnsResourceRecordType.DS, DnsClass.IN, 300, new DnsDSRecordData(1, DnssecAlgorithm.ED25519, DnssecDigestType.SHA256, new byte[32]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, ds));

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.DS));
        }

        [Fact]
        public async Task SecondaryUpdateWithoutPermissionIsRefused()
        {
            const string zone = "secondary-deny-update.example";
            AuthZoneInfo info = await _dns.CreateSecondaryZoneAsync(zone);
            Assert.Equal(AuthZoneUpdate.Deny, info.Update);

            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, AddA("www." + zone, "192.0.2.70")));

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
        }

        [Fact]
        public async Task SecondaryUpdateForwardsAndFailsWhenPrimaryIsUnreachable()
        {
            const string zone = "secondary-forward-update.example";
            //CreateSecondaryZoneAsync uses Loopback:1 as the fake primary
            AuthZoneInfo info = await _dns.CreateSecondaryZoneAsync(zone);
            info.Update = AuthZoneUpdate.Allow;

            int previousRetries = _dns.Server.ForwarderRetries;
            int previousTimeout = _dns.Server.ForwarderTimeout;
            _dns.Server.ForwarderRetries = 1;
            _dns.Server.ForwarderTimeout = 1000;

            try
            {
                DnsDatagram response = await _dns.Server.DirectQueryAsync(Update(zone, null, AddA("www." + zone, "192.0.2.71")), new IPEndPoint(IPAddress.Loopback, 5353), 15000);
                Assert.Equal(DnsResponseCode.ServerFailure, response.RCODE);
            }
            finally
            {
                _dns.Server.ForwarderRetries = previousRetries;
                _dns.Server.ForwarderTimeout = previousTimeout;
            }
        }

        [Fact]
        public async Task SecondaryUpdateForwardsPrimaryRcodeOnSuccess()
        {
            //RFC 2136 §3.8: secondary returns the primary's RCODE/answer for a forwarded UPDATE
            const string zone = "secondary-forward-ok.example";
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            Task serve = ServeUpdatePrimaryAsync(listener, DnsResponseCode.YXRRSet, cts.Token);

            AuthZoneInfo info = await _dns.CreateSecondaryZoneAsync(zone);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];
            info.Update = AuthZoneUpdate.Allow;

            try
            {
                DnsDatagram response = await _dns.Server.DirectQueryAsync(Update(zone, null, AddA("www." + zone, "192.0.2.72")), new IPEndPoint(IPAddress.Loopback, 5353), 15000);
                Assert.Equal(DnsResponseCode.YXRRSet, response.RCODE);
                Assert.Equal(DnsOpcode.Update, response.OPCODE);
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        [Theory]
        [InlineData(DnsResourceRecordType.ANY)]
        [InlineData(DnsResourceRecordType.AXFR)]
        [InlineData(DnsResourceRecordType.IXFR)]
        [InlineData(DnsResourceRecordType.MAILA)]
        [InlineData(DnsResourceRecordType.MAILB)]
        public async Task ZoneClassAddOfMetaTypeIsFormatError(DnsResourceRecordType metaType)
        {
            //RFC 2136 §2.4 / §3.4.1: Class=zone adds must not use ANY/AXFR/MAILA/MAILB/IXFR
            string zone = "meta-add-" + metaType.ToString().ToLowerInvariant() + ".example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord update = DnsTest.Record("www." + zone, metaType, DnsClass.IN, 300, new DnsUnknownRecordData([1]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, update));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task ZoneClassAddWithEmptyRdataIsFormatError()
        {
            //RFC 2136 §2.4 / §3.4.1: Class=zone add requires non-empty RDATA
            //use an unassigned type so RoundTrip keeps Unknown RDATA with RDLENGTH 0 (typed A cannot encode empty)
            const string zone = "empty-rdata-add.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord update = DnsTest.Record("www." + zone, (DnsResourceRecordType)99, DnsClass.IN, 300, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, update));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Theory]
        [InlineData(DnsResourceRecordType.AXFR)]
        [InlineData(DnsResourceRecordType.IXFR)]
        [InlineData(DnsResourceRecordType.MAILA)]
        [InlineData(DnsResourceRecordType.MAILB)]
        public async Task ClassAnyWithIllegalMetaTypeIsFormatError(DnsResourceRecordType metaType)
        {
            //RFC 2136 §2.5.2: Class=ANY delete-rrset forbids AXFR/IXFR/MAILA/MAILB (ANY type is allowed)
            string zone = "any-meta-" + metaType.ToString().ToLowerInvariant() + ".example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord update = DnsTest.Record("www." + zone, metaType, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, update));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task ClassAnyWithNonZeroTtlOrRdataIsFormatError()
        {
            const string zone = "any-bad-fields.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord badTtl = DnsTest.Record("www." + zone, DnsResourceRecordType.A, DnsClass.ANY, 300, new DnsUnknownRecordData([]));
            Assert.Equal(DnsResponseCode.FormatError, (await _dns.QueryAsync(Update(zone, null, badTtl))).RCODE);

            //typed A cannot carry a 1-byte RDATA through RoundTrip; TXT keeps non-empty RDATA for Class ANY
            DnsResourceRecord badRdata = DnsTest.Record("www." + zone, DnsResourceRecordType.TXT, DnsClass.ANY, 0, new DnsTXTRecordData("x"));
            Assert.Equal(DnsResponseCode.FormatError, (await _dns.QueryAsync(Update(zone, null, badRdata))).RCODE);
        }

        [Theory]
        [InlineData(DnsResourceRecordType.ANY)]
        [InlineData(DnsResourceRecordType.AXFR)]
        [InlineData(DnsResourceRecordType.IXFR)]
        [InlineData(DnsResourceRecordType.MAILA)]
        [InlineData(DnsResourceRecordType.MAILB)]
        public async Task ClassNoneDeleteOfMetaTypeIsFormatError(DnsResourceRecordType metaType)
        {
            //RFC 2136 §2.5.1: Class=NONE delete-an-RR forbids ANY/AXFR/MAILA/MAILB/IXFR
            string zone = "none-meta-" + metaType.ToString().ToLowerInvariant() + ".example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord update = DnsTest.Record("www." + zone, metaType, DnsClass.NONE, 0, new DnsUnknownRecordData([1]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, update));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task ClassNoneWithNonZeroTtlOrEmptyRdataIsFormatError()
        {
            const string zone = "none-bad-fields.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord badTtl = DnsTest.Record("www." + zone, DnsResourceRecordType.A, DnsClass.NONE, 300, new DnsARecordData(IPAddress.Parse("192.0.2.73")));
            Assert.Equal(DnsResponseCode.FormatError, (await _dns.QueryAsync(Update(zone, null, badTtl))).RCODE);

            DnsResourceRecord emptyRdata = DnsTest.Record("www." + zone, DnsResourceRecordType.A, DnsClass.NONE, 0, new DnsUnknownRecordData([]));
            Assert.Equal(DnsResponseCode.FormatError, (await _dns.QueryAsync(Update(zone, null, emptyRdata))).RCODE);
        }

        static async Task ServeUpdatePrimaryAsync(Socket listener, DnsResponseCode rcode, CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await listener.AcceptAsync(cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            DnsDatagram request = await ReadTcpDnsAsync(client, cancellationToken);
                            if (request is null)
                                return;

                            DnsDatagram response = new DnsDatagram(request.Identifier, true, DnsOpcode.Update, false, false, request.RecursionDesired, false, false, false, rcode, request.Question);
                            await WriteTcpDnsAsync(client, response, cancellationToken);
                        }
                    }
                    catch
                    {
                        //client closed or cancelled
                    }
                }, cancellationToken);
            }
        }

        static async Task<DnsDatagram> ReadTcpDnsAsync(Socket socket, CancellationToken cancellationToken)
        {
            byte[] lengthBuffer = new byte[2];
            if (!await ReadExactAsync(socket, lengthBuffer, cancellationToken))
                return null;

            int length = (lengthBuffer[0] << 8) | lengthBuffer[1];
            if (length < 12)
                return null;

            byte[] message = new byte[length];
            if (!await ReadExactAsync(socket, message, cancellationToken))
                return null;

            using MemoryStream stream = new MemoryStream(message);
            return DnsDatagram.ReadFrom(stream);
        }

        static async Task WriteTcpDnsAsync(Socket socket, DnsDatagram response, CancellationToken cancellationToken)
        {
            using MemoryStream stream = new MemoryStream();
            stream.Position = 2;
            response.WriteTo(stream);
            int length = (int)stream.Position - 2;
            stream.Position = 0;
            stream.WriteByte((byte)(length >> 8));
            stream.WriteByte((byte)length);
            await socket.SendAsync(stream.ToArray().AsMemory(0, length + 2), SocketFlags.None, cancellationToken);
        }

        static async Task<bool> ReadExactAsync(Socket socket, byte[] buffer, CancellationToken cancellationToken)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await socket.ReceiveAsync(buffer.AsMemory(offset), SocketFlags.None, cancellationToken);
                if (read == 0)
                    return false;

                offset += read;
            }

            return true;
        }

        [Fact]
        public async Task ClassInValueDependentPrerequisiteMismatchIsNxRrSet()
        {
            const string zone = "prereq-rdata.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.80")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.IN, 0, new DnsARecordData(IPAddress.Parse("192.0.2.81")));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA("other." + zone, "192.0.2.82")));

            Assert.Equal(DnsResponseCode.NXRRSet, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "other." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task ClassInValueDependentPrerequisiteMatchAllowsTheUpdate()
        {
            const string zone = "prereq-rdata-ok.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.80")));

            DnsResourceRecord prerequisite = DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.IN, 0, new DnsARecordData(IPAddress.Parse("192.0.2.80")));
            DnsResourceRecord added = DnsTest.Record(name, DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("ok"));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, added));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.TXT));
            Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task ClassNoneDeleteRemovesASingleRrAndLeavesTheRest()
        {
            const string zone = "delete-one.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;
            DnsARecordData keep = new DnsARecordData(IPAddress.Parse("192.0.2.90"));
            DnsARecordData remove = new DnsARecordData(IPAddress.Parse("192.0.2.91"));
            _dns.Add(zone, name, DnsResourceRecordType.A, keep);
            _dns.Add(zone, name, DnsResourceRecordType.A, remove);

            DnsResourceRecord delete = DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.NONE, 0, remove);
            DnsDatagram response = await _dns.QueryAsync(Update(zone, null, delete));

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            IReadOnlyList<DnsResourceRecord> remaining = _dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A);
            DnsResourceRecord answer = Assert.Single(remaining);
            Assert.Equal(keep.Address, ((DnsARecordData)answer.RDATA).Address);
        }

        [Fact]
        public async Task DeletingDnssecRecordsViaUpdateIsSkippedWithNoError()
        {
            const string zone = "keep-dnssec.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.Update = AuthZoneUpdate.Allow;

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);

            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.DNSKEY));
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.RRSIG));

            DnsResourceRecord deleteDnskey = DnsTest.Record(zone, DnsResourceRecordType.DNSKEY, DnsClass.ANY, 0, new DnsUnknownRecordData([]));
            DnsDatagram dnskeyResponse = await _dns.QueryAsync(Update(zone, null, deleteDnskey));
            Assert.Equal(DnsResponseCode.NoError, dnskeyResponse.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.DNSKEY));

            DnsResourceRecord rrsig = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.RRSIG)[0];
            DnsResourceRecord deleteRrsig = DnsTest.Record(zone, DnsResourceRecordType.RRSIG, DnsClass.NONE, 0, rrsig.RDATA);
            DnsDatagram rrsigResponse = await _dns.QueryAsync(Update(zone, null, deleteRrsig));
            Assert.Equal(DnsResponseCode.NoError, rrsigResponse.RCODE);
            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.RRSIG));
        }

        [Fact]
        public async Task PrerequisiteWithNonZeroTtlIsFormatError()
        {
            const string zone = "prereq-ttl.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsResourceRecord prerequisite = DnsTest.Record("www." + zone, DnsResourceRecordType.ANY, DnsClass.ANY, 300, new DnsUnknownRecordData([]));
            DnsDatagram response = await _dns.QueryAsync(Update(zone, prerequisite, AddA("www." + zone, "192.0.2.83")));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task UpdateWithNonInQuestionClassIsNotAuth()
        {
            const string zone = "qclass-update.example";
            _dns.CreateZone(zone).Update = AuthZoneUpdate.Allow;

            DnsDatagram request = DnsTest.RoundTrip(new DnsDatagram(1, false, DnsOpcode.Update, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.CH)], null, [AddA("www." + zone, "192.0.2.84")]));
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
        }

        [Fact]
        public async Task UpdateSecurityPoliciesRefuseMissingOrWrongTsig()
        {
            const string zone = "update-policy.example";
            const string keyName = "update-policy-key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.Update = AuthZoneUpdate.Allow;
            info.UpdateSecurityPolicies = new Dictionary<string, IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>>>(StringComparer.OrdinalIgnoreCase)
            {
                [keyName] = new Dictionary<string, IReadOnlyList<DnsResourceRecordType>>(StringComparer.OrdinalIgnoreCase)
                {
                    [zone] = [DnsResourceRecordType.ANY],
                    ["*." + zone] = [DnsResourceRecordType.ANY]
                }
            };

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            TsigKey wrong = new TsigKey("other-key.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase)
            {
                [keyName] = key,
                ["other-key.example"] = wrong
            };

            try
            {
                DnsDatagram unsigned = await _dns.QueryAsync(Update(zone, null, AddA("www." + zone, "192.0.2.85")));
                Assert.Equal(DnsResponseCode.Refused, unsigned.RCODE);

                DnsDatagram wrongKey = await _dns.Server.ProcessRequestAsync(DnsTest.RoundTrip(Update(zone, null, AddA("www." + zone, "192.0.2.85")).SignRequest(wrong, 300)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
                Assert.Equal(DnsResponseCode.Refused, wrongKey.RCODE);

                DnsDatagram accepted = await _dns.Server.ProcessRequestAsync(DnsTest.RoundTrip(Update(zone, null, AddA("www." + zone, "192.0.2.86")).SignRequest(key, 300)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
                Assert.Equal(DnsResponseCode.NoError, accepted.RCODE);
                Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        uint Serial(string zone)
        {
            return ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial;
        }

        static DnsDatagram Update(string zone, DnsResourceRecord prerequisite, DnsResourceRecord update)
        {
            return Update(zone, prerequisite, [update]);
        }

        static DnsDatagram Update(string zone, DnsResourceRecord prerequisite, DnsResourceRecord[] updates)
        {
            // RDLENGTH is filled in when the record is written. The update checks read that length.
            return DnsTest.RoundTrip(Message(zone, prerequisite, updates));
        }

        static DnsDatagram Message(string zone, DnsResourceRecord prerequisite, DnsResourceRecord[] updates)
        {
            return new DnsDatagram(1, false, DnsOpcode.Update, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], prerequisite is null ? null : [prerequisite], updates);
        }

        static DnsResourceRecord AddA(string name, string address)
        {
            return DnsTest.Record(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse(address)));
        }
    }
}
