using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 9432: DNS Catalog Zones
    // https://www.rfc-editor.org/rfc/rfc9432
    public sealed class Rfc9432Catalog : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc9432Catalog(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void CatalogZonePublishesVersionTwo()
        {
            const string catalog = "catalog.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(catalog));

            DnsResourceRecord version = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(catalog, "version." + catalog, DnsResourceRecordType.TXT));
            Assert.Equal("2", ((DnsTXTRecordData)version.RDATA).GetText());
        }

        [Fact]
        public void CatalogMemberIsIndexedAndHasAPtr()
        {
            const string catalog = "members.catalog.example";
            const string member = "member.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(catalog));
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            _dns.Server.AuthZoneManager.AddCatalogMemberZone(catalog, memberInfo);

            CatalogZone catalogZone = Assert.IsType<CatalogZone>(_dns.Server.AuthZoneManager.GetAuthZoneInfo(catalog).ApexZone);
            Assert.Contains(member, catalogZone.GetAllMemberZoneNames());

            List<DnsResourceRecord> records = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(catalog, [DnsResourceRecordType.PTR], records);

            DnsResourceRecord ptr = Assert.Single(records, record => ((DnsPTRRecordData)record.RDATA).Domain.Equals(member, System.StringComparison.OrdinalIgnoreCase));
            Assert.EndsWith(".zones." + catalog, ptr.Name, System.StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void ChangeOfOwnershipPublishesACooPtr()
        {
            const string catalog = "coo.catalog.example";
            const string member = "coo-member.example";
            const string newCatalog = "new.catalog.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(catalog));
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(newCatalog));
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            _dns.Server.AuthZoneManager.AddCatalogMemberZone(catalog, memberInfo);

            CatalogZone catalogZone = Assert.IsType<CatalogZone>(_dns.Server.AuthZoneManager.GetAuthZoneInfo(catalog).ApexZone);
            catalogZone.ChangeMemberZoneOwnership(member, newCatalog);

            List<DnsResourceRecord> records = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(catalog, [DnsResourceRecordType.PTR], records);

            DnsResourceRecord coo = Assert.Single(records, record =>
                record.Name.StartsWith("coo.", System.StringComparison.OrdinalIgnoreCase) &&
                ((DnsPTRRecordData)record.RDATA).Domain.Equals(newCatalog, System.StringComparison.OrdinalIgnoreCase));
            Assert.Contains(".zones." + catalog, coo.Name, System.StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void MemberAllowQueryAndTransferPropertiesPublishAplRecords()
        {
            const string catalog = "acl.catalog.example";
            const string member = "acl-member.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(catalog));
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            _dns.Server.AuthZoneManager.AddCatalogMemberZone(catalog, memberInfo);

            CatalogZone catalogZone = Assert.IsType<CatalogZone>(_dns.Server.AuthZoneManager.GetAuthZoneInfo(catalog).ApexZone);
            catalogZone.SetAllowQueryProperty([new NetworkAccessControl(IPAddress.Parse("192.0.2.0"), 24)], member);
            catalogZone.SetAllowTransferProperty([new NetworkAccessControl(IPAddress.Parse("198.51.100.0"), 24)], member);

            List<DnsResourceRecord> records = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(catalog, [DnsResourceRecordType.APL], records);

            Assert.Contains(records, record => record.Name.StartsWith("allow-query.ext.", System.StringComparison.OrdinalIgnoreCase));
            Assert.Contains(records, record => record.Name.StartsWith("allow-transfer.ext.", System.StringComparison.OrdinalIgnoreCase));
            Assert.Equal(AuthZoneType.Primary, catalogZone.GetZoneTypeProperty(member));
        }

        [Fact]
        public async Task UnsupportedSecondaryCatalogVersionFreezesProvisionedMembers()
        {
            const string catalog = "bad-version.catalog.example";
            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("1"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, soa]);

            secondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { ["stranded.example"] = "label.zones." + catalog });
            Assert.Contains("stranded.example", secondary.GetAllMemberZoneNames());

            await secondary.ApplyCatalogAfterZoneTransferAsync();

            //RFC 9432 §4.2.1 / §5.1: unsupported version freezes — members MUST NOT be removed
            Assert.True(secondary.CatalogReconcileRequired);
            Assert.Contains("stranded.example", secondary.GetAllMemberZoneNames());
        }

        [Fact]
        public async Task MissingCatalogVersionFreezesProvisionedMembers()
        {
            const string catalog = "missing-version.catalog.example";
            const string member = "frozen-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            //no version TXT — RFC 9432 §5.1 freeze
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, ptr, soa]);

            secondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { [member] = memberDomain });
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = catalog;

            await secondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.Contains(member, secondary.GetAllMemberZoneNames());
            Assert.NotNull(_dns.Server.AuthZoneManager.GetApexZone(member));
        }

        [Fact]
        public async Task ChangeOfOwnershipWaitsUntilTheNewCatalogListsTheMember()
        {
            const string oldCatalog = "coo-old.catalog.example";
            const string newCatalog = "coo-new.catalog.example";
            const string member = "coo-wait.example";

            AuthZoneInfo oldInfo = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(oldCatalog, [new NameServerAddress(IPAddress.Loopback)]);
            AuthZoneInfo newInfo = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(newCatalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone oldSecondary = Assert.IsType<SecondaryCatalogZone>(oldInfo.ApexZone);
            SecondaryCatalogZone newSecondary = Assert.IsType<SecondaryCatalogZone>(newInfo.ApexZone);

            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = oldCatalog;
            string memberDomain = "label.zones." + oldCatalog;
            oldSecondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { [member] = memberDomain });

            DnsResourceRecord soa = new DnsResourceRecord(oldCatalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(oldCatalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + oldCatalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            DnsResourceRecord coo = new DnsResourceRecord("coo." + memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(newCatalog));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(oldCatalog, [soa, ns, version, ptr, coo, soa]);

            await oldSecondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.Equal(oldCatalog, memberInfo.ApexZone.CatalogZoneName, ignoreCase: true);
            Assert.Empty(newSecondary.GetAllMemberZoneNames());
        }

        [Fact]
        public async Task ChangeOfOwnershipSelfReferenceDoesNotRecurse()
        {
            const string catalog = "coo-self.catalog.example";
            const string member = "coo-self-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = catalog;

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            DnsResourceRecord coo = new DnsResourceRecord("coo." + memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(catalog));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, ptr, coo, soa]);

            await secondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.Equal(catalog, memberInfo.ApexZone.CatalogZoneName, ignoreCase: true);
            Assert.Contains(member, secondary.GetAllMemberZoneNames());
        }

        [Fact]
        public async Task ChangeOfOwnershipAdoptsWhenNewCatalogIndexesFirst()
        {
            const string oldCatalog = "coo-adopt-old.catalog.example";
            const string newCatalog = "coo-adopt-new.catalog.example";
            const string member = "coo-adopt.example";
            const string oldMemberDomain = "label.zones." + oldCatalog;
            const string newMemberDomain = "label.zones." + newCatalog;

            AuthZoneInfo oldInfo = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(oldCatalog, [new NameServerAddress(IPAddress.Loopback)]);
            AuthZoneInfo newInfo = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(newCatalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone oldSecondary = Assert.IsType<SecondaryCatalogZone>(oldInfo.ApexZone);
            SecondaryCatalogZone newSecondary = Assert.IsType<SecondaryCatalogZone>(newInfo.ApexZone);

            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = oldCatalog;
            oldSecondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { [member] = oldMemberDomain });

            DnsResourceRecord oldSoa = new DnsResourceRecord(oldCatalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord oldNs = new DnsResourceRecord(oldCatalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord oldVersion = new DnsResourceRecord("version." + oldCatalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord oldPtr = new DnsResourceRecord(oldMemberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            DnsResourceRecord coo = new DnsResourceRecord("coo." + oldMemberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(newCatalog));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(oldCatalog, [oldSoa, oldNs, oldVersion, oldPtr, coo, oldSoa]);

            DnsResourceRecord newSoa = new DnsResourceRecord(newCatalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord newNs = new DnsResourceRecord(newCatalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord newVersion = new DnsResourceRecord("version." + newCatalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord newPtr = new DnsResourceRecord(newMemberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(newCatalog, [newSoa, newNs, newVersion, newPtr, newSoa]);

            await newSecondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.Equal(newCatalog, memberInfo.ApexZone.CatalogZoneName, ignoreCase: true);
            Assert.Contains(member, newSecondary.GetAllMemberZoneNames());
        }

        [Fact]
        public async Task UnsupportedVersionThenValidVersionReprovisionsMembers()
        {
            const string catalog = "ver-recover.catalog.example";
            const string member = "ver-recover-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa1 = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord badVersion = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("1"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa1, ns, badVersion, ptr, soa1]);
            secondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { [member] = memberDomain });

            await secondary.ApplyCatalogAfterZoneTransferAsync();
            //RFC 9432 §5.1: unsupported version freezes — members MUST NOT be removed
            Assert.True(secondary.CatalogReconcileRequired);
            Assert.Contains(member, secondary.GetAllMemberZoneNames());

            DnsResourceRecord soa2 = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord goodVersion = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa2, ns, goodVersion, ptr, soa2]);

            DnsResourceRecord soaOld = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            await secondary.ApplyCatalogAfterIncrementalTransferAsync([soaOld, badVersion, soa2, goodVersion]);

            Assert.False(secondary.NeedsCatalogReconcile);
            Assert.Contains(member, secondary.GetAllMemberZoneNames());
        }

        [Fact]
        public void CatalogPrimaryTsigKeyPrefersTheLargestSameKeySet()
        {
            IPAddress a = IPAddress.Parse("192.0.2.1");
            IPAddress b = IPAddress.Parse("192.0.2.2");
            IPAddress c = IPAddress.Parse("192.0.2.3");
            IPAddress d = IPAddress.Parse("192.0.2.4");

            Assert.Equal("key-b.example", SecondaryCatalogZone.SelectCatalogPrimaryTsigKeyName([
                new System.Tuple<IPAddress, string>(a, "key-a.example"),
                new System.Tuple<IPAddress, string>(b, "key-b.example"),
                new System.Tuple<IPAddress, string>(c, "key-b.example")
            ]));

            Assert.Null(SecondaryCatalogZone.SelectCatalogPrimaryTsigKeyName([
                new System.Tuple<IPAddress, string>(a, null),
                new System.Tuple<IPAddress, string>(b, null),
                new System.Tuple<IPAddress, string>(c, "lonely.example")
            ]));

            //on a tie, prefer a TSIG key over an unkeyed primary
            Assert.Equal("only.example", SecondaryCatalogZone.SelectCatalogPrimaryTsigKeyName([
                new System.Tuple<IPAddress, string>(a, null),
                new System.Tuple<IPAddress, string>(b, "only.example")
            ]));
        }

        [Fact]
        public void MemberGroupPropertyPublishesTxtAndGroupAllowQuery()
        {
            const string catalog = "group.catalog.example";
            const string member = "group-member.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateCatalogZone(catalog));
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            _dns.Server.AuthZoneManager.AddCatalogMemberZone(catalog, memberInfo);

            CatalogZone catalogZone = Assert.IsType<CatalogZone>(_dns.Server.AuthZoneManager.GetAuthZoneInfo(catalog).ApexZone);
            catalogZone.SetGroupProperty(member, "web");
            catalogZone.SetGroupAllowQueryProperty("web", [new NetworkAccessControl(IPAddress.Parse("192.0.2.0"), 24)]);

            List<DnsResourceRecord> txt = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(catalog, [DnsResourceRecordType.TXT], txt);
            DnsResourceRecord group = Assert.Single(txt, record => record.Name.StartsWith("group.", System.StringComparison.OrdinalIgnoreCase) && !record.Name.StartsWith("group.ext.", System.StringComparison.OrdinalIgnoreCase));
            Assert.Equal("web", ((DnsTXTRecordData)group.RDATA).GetText());

            List<DnsResourceRecord> apl = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(catalog, [DnsResourceRecordType.APL], apl);
            Assert.Contains(apl, record => record.Name.StartsWith("allow-query.ext.group.web.zones.", System.StringComparison.OrdinalIgnoreCase));
        }

        [Fact]
        public async Task IxfrZoneResetUpdatesTheMemberUniqueLabel()
        {
            const string catalog = "ixfr-reset.catalog.example";
            const string member = "ixfr-reset-member.example";
            const string oldDomain = "old.zones." + catalog;
            const string newDomain = "new.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, soa]);

            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = catalog;
            secondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { [member] = oldDomain });

            DnsResourceRecord soaOld = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord soaNew = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord deletePtr = new DnsResourceRecord(oldDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            DnsResourceRecord addPtr = new DnsResourceRecord(newDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));

            await secondary.ApplyCatalogAfterIncrementalTransferAsync([soaOld, deletePtr, soaNew, addPtr]);

            //RFC 9432 §5.6: unique-label change deletes and recreates the member
            Assert.Contains(member, secondary.GetAllMemberZoneNames());
            ApexZone recreated = Assert.IsAssignableFrom<ApexZone>(_dns.Server.AuthZoneManager.GetApexZone(member));
            Assert.Equal(catalog, recreated.CatalogZoneName, ignoreCase: true);
            Assert.NotSame(memberInfo.ApexZone, recreated);
        }

        [Fact]
        public async Task IxfrDeleteOfANonIndexedDuplicatePtrKeepsTheMember()
        {
            const string catalog = "ixfr-dup.catalog.example";
            const string member = "ixfr-dup-member.example";
            const string indexedDomain = "keep.zones." + catalog;
            const string duplicateDomain = "dup.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, soa]);

            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = catalog;
            secondary.ReplaceMembersIndexForTests(new Dictionary<string, string> { [member] = indexedDomain });

            DnsResourceRecord soaOld = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord soaNew = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord deleteDup = new DnsResourceRecord(duplicateDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));

            await secondary.ApplyCatalogAfterIncrementalTransferAsync([soaOld, deleteDup, soaNew]);

            Assert.Contains(member, secondary.GetAllMemberZoneNames());
            Assert.Equal(catalog, memberInfo.ApexZone.CatalogZoneName, ignoreCase: true);
        }

        [Fact]
        public async Task SecondaryCatalogInheritsAllowQueryFromTheMemberGroup()
        {
            const string catalog = "group-inherit.catalog.example";
            const string member = "group-inherit-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);
            AuthZoneInfo memberInfo = _dns.CreateZone(member);
            memberInfo.ApexZone.CatalogZoneName = catalog;

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            DnsResourceRecord group = new DnsResourceRecord("group.ext." + memberDomain, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("web"));
            DnsResourceRecord groupAcl = new DnsResourceRecord("allow-query.ext.group.web.zones." + catalog, DnsResourceRecordType.APL, DnsClass.IN, 0, NetworkAccessControl.ConvertToAPLRecordData([new NetworkAccessControl(IPAddress.Parse("192.0.2.0"), 24)]));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, ptr, group, groupAcl, soa]);

            await secondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.True(memberInfo.ApexZone.OverrideCatalogQueryAccess);
            Assert.Equal(AuthZoneQueryAccess.UseSpecifiedNetworkACL, memberInfo.ApexZone.QueryAccess);
            Assert.NotNull(memberInfo.ApexZone.QueryAccessNetworkACL);
            Assert.Contains(memberInfo.ApexZone.QueryAccessNetworkACL, acl => acl.NetworkAddress.Address.Equals(IPAddress.Parse("192.0.2.0")));
        }

        [Fact]
        public async Task FreezeThenUpToDateTransferStillReconcilesMembership()
        {
            const string catalog = "freeze-reconcile.catalog.example";
            const string member = "freeze-reconcile-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            //missing version → §5.1 freeze; PTR already present must not provision until valid
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, ptr, soa]);
            await secondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.True(secondary.CatalogReconcileRequired);
            Assert.Empty(secondary.GetAllMemberZoneNames());

            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, ptr, soa]);

            //same SOA serial as after the freeze — up-to-date path must still full-reconcile
            await secondary.ApplyCatalogAfterZoneTransferAsync();

            Assert.False(secondary.NeedsCatalogReconcile);
            Assert.Contains(member, secondary.GetAllMemberZoneNames());
        }

        [Fact]
        public void LoadDetectsUnprovisionedMemberDivergence()
        {
            const string catalog = "load-diverge.catalog.example";
            const string member = "load-diverge-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, ptr, soa]);

            //simulate restart: rebuild index from PTRs without provisioning
            secondary.BuildMembersIndex();
            Assert.Contains(member, secondary.GetAllMemberZoneNames());
            Assert.Null(_dns.Server.AuthZoneManager.GetApexZone(member));

            secondary.EnsureCatalogStateAfterLoad();
            Assert.True(secondary.CatalogReconcileRequired);
        }

        [Fact]
        public async Task AuthZoneInfoPersistsSecondaryCatalogReconcileFlags()
        {
            const string catalog = "persist-flags.catalog.example";
            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, soa]);
            await secondary.ApplyCatalogAfterZoneTransferAsync();
            Assert.True(secondary.CatalogReconcileRequired);

            using System.IO.MemoryStream ms = new System.IO.MemoryStream();
            using (System.IO.BinaryWriter bW = new System.IO.BinaryWriter(ms, System.Text.Encoding.UTF8, true))
                new AuthZoneInfo(secondary).WriteTo(bW);

            ms.Position = 0;
            using System.IO.BinaryReader bR = new System.IO.BinaryReader(ms);
            AuthZoneInfo restored = new AuthZoneInfo(bR, System.DateTime.UtcNow);
            Assert.Equal(AuthZoneType.SecondaryCatalog, restored.Type);
            Assert.True(restored.CatalogReconcileRequired);
            Assert.False(restored.CatalogVersionRejected);
            Assert.False(restored.MemberProvisionPending);
        }
    }
}
