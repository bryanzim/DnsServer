using System.Collections.Generic;
using System.Net;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net;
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
    }
}
