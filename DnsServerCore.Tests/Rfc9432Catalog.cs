using DnsServerCore.Dns.Zones;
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

            System.Collections.Generic.List<DnsResourceRecord> records = new System.Collections.Generic.List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(catalog, [DnsResourceRecordType.PTR], records);

            DnsResourceRecord ptr = Assert.Single(records, record => ((DnsPTRRecordData)record.RDATA).Domain.Equals(member, System.StringComparison.OrdinalIgnoreCase));
            Assert.EndsWith(".zones." + catalog, ptr.Name, System.StringComparison.OrdinalIgnoreCase);
        }
    }
}
