using DnsServerCore.Dns;
using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035 / 6781: ZSK activation must refuse leftover ANAME/ALIAS/APP before re-signing.
    public sealed class ZskActivationSynthesisBan : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ZskActivationSynthesisBan(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void ThrowIfHasUnsupportedDnssecSynthesisRecordsDetectsInjectedAlias()
        {
            const string zone = "zsk-alias-ban.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            Sign(zone);

            AuthZone www = _dns.Server.AuthZoneManager.GetOrAddSubDomainZone(zone, "www." + zone);
            www.LoadRecords(DnsResourceRecordType.ALIAS, [new DnsResourceRecord("www." + zone, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"))]);

            PrimaryZone primary = Assert.IsType<PrimaryZone>(info.ApexZone);
            DnsServerException ex = Assert.Throws<DnsServerException>(primary.ThrowIfHasUnsupportedDnssecSynthesisRecords);

            Assert.Contains("ALIAS", ex.Message);
            Assert.Contains("DNSSEC signed primary", ex.Message);
        }

        [Fact]
        public void ThrowIfHasUnsupportedDnssecSynthesisRecordsAllowsCleanSignedZone()
        {
            const string zone = "zsk-clean.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            Sign(zone);

            PrimaryZone primary = Assert.IsType<PrimaryZone>(info.ApexZone);
            primary.ThrowIfHasUnsupportedDnssecSynthesisRecords();
        }

        void Sign(string zone)
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);
        }
    }
}
