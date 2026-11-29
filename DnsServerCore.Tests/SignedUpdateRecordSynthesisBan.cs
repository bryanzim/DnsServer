using DnsServerCore.Dns;
using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035: same-name UpdateRecord must reject ANAME/ALIAS/APP before deleting the old record.
    public sealed class SignedUpdateRecordSynthesisBan : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public SignedUpdateRecordSynthesisBan(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void UpdateRecordKeepsInjectedAliasWhenBanRejects()
        {
            const string zone = "update-alias-ban.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            Sign(zone);

            DnsResourceRecord oldAlias = new DnsResourceRecord(name, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "old.example.net"));
            DnsResourceRecord newAlias = new DnsResourceRecord(name, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "new.example.net"));

            AuthZone www = _dns.Server.AuthZoneManager.GetOrAddSubDomainZone(zone, name);
            www.LoadRecords(DnsResourceRecordType.ALIAS, [oldAlias]);

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.UpdateRecord(zone, oldAlias, newAlias));

            Assert.Contains("DNSSEC signed primary", ex.Message);
            DnsResourceRecord remaining = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.ALIAS));
            Assert.Equal("old.example.net", ((DnsALIASRecordData)remaining.RDATA).Domain);
        }

        [Fact]
        public void UpdateRecordKeepsInjectedAnameWhenBanRejects()
        {
            const string zone = "update-aname-ban.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            Sign(zone);

            DnsResourceRecord oldAname = new DnsResourceRecord(name, DnsResourceRecordType.ANAME, DnsClass.IN, 300, new DnsANAMERecordData("old.example.net"));
            DnsResourceRecord newAname = new DnsResourceRecord(name, DnsResourceRecordType.ANAME, DnsClass.IN, 300, new DnsANAMERecordData("new.example.net"));

            AuthZone www = _dns.Server.AuthZoneManager.GetOrAddSubDomainZone(zone, name);
            www.LoadRecords(DnsResourceRecordType.ANAME, [oldAname]);

            //ANAME updates go through SetRecords, which is already banned — record must remain
            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.UpdateRecord(zone, oldAname, newAname));

            Assert.Contains("DNSSEC signed primary", ex.Message);
            Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.ANAME));
        }

        void Sign(string zone)
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);
        }
    }
}
