using System.Net;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035: ALIAS synthesis cannot be signed — treat like ANAME/APP in signed primaries.
    public sealed class SignedPrimaryAliasBan : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public SignedPrimaryAliasBan(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void SignedPrimaryRejectsSetAlias()
        {
            const string zone = "alias-ban-set.example";
            _dns.CreateZone(zone);
            Sign(zone);

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Set(zone, "www." + zone, DnsResourceRecordType.ALIAS, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net")));

            Assert.Contains("DNSSEC signed primary", ex.Message);
        }

        [Fact]
        public void SignedPrimaryRejectsAddAlias()
        {
            const string zone = "alias-ban-add.example";
            _dns.CreateZone(zone);
            Sign(zone);

            DnsResourceRecord alias = new DnsResourceRecord("www." + zone, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));
            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.AddRecord(zone, alias));

            Assert.Contains("DNSSEC signed primary", ex.Message);
        }

        [Fact]
        public void SignedPrimaryRejectsAnameAndAppLikeAlias()
        {
            const string zone = "alias-ban-parity.example";
            _dns.CreateZone(zone);
            Sign(zone);

            Assert.Throws<DnsServerException>(() =>
                _dns.Set(zone, "aname." + zone, DnsResourceRecordType.ANAME, new DnsANAMERecordData("target.example.net")));
            Assert.Throws<DnsServerException>(() =>
                _dns.Set(zone, "www." + zone, DnsResourceRecordType.ALIAS, new DnsALIASRecordData(DnsResourceRecordType.AAAA, "target.example.net")));
        }

        [Fact]
        public void SignZoneFailsWhenAliasIsPresent()
        {
            const string zone = "alias-ban-sign.example";
            _dns.CreateZone(zone);
            _dns.Set(zone, "www." + zone, DnsResourceRecordType.ALIAS, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));
            _dns.Add(zone, "ns." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.85")));

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false));

            Assert.Contains("ALIAS", ex.Message);
            Assert.Contains("DNSSEC signed primary", ex.Message);
        }

        [Fact]
        public void UnsignedPrimaryStillAllowsAlias()
        {
            const string zone = "alias-ban-unsigned.example";
            _dns.CreateZone(zone);
            _dns.Set(zone, "www." + zone, DnsResourceRecordType.ALIAS, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));

            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.ALIAS));
        }

        void Sign(string zone)
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);
        }
    }
}
