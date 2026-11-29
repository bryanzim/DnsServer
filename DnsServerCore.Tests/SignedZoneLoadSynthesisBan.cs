using System;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035: refuse loading ANAME/ALIAS/APP into a DNSSEC-signed zone (pre-ban persisted state).
    public sealed class SignedZoneLoadSynthesisBan : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public SignedZoneLoadSynthesisBan(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void LoadAndInitZoneRejectsDnsKeyPlusAlias()
        {
            const string zone = "load-alias-ban.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            Sign(zone);

            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsResourceRecord dnskey = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.DNSKEY)[0];
            DnsResourceRecord alias = new DnsResourceRecord("www." + zone, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.LoadAndInitZone(info, [soa, dnskey, alias]));

            Assert.Contains("ALIAS", ex.Message);
            Assert.Contains("DNSSEC signed primary", ex.Message);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.ALIAS));
        }

        [Fact]
        public void LoadAndInitZoneRejectsDnsKeyPlusAname()
        {
            const string zone = "load-aname-ban.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            Sign(zone);

            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsResourceRecord dnskey = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.DNSKEY)[0];
            DnsResourceRecord aname = new DnsResourceRecord("www." + zone, DnsResourceRecordType.ANAME, DnsClass.IN, 300, new DnsANAMERecordData("target.example.net"));

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.LoadAndInitZone(info, [soa, dnskey, aname]));

            Assert.Contains("ANAME", ex.Message);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.ANAME));
        }

        [Fact]
        public void LoadAndInitZoneAllowsAliasWithoutDnsKey()
        {
            const string zone = "load-alias-unsigned.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsResourceRecord alias = new DnsResourceRecord("www." + zone, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));

            _dns.Server.AuthZoneManager.LoadAndInitZone(info, [soa, alias]);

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
