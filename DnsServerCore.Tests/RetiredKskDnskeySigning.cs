using System.Collections.Generic;
using System.Linq;
using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class RetiredKskDnskeySigning : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public RetiredKskDnskeySigning(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void RetiredKskStillSignsTheDnskeyRrset()
        {
            const string zone = "retired-ksk.example";
            AuthZoneInfo info = _dns.CreateZone(zone);

            DnssecPrivateKey oldKsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey newKsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, oldKsk, zsk, 3600, false);

            PrimaryZone primary = Assert.IsType<PrimaryZone>(info.ApexZone);
            primary.AddPrivateKey(newKsk);
            newKsk.SetState(DnssecPrivateKeyState.Published);
            newKsk.SetState(DnssecPrivateKeyState.Ready);
            newKsk.SetState(DnssecPrivateKeyState.Active);
            oldKsk.SetState(DnssecPrivateKeyState.Retired);

            IReadOnlyList<DnsResourceRecord> dnsKeys = primary.GetRecords(DnsResourceRecordType.DNSKEY);
            Assert.NotEmpty(dnsKeys);

            IReadOnlyList<DnsResourceRecord> signatures = primary.SignRRSet(dnsKeys);
            Assert.Contains(signatures, record => ((DnsRRSIGRecordData)record.RDATA).KeyTag == oldKsk.KeyTag);
            Assert.Contains(signatures, record => ((DnsRRSIGRecordData)record.RDATA).KeyTag == newKsk.KeyTag);
        }
    }
}
