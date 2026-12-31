using System;
using System.Collections.Generic;
using System.Net;
using DnsServerCore.Dns.Dnssec;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 5011: Automated Updates of DNS Security (DNSSEC) Trust Anchors
    // https://www.rfc-editor.org/rfc/rfc5011
    public sealed class Rfc5011TrustAnchor : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc5011TrustAnchor(DnsServerFixture dns)
        {
            _dns = dns;
        }
        [Fact]
        public void RevokedKskSetsTheRevokeFlagOnItsDnsKey()
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);

            Assert.False(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));

            ksk.SetState(DnssecPrivateKeyState.Published);
            ksk.SetState(DnssecPrivateKeyState.Ready);
            ksk.SetState(DnssecPrivateKeyState.Active);
            ksk.SetState(DnssecPrivateKeyState.Revoked);

            Assert.Equal(DnssecPrivateKeyState.Revoked, ksk.State);
            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));
            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.SecureEntryPoint));
            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.ZoneKey));
        }

        [Fact]
        public void ReadyStateRecordsAHoldDownTransitionDeadline()
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DateTime before = DateTime.UtcNow;

            ksk.SetState(DnssecPrivateKeyState.Published);
            ksk.SetState(DnssecPrivateKeyState.Ready, 30 * 24 * 60 * 60); //RFC 5011 add hold-down of 30 days

            Assert.Equal(DnssecPrivateKeyState.Ready, ksk.State);
            Assert.True(ksk.StateChangedOn >= before);
            Assert.True(ksk.StateTransitionBy > ksk.StateChangedOn);
            Assert.InRange((ksk.StateTransitionBy - ksk.StateChangedOn).TotalDays, 29.9, 30.1);
        }

        [Fact]
        public void ActiveToRevokedKeepsSepAndZoneKeyFlags()
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            ksk.SetState(DnssecPrivateKeyState.Published);
            ksk.SetState(DnssecPrivateKeyState.Ready);
            ksk.SetState(DnssecPrivateKeyState.Active);

            Assert.False(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));

            ksk.SetState(DnssecPrivateKeyState.Revoked);

            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));
            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.SecureEntryPoint));
            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.ZoneKey));
            Assert.Equal(DnssecPrivateKeyState.Revoked, ksk.State);
        }

        [Fact]
        public void RevokedKskKeepsTheSameKeyTag()
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            ksk.SetState(DnssecPrivateKeyState.Published);
            ksk.SetState(DnssecPrivateKeyState.Ready);
            ksk.SetState(DnssecPrivateKeyState.Active);

            ksk.SetState(DnssecPrivateKeyState.Revoked);

            Assert.True(ksk.DnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));
            Assert.Equal(ksk.DnsKey.ComputedKeyTag, ksk.KeyTag);
        }

        [Fact]
        public void LoadTrustAnchorsLoadsSecureEntryPointDs()
        {
            const string zone = "ta-load.example";
            _dns.CreateZone(zone);

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, false);

            DnsClient client = new DnsClient(new NameServerAddress("ns.example", IPAddress.Loopback));
            _dns.Server.AuthZoneManager.LoadTrustAnchorsTo(client, "www." + zone, DnsResourceRecordType.A);

            Assert.True(client.TrustAnchors.TryGetValue(zone, out IReadOnlyList<DnsResourceRecord> anchors));
            Assert.Single(anchors);
            Assert.Equal(ksk.KeyTag, ((DnsDSRecordData)anchors[0].RDATA).KeyTag);
        }

        [Fact]
        public void RevokedSecureEntryPointDnskeyIsSkippedForTrustAnchors()
        {
            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            ksk.SetState(DnssecPrivateKeyState.Published);
            ksk.SetState(DnssecPrivateKeyState.Ready);
            ksk.SetState(DnssecPrivateKeyState.Active);
            ksk.SetState(DnssecPrivateKeyState.Revoked);

            DnsDNSKEYRecordData dnsKey = ksk.DnsKey;
            Assert.True(dnsKey.Flags.HasFlag(DnsDnsKeyFlag.SecureEntryPoint));
            Assert.True(dnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));
            Assert.False(dnsKey.Flags.HasFlag(DnsDnsKeyFlag.SecureEntryPoint) && !dnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke));
        }

        [Fact]
        public void PublishedZskDoesNotSignNonDnskeyRrsets()
        {
            const string zone = "zsk-published.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.11")));

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey activeZsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            DnssecPrivateKey publishedZsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, activeZsk, 3600, false);

            PrimaryZone primary = Assert.IsType<PrimaryZone>(info.ApexZone);
            primary.AddPrivateKey(publishedZsk);
            publishedZsk.SetState(DnssecPrivateKeyState.Published);

            const string name = "www." + zone;
            AuthZone authZone = _dns.Server.AuthZoneManager.GetAuthZone(zone, name);
            IReadOnlyList<DnsResourceRecord> address = authZone.GetRecords(DnsResourceRecordType.A);
            IReadOnlyList<DnsResourceRecord> signatures = primary.SignRRSet(address);

            Assert.Contains(signatures, record => ((DnsRRSIGRecordData)record.RDATA).KeyTag == activeZsk.KeyTag);
            Assert.DoesNotContain(signatures, record => ((DnsRRSIGRecordData)record.RDATA).KeyTag == publishedZsk.KeyTag);
        }

        [Fact]
        public void RetiredZskDoesNotSignNonDnskeyRrsets()
        {
            const string zone = "zsk-retired.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.12")));

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey oldZsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            DnssecPrivateKey newZsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, oldZsk, 3600, false);

            PrimaryZone primary = Assert.IsType<PrimaryZone>(info.ApexZone);
            primary.AddPrivateKey(newZsk);
            newZsk.SetState(DnssecPrivateKeyState.Published);
            newZsk.SetState(DnssecPrivateKeyState.Ready);
            newZsk.SetState(DnssecPrivateKeyState.Active);
            oldZsk.SetState(DnssecPrivateKeyState.Retired);

            AuthZone authZone = _dns.Server.AuthZoneManager.GetAuthZone(zone, "www." + zone);
            IReadOnlyList<DnsResourceRecord> address = authZone.GetRecords(DnsResourceRecordType.A);
            IReadOnlyList<DnsResourceRecord> signatures = primary.SignRRSet(address);

            Assert.Contains(signatures, record => ((DnsRRSIGRecordData)record.RDATA).KeyTag == newZsk.KeyTag);
            Assert.DoesNotContain(signatures, record => ((DnsRRSIGRecordData)record.RDATA).KeyTag == oldZsk.KeyTag);
        }
    }
}
