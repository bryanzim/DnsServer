using System;
using DnsServerCore.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 5011: Automated Updates of DNS Security (DNSSEC) Trust Anchors
    // https://www.rfc-editor.org/rfc/rfc5011
    public sealed class Rfc5011TrustAnchor
    {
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
    }
}
