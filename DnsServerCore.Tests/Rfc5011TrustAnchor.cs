using DnsServerCore.Dns.Dnssec;
using System.Net;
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
    }
}
