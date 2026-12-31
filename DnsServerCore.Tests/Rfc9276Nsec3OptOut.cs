using DnsServerCore.Dns.Dnssec;
using System.Collections.Generic;
using System.Net;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 9276 discourages NSEC3 opt-out; this server never sets the Opt-Out flag.
    // https://www.rfc-editor.org/rfc/rfc9276
    public sealed class Rfc9276Nsec3OptOut : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc9276Nsec3OptOut(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void SignedNsec3ZonesNeverSetOptOut()
        {
            const string zone = "nsec3-optout.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.90")));
            _dns.Add(zone, "del." + zone, DnsResourceRecordType.NS, new DnsNSRecordData("ns.del.example.net"));

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, true);

            List<DnsResourceRecord> records = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(zone, [DnsResourceRecordType.NSEC3, DnsResourceRecordType.NSEC3PARAM], records);

            Assert.NotEmpty(records);

            foreach (DnsResourceRecord record in records)
            {
                if (record.Type == DnsResourceRecordType.NSEC3)
                    Assert.Equal(DnssecNSEC3Flags.None, ((DnsNSEC3RecordData)record.RDATA).Flags);
                else if (record.Type == DnsResourceRecordType.NSEC3PARAM)
                    Assert.Equal(DnssecNSEC3Flags.None, ((DnsNSEC3PARAMRecordData)record.RDATA).Flags);
            }
        }

        [Fact]
        public void Nsec3ParamUsesZeroIterationsAndEmptySalt()
        {
            const string zone = "nsec3-params.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.91")));

            DnssecPrivateKey ksk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.KeySigningKey);
            DnssecPrivateKey zsk = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            _dns.Server.AuthZoneManager.SignPrimaryZone(zone, ksk, zsk, 3600, true, 0, 0);

            IReadOnlyList<DnsResourceRecord> nsec3Param = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.NSEC3PARAM);
            DnsNSEC3PARAMRecordData param = Assert.IsType<DnsNSEC3PARAMRecordData>(Assert.Single(nsec3Param).RDATA);

            Assert.Equal(0, param.Iterations);
            Assert.Empty(param.Salt);
        }
    }
}
