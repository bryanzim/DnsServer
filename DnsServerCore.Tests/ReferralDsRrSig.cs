using System.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035 §3.1.1 / §3.2.1: DO referrals must include RRSIGs covering DS (and NSEC) RRsets.
    public sealed class ReferralDsRrSig : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ReferralDsRrSig(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void DoReferralIncludesDsCoveringRrSig()
        {
            const string cut = "child.ds-rrsig.example";
            DnsResourceRecord ns = new DnsResourceRecord(cut, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns." + cut));
            DnsResourceRecord ds = new DnsResourceRecord(cut, DnsResourceRecordType.DS, DnsClass.IN, 300, new DnsDSRecordData(1, DnssecAlgorithm.ECDSAP256SHA256, DnssecDigestType.SHA256, new byte[32]));
            DnsResourceRecord dsSig = new DnsResourceRecord(cut, DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.DS, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ds-rrsig.example", new byte[64]));
            DnsResourceRecord glue = new DnsResourceRecord("ns." + cut, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.80")));

            DnsDatagram referral = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + cut, DnsResourceRecordType.A, DnsClass.IN)], null, [ns, ds, dsSig], [glue], 1232, EDnsHeaderFlags.DNSSEC_OK);
            referral.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            _dns.Server.CacheZoneManager.CacheResponse(referral, false, "ds-rrsig.example");

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("host." + cut, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(request, false, true);

            Assert.NotNull(cached);
            Assert.Empty(cached.Answer);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.NS);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.DS);
            Assert.Contains(cached.Authority, record => (record.Type == DnsResourceRecordType.RRSIG) && (record.RDATA is DnsRRSIGRecordData sig) && (sig.TypeCovered == DnsResourceRecordType.DS));
        }

        [Fact]
        public void DoReferralIncludesNsecCoveringRrSigWhenNoDs()
        {
            const string cut = "child.nsec-rrsig.example";
            DnsResourceRecord ns = new DnsResourceRecord(cut, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns." + cut));
            DnsResourceRecord nsec = new DnsResourceRecord(cut, DnsResourceRecordType.NSEC, DnsClass.IN, 300, new DnsNSECRecordData("z." + cut, [DnsResourceRecordType.NS, DnsResourceRecordType.RRSIG, DnsResourceRecordType.NSEC]));
            DnsResourceRecord nsecSig = new DnsResourceRecord(cut, DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.NSEC, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "nsec-rrsig.example", new byte[64]));

            DnsDatagram referral = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + cut, DnsResourceRecordType.A, DnsClass.IN)], null, [ns, nsec, nsecSig], null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            referral.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            _dns.Server.CacheZoneManager.CacheResponse(referral, false, "nsec-rrsig.example");

            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("host." + cut, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(request, false, true);

            Assert.NotNull(cached);
            Assert.Contains(cached.Authority, record => record.Type == DnsResourceRecordType.NSEC);
            Assert.Contains(cached.Authority, record => (record.Type == DnsResourceRecordType.RRSIG) && (record.RDATA is DnsRRSIGRecordData sig) && (sig.TypeCovered == DnsResourceRecordType.NSEC));
        }
    }
}
