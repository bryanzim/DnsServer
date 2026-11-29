using System.Net;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035: closest-delegation referrals must echo CD from the client query.
    public sealed class ClosestDelegationCdEcho
    {
        [Fact]
        public void ReferralEchoesRequestCheckingDisabledAndClearsAuthenticData()
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsResourceRecord ns = new DnsResourceRecord("example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            DnsResourceRecord glue = new DnsResourceRecord("ns.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.53")));
            DnsDatagram nsResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, true, false, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example", DnsResourceRecordType.NS, DnsClass.IN)], null, [ns], [glue]);

            DnsDatagram referral = ResolverDnsCache.BuildClosestDelegationReferral(request, nsResponse, nsResponse.Authority, nsResponse.Additional);

            Assert.Equal(request.Identifier, referral.Identifier);
            Assert.True(referral.CheckingDisabled);
            Assert.False(referral.AuthenticData);
            Assert.Equal(request.Question, referral.Question);
            Assert.Equal(DnsResourceRecordType.NS, Assert.Single(referral.Authority).Type);
            Assert.Equal(DnsResourceRecordType.A, Assert.Single(referral.Additional).Type);
        }

        [Fact]
        public void ReferralWithCdOffDoesNotSetCheckingDisabled()
        {
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsResourceRecord ns = new DnsResourceRecord("example", DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            DnsDatagram nsResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, false, true, true, DnsResponseCode.NoError, [new DnsQuestionRecord("example", DnsResourceRecordType.NS, DnsClass.IN)], [ns]);

            DnsDatagram referral = ResolverDnsCache.BuildClosestDelegationReferral(request, nsResponse, nsResponse.Answer, nsResponse.Additional);

            Assert.False(referral.CheckingDisabled);
            Assert.False(referral.AuthenticData);
        }
    }
}
