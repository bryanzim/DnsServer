using System.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class UdpTruncationOptions : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public UdpTruncationOptions(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void TruncatedResponseKeepsCookieAndDo()
        {
            byte[] cookie = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
            EDnsOption cookieOption = new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(cookie));
            EDnsOption ede = new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR, new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Other, "truncated"));

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK, options: [cookieOption]);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, [new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.90")))], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK, [cookieOption, ede]);

            DnsDatagram truncated = _dns.Server.CreateUdpTruncatedResponse(request, response);

            Assert.True(truncated.Truncation);
            Assert.True(truncated.DnssecOk);
            Assert.NotNull(truncated.EDNS);
            Assert.Contains(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.COOKIE);
            Assert.Contains(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR);
        }

        [Fact]
        public void TruncatedResponseClearsAuthenticData()
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 512, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, true, true, true, false, DnsResponseCode.NoError, request.Question, [new DnsResourceRecord("www.example", DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.91")))], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);

            Assert.True(response.AuthenticData);

            DnsDatagram truncated = _dns.Server.CreateUdpTruncatedResponse(request, response);

            Assert.True(truncated.Truncation);
            Assert.Empty(truncated.Answer);
            Assert.Empty(truncated.Authority);
            Assert.False(truncated.AuthenticData);
        }
    }
}
