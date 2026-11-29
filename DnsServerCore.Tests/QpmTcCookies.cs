using System.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7873: QPM UDP truncation (slip) replies must echo COOKIE.
    public sealed class QpmTcCookies : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public QpmTcCookies(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void QpmTruncationEchoesClientCookieAndDo()
        {
            byte[] clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("qpm-tc-cookie.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK, options: [new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(clientCookie))]);

            DnsDatagram response = _dns.Server.CreateQpmTruncationResponse(request, new IPEndPoint(IPAddress.Loopback, 5353), true);

            Assert.True(response.Truncation);
            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(response.DnssecOk);
            Assert.NotNull(response.EDNS);
            EDnsOption cookie = Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.COOKIE);
            byte[] data = ((EDnsUnknownOptionData)cookie.Data).Data;
            Assert.Equal(clientCookie, data[..8]);
            Assert.True(data.Length > 8);
        }

        [Fact]
        public void QpmTruncationWithoutEdnsHasNoOpt()
        {
            DnsDatagram request = new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("qpm-tc-plain.example", DnsResourceRecordType.A, DnsClass.IN)]);

            DnsDatagram response = _dns.Server.CreateQpmTruncationResponse(request, new IPEndPoint(IPAddress.Loopback, 5353), false);

            Assert.True(response.Truncation);
            Assert.Null(response.EDNS);
            Assert.False(response.RecursionAvailable);
        }
    }
}
