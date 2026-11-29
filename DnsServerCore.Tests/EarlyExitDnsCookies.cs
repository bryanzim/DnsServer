using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7873: early error replies must still echo COOKIE when the query carried a Client Cookie.
    public sealed class EarlyExitDnsCookies : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public EarlyExitDnsCookies(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task BadVersWithClientCookieEchoesCookie()
        {
            byte[] clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("badvers-cookie.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(clientCookie))]);
            request = request.CloneWithEDnsOptions(1232, DnsResponseCode.NoError, 1, EDnsHeaderFlags.None, request.EDNS.Options);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.BADVERS, response.RCODE);
            Assert.NotNull(response.EDNS);
            EDnsOption cookie = Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.COOKIE);
            byte[] data = ((EDnsUnknownOptionData)cookie.Data).Data;
            Assert.Equal(clientCookie, data[..8]);
            Assert.True(data.Length > 8);
        }

    }
}
