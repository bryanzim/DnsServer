using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // Responses (QR=1) must be dropped so two servers cannot form a UDP reply loop.
    public sealed class ResponseDatagramDrop : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ResponseDatagramDrop(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task ABareResponseDatagramIsDropped()
        {
            //FORMERR/BADVERS/BADCOOKIE replies used to be emitted for QR=1 before ProcessQueryAsync's drop
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(
                new DnsDatagram(1, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("qr1-bare.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232),
                new IPEndPoint(IPAddress.Loopback, 5353),
                DnsTransportProtocol.Udp,
                true);

            Assert.Null(response);
        }

        [Fact]
        public async Task ResponseWithABadCookieIsDropped()
        {
            const string zone = "qr1-cookie.example";
            _dns.CreateZone(zone);

            byte[] clientCookie = [71, 72, 73, 74, 75, 76, 77, 78];
            byte[] bogusServer = new byte[20];
            for (int i = 0; i < bogusServer.Length; i++)
                bogusServer[i] = (byte)(i + 3);

            byte[] cookie = new byte[28];
            clientCookie.CopyTo(cookie, 0);
            bogusServer.CopyTo(cookie, 8);

            DnsDatagram request = new DnsDatagram(2, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(cookie))]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Null(response);
        }

        [Fact]
        public async Task ANormalQueryStillReceivesAnAnswer()
        {
            const string zone = "qr0-ok.example";
            _dns.CreateZone(zone);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(
                new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)]),
                new IPEndPoint(IPAddress.Loopback, 5353),
                DnsTransportProtocol.Udp,
                true);

            Assert.NotNull(response);
            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
        }
    }
}
