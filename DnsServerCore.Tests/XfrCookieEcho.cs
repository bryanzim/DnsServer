using System.Net;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7873: the first message of a multi-message XFR must still echo COOKIE.
    public sealed class XfrCookieEcho : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public XfrCookieEcho(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async System.Threading.Tasks.Task MultiMessageAxfrFirstMessageEchoesCookie()
        {
            const string zone = "xfr-cookie.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            for (int i = 0; i < 80; i++)
                _dns.Add(zone, "h" + i + "." + zone, DnsResourceRecordType.TXT, new DnsTXTRecordData(new string('x', 200)));

            byte[] clientCookie = [11, 22, 33, 44, 55, 66, 77, 88];
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(clientCookie))]);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(response.NextDatagram);
            Assert.NotNull(response.EDNS);
            EDnsOption cookie = Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.COOKIE);
            byte[] data = ((EDnsUnknownOptionData)cookie.Data).Data;
            Assert.Equal(clientCookie, data[..8]);
            Assert.True(data.Length > 8);
        }
    }
}
