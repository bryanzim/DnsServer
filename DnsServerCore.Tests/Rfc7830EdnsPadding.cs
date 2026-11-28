using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7830 / RFC 8467: pad responses when the query carried Padding on encrypted transports.
    public sealed class Rfc7830EdnsPadding : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc7830EdnsPadding(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Theory]
        [InlineData(464, 0)]
        [InlineData(465, 467)]
        [InlineData(468, 464)]
        public void PaddingLengthAlignsTo468(int messageSize, int expectedPad)
        {
            Assert.Equal(expectedPad, DnsServerCore.Dns.DnsServer.GetEdnsPaddingLength(messageSize));
        }

        [Fact]
        public void EncryptedTransportsAreDetected()
        {
            Assert.True(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Tls));
            Assert.True(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Https));
            Assert.True(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Quic));
            Assert.False(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Udp));
            Assert.False(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Tcp));
        }

        [Fact]
        public async Task PaddedTlsQueryGetsPaddedResponse()
        {
            const string zone = "pad-tls.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);
            Assert.True(DnsServerCore.Dns.DnsServer.RequestHasPaddingOption(request));

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tls, true);

            Assert.NotNull(response.EDNS);
            Assert.Contains(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);

            int size;
            using (MemoryStream stream = new MemoryStream())
            {
                response.WriteTo(stream);
                size = (int)stream.Length;
            }

            Assert.Equal(0, size % DnsServerCore.Dns.DnsServer.EdnsResponsePaddingBlockSize);
        }

        [Fact]
        public async Task PaddedUdpQueryDoesNotGetPadded()
        {
            const string zone = "pad-udp.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.NotNull(response.EDNS);
            Assert.DoesNotContain(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);
        }
    }
}
