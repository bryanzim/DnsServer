using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 9250 §5.5.2 / §4.3.3: edns-tcp-keepalive must not appear on DoQ.
    public sealed class DnsOverQuicEdnsTcpKeepalive
    {
        [Fact]
        public void KeepaliveOptionIsForbiddenOnDoq()
        {
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_TCP_KEEPALIVE, new EDnsUnknownOptionData([0, 0]))]);

            Assert.True(DnsServerCore.Dns.DnsServer.IsValidDoqMessageId(request));
            Assert.True(DnsServerCore.Dns.DnsServer.ContainsDoqForbiddenEdnsTcpKeepalive(request));
        }

        [Fact]
        public void OrdinaryEdnsQueryIsAllowedOnDoq()
        {
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);

            Assert.True(DnsServerCore.Dns.DnsServer.IsValidDoqMessageId(request));
            Assert.False(DnsServerCore.Dns.DnsServer.ContainsDoqForbiddenEdnsTcpKeepalive(request));
        }

        [Fact]
        public void QueryWithoutEdnsIsAllowedOnDoq()
        {
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);

            Assert.False(DnsServerCore.Dns.DnsServer.ContainsDoqForbiddenEdnsTcpKeepalive(request));
        }
    }
}
