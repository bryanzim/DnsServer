using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class DnsOverQuicMessageId
    {
        [Fact]
        public void ZeroMessageIdIsValidForDoq()
        {
            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
            Assert.True(DnsServerCore.Dns.DnsServer.IsValidDoqMessageId(request));
        }

        [Fact]
        public void NonZeroMessageIdIsInvalidForDoq()
        {
            DnsDatagram request = new DnsDatagram(42, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("example.com", DnsResourceRecordType.A, DnsClass.IN)]);
            Assert.False(DnsServerCore.Dns.DnsServer.IsValidDoqMessageId(request));
        }
    }
}
