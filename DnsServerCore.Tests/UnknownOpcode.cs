using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class UnknownOpcode : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public UnknownOpcode(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task UnsupportedOpcodeIsNotImplemented()
        {
            DnsDatagram request = new DnsDatagram(1, false, (DnsOpcode)15, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("opcode.example", DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NotImplemented, response.RCODE);
            Assert.Equal((DnsOpcode)15, response.OPCODE);
            Assert.True(response.IsResponse);
        }
    }
}
