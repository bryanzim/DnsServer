using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 9156: DNS Query Name Minimisation to Improve Privacy
    // https://www.rfc-editor.org/rfc/rfc9156
    public sealed class Rfc9156QnameMinimization : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc9156QnameMinimization(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void QnameMinimizationIsEnabledByDefault()
        {
            Assert.True(_dns.Server.QnameMinimization);
        }

        [Fact]
        public void QnameMinimizationCanBeDisabled()
        {
            bool previous = _dns.Server.QnameMinimization;
            try
            {
                _dns.Server.QnameMinimization = false;
                Assert.False(_dns.Server.QnameMinimization);
            }
            finally
            {
                _dns.Server.QnameMinimization = previous;
            }
        }
    }
}
