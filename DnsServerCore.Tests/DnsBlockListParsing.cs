using System.Net;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class DnsBlockListParsing
    {
        [Fact]
        public void WildcardAppRecordSuffixParsesTheFullReversedIpv4()
        {
            Assert.True(DnsBlockList.App.TryParseDnsblDomain("2.0.0.127.dnsbl.example", "*.dnsbl.example", out IPAddress address, out string domain));
            Assert.Equal(IPAddress.Parse("127.0.0.2"), address);
            Assert.Null(domain);
        }

        [Fact]
        public void ExactAppRecordSuffixStillParsesIpv4()
        {
            Assert.True(DnsBlockList.App.TryParseDnsblDomain("2.0.0.127.dnsbl.example", "dnsbl.example", out IPAddress address, out _));
            Assert.Equal(IPAddress.Parse("127.0.0.2"), address);
        }

        [Fact]
        public void SingleNibbleIpv6LabelsAreAccepted()
        {
            //2001:db8::1 as RFC 5782 nibble form under dnsbl.example
            string qname = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.dnsbl.example";
            Assert.True(DnsBlockList.App.TryParseDnsblDomain(qname, "dnsbl.example", out IPAddress address, out _));
            Assert.Equal(IPAddress.Parse("2001:db8::1"), address);
        }

        [Fact]
        public void MultiCharacterIpv6NibbleLabelsAreNotParsedAsAnAddress()
        {
            string qname = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.ff.dnsbl.example";
            Assert.True(DnsBlockList.App.TryParseDnsblDomain(qname, "dnsbl.example", out IPAddress address, out string domain));
            Assert.Null(address);
            Assert.NotNull(domain);
        }
    }
}
