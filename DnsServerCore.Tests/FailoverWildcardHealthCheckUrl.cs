using Xunit;

namespace DnsServerCore.Tests
{
    // Wildcard Failover APP records must not spawn one HTTP(S) monitor per query name.
    public sealed class FailoverWildcardHealthCheckUrl
    {
        [Fact]
        public void WildcardUsesConfiguredNameNotQueryName()
        {
            Assert.Equal("fail.example", Failover.Address.GetHealthCheckHost("a.fail.example", "*.fail.example"));
            Assert.Equal("fail.example", Failover.Address.GetHealthCheckHost("h/admin/x.fail.example", "*.fail.example"));
            Assert.Equal("https://fail.example/", Failover.Address.BuildDefaultHealthCheckUrl(true, "a.fail.example", "*.fail.example").AbsoluteUri);
            Assert.Equal("http://fail.example/", Failover.Address.BuildDefaultHealthCheckUrl(false, "b.fail.example", "*.fail.example").AbsoluteUri);
        }

        [Fact]
        public void NonWildcardKeepsQueryName()
        {
            Assert.Equal("www.fail.example", Failover.Address.GetHealthCheckHost("www.fail.example", "www.fail.example"));
            Assert.Equal("https://www.fail.example/", Failover.Address.BuildDefaultHealthCheckUrl(true, "www.fail.example", "www.fail.example").AbsoluteUri);
        }

        [Fact]
        public void DistinctWildcardQueriesShareOneUrl()
        {
            System.Uri first = Failover.Address.BuildDefaultHealthCheckUrl(true, "one.fail.example", "*.fail.example");
            System.Uri second = Failover.Address.BuildDefaultHealthCheckUrl(true, "two.fail.example", "*.fail.example");

            Assert.Equal(first.AbsoluteUri, second.AbsoluteUri);
        }
    }
}
