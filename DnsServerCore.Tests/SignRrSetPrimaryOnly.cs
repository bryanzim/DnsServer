using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class SignRrSetPrimaryOnly : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public SignRrSetPrimaryOnly(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task SecondaryZonesRefuseToSign()
        {
            const string zone = "sign-secondary.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            Assert.NotNull(info);

            DnsResourceRecord soa = info.ApexZone.GetRecords(DnsResourceRecordType.SOA)[0];
            DnsServerException ex = Assert.Throws<DnsServerException>(() => info.ApexZone.SignRRSet([soa]));
            Assert.Contains("primary", ex.Message, System.StringComparison.OrdinalIgnoreCase);
        }
    }
}
