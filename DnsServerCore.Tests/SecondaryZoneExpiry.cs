using System;
using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 1034/1035: a secondary must stop answering after SOA EXPIRE.
    public sealed class SecondaryZoneExpiry : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public SecondaryZoneExpiry(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task SecondaryStopsAnsweringOnceSoaExpireHasPassed()
        {
            const string zone = "expired-secondary.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            Assert.NotNull(info);

            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            //simulate an active zone whose EXPIRE instant has already passed but the refresh timer has not run yet
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(-1), false);

            Assert.True(secondary.IsExpired);
            Assert.False(secondary.IsActive);

            DnsDatagram response = await _dns.QueryAsync(zone, DnsResourceRecordType.SOA);
            Assert.False(response.AuthoritativeAnswer, DnsTest.Describe(response));
            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
        }

        [Fact]
        public async Task StubStopsAnsweringOnceSoaExpireHasPassed()
        {
            const string zone = "expired-stub.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateStubZoneAsync(zone, [primary], true);
            Assert.NotNull(info);

            StubZone stub = Assert.IsType<StubZone>(info.ApexZone);
            stub.ConsumeRefreshTimerTriggeredForTests();
            //simulate an active stub whose EXPIRE instant has already passed but the refresh timer has not run yet
            stub.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(-1), false);

            Assert.True(stub.IsExpired);
            Assert.False(stub.IsActive);

            DnsDatagram response = await _dns.QueryAsync(zone, DnsResourceRecordType.SOA);
            Assert.False(response.AuthoritativeAnswer, DnsTest.Describe(response));
            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
        }
    }
}
