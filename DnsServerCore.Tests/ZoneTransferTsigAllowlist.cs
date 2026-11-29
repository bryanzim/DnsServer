using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class ZoneTransferTsigAllowlist : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ZoneTransferTsigAllowlist(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task GlobalAllowlistStillRequiresPerZoneTsig()
        {
            const string zone = "xfr-tsig.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Deny;
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string> { "transfer-key" };

            IPAddress peer = IPAddress.Parse("192.0.2.60");
            _dns.Server.ZoneTransferAllowedNetworks = [NetworkAddress.Parse("192.0.2.60/32")];

            try
            {
                DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);
                DnsDatagram response = await _dns.Server.DirectQueryAsync(request, new IPEndPoint(peer, 53), 10000);

                Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            }
            finally
            {
                _dns.Server.ZoneTransferAllowedNetworks = null;
            }
        }
    }
}
