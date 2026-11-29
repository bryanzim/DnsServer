using System.Net;
using DnsServerCore.Dhcp;
using DnsServerCore.Dhcp.Options;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 2131 §4.3.2 / Table 3: DHCPNAK via a relay must set the broadcast bit and zero ciaddr/secs.
    public sealed class DhcpNakRelayBroadcast
    {
        [Fact]
        public void NakThroughRelaySetsBroadcastAndZerosClientFields()
        {
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 9], DhcpMessageFlags.None, IPAddress.Parse("192.0.2.50"), IPAddress.Any, IPAddress.Any, IPAddress.Parse("192.0.2.1"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Request)
            ]);

            DhcpMessage nak = DhcpMessage.CreateNakReply(request, [
                new DhcpMessageTypeOption(DhcpMessageType.Nak),
                new ServerIdentifierOption(IPAddress.Parse("192.0.2.2")),
                DhcpOption.CreateEndOption()
            ]);

            Assert.Equal(DhcpMessageFlags.Broadcast, nak.Flags & DhcpMessageFlags.Broadcast);
            Assert.Equal(IPAddress.Any, nak.ClientIpAddress);
            Assert.Equal(IPAddress.Any, nak.YourClientIpAddress);
            Assert.Equal([0, 0], nak.SecondsElapsed);
            Assert.Equal(IPAddress.Parse("192.0.2.1"), nak.RelayAgentIpAddress);
        }

        [Fact]
        public void NakWithoutRelayKeepsClientBroadcastFlag()
        {
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 9], DhcpMessageFlags.None, IPAddress.Parse("192.0.2.50"), IPAddress.Any, IPAddress.Any, IPAddress.Any, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Request)
            ]);

            DhcpMessage nak = DhcpMessage.CreateNakReply(request, [
                new DhcpMessageTypeOption(DhcpMessageType.Nak),
                DhcpOption.CreateEndOption()
            ]);

            Assert.Equal(DhcpMessageFlags.None, nak.Flags & DhcpMessageFlags.Broadcast);
            Assert.Equal(IPAddress.Any, nak.ClientIpAddress);
            Assert.Equal([0, 0], nak.SecondsElapsed);
        }

        [Fact]
        public void OfferReplyZerosSecondsElapsed()
        {
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 9], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ]);

            DhcpMessage offer = DhcpMessage.CreateReply(request, IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.1"), null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Offer),
                DhcpOption.CreateEndOption()
            ]);

            Assert.Equal([0, 0], offer.SecondsElapsed);
            Assert.Equal(IPAddress.Any, offer.ClientIpAddress);
        }
    }
}
