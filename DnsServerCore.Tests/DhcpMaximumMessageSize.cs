using System.Collections.Generic;
using System.Net;
using DnsServerCore.Dhcp;
using DnsServerCore.Dhcp.Options;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class DhcpMaximumMessageSize
    {
        [Fact]
        public void MissingOptionFiftySevenDefaultsTo576()
        {
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ]);

            Assert.Equal((ushort)576, DhcpServer.GetClientMaximumMessageSize(request));
        }

        [Fact]
        public void OversizedReplyIsDetectedAgainstTheClientLimit()
        {
            List<DhcpOption> options = [
                new DhcpMessageTypeOption(DhcpMessageType.Offer),
                new ServerIdentifierOption(IPAddress.Parse("192.0.2.1")),
                DhcpOption.CreateEndOption()
            ];

            //inflate the option list past a tiny client maximum
            for (int i = 0; i < 40; i++)
                options.Insert(options.Count - 1, new HostNameOption(new string('x', 20) + i));

            DhcpMessage response = new DhcpMessage(DhcpMessageOpCode.BootReply, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Parse("192.0.2.10"), IPAddress.Any, IPAddress.Any, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, options);

            Assert.True(DhcpServer.ReplyExceedsClientMaximum(response, 300));
            Assert.False(DhcpServer.ReplyExceedsClientMaximum(response, 4096));
        }
    }
}
