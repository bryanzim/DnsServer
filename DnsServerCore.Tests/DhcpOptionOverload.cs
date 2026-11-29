using System.IO;
using System.Net;
using System.Text;
using DnsServerCore.Dhcp;
using DnsServerCore.Dhcp.Options;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class DhcpOptionOverload
    {
        [Fact]
        public void OptionOverloadInTheFileFieldIsParsed()
        {
            using MemoryStream stream = new MemoryStream();
            WriteBootRequestHeader(stream, out byte[] xid, out byte[] secs, out byte[] chaddr);

            //sname empty
            stream.Write(new byte[64]);

            //file field overloaded with HostName + End
            byte[] file = new byte[128];
            using (MemoryStream fileStream = new MemoryStream(file))
            {
                new HostNameOption("overload-host").WriteTo(fileStream);
                DhcpOption.CreateEndOption().WriteTo(fileStream);
            }
            stream.Write(file);

            //options: magic cookie + OptionOverload(file) + End
            stream.Write(new byte[] { 99, 130, 83, 99 });
            new OptionOverloadOption(OptionOverloadValue.FileFieldUsed).WriteTo(stream);
            new DhcpMessageTypeOption(DhcpMessageType.Discover).WriteTo(stream);
            DhcpOption.CreateEndOption().WriteTo(stream);

            stream.Position = 0;
            DhcpMessage message = new DhcpMessage(stream);

            Assert.NotNull(message.HostName);
            Assert.Equal("overload-host", message.HostName.HostName);
            Assert.True(string.IsNullOrEmpty(message.BootFileName));
        }

        static void WriteBootRequestHeader(MemoryStream stream, out byte[] xid, out byte[] secs, out byte[] chaddr)
        {
            stream.WriteByte((byte)DhcpMessageOpCode.BootRequest);
            stream.WriteByte((byte)DhcpMessageHardwareAddressType.Ethernet);
            stream.WriteByte(6);
            stream.WriteByte(0);

            xid = [1, 2, 3, 4];
            stream.Write(xid);

            secs = [0, 0];
            stream.Write(secs);
            stream.Write(new byte[] { 0, 0 }); //flags

            stream.Write(IPAddress.Any.GetAddressBytes());
            stream.Write(IPAddress.Any.GetAddressBytes());
            stream.Write(IPAddress.Any.GetAddressBytes());
            stream.Write(IPAddress.Any.GetAddressBytes());

            chaddr = new byte[16];
            byte[] mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
            mac.CopyTo(chaddr, 0);
            stream.Write(chaddr);
        }
    }
}
