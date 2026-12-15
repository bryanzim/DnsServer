using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading.Tasks;
using DnsServerCore.Dhcp;
using DnsServerCore.Dhcp.Options;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 2131: Dynamic Host Configuration Protocol
    // https://www.rfc-editor.org/rfc/rfc2131
    public sealed class Rfc2131Dhcp : IDisposable
    {
        static readonly IPAddress ServerId = IPAddress.Parse("192.0.2.1");
        static readonly IPAddress Relay = IPAddress.Parse("192.0.2.1");
        static readonly byte[] MacA = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        static readonly byte[] MacB = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

        readonly string _folder;
        readonly LogManager _log;
        readonly DhcpServer _dhcp;
        readonly Scope _scope;

        public Rfc2131Dhcp()
        {
            _folder = Path.Combine(Path.GetTempPath(), "dhcp-silent-" + Guid.NewGuid().ToString("n"));
            Directory.CreateDirectory(_folder);
            Directory.CreateDirectory(Path.Combine(_folder, "scopes"));

            _log = new LogManager(true, _folder);
            _log.LoggingType = LoggingType.None;

            _dhcp = new DhcpServer(Path.Combine(_folder, "scopes"), _log);
            //disabled so AddScopeAsync does not bind UDP; SetInterfaceForTests supplies FindMatchingScopes state
            _scope = new Scope("Silent", false, IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.254"), IPAddress.Parse("255.255.255.0"), _log, _dhcp);
            _scope.LeaseTimeDays = 1;
            _scope.LeaseTimeHours = 0;
            _scope.LeaseTimeMinutes = 0;
            _scope.DomainName = "dhcp.example";
            _dhcp.AddScopeAsync(_scope).GetAwaiter().GetResult();
            _scope.SetInterfaceForTests(IPAddress.Any, -1);
            _scope.SetEnabled(true);
        }

        public void Dispose()
        {
            _dhcp.Dispose();
            _log.DisposeAsync().AsTask().GetAwaiter().GetResult();

            if (Directory.Exists(_folder))
                Directory.Delete(_folder, true);
        }

        [Fact]
        public void CreateReplyPreservesCiaddrAndGiaddrAndZerosSecs()
        {
            //RFC 2131 Table 3: server replies keep ciaddr/giaddr from the request; secs is always 0
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 12], DhcpMessageFlags.None, IPAddress.Parse("192.0.2.50"), IPAddress.Any, IPAddress.Any, IPAddress.Parse("192.0.2.1"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Request)
            ]);

            DhcpMessage ack = DhcpMessage.CreateReply(request, IPAddress.Parse("192.0.2.50"), IPAddress.Parse("192.0.2.2"), "ns.example", "boot.img", [
                new DhcpMessageTypeOption(DhcpMessageType.Ack),
                new IpAddressLeaseTimeOption(3600),
                new ServerIdentifierOption(IPAddress.Parse("192.0.2.2")),
                DhcpOption.CreateEndOption()
            ]);

            Assert.Equal(DhcpMessageOpCode.BootReply, ack.OpCode);
            Assert.Equal(IPAddress.Parse("192.0.2.50"), ack.ClientIpAddress);
            Assert.Equal(IPAddress.Parse("192.0.2.50"), ack.YourClientIpAddress);
            Assert.Equal(IPAddress.Parse("192.0.2.2"), ack.NextServerIpAddress);
            Assert.Equal(IPAddress.Parse("192.0.2.1"), ack.RelayAgentIpAddress);
            Assert.Equal([0, 0], ack.SecondsElapsed);
            Assert.Equal(request.TransactionId, ack.TransactionId);
            Assert.Equal(request.Flags, ack.Flags);
            Assert.Equal("ns.example", ack.ServerHostName);
            Assert.Equal("boot.img", ack.BootFileName);
        }

        [Fact]
        public void ClientIdentifierFallsBackToHardwareAddress()
        {
            byte[] mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
            DhcpMessage withoutOption = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, mac, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ]);

            ClientIdentifierOption fromHardware = withoutOption.GetClientIdentifier(false);
            Assert.Equal((byte)DhcpMessageHardwareAddressType.Ethernet, fromHardware.Type);
            Assert.Equal(mac, fromHardware.Identifier);

            DhcpMessage withOption = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, mac, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover),
                new ClientIdentifierOption(0, [9, 8, 7, 6])
            ]);

            Assert.Equal([9, 8, 7, 6], withOption.GetClientIdentifier(false).Identifier);
            Assert.Equal(mac, withOption.GetClientIdentifier(true).Identifier);
        }

        [Fact]
        public void RoundTripParsesLeaseAndRequestOptions()
        {
            using MemoryStream stream = new MemoryStream();
            WriteBootRequestHeader(stream);

            stream.Write(new byte[64]); //sname
            stream.Write(new byte[128]); //file
            stream.Write(new byte[] { 99, 130, 83, 99 }); //magic cookie

            new DhcpMessageTypeOption(DhcpMessageType.Request).WriteTo(stream);
            new RequestedIpAddressOption(IPAddress.Parse("192.0.2.80")).WriteTo(stream);
            new ParameterRequestListOption([DhcpOptionCode.SubnetMask, DhcpOptionCode.Router, DhcpOptionCode.DomainNameServer]).WriteTo(stream);
            new IpAddressLeaseTimeOption(7200).WriteTo(stream);
            new MaximumDhcpMessageSizeOption(1500).WriteTo(stream);
            DhcpOption.CreateEndOption().WriteTo(stream);

            stream.Position = 0;
            DhcpMessage message = new DhcpMessage(stream);

            Assert.Equal(DhcpMessageType.Request, message.DhcpMessageType.Type);
            Assert.Equal(IPAddress.Parse("192.0.2.80"), message.RequestedIpAddress.Address);
            Assert.Equal([DhcpOptionCode.SubnetMask, DhcpOptionCode.Router, DhcpOptionCode.DomainNameServer], message.ParameterRequestList.OptionCodes);
            Assert.Equal(1500u, message.MaximumDhcpMessageSize.Length);
            Assert.Equal((ushort)1500, DhcpServer.GetClientMaximumMessageSize(message));

            IpAddressLeaseTimeOption lease = Assert.Single(message.Options, option => option.Code == DhcpOptionCode.IpAddressLeaseTime) as IpAddressLeaseTimeOption;
            Assert.NotNull(lease);
            Assert.Equal(7200u, lease.LeaseTime);
        }

        [Fact]
        public void ClientFullIdentifierPrefersFqdnThenHostName()
        {
            byte[] mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

            DhcpMessage withFqdn = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, mac, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Inform),
                new HostNameOption("ignored-host"),
                new ClientFullyQualifiedDomainNameOption(ClientFullyQualifiedDomainNameFlags.None, 0, 0, "pc.dhcp.example")
            ]);
            Assert.Equal("pc.dhcp.example [AA-BB-CC-DD-EE-FF]", withFqdn.GetClientFullIdentifier());

            DhcpMessage withHost = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, mac, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover),
                new HostNameOption("laptop")
            ]);
            Assert.Equal("laptop [AA-BB-CC-DD-EE-FF]", withHost.GetClientFullIdentifier());

            DhcpMessage hardwareOnly = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Any, mac, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ]);
            Assert.Equal("[AA-BB-CC-DD-EE-FF]", hardwareOnly.GetClientFullIdentifier());
        }

        [Fact]
        public async Task UnknownClientInitRebootRequestIsSilent()
        {
            //RFC 2131 §4.3.2: server has no record of this client and the address is on-network → MUST remain silent
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Parse("192.0.2.1"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new RequestedIpAddressOption(IPAddress.Parse("192.0.2.80"))
            ]);

            Assert.Null(await ProcessAsync(request));
        }

        [Fact]
        public async Task SelectingRequestMissingRequestedIpIsSilent()
        {
            //RFC 2131: SELECTING clients MUST include requested-IP; missing → do nothing
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Parse("192.0.2.1"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(IPAddress.Parse("192.0.2.1"))
            ]);

            Assert.Null(await ProcessAsync(request));
        }

        [Fact]
        public async Task DeclineMissingRequiredOptionsIsSilent()
        {
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, IPAddress.Parse("192.0.2.1"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Decline)
            ]);

            Assert.Null(await ProcessAsync(request));
        }

        [Fact]
        public async Task ReleaseMissingServerIdentifierIsSilent()
        {
            DhcpMessage request = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Parse("192.0.2.50"), IPAddress.Any, IPAddress.Any, IPAddress.Parse("192.0.2.1"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Release)
            ]);

            Assert.Null(await ProcessAsync(request));
        }

        #region RFC 2131 §4.3 positive paths

        [Fact]
        public async Task DiscoverReturnsOfferWithYiaddrServerIdLeaseAndTimers()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 4]);

            Assert.Equal(DhcpMessageType.Offer, offer.DhcpMessageType.Type);
            Assert.False(offer.YourClientIpAddress.Equals(IPAddress.Any));
            Assert.True(_scope.IsAddressInRange(offer.YourClientIpAddress));
            Assert.Equal(ServerId, Option<ServerIdentifierOption>(offer).Address);
            Assert.Equal(86400u, Option<IpAddressLeaseTimeOption>(offer).LeaseTime);
            Assert.Equal(43200u, Option<RenewalTimeValueOption>(offer).T1Interval);
            Assert.Equal(75600u, Option<RebindingTimeValueOption>(offer).T2Interval);
        }

        [Fact]
        public async Task SelectingRequestAcksOfferedAddress()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 10]);
            DhcpMessage ack = await ProcessAsync(Request(MacA, [1, 2, 3, 11], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(offer.YourClientIpAddress)
            ]));

            Assert.NotNull(ack);
            Assert.Equal(DhcpMessageType.Ack, ack.DhcpMessageType.Type);
            Assert.Equal(offer.YourClientIpAddress, ack.YourClientIpAddress);
            Assert.Equal(86400u, Option<IpAddressLeaseTimeOption>(ack).LeaseTime);
            Assert.Equal(43200u, Option<RenewalTimeValueOption>(ack).T1Interval);
            Assert.Equal(75600u, Option<RebindingTimeValueOption>(ack).T2Interval);
            Assert.NotNull(_scope.GetExistingLeaseOrOffer(ack));
        }

        [Fact]
        public async Task SelectingRequestWithWrongAddressIsNak()
        {
            await DiscoverAsync(MacA, [1, 2, 3, 20]);
            DhcpMessage nak = await ProcessAsync(Request(MacA, [1, 2, 3, 21], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(IPAddress.Parse("192.0.2.200"))
            ]));

            Assert.NotNull(nak);
            Assert.Equal(DhcpMessageType.Nak, nak.DhcpMessageType.Type);
            Assert.Equal(IPAddress.Any, nak.YourClientIpAddress);
            Assert.Equal(ServerId, Option<ServerIdentifierOption>(nak).Address);
        }

        [Fact]
        public async Task InitRebootRequestAcksExistingLease()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 30]);
            await ProcessAsync(Request(MacA, [1, 2, 3, 31], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(offer.YourClientIpAddress)
            ]));

            DhcpMessage ack = await ProcessAsync(Request(MacA, [1, 2, 3, 32], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new RequestedIpAddressOption(offer.YourClientIpAddress)
            ]));

            Assert.NotNull(ack);
            Assert.Equal(DhcpMessageType.Ack, ack.DhcpMessageType.Type);
            Assert.Equal(offer.YourClientIpAddress, ack.YourClientIpAddress);
        }

        [Fact]
        public async Task InitRebootRequestWithWrongAddressIsNak()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 40]);
            await ProcessAsync(Request(MacA, [1, 2, 3, 41], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(offer.YourClientIpAddress)
            ]));

            DhcpMessage nak = await ProcessAsync(Request(MacA, [1, 2, 3, 42], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new RequestedIpAddressOption(IPAddress.Parse("192.0.2.199"))
            ]));

            Assert.NotNull(nak);
            Assert.Equal(DhcpMessageType.Nak, nak.DhcpMessageType.Type);
        }

        [Fact]
        public async Task RenewRequestExtendsLease()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 50]);
            await ProcessAsync(Request(MacA, [1, 2, 3, 51], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(offer.YourClientIpAddress)
            ]));

            DhcpMessage renew = await ProcessAsync(Request(MacA, [1, 2, 3, 52], offer.YourClientIpAddress, [
                new DhcpMessageTypeOption(DhcpMessageType.Request)
            ]));

            Assert.NotNull(renew);
            Assert.Equal(DhcpMessageType.Ack, renew.DhcpMessageType.Type);
            Assert.Equal(offer.YourClientIpAddress, renew.YourClientIpAddress);
            Assert.Equal(86400u, Option<IpAddressLeaseTimeOption>(renew).LeaseTime);
        }

        [Fact]
        public async Task RebindRequestWithUnknownClientIsNak()
        {
            DhcpMessage nak = await ProcessAsync(Request(MacB, [1, 2, 3, 60], IPAddress.Parse("192.0.2.88"), [
                new DhcpMessageTypeOption(DhcpMessageType.Request)
            ]));

            Assert.NotNull(nak);
            Assert.Equal(DhcpMessageType.Nak, nak.DhcpMessageType.Type);
        }

        [Fact]
        public async Task DeclineBlocksAddressFromLaterOffers()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 70]);
            IPAddress declined = offer.YourClientIpAddress;

            Assert.Null(await ProcessAsync(Request(MacA, [1, 2, 3, 71], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Decline),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(declined)
            ])));

            DhcpMessage next = await DiscoverAsync(MacB, [1, 2, 3, 72]);
            Assert.NotEqual(declined, next.YourClientIpAddress);
        }

        [Fact]
        public async Task ReleaseRemovesCommittedLease()
        {
            DhcpMessage offer = await DiscoverAsync(MacA, [1, 2, 3, 80]);
            DhcpMessage ack = await ProcessAsync(Request(MacA, [1, 2, 3, 81], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Request),
                new ServerIdentifierOption(ServerId),
                new RequestedIpAddressOption(offer.YourClientIpAddress)
            ]));
            Assert.NotNull(_scope.GetExistingLeaseOrOffer(ack));

            Assert.Null(await ProcessAsync(Request(MacA, [1, 2, 3, 82], offer.YourClientIpAddress, [
                new DhcpMessageTypeOption(DhcpMessageType.Release),
                new ServerIdentifierOption(ServerId)
            ])));

            Assert.Null(_scope.GetExistingLeaseOrOffer(Request(MacA, [1, 2, 3, 83], offer.YourClientIpAddress, [
                new DhcpMessageTypeOption(DhcpMessageType.Inform)
            ])));
        }

        [Fact]
        public async Task InformReturnsAckWithoutLeaseTimers()
        {
            DhcpMessage inform = await ProcessAsync(Request(MacA, [1, 2, 3, 90], IPAddress.Parse("192.0.2.50"), [
                new DhcpMessageTypeOption(DhcpMessageType.Inform)
            ]));

            Assert.NotNull(inform);
            Assert.Equal(DhcpMessageType.Ack, inform.DhcpMessageType.Type);
            Assert.Equal(IPAddress.Any, inform.YourClientIpAddress);
            Assert.Equal(ServerId, Option<ServerIdentifierOption>(inform).Address);
            Assert.Null(inform.Options.FirstOrDefault(option => option.Code == DhcpOptionCode.IpAddressLeaseTime));
            Assert.Null(inform.Options.FirstOrDefault(option => option.Code == DhcpOptionCode.RenewalTimeValue));
            Assert.Null(inform.Options.FirstOrDefault(option => option.Code == DhcpOptionCode.RebindingTimeValue));
        }

        #endregion

        #region DHCP extras (option 55 / 57 / 81 / pool)

        [Fact]
        public async Task ParameterRequestListFiltersOfferOptions()
        {
            DhcpMessage offer = await ProcessAsync(Request(MacA, [1, 2, 3, 100], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover),
                new ParameterRequestListOption([DhcpOptionCode.SubnetMask])
            ]));

            Assert.NotNull(offer);
            Assert.Contains(offer.Options, option => option.Code == DhcpOptionCode.SubnetMask);
            Assert.DoesNotContain(offer.Options, option => option.Code == DhcpOptionCode.BroadcastAddress);
            Assert.DoesNotContain(offer.Options, option => option.Code == DhcpOptionCode.DomainName);
        }

        [Fact]
        public void MaximumMessageSizeFloorsAt576()
        {
            DhcpMessage without = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, Relay, MacA, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ]);
            Assert.Equal((ushort)576, DhcpServer.GetClientMaximumMessageSize(without));

            DhcpMessage with = new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, [1, 2, 3, 4], [0, 0], DhcpMessageFlags.None, IPAddress.Any, IPAddress.Any, IPAddress.Any, Relay, MacA, null, null, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover),
                new MaximumDhcpMessageSizeOption(1500)
            ]);
            Assert.Equal((ushort)1500, DhcpServer.GetClientMaximumMessageSize(with));
        }

        [Fact]
        public async Task ClientFqdnOptionEchoesServerOverrideFlags()
        {
            DhcpMessage offer = await ProcessAsync(Request(MacA, [1, 2, 3, 110], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover),
                new ClientFullyQualifiedDomainNameOption(ClientFullyQualifiedDomainNameFlags.ShouldUpdateDns, 0, 0, "pc.dhcp.example"),
                new ParameterRequestListOption([DhcpOptionCode.SubnetMask, DhcpOptionCode.ClientFullyQualifiedDomainName])
            ]));

            Assert.NotNull(offer);
            ClientFullyQualifiedDomainNameOption fqdn = Option<ClientFullyQualifiedDomainNameOption>(offer);
            Assert.True(fqdn.Flags.HasFlag(ClientFullyQualifiedDomainNameFlags.ShouldUpdateDns) || fqdn.Flags.HasFlag(ClientFullyQualifiedDomainNameFlags.OverrideByServer) || fqdn.Flags.HasFlag(ClientFullyQualifiedDomainNameFlags.NoDnsUpdate));
            Assert.False(string.IsNullOrWhiteSpace(fqdn.DomainName));
        }

        [Fact]
        public async Task ExhaustedPoolDiscoverIsSilent()
        {
            string folder = Path.Combine(Path.GetTempPath(), "dhcp-pool-" + Guid.NewGuid().ToString("n"));
            Directory.CreateDirectory(folder);
            LogManager log = new LogManager(true, folder);
            log.LoggingType = LoggingType.None;
            using DhcpServer dhcp = new DhcpServer(folder, log);
            Scope tiny = new Scope("Tiny", false, IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.11"), IPAddress.Parse("255.255.255.0"), log, dhcp);
            await dhcp.AddScopeAsync(tiny);
            tiny.SetInterfaceForTests(IPAddress.Any, -1);
            tiny.SetEnabled(true);

            IPPacketInformation packet = PacketInfo(ServerId);
            IPEndPoint remote = new IPEndPoint(IPAddress.Parse("192.0.2.50"), 68);
            byte[] macC = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

            DhcpMessage first = await dhcp.ProcessDhcpMessageForTestsAsync(Request(MacA, [9, 9, 9, 1], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ], tinyMac: MacA), remote, packet);
            Assert.NotNull(first);

            DhcpMessage second = await dhcp.ProcessDhcpMessageForTestsAsync(Request(MacB, [9, 9, 9, 2], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ], tinyMac: MacB), remote, packet);
            Assert.NotNull(second);

            DhcpMessage third = await dhcp.ProcessDhcpMessageForTestsAsync(Request(macC, [9, 9, 9, 3], IPAddress.Any, [
                new DhcpMessageTypeOption(DhcpMessageType.Discover)
            ], tinyMac: macC), remote, packet);
            Assert.Null(third);

            await log.DisposeAsync();
            if (Directory.Exists(folder))
                Directory.Delete(folder, true);
        }

        #endregion

        Task<DhcpMessage> DiscoverAsync(byte[] mac, byte[] xid)
        {
            return ProcessAsync(Request(mac, xid, IPAddress.Any, [new DhcpMessageTypeOption(DhcpMessageType.Discover)], tinyMac: mac));
        }

        [Fact(Skip = "RFC 2131 SHOULD unicast OFFER/ACK when BROADCAST is clear and giaddr/ciaddr are zero is not implemented: ProcessDhcpRequestAsync always broadcasts that case because link-layer unicast to chaddr is unsupported.")]
        public void OfferAckUnicastWhenBroadcastClearedAndGiaddrCiaddrZero()
        {
        }

        Task<DhcpMessage> ProcessAsync(DhcpMessage request)
        {
            //relay-matched scopes use InterfaceAddress=Any; packet Address becomes ServerIdentifier
            return _dhcp.ProcessDhcpMessageForTestsAsync(request, new IPEndPoint(IPAddress.Parse("192.0.2.50"), 68), PacketInfo(ServerId));
        }

        static DhcpMessage Request(byte[] mac, byte[] xid, IPAddress ciaddr, IReadOnlyCollection<DhcpOption> options, byte[] tinyMac = null)
        {
            return new DhcpMessage(DhcpMessageOpCode.BootRequest, DhcpMessageHardwareAddressType.Ethernet, xid, [0, 0], DhcpMessageFlags.None, ciaddr, IPAddress.Any, IPAddress.Any, Relay, tinyMac ?? mac, null, null, options);
        }

        static T Option<T>(DhcpMessage message) where T : DhcpOption
        {
            return Assert.IsType<T>(Assert.Single(message.Options, option => option is T));
        }

        static IPPacketInformation PacketInfo(IPAddress address)
        {
            return (IPPacketInformation)Activator.CreateInstance(typeof(IPPacketInformation), BindingFlags.Instance | BindingFlags.NonPublic, null, [address, 0], null);
        }

        static void WriteBootRequestHeader(MemoryStream stream)
        {
            stream.WriteByte((byte)DhcpMessageOpCode.BootRequest);
            stream.WriteByte((byte)DhcpMessageHardwareAddressType.Ethernet);
            stream.WriteByte(6);
            stream.WriteByte(0);
            stream.Write([1, 2, 3, 4]); //xid
            stream.Write([0, 0]); //secs
            stream.Write([0, 0]); //flags
            stream.Write(IPAddress.Any.GetAddressBytes());
            stream.Write(IPAddress.Any.GetAddressBytes());
            stream.Write(IPAddress.Any.GetAddressBytes());
            stream.Write(IPAddress.Any.GetAddressBytes());

            byte[] chaddr = new byte[16];
            byte[] mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
            mac.CopyTo(chaddr, 0);
            stream.Write(chaddr);
        }
    }
}
