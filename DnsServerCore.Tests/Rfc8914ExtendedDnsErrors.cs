using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 8914: Extended DNS Errors
    // https://www.rfc-editor.org/rfc/rfc8914
    public sealed class Rfc8914ExtendedDnsErrors : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc8914ExtendedDnsErrors(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Theory]
        [InlineData(DnsResourceRecordType.FWD)]
        [InlineData(DnsResourceRecordType.APP)]
        public async Task UnsupportedQueryTypeEmitsNotSupported(DnsResourceRecordType type)
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("ede-ns.example", type, DnsClass.IN)], udpPayloadSize: 1232);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.Equal(EDnsExtendedDnsErrorCode.NotSupported, FindEde(response).InfoCode);
        }

        [Theory]
        [InlineData(DnsResourceRecordType.OPT)]
        [InlineData(DnsResourceRecordType.TSIG)]
        public async Task MetaQueryTypeEmitsInvalidQueryType(DnsResourceRecordType type)
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("ede-meta.example", type, DnsClass.IN)], udpPayloadSize: 1232);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
            Assert.Equal(EDnsExtendedDnsErrorCode.InvalidQueryType, FindEde(response).InfoCode);
        }

        // Filtered EDE from DnsRebindingProtection is covered in DnsRebindingAdClear.FilteredPrivateAddressClearsAuthenticData.

        [Fact]
        public async Task BlockedAnswerEmitsBlocked()
        {
            const string name = "ads.ede-block.example";
            bool previousBlocking = _dns.Server.EnableBlocking;
            bool previousReport = _dns.Server.AllowTxtBlockingReport;
            _dns.Server.EnableBlocking = true;
            _dns.Server.AllowTxtBlockingReport = true;
            _dns.Server.BlockedZoneManager.BlockZone(name);

            try
            {
                DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsServerResponseType.Blocked, response.Tag);
                Assert.Equal(EDnsExtendedDnsErrorCode.Blocked, FindEde(response).InfoCode);
            }
            finally
            {
                _dns.Server.BlockedZoneManager.DeleteZone(name);
                _dns.Server.EnableBlocking = previousBlocking;
                _dns.Server.AllowTxtBlockingReport = previousReport;
            }
        }

        [Fact]
        public async Task ForwarderWithoutDnssecValidationEmitsNegativeTrustAnchor()
        {
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            Task serve = ServeNoErrorAsync(listener, cts.Token);

            const string zone = "ede-nta.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateForwarderZone(zone, DnsTransportProtocol.Udp, "127.0.0.1:" + port, false, DnsForwarderRecordProxyType.NoProxy, null, 0, null, null, "nta-comment"));

            DnsResourceRecord fwd = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.FWD));
            Assert.False(((DnsForwarderRecordData)fwd.RDATA).DnssecValidation);

            try
            {
                DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.NotNull(response);
                Assert.NotNull(response.EDNS);
                Assert.Equal(EDnsExtendedDnsErrorCode.NegativeTrustAnchor, FindEde(response).InfoCode);
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        static EDnsExtendedDnsErrorOptionData FindEde(DnsDatagram response)
        {
            Assert.NotNull(response.EDNS);
            EDnsOption option = Assert.Single(response.EDNS.Options, o => o.Code == EDnsOptionCode.EXTENDED_DNS_ERROR);
            return Assert.IsType<EDnsExtendedDnsErrorOptionData>(option.Data);
        }

        static async Task ServeNoErrorAsync(Socket listener, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[512];
            while (!cancellationToken.IsCancellationRequested)
            {
                SocketReceiveFromResult received = await listener.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), cancellationToken);
                DnsDatagram request;
                using (System.IO.MemoryStream stream = new System.IO.MemoryStream(buffer, 0, received.ReceivedBytes))
                    request = DnsDatagram.ReadFrom(stream);

                DnsResourceRecord answer = new DnsResourceRecord(request.Question[0].Name, DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.55")));
                DnsDatagram response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, false, DnsResponseCode.NoError, request.Question, [answer], udpPayloadSize: 1232);
                using (System.IO.MemoryStream stream = new System.IO.MemoryStream(buffer))
                {
                    response.WriteTo(stream);
                    await listener.SendToAsync(new ArraySegment<byte>(buffer, 0, (int)stream.Position), SocketFlags.None, received.RemoteEndPoint, cancellationToken);
                }
            }
        }
    }
}
