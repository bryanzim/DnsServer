using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class ConditionalForwarderCache : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ConditionalForwarderCache(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task DeeperCachedNsDoesNotBypassAConditionalForwarder()
        {
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource();
            Task serve = ServeServFailAsync(listener, cts.Token);

            const string zone = "fwd-cache.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateForwarderZone(zone, DnsTransportProtocol.Udp, "127.0.0.1:" + port, false, DnsForwarderRecordProxyType.NoProxy, null, 0, null, null, null));

            string child = "child." + zone;
            DnsResourceRecord cachedNs = new DnsResourceRecord(child, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example.net"));
            DnsDatagram cached = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + child, DnsResourceRecordType.A, DnsClass.IN)], null, [cachedNs]);
            _dns.Server.CacheZoneManager.CacheResponse(cached, false, zone);

            try
            {
                ResolverDnsCache resolver = new ResolverDnsCache(_dns.Server, true);
                DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + child, DnsResourceRecordType.A, DnsClass.IN)]);
                DnsDatagram response = await resolver.QueryAsync(request, false, true);

                Assert.NotNull(response);
                DnsResourceRecord authority = response.FindFirstAuthorityRecord();
                //forwarder path ran (SERVFAIL or empty) — must not surface the deeper cached NS
                if (authority is not null)
                    Assert.NotEqual(DnsResourceRecordType.NS, authority.Type);
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { }
            }
        }

        static async Task ServeServFailAsync(Socket listener, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[512];
            while (!cancellationToken.IsCancellationRequested)
            {
                SocketReceiveFromResult received = await listener.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), cancellationToken);
                DnsDatagram request;
                using (System.IO.MemoryStream stream = new System.IO.MemoryStream(buffer, 0, received.ReceivedBytes))
                    request = DnsDatagram.ReadFrom(stream);

                DnsDatagram response = new DnsDatagram(request.Identifier, true, request.OPCODE, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.ServerFailure, request.Question);
                using (System.IO.MemoryStream stream = new System.IO.MemoryStream(buffer))
                {
                    response.WriteTo(stream);
                    await listener.SendToAsync(new ArraySegment<byte>(buffer, 0, (int)stream.Position), SocketFlags.None, received.RemoteEndPoint, cancellationToken);
                }
            }
        }
    }
}
