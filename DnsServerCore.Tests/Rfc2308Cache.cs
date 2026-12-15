using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class Rfc2308Cache : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc2308Cache(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Theory]
        [InlineData(2000, 1800, 1800, 200)]
        [InlineData(500, 1800, 300, 200)]
        [InlineData(100, 1800, 0, 100)]
        [InlineData(200, 1800, 0, 200)]
        [InlineData(0, 1800, 0, 0)]
        [InlineData(2000, 0, 0, 2000)]
        public void ServeStaleWaitLeavesBudgetBeforeClientTimeout(int clientTimeout, int maxWait, int expectedWait, int expectedRemaining)
        {
            DnsServer.GetServeStaleWaitIntervals(clientTimeout, maxWait, out int waitTimeout, out int remainingTimeout);

            Assert.Equal(expectedWait, waitTimeout);
            Assert.Equal(expectedRemaining, remainingTimeout);
            Assert.Equal(clientTimeout, waitTimeout + remainingTimeout);
        }

        [Fact]
        public void NegativeAnswerIsServedFromCache()
        {
            const string name = "gone.negative.example";
            DnsResourceRecord soa = new DnsResourceRecord("negative.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostadmin.negative.example", 1, 900, 300, 86400, 60));
            DnsDatagram response = Response(name, DnsResourceRecordType.A, DnsResponseCode.NxDomain, null, [soa]);

            _dns.Server.CacheZoneManager.CacheResponse(response);

            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false);
            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.NxDomain, cached.RCODE);
        }

        [Fact]
        public async Task StaleAnswerIsServedOnlyInsideTheWindow()
        {
            const string name = "www.stale.example";
            _dns.Server.CacheZoneManager.ServeStaleTtl = 3600;

            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 30, new DnsARecordData(IPAddress.Parse("192.0.2.60")));
            _dns.Server.CacheZoneManager.CacheResponse(Response(name, DnsResourceRecordType.A, DnsResponseCode.NoError, [address], null));

            List<DnsResourceRecord> stored = new List<DnsResourceRecord>();
            _dns.Server.CacheZoneManager.ListAllRecords(name, stored);
            Assert.NotEmpty(stored);

            foreach (DnsResourceRecord record in stored)
                record.ResetExpiry(0);

            await Task.Delay(100);

            DnsDatagram fresh = _dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false);
            Assert.Null(fresh);

            DnsDatagram stale = _dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), true);
            Assert.NotNull(stale);
            DnsResourceRecord answer = DnsTest.Find(stale.Answer, DnsResourceRecordType.A, name);
            Assert.NotNull(answer);
            Assert.Equal(IPAddress.Parse("192.0.2.60"), ((DnsARecordData)answer.RDATA).Address);
        }

        [Fact]
        public async Task StaleSecureAnswerClearsAuthenticData()
        {
            const string name = "www.stale-ad.example";
            _dns.Server.CacheZoneManager.ServeStaleTtl = 3600;

            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 30, new DnsARecordData(IPAddress.Parse("192.0.2.61")));
            DnsDatagram cached = Response(name, DnsResourceRecordType.A, DnsResponseCode.NoError, [address], null);
            cached.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            _dns.Server.CacheZoneManager.CacheResponse(cached);

            List<DnsResourceRecord> stored = new List<DnsResourceRecord>();
            _dns.Server.CacheZoneManager.ListAllRecords(name, stored);
            Assert.NotEmpty(stored);

            foreach (DnsResourceRecord record in stored)
                record.ResetExpiry(0);

            await Task.Delay(100);

            DnsDatagram request = DnssecQuestion(name, DnsResourceRecordType.A);
            Assert.Null(_dns.Server.CacheZoneManager.Query(request, false));

            DnsDatagram stale = _dns.Server.CacheZoneManager.Query(request, true, false, true);
            Assert.NotNull(stale);
            Assert.False(stale.AuthenticData);
            Assert.NotNull(DnsTest.Find(stale.Answer, DnsResourceRecordType.A, name));
            Assert.Contains(stale.EDNS.Options, option => option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR && ((EDnsExtendedDnsErrorOptionData)option.Data).InfoCode == EDnsExtendedDnsErrorCode.StaleAnswer);
        }

        [Fact]
        public void FreshSecureAnswerKeepsAuthenticData()
        {
            const string name = "www.fresh-ad.example";

            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.62")));
            DnsDatagram cached = Response(name, DnsResourceRecordType.A, DnsResponseCode.NoError, [address], null);
            cached.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            _dns.Server.CacheZoneManager.CacheResponse(cached);

            DnsDatagram fresh = _dns.Server.CacheZoneManager.Query(DnssecQuestion(name, DnsResourceRecordType.A), false);
            Assert.NotNull(fresh);
            Assert.True(fresh.AuthenticData);
        }

        [Fact]
        public void FailureAnswerIsServedFromCache()
        {
            const string name = "broken.failure.example";
            _dns.Server.CacheZoneManager.CacheResponse(Response(name, DnsResourceRecordType.A, DnsResponseCode.ServerFailure, null, null));

            DnsDatagram cached = _dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false);
            Assert.NotNull(cached);
            Assert.Equal(DnsResponseCode.ServerFailure, cached.RCODE);
        }

        [Fact]
        public void CachedNodataForOneTypeDoesNotHideAnotherType()
        {
            const string name = "dual-type.nodata-cache.example";
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.63")));
            DnsResourceRecord soa = new DnsResourceRecord("nodata-cache.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostadmin.nodata-cache.example", 1, 900, 300, 86400, 60));
            _dns.Server.CacheZoneManager.CacheResponse(Response(name, DnsResourceRecordType.A, DnsResponseCode.NoError, [address], null));
            _dns.Server.CacheZoneManager.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.AAAA, DnsClass.IN)], null, [soa]));

            DnsDatagram cachedA = _dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false);
            Assert.NotNull(cachedA);
            Assert.Equal(DnsResponseCode.NoError, cachedA.RCODE);
            Assert.NotNull(DnsTest.Find(cachedA.Answer, DnsResourceRecordType.A, name));

            DnsDatagram cachedAaaa = _dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.AAAA), false);
            Assert.NotNull(cachedAaaa);
            Assert.Equal(DnsResponseCode.NoError, cachedAaaa.RCODE);
            Assert.Null(DnsTest.Find(cachedAaaa.Answer, DnsResourceRecordType.AAAA));
            Assert.NotNull(DnsTest.Find(cachedAaaa.Authority, DnsResourceRecordType.SOA, "nodata-cache.example"));
        }

        [Fact]
        public async Task StaleNxDomainAnswerAddsExtendedDnsError()
        {
            const string name = "gone.stale-nx.example";
            _dns.Server.CacheZoneManager.ServeStaleTtl = 3600;
            DnsResourceRecord soa = new DnsResourceRecord("stale-nx.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.example", "hostadmin.stale-nx.example", 1, 900, 300, 86400, 60));
            _dns.Server.CacheZoneManager.CacheResponse(Response(name, DnsResourceRecordType.A, DnsResponseCode.NxDomain, null, [soa]));

            List<DnsResourceRecord> stored = new List<DnsResourceRecord>();
            _dns.Server.CacheZoneManager.ListAllRecords(name, stored);
            Assert.NotEmpty(stored);

            foreach (DnsResourceRecord record in stored)
                record.ResetExpiry(0);

            await Task.Delay(100);

            Assert.Null(_dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false));

            DnsDatagram stale = _dns.Server.CacheZoneManager.Query(DnssecQuestion(name, DnsResourceRecordType.A), true);
            Assert.NotNull(stale);
            Assert.Equal(DnsResponseCode.NxDomain, stale.RCODE);
            Assert.NotNull(stale.EDNS);
            Assert.Contains(stale.EDNS.Options, option => option.Code == EDnsOptionCode.EXTENDED_DNS_ERROR && ((EDnsExtendedDnsErrorOptionData)option.Data).InfoCode == EDnsExtendedDnsErrorCode.StaleNxDomainAnswer);
        }

        [Fact]
        public async Task ExpiredFailureCacheIsNotServedStale()
        {
            const string name = "broken.stale-failure.example";
            _dns.Server.CacheZoneManager.ServeStaleTtl = 3600;
            _dns.Server.CacheZoneManager.CacheResponse(Response(name, DnsResourceRecordType.A, DnsResponseCode.ServerFailure, null, null));

            List<DnsResourceRecord> stored = new List<DnsResourceRecord>();
            _dns.Server.CacheZoneManager.ListAllRecords(name, stored);
            Assert.NotEmpty(stored);

            foreach (DnsResourceRecord record in stored)
                record.ResetExpiry(0);

            await Task.Delay(100);

            Assert.Null(_dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false));
            Assert.Null(_dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), true));
        }

        [Fact]
        public async Task WaitThenServeStaleReturnsCachedAnswerWhileResolverIsSlow()
        {
            //RFC 8767: after the short wait budget, serve stale while recursion continues
            const string name = "www.wait-stale.example";
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            Task serve = ServeDelayedAsync(listener, TimeSpan.FromSeconds(5), cts.Token);

            bool previousServeStale = _dns.Server.ServeStale;
            int previousMaxWait = _dns.Server.ServeStaleMaxWaitTime;
            int previousRetries = _dns.Server.ForwarderRetries;
            int previousTimeout = _dns.Server.ForwarderTimeout;
            IReadOnlyList<NameServerAddress> previousForwarders = _dns.Server.Forwarders;
            uint previousServeStaleTtl = _dns.Server.CacheZoneManager.ServeStaleTtl;

            _dns.Server.ServeStale = true;
            _dns.Server.ServeStaleMaxWaitTime = 300;
            _dns.Server.ForwarderRetries = 1;
            _dns.Server.ForwarderTimeout = 8000;
            _dns.Server.Forwarders = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port))];
            _dns.Server.CacheZoneManager.ServeStaleTtl = 3600;

            try
            {
                DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 30, new DnsARecordData(IPAddress.Parse("192.0.2.60")));
                _dns.Server.CacheZoneManager.CacheResponse(Response(name, DnsResourceRecordType.A, DnsResponseCode.NoError, [address], null));

                List<DnsResourceRecord> stored = new List<DnsResourceRecord>();
                _dns.Server.CacheZoneManager.ListAllRecords(name, stored);
                Assert.NotEmpty(stored);
                foreach (DnsResourceRecord record in stored)
                    record.ResetExpiry(0);

                await Task.Delay(100);
                Assert.Null(_dns.Server.CacheZoneManager.Query(Question(name, DnsResourceRecordType.A), false));

                DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)]);
                DnsDatagram response = await _dns.Server.DirectQueryAsync(request, 5000);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                DnsResourceRecord answer = DnsTest.Find(response.Answer, DnsResourceRecordType.A, name);
                Assert.NotNull(answer);
                Assert.Equal(IPAddress.Parse("192.0.2.60"), ((DnsARecordData)answer.RDATA).Address);
            }
            finally
            {
                _dns.Server.ServeStale = previousServeStale;
                _dns.Server.ServeStaleMaxWaitTime = previousMaxWait;
                _dns.Server.ForwarderRetries = previousRetries;
                _dns.Server.ForwarderTimeout = previousTimeout;
                _dns.Server.Forwarders = previousForwarders;
                _dns.Server.CacheZoneManager.ServeStaleTtl = previousServeStaleTtl;
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        static async Task ServeDelayedAsync(Socket listener, TimeSpan delay, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[512];
            while (!cancellationToken.IsCancellationRequested)
            {
                SocketReceiveFromResult received;
                try
                {
                    received = await listener.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                await Task.Delay(delay, cancellationToken);

                DnsDatagram request;
                using (MemoryStream stream = new MemoryStream(buffer, 0, received.ReceivedBytes))
                    request = DnsDatagram.ReadFrom(stream);

                DnsResourceRecord answer = new DnsResourceRecord(request.Question[0].Name, DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.99")));
                DnsDatagram response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, true, false, false, DnsResponseCode.NoError, request.Question, [answer]);
                using (MemoryStream stream = new MemoryStream(buffer))
                {
                    response.WriteTo(stream);
                    await listener.SendToAsync(new ArraySegment<byte>(buffer, 0, (int)stream.Position), SocketFlags.None, received.RemoteEndPoint, cancellationToken);
                }
            }
        }

        static DnsDatagram Question(string name, DnsResourceRecordType type)
        {
            return new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)]);
        }

        static DnsDatagram DnssecQuestion(string name, DnsResourceRecordType type)
        {
            return new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
        }

        static DnsDatagram Response(string name, DnsResourceRecordType type, DnsResponseCode rcode, IReadOnlyList<DnsResourceRecord> answer, IReadOnlyList<DnsResourceRecord> authority)
        {
            return new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, true, false, false, rcode, [new DnsQuestionRecord(name, type, DnsClass.IN)], answer, authority);
        }
    }
}
