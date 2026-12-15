using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7314: Extension Mechanisms for DNS (EDNS) EXPIRE Option
    // https://www.rfc-editor.org/rfc/rfc7314
    public sealed class Rfc7314EdnsExpire : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc7314EdnsExpire(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task SecondarySoaQueryReturnsRemainingExpireNotSoaExpire()
        {
            const string zone = "edns-expire-secondary.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            DnsResourceRecord soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [soa, ns, soa]);

            DateTime expiry = DateTime.UtcNow.AddSeconds(3600);
            secondary.SetExpiryStateForTests(expiry, false);
            uint remaining = secondary.CurrentExpireValue;
            Assert.InRange(remaining, 3500u, 3600u);
            Assert.NotEqual(((DnsSOARecordData)soa.RDATA).Expire, remaining);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(response.EDNS);
            EDnsExpireOptionData expire = Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE).Data as EDnsExpireOptionData;
            Assert.NotNull(expire);
            Assert.NotNull(expire.Expire);
            Assert.InRange(expire.Expire.Value, remaining - 5u, remaining);
            Assert.NotEqual(((DnsSOARecordData)soa.RDATA).Expire, expire.Expire.Value);
        }

        [Fact]
        public async Task UpToDateRefreshKeepsMathMaxOfEdnsExpireAndCurrentExpire()
        {
            //RFC 7314: when the peer EXPIRE option is shorter than CurrentExpireValue, keep Math.Max
            const string zone = "edns-expire-max.example";

            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            DnsResourceRecord soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            const uint shortEdnsExpire = 120u;

            Task serve = ServeUpToDateSoaPrimaryAsync(listener, soa, shortEdnsExpire, cts.Token);

            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            DateTime idleDeadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < idleDeadline))
                await Task.Delay(50);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [soa, ns, soa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(3600), false);
            uint before = secondary.CurrentExpireValue;
            Assert.InRange(before, 3500u, 3600u);
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];

            secondary.TriggerRefresh(0);

            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            uint after = 0;
            while (DateTime.UtcNow < deadline)
            {
                if (!secondary.IsRefreshInProgressForTests)
                {
                    after = secondary.CurrentExpireValue;
                    //Math.Max kept the longer local remaining expiry (not the short EDNS value)
                    if (after >= before - 30u)
                        break;
                }

                await Task.Delay(50);
            }

            try
            {
                Assert.False(secondary.IsRefreshInProgressForTests);
                Assert.InRange(after, before - 60u, before + 5u);
                Assert.True(after > shortEdnsExpire + 60u, "Math.Max must retain CurrentExpireValue over a shorter EDNS EXPIRE");
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        [Fact]
        public async Task SerialChangeAxfrUsesMinEdnsExpireWithoutMathMax()
        {
            //RFC 7314: a transfer that changes the serial sets expiry to Min(EDNS EXPIRE, SOA EXPIRE), not Math.Max with remaining
            const string zone = "edns-expire-serial-change.example";
            const uint shortEdnsExpire = 120u;

            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord newSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));

            Task serve = ServeSerialChangeAxfrPrimaryAsync(listener, oldSoa, newSoa, ns, shortEdnsExpire, cts.Token);

            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            DateTime idleDeadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < idleDeadline))
                await Task.Delay(50);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [oldSoa, ns, oldSoa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(3600), false);
            uint before = secondary.CurrentExpireValue;
            Assert.InRange(before, 3500u, 3600u);
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];

            secondary.TriggerRefresh(0);

            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            uint after = 0;
            while (DateTime.UtcNow < deadline)
            {
                if (!secondary.IsRefreshInProgressForTests)
                {
                    after = secondary.CurrentExpireValue;
                    uint serial = ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial;
                    if ((serial == 2u) && (after <= shortEdnsExpire + 30u))
                        break;
                }

                await Task.Delay(50);
            }

            try
            {
                Assert.False(secondary.IsRefreshInProgressForTests);
                Assert.Equal(2u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
                Assert.InRange(after, shortEdnsExpire - 30u, shortEdnsExpire + 30u);
                Assert.True(after < before - 1000u, "Min(EDNS EXPIRE, SOA EXPIRE) must replace a longer remaining expiry when the serial changes");
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        [Fact]
        public async Task SecondaryZoneTransferResponsesEchoRemainingExpire()
        {
            const string zone = "edns-expire-xfr-out.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            DnsResourceRecord soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.55")));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [soa, ns, address, soa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(3600), false);
            uint remaining = secondary.CurrentExpireValue;
            Assert.InRange(remaining, 3500u, 3600u);

            info.ZoneTransfer = AuthZoneTransfer.Allow;
            DnsResourceRecord clientSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, soa.TTL, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            EDnsOption expireRequest = new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null));

            DnsDatagram axfrResponse = await _dns.QueryAsync(new DnsDatagram(2, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)], udpPayloadSize: 1232, options: [expireRequest]));
            Assert.Equal(DnsResponseCode.NoError, axfrResponse.RCODE);
            EDnsExpireOptionData axfrExpire = AssertExpire(axfrResponse);
            Assert.NotNull(axfrExpire.Expire);
            Assert.InRange(axfrExpire.Expire.Value, remaining - 5u, remaining);

            _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, new DnsResourceRecord[]
            {
                new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900)),
                soa,
                new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.55"))),
                new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900)),
                new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.56"))),
                new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900)),
            });

            DnsDatagram ixfrResponse = await _dns.QueryAsync(new DnsDatagram(3, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], null, [clientSoa], udpPayloadSize: 1232, options: [expireRequest]));
            Assert.Equal(DnsResponseCode.NoError, ixfrResponse.RCODE);
            EDnsExpireOptionData ixfrExpire = AssertExpire(ixfrResponse);
            Assert.NotNull(ixfrExpire.Expire);
            Assert.InRange(ixfrExpire.Expire.Value, remaining - 5u, remaining);
        }

        [Fact]
        public async Task SecondaryExpireResponseIgnoresNonemptyRequestExpireOptionData()
        {
            const string zone = "edns-expire-request-data.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            DnsResourceRecord soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [soa, ns, soa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(3600), false);
            uint remaining = secondary.CurrentExpireValue;
            Assert.InRange(remaining, 3500u, 3600u);

            DnsDatagram request = new DnsDatagram(4, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(999u))]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            EDnsExpireOptionData expire = AssertExpire(response);
            Assert.NotNull(expire.Expire);
            Assert.InRange(expire.Expire.Value, remaining - 5u, remaining);
            Assert.NotEqual(999u, expire.Expire.Value);
        }

        static EDnsExpireOptionData AssertExpire(DnsDatagram response)
        {
            Assert.NotNull(response.EDNS);
            return Assert.IsType<EDnsExpireOptionData>(Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE).Data);
        }

        [Fact]
        public async Task PrimarySoaQueryReturnsSoaExpire()
        {
            const string zone = "edns-expire-primary.example";
            _dns.CreateZone(zone);
            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint soaExpire = ((DnsSOARecordData)soa.RDATA).Expire;

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(response.EDNS);
            EDnsExpireOptionData expire = Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE).Data as EDnsExpireOptionData;
            Assert.NotNull(expire);
            Assert.Equal(soaExpire, expire.Expire);
        }

        [Fact]
        public async Task SecondaryForwarderSoaQueryDoesNotAnswerEdnsExpire()
        {
            //RFC 7314 / AuthZoneManager: SecondaryForwarderZone is excluded from EXPIRE answers
            const string zone = "edns-expire-sf.example";
            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryForwarderZone(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)]);
            SecondaryForwarderZone secondary = Assert.IsType<SecondaryForwarderZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.NotNull(response);
            if (response.EDNS is not null)
                Assert.DoesNotContain(response.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE);
        }

        [Fact]
        public async Task PlainForwarderZoneSoaQueryDoesNotAnswerEdnsExpire()
        {
            //RFC 7314: EXPIRE on SOA queries is for primary/secondary; plain ForwarderZone is excluded
            const string zone = "edns-expire-fwd.example";
            Assert.NotNull(_dns.Server.AuthZoneManager.CreateForwarderZone(zone, DnsTransportProtocol.Udp, "192.0.2.110", false, DnsForwarderRecordProxyType.NoProxy, null, 0, null, null, null));

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.NotNull(response);
            if (response.EDNS is not null)
                Assert.DoesNotContain(response.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE);
        }

        static async Task ServeSerialChangeAxfrPrimaryAsync(Socket listener, DnsResourceRecord oldSoa, DnsResourceRecord newSoa, DnsResourceRecord ns, uint ednsExpire, CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await listener.AcceptAsync(cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            while (!cancellationToken.IsCancellationRequested)
                            {
                                DnsDatagram request = await ReadTcpDnsAsync(client, cancellationToken);
                                if (request is null)
                                    return;

                                DnsDatagram response;
                                DnsResourceRecordType type = request.Question[0].Type;
                                if (type == DnsResourceRecordType.SOA)
                                {
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(ednsExpire))]);
                                }
                                else if (type == DnsResourceRecordType.AXFR)
                                {
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa, ns, newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(ednsExpire))]);
                                }
                                else
                                {
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.Refused, request.Question);
                                }

                                await WriteTcpDnsAsync(client, response, cancellationToken);
                            }
                        }
                    }
                    catch
                    {
                        //client closed or cancelled
                    }
                }, cancellationToken);
            }
        }

        static async Task ServeUpToDateSoaPrimaryAsync(Socket listener, DnsResourceRecord soa, uint ednsExpire, CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await listener.AcceptAsync(cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            while (!cancellationToken.IsCancellationRequested)
                            {
                                DnsDatagram request = await ReadTcpDnsAsync(client, cancellationToken);
                                if (request is null)
                                    return;

                                DnsDatagram response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [soa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(ednsExpire))]);
                                await WriteTcpDnsAsync(client, response, cancellationToken);
                            }
                        }
                    }
                    catch
                    {
                        //client closed or cancelled
                    }
                }, cancellationToken);
            }
        }

        static async Task<DnsDatagram> ReadTcpDnsAsync(Socket socket, CancellationToken cancellationToken)
        {
            byte[] lengthBuffer = new byte[2];
            if (!await ReadExactAsync(socket, lengthBuffer, cancellationToken))
                return null;

            int length = (lengthBuffer[0] << 8) | lengthBuffer[1];
            if (length < 12)
                return null;

            byte[] message = new byte[length];
            if (!await ReadExactAsync(socket, message, cancellationToken))
                return null;

            using MemoryStream stream = new MemoryStream(message);
            return DnsDatagram.ReadFrom(stream);
        }

        static async Task WriteTcpDnsAsync(Socket socket, DnsDatagram response, CancellationToken cancellationToken)
        {
            using MemoryStream stream = new MemoryStream();
            stream.Position = 2;
            response.WriteTo(stream);
            int length = (int)stream.Position - 2;
            stream.Position = 0;
            stream.WriteByte((byte)(length >> 8));
            stream.WriteByte((byte)length);
            await socket.SendAsync(stream.ToArray().AsMemory(0, length + 2), SocketFlags.None, cancellationToken);
        }

        static async Task<bool> ReadExactAsync(Socket socket, byte[] buffer, CancellationToken cancellationToken)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await socket.ReceiveAsync(buffer.AsMemory(offset), SocketFlags.None, cancellationToken);
                if (read == 0)
                    return false;

                offset += read;
            }

            return true;
        }
    }
}
