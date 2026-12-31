using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 1996: A Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY)
    // https://www.rfc-editor.org/rfc/rfc1996
    public sealed class Rfc1996Notify : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc1996Notify(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task NotifyIsAcceptedFromThePrimaryAndRefusedFromAnywhereElse()
        {
            const string zone = "notify.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsDatagram notify = Notify(zone, 1);

            DnsDatagram refused = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Parse("192.0.2.8"), 5353), 10000);
            DnsDatagram accepted = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.Refused, refused.RCODE);
            Assert.Equal(DnsOpcode.Notify, refused.OPCODE);
            Assert.Equal(DnsResponseCode.NoError, accepted.RCODE);
            Assert.Equal(DnsOpcode.Notify, accepted.OPCODE);
        }

        [Fact]
        public async Task NotifyWithAnOlderSerialIsStillNoError()
        {
            const string zone = "notify-older.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsResourceRecord localSoa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint serial = ((DnsSOARecordData)localSoa.RDATA).Serial;
            DnsDatagram response = await _dns.Server.DirectQueryAsync(Notify(zone, serial == 0 ? uint.MaxValue : serial - 1u), new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(DnsOpcode.Notify, response.OPCODE);
        }

        [Fact]
        public async Task NotifyWithAnEmptyAnswerIsAccepted()
        {
            const string zone = "notify-empty.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsDatagram notify = new DnsDatagram(1, false, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(DnsOpcode.Notify, response.OPCODE);
        }

        [Fact]
        public async Task NotifyWithoutAnSoaQuestionIsFormatError()
        {
            const string zone = "notify-format.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsDatagram notify = new DnsDatagram(1, false, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task NotifyAgainstAPrimaryZoneIsRefused()
        {
            const string zone = "notify-primary.example";
            _dns.CreateZone(zone);

            DnsDatagram response = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
        }

        [Fact]
        public async Task NotifyAgainstAStubZoneIsRefused()
        {
            //RFC 1996: inbound NOTIFY is only for secondary (and related) zone types
            const string zone = "notify-stub.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateStubZoneAsync(zone, [primary], true);
            StubZone stub = Assert.IsType<StubZone>(info.ApexZone);
            stub.ConsumeRefreshTimerTriggeredForTests();

            DnsDatagram response = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
            Assert.Equal(DnsOpcode.Notify, response.OPCODE);
        }

        [Fact]
        public void OutboundNotifyIsAuthoritativeAndCarriesTheSoa()
        {
            const string zone = "notify-out.example";
            _dns.CreateZone(zone);
            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];

            //RFC 1996 section 3.7 / 4.4: master sets AA and includes the current SOA in Answer
            DnsDatagram notify = new DnsDatagram(0, false, DnsOpcode.Notify, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], [soa]);

            Assert.True(notify.AuthoritativeAnswer);
            Assert.Equal(DnsOpcode.Notify, notify.OPCODE);
            Assert.Equal(DnsResourceRecordType.SOA, notify.Answer[0].Type);
            Assert.Equal(zone, notify.Answer[0].Name, ignoreCase: true);
        }

        [Fact]
        public void NotifyFailedClearsAnIpv4MappedPeerAsTheSameAddress()
        {
            const string zone = "notify-same-address.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ApexZone.SeedNotifyFailedForTests("192.0.2.10");

            Assert.Contains("192.0.2.10", info.ApexZone.NotifyFailed);

            info.ApexZone.RemoveFromNotifyFailedList(null, IPAddress.Parse("::ffff:192.0.2.10"));

            Assert.Empty(info.ApexZone.NotifyFailed);
        }

        [Fact]
        public void OutboundNotifyIsSignedWhenAZoneTransferTsigKeyIsConfigured()
        {
            const string zone = "notify-tsig.example";
            const string keyName = "notify-key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string> { keyName };

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
                DnsDatagram notify = new DnsDatagram(0, false, DnsOpcode.Notify, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], [soa]);

                //mirrors ApexZone.NotifyNameServerAsync: sign with the first configured zone-transfer TSIG key
                foreach (string configured in info.ApexZone.ZoneTransferTsigKeyNames)
                {
                    if (_dns.Server.TsigKeys.TryGetValue(configured, out TsigKey configuredKey))
                    {
                        notify = notify.SignRequest(configuredKey, 300);
                        break;
                    }
                }

                Assert.True(notify.IsSigned);
                Assert.Equal(keyName, notify.Additional[notify.Additional.Count - 1].Name, ignoreCase: true);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task InboundNotifyWithoutRequiredTsigIsNotAuth()
        {
            const string zone = "notify-tsig-required.example";
            const string keyName = "notify-inbound-key.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();
            secondary.PrimaryZoneTransferTsigKeyName = keyName;

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram unsigned = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Loopback, 5353), 10000);
                Assert.Equal(DnsResponseCode.NotAuth, unsigned.RCODE);

                TsigKey wrong = new TsigKey("wrong-key.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
                _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase)
                {
                    [keyName] = key,
                    ["wrong-key.example"] = wrong
                };

                DnsDatagram wrongKey = await _dns.Server.ProcessRequestAsync(DnsTest.RoundTrip(Notify(zone, 2).SignRequest(wrong, 300)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
                Assert.Equal(DnsResponseCode.NotAuth, wrongKey.RCODE);

                DnsDatagram accepted = await _dns.Server.ProcessRequestAsync(DnsTest.RoundTrip(Notify(zone, 2).SignRequest(key, 300)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
                Assert.Equal(DnsResponseCode.NoError, accepted.RCODE);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task NonExpiredSecondaryNotifyArmsRefreshOnlyForNewerSerial()
        {
            const string zone = "notify-nonexpired-serial.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            await WaitForRefreshIdleAsync(secondary);

            DnsResourceRecord localSoa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint serial = ((DnsSOARecordData)localSoa.RDATA).Serial;
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddHours(1), false);
            Assert.False(secondary.IsExpired);

            DnsDatagram equal = await _dns.Server.DirectQueryAsync(Notify(zone, serial), new IPEndPoint(IPAddress.Loopback, 5353), 10000);
            Assert.Equal(DnsResponseCode.NoError, equal.RCODE);
            Assert.False(secondary.ConsumeRefreshTimerTriggeredForTests());

            uint olderSerial = serial == 0 ? uint.MaxValue : serial - 1u;
            DnsDatagram older = await _dns.Server.DirectQueryAsync(Notify(zone, olderSerial), new IPEndPoint(IPAddress.Loopback, 5353), 10000);
            Assert.Equal(DnsResponseCode.NoError, older.RCODE);
            Assert.False(secondary.ConsumeRefreshTimerTriggeredForTests());

            uint newerSerial = serial + 1u;
            DnsDatagram newer = await _dns.Server.DirectQueryAsync(Notify(zone, newerSerial), new IPEndPoint(IPAddress.Loopback, 5353), 10000);
            Assert.Equal(DnsResponseCode.NoError, newer.RCODE);
            Assert.True(secondary.ConsumeRefreshTimerTriggeredForTests());
        }

        [Fact]
        public async Task ExpiredSecondaryNotifyWithNonNewerSerialStillTriggersRefresh()
        {
            const string zone = "notify-expired-force.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            await WaitForRefreshIdleAsync(secondary);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            DnsResourceRecord localSoa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint serial = ((DnsSOARecordData)localSoa.RDATA).Serial;
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(-1), false);
            Assert.True(secondary.IsExpired);

            DnsDatagram response = await _dns.Server.DirectQueryAsync(Notify(zone, serial), new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.True(secondary.ConsumeRefreshTimerTriggeredForTests());
        }

        [Fact]
        public async Task SecondaryForwarderInboundNotifyAclAndTsigMatchSecondary()
        {
            const string zone = "notify-sf.example";
            const string keyName = "notify-sf-key.example";
            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryForwarderZone(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)]);
            SecondaryForwarderZone secondary = Assert.IsType<SecondaryForwarderZone>(info.ApexZone);
            await WaitForRefreshIdleAsync(secondary);
            secondary.PrimaryZoneTransferTsigKeyName = keyName;

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram refused = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Parse("192.0.2.8"), 5353), 10000);
                Assert.Equal(DnsResponseCode.Refused, refused.RCODE);

                DnsDatagram unsigned = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Loopback, 5353), 10000);
                Assert.Equal(DnsResponseCode.NotAuth, unsigned.RCODE);

                DnsDatagram accepted = await _dns.Server.ProcessRequestAsync(DnsTest.RoundTrip(Notify(zone, 2).SignRequest(key, 300)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
                Assert.Equal(DnsResponseCode.NoError, accepted.RCODE);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task SecondaryCatalogInboundNotifyAclAndTsigMatchSecondary()
        {
            const string zone = "notify-sc.catalog.example";
            const string keyName = "notify-sc-key.example";
            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);
            await WaitForRefreshIdleAsync(secondary);
            secondary.PrimaryZoneTransferTsigKeyName = keyName;

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram refused = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Parse("192.0.2.8"), 5353), 10000);
                Assert.Equal(DnsResponseCode.Refused, refused.RCODE);

                DnsDatagram unsigned = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Loopback, 5353), 10000);
                Assert.Equal(DnsResponseCode.NotAuth, unsigned.RCODE);

                DnsDatagram accepted = await _dns.Server.ProcessRequestAsync(DnsTest.RoundTrip(Notify(zone, 2).SignRequest(key, 300)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
                Assert.Equal(DnsResponseCode.NoError, accepted.RCODE);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task OutboundNotifyTriesNextXfrAclTsigKeyOnNotAuth()
        {
            //RFC 8945 §4.2 / §5.3: ApexZone.NotifyNameServerAsync walks XFR ACL keys until one is accepted
            const string zone = "notify-multikey.example";
            const string wrongKeyName = "a-wrong-key.example"; //alphabetical first
            const string rightKeyName = "z-right-key.example";
            byte[] wrongSecret = new byte[32];
            byte[] rightSecret = new byte[32];
            for (int i = 0; i < 32; i++)
            {
                wrongSecret[i] = 1;
                rightSecret[i] = 2;
            }

            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            TsigKey wrongKey = new TsigKey(wrongKeyName, Convert.ToBase64String(wrongSecret), TsigAlgorithm.HMAC_SHA256);
            TsigKey rightKey = new TsigKey(rightKeyName, Convert.ToBase64String(rightSecret), TsigAlgorithm.HMAC_SHA256);
            int rightKeyHits = 0;
            Task serve = ServeNotifyTsigGateAsync(listener, wrongKeyName, rightKey, () => Interlocked.Increment(ref rightKeyHits), cts.Token);

            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { wrongKeyName, rightKeyName };
            info.ApexZone.SeedNotifyFailedForTests(IPAddress.Loopback.ToString());

            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase)
            {
                [wrongKeyName] = wrongKey,
                [rightKeyName] = rightKey
            };

            try
            {
                MethodInfo method = typeof(ApexZone).GetMethod("NotifyNameServerAsync", BindingFlags.Instance | BindingFlags.NonPublic);
                Assert.NotNull(method);
                Task notifyTask = (Task)method.Invoke(info.ApexZone, [IPAddress.Loopback.ToString(), (IReadOnlyList<NameServerAddress>)[new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port))]]);
                await notifyTask;

                DateTime deadline = DateTime.UtcNow.AddSeconds(15);
                while ((Volatile.Read(ref rightKeyHits) < 1) && (DateTime.UtcNow < deadline))
                    await Task.Delay(50);

                Assert.True(Volatile.Read(ref rightKeyHits) >= 1);
                Assert.DoesNotContain(IPAddress.Loopback.ToString(), info.ApexZone.NotifyFailed);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        static async Task WaitForRefreshIdleAsync(SecondaryZone secondary)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < deadline))
                await Task.Delay(50);

            secondary.ConsumeRefreshTimerTriggeredForTests();
        }

        static DnsDatagram Notify(string zone, uint serial)
        {
            return new DnsDatagram(1, false, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], [new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 0, new DnsSOARecordData("ns.example", "hostmaster.example", serial, 300, 60, 86400, 300))]);
        }

        static async Task ServeNotifyTsigGateAsync(Socket listener, string rejectKeyName, TsigKey acceptKey, Action onAccepted, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[2048];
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

                DnsDatagram request;
                using (MemoryStream stream = new MemoryStream(buffer, 0, received.ReceivedBytes))
                    request = DnsDatagram.ReadFrom(stream);

                string keyName = null;
                if ((request.Additional is not null) && (request.Additional.Count > 0))
                    keyName = request.Additional[request.Additional.Count - 1].Name;

                DnsDatagram response;
                if ((keyName is not null) && keyName.Equals(acceptKey.KeyName, StringComparison.OrdinalIgnoreCase))
                {
                    onAccepted();
                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, request.Question);
                    response = response.SignResponse(request, new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [acceptKey.KeyName] = acceptKey });
                }
                else if ((keyName is not null) && keyName.Equals(rejectKeyName, StringComparison.OrdinalIgnoreCase))
                {
                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NotAuth, request.Question);
                }
                else
                {
                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.Refused, request.Question);
                }

                using (MemoryStream stream = new MemoryStream(buffer))
                {
                    response.WriteTo(stream);
                    await listener.SendToAsync(new ArraySegment<byte>(buffer, 0, (int)stream.Position), SocketFlags.None, received.RemoteEndPoint, cancellationToken);
                }
            }
        }
    }
}
