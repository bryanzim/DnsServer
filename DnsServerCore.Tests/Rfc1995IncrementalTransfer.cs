using DnsServerCore.Dns;
using DnsServerCore.Dns.ResourceRecords;
using DnsServerCore.Dns.Zones;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class Rfc1995IncrementalTransfer : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc1995IncrementalTransfer(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void SerialWrapUsesSequenceSpaceArithmetic()
        {
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(0xfffffff0u, 0x10u));
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(uint.MaxValue, 1u));
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(10u, 11u));
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(10u, 9u));
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(1u, 1u));
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(1u, (1u << 31) + 2u));
        }

        [Fact]
        public void NewerClientSerialReturnsOnlyTheCurrentSoa()
        {
            const string zone = "ixfr-newer.example";
            _dns.CreateZone(zone);
            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord newerClient = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 10, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            IReadOnlyList<DnsResourceRecord> answers = _dns.Server.AuthZoneManager.QueryIncrementalZoneTransferRecords(zone, newerClient);

            DnsResourceRecord answer = Assert.Single(answers);
            Assert.Equal(DnsResourceRecordType.SOA, answer.Type);
            Assert.Equal(soa.Serial, ((DnsSOARecordData)answer.RDATA).Serial);
        }

        [Fact]
        public void ClientSerialMissingFromHistoryFallsBackToFullAxfr()
        {
            //RFC 1995: when the client's serial is absent from zone history, IXFR becomes a full AXFR
            const string zone = "ixfr-no-history.example";
            _dns.CreateZone(zone);
            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            Assert.Empty(_dns.Server.AuthZoneManager.GetAuthZoneInfo(zone).ZoneHistory);

            uint missingSerial = soa.Serial == 0 ? uint.MaxValue : soa.Serial - 1u;
            DnsResourceRecord olderClient = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, missingSerial, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            IReadOnlyList<DnsResourceRecord> ixfr = _dns.Server.AuthZoneManager.QueryIncrementalZoneTransferRecords(zone, olderClient);
            IReadOnlyList<DnsResourceRecord> axfr = _dns.Server.AuthZoneManager.QueryZoneTransferRecords(zone);

            Assert.Equal(axfr.Count, ixfr.Count);
            for (int i = 0; i < axfr.Count; i++)
                Assert.True(axfr[i].Equals(ixfr[i]), "IXFR without history must return the AXFR RRset");

            Assert.True(ixfr.Count >= 2);
            Assert.Equal(DnsResourceRecordType.SOA, ixfr[0].Type);
            Assert.NotEqual(DnsResourceRecordType.SOA, ixfr[1].Type); //AXFR shape, not an IXFR difference sequence
        }

        [Fact]
        public async Task IxfrWithAMismatchedAuthoritySoaOwnerIsFormatError()
        {
            const string zone = "ixfr-owner.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;
            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord wrongOwner = new DnsResourceRecord("other.example", DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            DnsDatagram response = await _dns.QueryAsync(Ixfr(zone, wrongOwner, false));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task IxfrReturnsTheDeltaAndThenOnlyTheCurrentSoa()
        {
            const string zone = "ixfr.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            DnsResourceRecord before = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint oldSerial = ((DnsSOARecordData)before.RDATA).Serial;
            DnsResourceRecord clientSoa = CopySoa(before);

            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.40")));

            DnsResourceRecord after = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint newSerial = ((DnsSOARecordData)after.RDATA).Serial;
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(oldSerial, newSerial));

            DnsDatagram delta = await _dns.QueryAsync(Ixfr(zone, clientSoa, true));
            Assert.Equal(DnsResponseCode.NoError, delta.RCODE);

            List<DnsResourceRecord> answers = DnsTest.AllAnswers(delta);
            Assert.NotNull(DnsTest.Find(answers, DnsResourceRecordType.A, "www." + zone));
            Assert.NotNull(FindSoa(answers, oldSerial));
            Assert.NotNull(FindSoa(answers, newSerial));

            EDnsExpireOptionData expire = FindExpire(delta);
            Assert.NotNull(expire);
            Assert.Equal(((DnsSOARecordData)after.RDATA).Expire, expire.Expire);

            DnsDatagram current = await _dns.QueryAsync(Ixfr(zone, CopySoa(after), false));
            List<DnsResourceRecord> currentAnswers = DnsTest.AllAnswers(current);
            Assert.Equal(DnsResponseCode.NoError, current.RCODE);
            Assert.Single(currentAnswers);
            Assert.Equal(newSerial, ((DnsSOARecordData)currentAnswers[0].RDATA).Serial);
        }

        [Fact]
        public void UdpIxfrOverflowReturnsASingleCurrentSoa()
        {
            const string zone = "ixfr-udp-overflow.example";
            DnsResourceRecord currentSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 42, 3600, 600, 86400, 60));
            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 41, 3600, 600, 86400, 60));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.44")));

            DnsDatagram request = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram oversized = new DnsDatagram(7, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, [currentSoa, oldSoa, address, currentSoa], udpPayloadSize: 1232);

            DnsDatagram truncated = DnsServer.CreateIxfrUdpOverflowResponse(request, oversized, 1232);

            Assert.False(truncated.Truncation);
            Assert.Equal(DnsResponseCode.NoError, truncated.RCODE);
            Assert.True(truncated.DnssecOk);
            DnsResourceRecord answer = Assert.Single(truncated.Answer);
            Assert.Equal(DnsResourceRecordType.SOA, answer.Type);
            Assert.Equal(42u, ((DnsSOARecordData)answer.RDATA).Serial);
        }

        [Fact]
        public void UdpIxfrOverflowKeepsCookieAndExpireOptions()
        {
            const string zone = "ixfr-udp-options.example";
            DnsResourceRecord currentSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 7, 3600, 600, 86400, 60));
            byte[] cookie = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
            EDnsOption cookieOption = new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(cookie));
            EDnsOption expireOption = new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(86400u));

            DnsDatagram request = new DnsDatagram(8, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK, options: [cookieOption]);
            DnsDatagram oversized = new DnsDatagram(8, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, [currentSoa], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK, [cookieOption, expireOption]);

            DnsDatagram truncated = DnsServer.CreateIxfrUdpOverflowResponse(request, oversized, 1232);

            Assert.False(truncated.Truncation);
            Assert.True(truncated.DnssecOk);
            Assert.NotNull(truncated.EDNS);
            Assert.Contains(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.COOKIE);
            Assert.Contains(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE);
            Assert.Equal(86400u, ((EDnsExpireOptionData)Assert.Single(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE).Data).Expire);
        }

        [Fact]
        public async Task SignedUdpIxfrOverflowStaysSignedWithASingleSoa()
        {
            const string zone = "ixfr-tsig-overflow.example";
            const string keyName = "ixfr-overflow-key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string> { keyName };

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsResourceRecord before = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
                for (int i = 0; i < 80; i++)
                    _dns.Add(zone, "h" + i + "." + zone, DnsResourceRecordType.TXT, new DnsTXTRecordData(new string('x', 200)));

                DnsResourceRecord after = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
                DnsDatagram signed = DnsTest.RoundTrip(Ixfr(zone, CopySoa(before), false).SignRequest(key, 300));
                DnsDatagram oversized = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NoError, oversized.RCODE);
                Assert.NotNull(oversized.NextDatagram); // multi-message IXFR would not fit on UDP

                // ProcessUdpRequestAsync applies this before sending: RFC 1995 single SOA, still TSIG-signed
                DnsDatagram response = DnsServer.CreateIxfrUdpOverflowResponse(signed, oversized, 1232).SignResponse(signed, _dns.Server.TsigKeys);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.False(response.Truncation);
                Assert.True(response.IsSigned);
                Assert.Equal(DnsTsigError.NoError, response.TsigError);
                Assert.Null(response.NextDatagram);
                DnsResourceRecord answer = Assert.Single(response.Answer);
                Assert.Equal(DnsResourceRecordType.SOA, answer.Type);
                Assert.Equal(((DnsSOARecordData)after.RDATA).Serial, ((DnsSOARecordData)answer.RDATA).Serial);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task SyncIncrementalZoneTransferRecordsAxfrShapedAppliesFullZone()
        {
            const string zone = "ixfr-axfr-shaped.example";
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.52")));
            DnsResourceRecord newSoa = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            //second record is not an SOA: IXFR-shaped list that triggers the AXFR branch
            IReadOnlyList<DnsResourceRecord> history = _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, [newSoa, ns, address, newSoa]);

            Assert.Empty(history);
            Assert.Equal(soa.Serial + 1, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
            Assert.Equal(IPAddress.Parse("192.0.2.52"), ((DnsARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A)[0].RDATA).Address);
        }

        [Fact]
        public async Task MultiDifferenceIxfrCondensationOverlappingAddDelete()
        {
            const string zone = "ixfr-condense.example";
            const string name = "www." + zone;
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            DnsResourceRecord firstAddress = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.60")));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [current, ns, firstAddress, current]);

            DnsResourceRecord soa2 = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));
            DnsResourceRecord soa3 = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 2, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));
            DnsResourceRecord secondAddress = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.61")));
            DnsResourceRecord thirdAddress = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.62")));
            DnsResourceRecord transientTxt = new DnsResourceRecord(name, DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("seen-once"));

            _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, new DnsResourceRecord[]
            {
                soa3,
                current,
                firstAddress,
                transientTxt,
                soa2,
                secondAddress,
                transientTxt,
                soa2,
                secondAddress,
                transientTxt,
                soa3,
                thirdAddress,
                soa3,
            });

            Assert.Equal(soa.Serial + 2, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
            Assert.Equal(IPAddress.Parse("192.0.2.62"), ((DnsARecordData)Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A)).RDATA).Address);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.TXT));
        }

        [Fact]
        public async Task ExpiredSecondaryTriggerRefreshUsesAxfrOnly()
        {
            const string zone = "ixfr-expired-axfr.example";

            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            int ixfrHits = 0;
            int axfrHits = 0;

            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord newSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.92")));

            Task serve = ServeIxfrFallbackPrimaryAsync(listener, newSoa, ns, address, DnsResponseCode.NoError, () => Interlocked.Increment(ref ixfrHits), () => Interlocked.Increment(ref axfrHits), cts.Token);

            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            DateTime idleDeadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < idleDeadline))
                await Task.Delay(50);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [oldSoa, ns, oldSoa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddSeconds(-1), false);
            Assert.True(secondary.IsExpired);
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];

            secondary.TriggerRefresh(0);

            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                uint serial = ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial;
                if ((serial == 2u) && (Volatile.Read(ref axfrHits) > 0))
                    break;

                await Task.Delay(100);
            }

            try
            {
                Assert.Equal(0, Volatile.Read(ref ixfrHits));
                Assert.True(Volatile.Read(ref axfrHits) > 0, "Expired secondary must refresh with AXFR only");
                Assert.Equal(2u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        [Fact]
        public async Task DeletedSoaSerialMismatchLeavesZoneUnchanged()
        {
            const string zone = "ixfr-serial-mismatch.example";
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [current, ns, current]);

            DnsResourceRecord wrongDeletedSoa = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 5, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));
            DnsResourceRecord updated = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            InvalidOperationException error = Assert.Throws<InvalidOperationException>(() => _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, [updated, wrongDeletedSoa, ns, updated]));
            Assert.Contains("deleted SOA", error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(soa.Serial, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
        }

        [Fact]
        public async Task NsReplaceRestoresOutOfZoneGlue()
        {
            const string zone = "ixfr-glue-restore.example";
            const string oldServer = "ns.old-glue.example.net";
            const string newServer = "ns.new-glue.example.net";
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord oldNs = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData(oldServer));
            DnsResourceRecord oldGlue = new DnsResourceRecord(oldServer, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.80")));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [current, oldNs, oldGlue, current]);

            DnsResourceRecord updated = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));
            DnsResourceRecord newNs = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData(newServer));
            DnsResourceRecord newGlue = new DnsResourceRecord(newServer, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.81")));

            _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, [updated, current, oldNs, oldGlue, updated, newNs, newGlue, updated]);

            DnsResourceRecord storedNs = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.NS));
            Assert.Equal(newServer, ((DnsNSRecordData)storedNs.RDATA).NameServer, ignoreCase: true);
            IReadOnlyList<DnsResourceRecord> glue = storedNs.GetAuthNSRecordInfo().GlueRecords;
            Assert.NotNull(glue);
            DnsResourceRecord glueA = Assert.Single(glue, record => record.Type == DnsResourceRecordType.A);
            Assert.Equal(IPAddress.Parse("192.0.2.81"), ((DnsARecordData)glueA.RDATA).Address);
        }

        [Fact]
        public async Task IncrementalTransferAppliesALegalDifference()
        {
            const string zone = "ixfr-apply.example";
            const string name = "www." + zone;
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.40")));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [current, ns, address, current]);

            DnsResourceRecord updated = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, new DnsResourceRecord[]
            {
                updated,
                current,
                new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.40"))),
                updated,
                new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.41"))),
                updated
            });

            DnsResourceRecord after = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A));
            Assert.Equal(IPAddress.Parse("192.0.2.41"), ((DnsARecordData)after.RDATA).Address);
            Assert.Equal(soa.Serial + 1, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
        }

        [Fact]
        public async Task SyncRejectsDisposedOrReplacedSecondaryApex()
        {
            const string zone = "ixfr-expected-apex.example";
            AuthZoneInfo first = await _dns.CreateSecondaryZoneAsync(zone);
            SecondaryZone disposedSecondary = Assert.IsType<SecondaryZone>(first.ApexZone);

            Assert.True(_dns.Server.AuthZoneManager.DeleteZone(first));
            AuthZoneInfo second = await _dns.CreateSecondaryZoneAsync(zone);
            SecondaryZone current = Assert.IsType<SecondaryZone>(second.ApexZone);
            Assert.True(disposedSecondary.IsDisposed);
            Assert.NotSame(disposedSecondary, current);

            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
            DnsResourceRecord[] axfr = [soa, ns, soa];

            InvalidOperationException axfrEx = Assert.Throws<InvalidOperationException>(() => _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, axfr, disposedSecondary));
            Assert.Contains("replaced or disposed", axfrEx.Message, StringComparison.OrdinalIgnoreCase);

            AuthZoneInfo other = await _dns.CreateSecondaryZoneAsync("ixfr-expected-other.example");
            SecondaryZone wrongSecondary = Assert.IsType<SecondaryZone>(other.ApexZone);
            InvalidOperationException wrongEx = Assert.Throws<InvalidOperationException>(() => _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, axfr, wrongSecondary));
            Assert.Contains("replaced or disposed", wrongEx.Message, StringComparison.OrdinalIgnoreCase);

            DnsSOARecordData soaData = (DnsSOARecordData)soa.RDATA;
            DnsResourceRecord updated = new DnsResourceRecord(soa.Name, DnsResourceRecordType.SOA, soa.Class, soa.TTL, new DnsSOARecordData(soaData.PrimaryNameServer, soaData.ResponsiblePerson, soaData.Serial + 1, soaData.Refresh, soaData.Retry, soaData.Expire, soaData.Minimum));
            //true IXFR shape (≥4, second SOA) so EnsureExpectedSecondaryApex runs on the incremental path
            DnsResourceRecord[] ixfr = [updated, soa, ns, updated];

            InvalidOperationException ixfrEx = Assert.Throws<InvalidOperationException>(() => _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, ixfr, disposedSecondary));
            Assert.Contains("replaced or disposed", ixfrEx.Message, StringComparison.OrdinalIgnoreCase);

            //correct expectedSecondary still applies
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, axfr, current);
            Assert.Equal(soaData.Serial, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
        }

        [Fact]
        public async Task IxfrOverDohIsFormatError()
        {
            const string zone = "ixfr-doh.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;
            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(Ixfr(zone, CopySoa(soa), false), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Https, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task IxfrApplyFailureRetriesWithAxfr()
        {
            //distinct from RCODE fallback: SyncIncrementalZoneTransferRecords throws, then refresh retries AXFR
            const string zone = "ixfr-apply-fail.example";

            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            int ixfrHits = 0;
            int axfrHits = 0;

            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord newSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.91")));

            Task serve = ServeIxfrApplyFailurePrimaryAsync(listener, oldSoa, newSoa, ns, address, () => Interlocked.Increment(ref ixfrHits), () => Interlocked.Increment(ref axfrHits), cts.Token);

            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            DateTime idleDeadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < idleDeadline))
                await Task.Delay(50);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [oldSoa, ns, oldSoa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddHours(1), false);
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];
            secondary.ForceNextIxfrApplyFailureForTests();

            secondary.TriggerRefresh(0);

            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                uint serial = ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial;
                if ((serial == 2u) && (Volatile.Read(ref ixfrHits) > 0) && (Volatile.Read(ref axfrHits) > 0))
                    break;

                await Task.Delay(100);
            }

            try
            {
                Assert.True(Volatile.Read(ref ixfrHits) > 0, "IXFR was not attempted");
                Assert.True(Volatile.Read(ref axfrHits) > 0, "AXFR retry after apply failure was not attempted");
                Assert.Equal(2u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
                Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        [Theory]
        [InlineData(DnsResponseCode.NotImplemented)]
        [InlineData(DnsResponseCode.Refused)]
        [InlineData(DnsResponseCode.FormatError)]
        public async Task SecondaryRefreshFallsBackFromIxfrToAxfr(DnsResponseCode ixfrRcode)
        {
            string zone = "ixfr-fallback-" + ixfrRcode.ToString().ToLowerInvariant() + ".example";

            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            int ixfrHits = 0;
            int axfrHits = 0;

            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord newSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.90")));

            Task serve = ServeIxfrFallbackPrimaryAsync(listener, newSoa, ns, address, ixfrRcode, () => Interlocked.Increment(ref ixfrHits), () => Interlocked.Increment(ref axfrHits), cts.Token);

            //create against a dead primary first so the automatic create-time refresh cannot race the scripted peer
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp)], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            DateTime idleDeadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < idleDeadline))
                await Task.Delay(50);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [oldSoa, ns, oldSoa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddHours(1), false);
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];

            secondary.TriggerRefresh(0);

            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                uint serial = ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial;
                if ((serial == 2u) && (Volatile.Read(ref ixfrHits) > 0) && (Volatile.Read(ref axfrHits) > 0))
                    break;

                await Task.Delay(100);
            }

            try
            {
                Assert.True(Volatile.Read(ref ixfrHits) > 0, "IXFR was not attempted");
                Assert.True(Volatile.Read(ref axfrHits) > 0, "AXFR fallback was not attempted");
                Assert.Equal(2u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
                Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A));
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        static async Task ServeIxfrApplyFailurePrimaryAsync(Socket listener, DnsResourceRecord oldSoa, DnsResourceRecord newSoa, DnsResourceRecord ns, DnsResourceRecord address, Action onIxfr, Action onAxfr, CancellationToken cancellationToken)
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
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(604800u))]);
                                }
                                else if (type == DnsResourceRecordType.IXFR)
                                {
                                    onIxfr();
                                    //legal IXFR shape; ForceNextIxfrApplyFailureForTests makes SyncIncremental throw before apply
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa, oldSoa, ns, newSoa, address, newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(604800u))]);
                                }
                                else if (type == DnsResourceRecordType.AXFR)
                                {
                                    onAxfr();
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa, ns, address, newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(604800u))]);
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

        static async Task ServeIxfrFallbackPrimaryAsync(Socket listener, DnsResourceRecord newSoa, DnsResourceRecord ns, DnsResourceRecord address, DnsResponseCode ixfrRcode, Action onIxfr, Action onAxfr, CancellationToken cancellationToken)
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
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(604800u))]);
                                }
                                else if (type == DnsResourceRecordType.IXFR)
                                {
                                    onIxfr();
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, ixfrRcode, request.Question, udpPayloadSize: 1232);
                                }
                                else if (type == DnsResourceRecordType.AXFR)
                                {
                                    onAxfr();
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa, ns, address, newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(604800u))]);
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

        static DnsDatagram Ixfr(string zone, DnsResourceRecord clientSoa, bool askExpire)
        {
            // A secondary refresh needs a peer. The primary still answers EXPIRE when the request asks.
            IReadOnlyList<EDnsOption> options = askExpire ? [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))] : null;
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], null, [clientSoa], udpPayloadSize: 1232, options: options);
        }

        static DnsResourceRecord CopySoa(DnsResourceRecord soa)
        {
            DnsSOARecordData data = (DnsSOARecordData)soa.RDATA;
            return new DnsResourceRecord(soa.Name, DnsResourceRecordType.SOA, DnsClass.IN, soa.TTL, new DnsSOARecordData(data.PrimaryNameServer, data.ResponsiblePerson, data.Serial, data.Refresh, data.Retry, data.Expire, data.Minimum));
        }

        static DnsResourceRecord FindSoa(IReadOnlyList<DnsResourceRecord> records, uint serial)
        {
            foreach (DnsResourceRecord record in records)
            {
                if ((record.Type == DnsResourceRecordType.SOA) && (((DnsSOARecordData)record.RDATA).Serial == serial))
                    return record;
            }

            return null;
        }

        static EDnsExpireOptionData FindExpire(DnsDatagram response)
        {
            if ((response.EDNS is null) || (response.EDNS.Options is null))
                return null;

            foreach (EDnsOption option in response.EDNS.Options)
            {
                if (option.Code == EDnsOptionCode.EDNS_EXPIRE)
                    return option.Data as EDnsExpireOptionData;
            }

            return null;
        }
    }
}
