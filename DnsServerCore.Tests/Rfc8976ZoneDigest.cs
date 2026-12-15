using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 8976: Message Digest for DNS Zones (ZONEMD)
    // https://www.rfc-editor.org/rfc/rfc8976
    public sealed class Rfc8976ZoneDigest : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc8976ZoneDigest(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task MatchingZoneMdDigestSucceeds()
        {
            const string zone = "zonemd-ok.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            byte[] digest = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);
            SyncZone(zone, serial: 1, new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, digest)));

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task MatchingSha512ZoneMdDigestSucceeds()
        {
            const string zone = "zonemd-sha512.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            byte[] digest = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA512);
            Assert.Equal(64, digest.Length);
            SyncZone(zone, serial: 1, new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA512, digest)));

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task WrongDigestLengthContinuesToAMatchingRecord()
        {
            const string zone = "zonemd-len.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            byte[] sha512 = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA512);
            //constructor rejects wrong length; seed a SHA-384 RR then stretch Digest so ValidateZoneAsync continues past it
            DnsZONEMDRecordData wrongLength = new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48]);
            FieldInfo digestField = typeof(DnsZONEMDRecordData).GetField("_digest", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(digestField);
            digestField.SetValue(wrongLength, new byte[64]);

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, wrongLength),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA512, sha512)));

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task SerialMismatchSkipsUntilAMatchingSerialValidates()
        {
            const string zone = "zonemd-serial.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            byte[] digest = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);
            SyncZone(zone, serial: 1,
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(99, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, digest)),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA512, secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA512))));

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task TypeOrderedRrsetsProduceAStableDigest()
        {
            const string zone = "zonemd-type-order.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            string owner = "host." + zone;
            DnsResourceRecord a = new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.10")));
            DnsResourceRecord txt = new DnsResourceRecord(owner, DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("v"));

            SyncZone(zone, serial: 1, a, txt);
            byte[] digestAt = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            SyncZone(zone, serial: 1, txt, a);
            byte[] digestTa = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            Assert.Equal(digestAt, digestTa);
        }

        [Fact]
        public async Task TtlDedupKeepsOneInstanceOfEqualRdata()
        {
            const string zone = "zonemd-ttl-dedup.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            string owner = "dup." + zone;
            DnsARecordData rdata = new DnsARecordData(IPAddress.Parse("192.0.2.20"));

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 100, rdata),
                new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 200, rdata));
            byte[] withDupTtl = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            SyncZone(zone, serial: 1, new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 100, rdata));
            byte[] single = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            Assert.Equal(single, withDupTtl);
        }

        [Fact]
        public async Task ApexZoneMdAndCoveringRrsigAreSkippedFromTheDigest()
        {
            const string zone = "zonemd-skip-apex.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);
            byte[] baseline = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            DnsResourceRecord zoneMd = new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48]));
            DnsResourceRecord covering = new DnsResourceRecord(zone, DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.ZONEMD, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ns.example", new byte[64]));
            SyncZone(zone, serial: 1, zoneMd, covering);

            byte[] withSkipped = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);
            Assert.Equal(baseline, withSkipped);
        }

        [Fact]
        public async Task DigestMismatchMarksValidationFailedAndInactive()
        {
            const string zone = "zonemd-bad.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1, new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48])));

            await secondary.ValidateZoneForTestsAsync();

            Assert.True(secondary.ValidationFailed);
            Assert.False(secondary.IsActive);
        }

        [Fact]
        public async Task DuplicateSchemeAndHashAlgorithmFailsValidation()
        {
            const string zone = "zonemd-dup.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            byte[] digestA = new byte[48];
            digestA[0] = 1;
            byte[] digestB = new byte[48];
            digestB[0] = 2;

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, digestA)),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, digestB)));

            await secondary.ValidateZoneForTestsAsync();

            Assert.True(secondary.ValidationFailed);
            Assert.False(secondary.IsActive);
        }

        [Fact]
        public async Task MissingZoneMdIsANoOp()
        {
            const string zone = "zonemd-missing.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task UnknownSchemeContinuesToAMatchingZoneMd()
        {
            const string zone = "zonemd-scheme.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            byte[] sha384 = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);
            DnsZONEMDRecordData unknownScheme = new DnsZONEMDRecordData(1, (ZoneMdScheme)255, ZoneMdHashAlgorithm.SHA384, new byte[48]);
            SetZoneMdDigest(unknownScheme, sha384);

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, unknownScheme),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, sha384)));

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task UnknownHashAlgorithmContinuesToAMatchingZoneMd()
        {
            const string zone = "zonemd-hash.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            byte[] sha384 = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);
            DnsZONEMDRecordData unknownHash = new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48]);
            SetZoneMdHashAlgorithm(unknownHash, (ZoneMdHashAlgorithm)99);

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, unknownHash),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, sha384)));

            await secondary.ValidateZoneForTestsAsync();

            Assert.False(secondary.ValidationFailed);
            Assert.True(secondary.IsActive);
        }

        [Fact]
        public async Task CanonicalOwnerNameOrderProducesAStableDigest()
        {
            const string zone = "zonemd-owner-order.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            string ownerA = "a.host." + zone;
            string ownerZ = "z.host." + zone;

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(ownerA, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))),
                new DnsResourceRecord(ownerZ, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.2"))));
            byte[] az = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(ownerZ, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.2"))),
                new DnsResourceRecord(ownerA, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.1"))));
            byte[] za = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            Assert.Equal(az, za);
        }

        [Fact]
        public async Task IntraRrsetRdataOrderProducesAStableDigest()
        {
            const string zone = "zonemd-rdata-order.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            string owner = "multi." + zone;
            DnsARecordData first = new DnsARecordData(IPAddress.Parse("192.0.2.10"));
            DnsARecordData second = new DnsARecordData(IPAddress.Parse("192.0.2.11"));

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 300, first),
                new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 300, second));
            byte[] forward = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 300, second),
                new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, 300, first));
            byte[] reverse = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            Assert.Equal(forward, reverse);
        }

        [Fact]
        public async Task NonApexZoneMdIsIncludedInTheDigest()
        {
            const string zone = "zonemd-non-apex.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);
            byte[] without = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            string owner = "sub." + zone;
            SyncZone(zone, serial: 1,
                new DnsResourceRecord(owner, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48])));
            byte[] withSubApex = secondary.ComputeSimpleZoneDigestForTests(ZoneMdHashAlgorithm.SHA384);

            Assert.NotEqual(without, withSubApex);
        }

        [Fact]
        public async Task EveryZoneMdUnusableFailsClosed()
        {
            const string zone = "zonemd-unusable.example";
            SecondaryZone secondary = await CreateSecondaryAsync(zone);
            SyncZone(zone, serial: 1);

            DnsZONEMDRecordData unknownScheme = new DnsZONEMDRecordData(1, (ZoneMdScheme)255, ZoneMdHashAlgorithm.SHA384, new byte[48]);
            DnsZONEMDRecordData unknownHash = new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48]);
            SetZoneMdHashAlgorithm(unknownHash, (ZoneMdHashAlgorithm)99);
            DnsZONEMDRecordData badDigest = new DnsZONEMDRecordData(1, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48]);

            SyncZone(zone, serial: 1,
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, unknownScheme),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, unknownHash),
                new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, badDigest));

            await secondary.ValidateZoneForTestsAsync();

            Assert.True(secondary.ValidationFailed);
            Assert.False(secondary.IsActive);
        }

        [Fact]
        public async Task CatalogZonemdValidationExtEnablesValidateZoneOnProvision()
        {
            const string catalog = "zonemd-prop.catalog.example";
            const string member = "zonemd-prop-member.example";
            const string memberDomain = "label.zones." + catalog;

            AuthZoneInfo info = _dns.Server.AuthZoneManager.CreateSecondaryCatalogZone(catalog, [new NameServerAddress(IPAddress.Loopback)]);
            SecondaryCatalogZone secondary = Assert.IsType<SecondaryCatalogZone>(info.ApexZone);

            DnsResourceRecord soa = new DnsResourceRecord(catalog, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(catalog, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord version = new DnsResourceRecord("version." + catalog, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("2"));
            DnsResourceRecord ptr = new DnsResourceRecord(memberDomain, DnsResourceRecordType.PTR, DnsClass.IN, 0, new DnsPTRRecordData(member));
            DnsResourceRecord zoneType = new DnsResourceRecord("zone-type.ext." + memberDomain, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("secondary"));
            DnsResourceRecord primaryAddresses = new DnsResourceRecord("primary-addresses.ext." + memberDomain, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("192.0.2.53"));
            DnsResourceRecord zonemdValidation = new DnsResourceRecord("zonemd-validation.ext." + memberDomain, DnsResourceRecordType.TXT, DnsClass.IN, 0, new DnsTXTRecordData("true"));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(catalog, [soa, ns, version, ptr, zoneType, primaryAddresses, zonemdValidation, soa]);

            await secondary.ApplyCatalogAfterZoneTransferAsync();

            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            AuthZoneInfo memberInfo = null;
            while (DateTime.UtcNow < deadline)
            {
                memberInfo = _dns.Server.AuthZoneManager.GetAuthZoneInfo(member);
                if ((memberInfo is not null) && memberInfo.ValidateZone)
                    break;

                await Task.Delay(50);
            }

            Assert.NotNull(memberInfo);
            Assert.Equal(AuthZoneType.Secondary, memberInfo.Type);
            Assert.True(memberInfo.ValidateZone);
        }

        [Fact]
        public async Task LiveRefreshValidatesZoneMdAfterFinalizeZoneTransfer()
        {
            const string zone = "zonemd-live-refresh.example";
            using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(8);
            int port = ((IPEndPoint)listener.LocalEndPoint).Port;
            using CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord newSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            //digest of all zeros fails closed after the live transfer FinalizeZoneTransfer → ValidateZoneAsync path
            DnsResourceRecord zoneMd = new DnsResourceRecord(zone, DnsResourceRecordType.ZONEMD, DnsClass.IN, 300, new DnsZONEMDRecordData(2, ZoneMdScheme.Simple, ZoneMdHashAlgorithm.SHA384, new byte[48]));

            Task serve = ServeAxfrPrimaryAsync(listener, oldSoa, newSoa, ns, zoneMd, cts.Token);

            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, true, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            DateTime idleDeadline = DateTime.UtcNow.AddSeconds(15);
            while (secondary.IsRefreshInProgressForTests && (DateTime.UtcNow < idleDeadline))
                await Task.Delay(50);
            secondary.ConsumeRefreshTimerTriggeredForTests();

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [oldSoa, ns, oldSoa]);
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddHours(1), false);
            secondary.PrimaryNameServerAddresses = [new NameServerAddress(new IPEndPoint(IPAddress.Loopback, port), DnsTransportProtocol.Tcp)];
            Assert.True(secondary.ValidateZone);

            secondary.TriggerRefresh(0);

            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                if (!secondary.IsRefreshInProgressForTests && secondary.ValidationFailed)
                    break;

                await Task.Delay(50);
            }

            try
            {
                Assert.False(secondary.IsRefreshInProgressForTests);
                Assert.Equal(2u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
                Assert.True(secondary.ValidationFailed);
                Assert.False(secondary.IsActive);
            }
            finally
            {
                cts.Cancel();
                try { await serve; } catch (OperationCanceledException) { } catch (SocketException) { }
            }
        }

        static async Task ServeAxfrPrimaryAsync(Socket listener, DnsResourceRecord oldSoa, DnsResourceRecord newSoa, DnsResourceRecord ns, DnsResourceRecord zoneMd, CancellationToken cancellationToken)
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
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(3600u))]);
                                }
                                else if ((type == DnsResourceRecordType.AXFR) || (type == DnsResourceRecordType.IXFR))
                                {
                                    //IXFR falls back when the peer returns a full AXFR-shaped answer
                                    response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, [newSoa, ns, zoneMd, newSoa], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(3600u))]);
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

        static void SetZoneMdDigest(DnsZONEMDRecordData zoneMd, byte[] digest)
        {
            FieldInfo digestField = typeof(DnsZONEMDRecordData).GetField("_digest", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(digestField);
            digestField.SetValue(zoneMd, digest);
        }

        static void SetZoneMdHashAlgorithm(DnsZONEMDRecordData zoneMd, ZoneMdHashAlgorithm hashAlgorithm)
        {
            FieldInfo hashField = typeof(DnsZONEMDRecordData).GetField("_hashAlgorithm", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(hashField);
            hashField.SetValue(zoneMd, hashAlgorithm);
        }

        async Task<SecondaryZone> CreateSecondaryAsync(string zone)
        {
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            AuthZoneInfo info = await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true);
            SecondaryZone secondary = Assert.IsType<SecondaryZone>(info.ApexZone);
            secondary.ConsumeRefreshTimerTriggeredForTests();
            secondary.SetExpiryStateForTests(DateTime.UtcNow.AddHours(1), false);
            return secondary;
        }

        void SyncZone(string zone, uint serial, params DnsResourceRecord[] extra)
        {
            DnsResourceRecord soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", serial, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsResourceRecord[] records = new DnsResourceRecord[3 + extra.Length];
            records[0] = soa;
            records[1] = ns;
            Array.Copy(extra, 0, records, 2, extra.Length);
            records[^1] = soa;
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, records);
        }
    }
}
