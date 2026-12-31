using DnsServerCore.Dns.Zones;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 8945: Secret Key Transaction Authentication for DNS (TSIG)
    // https://www.rfc-editor.org/rfc/rfc8945
    public sealed class Rfc8945Tsig : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc8945Tsig(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task ValidSignedQueryReturnsASignedNoError()
        {
            const string zone = "tsig-ok.example";
            const string keyName = "ok-key.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.93")));

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram signed = Read(Write(Query("www." + zone).SignRequest(key, 300)));
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.True(response.IsSigned);
                Assert.Equal(DnsTsigError.NoError, response.TsigError);
                Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.A, "www." + zone));
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task UnknownTsigKeyIsBadKey()
        {
            const string zone = "tsig-badkey.example";
            _dns.CreateZone(zone);

            TsigKey clientKey = new TsigKey("unknown-key.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase)
            {
                ["server-key.example"] = new TsigKey("server-key.example", Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256)
            };

            try
            {
                DnsDatagram signed = Query(zone).SignRequest(clientKey, 300);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
                Assert.Equal(DnsTsigError.BADKEY, response.TsigError);
                AssertServerTimeSigned(response);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task TamperedTsigMacIsBadSig()
        {
            const string zone = "tsig-badsig.example";
            const string keyName = "badsig-key.example";
            _dns.CreateZone(zone);

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                byte[] wire = Write(Query(zone).SignRequest(key, 300));
                wire[wire.Length - 7] ^= 0xff;
                DnsDatagram tampered = Read(wire);

                DnsDatagram response = await _dns.Server.ProcessRequestAsync(tampered, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
                Assert.Equal(DnsTsigError.BADSIG, response.TsigError);
                AssertServerTimeSigned(response);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task BadKeyWithZeroLengthMacIsBadKey()
        {
            const string zone = "tsig-badkey-zero-mac.example";
            const string keyName = "zero-mac-key.example";
            _dns.CreateZone(zone);

            TsigKey clientKey = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase);

            try
            {
                DnsDatagram request = Query(zone);
                ulong timeSigned = (ulong)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds;
                byte[] mac = Array.Empty<byte>();
                DnsDatagram signed = new DnsDatagram(request.Identifier, false, request.OPCODE, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, null, null, [
                    new DnsResourceRecord(keyName, DnsResourceRecordType.TSIG, DnsClass.ANY, 0, new DnsTSIGRecordData(clientKey.AlgorithmName, timeSigned, 300, mac, request.Identifier, DnsTsigError.NoError, Array.Empty<byte>()))
                ]);
                DnsDatagram parsed = Read(Write(signed));

                DnsDatagram response = await _dns.Server.ProcessRequestAsync(parsed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
                Assert.Equal(DnsTsigError.BADKEY, response.TsigError);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task TsigTimeJustInsideFudgeIsAccepted()
        {
            await AssertTsigTimeVerdict(DnsTsigError.NoError, DateTime.UtcNow.AddSeconds(-299), 300);
        }

        [Fact]
        public async Task TsigTimeJustPastFudgeIsBadTime()
        {
            await AssertTsigTimeVerdict(DnsTsigError.BADTIME, DateTime.UtcNow.AddSeconds(-601), 300);
        }

        [Fact]
        public async Task TsigTimeJustBeyondFutureFudgeIsBadTime()
        {
            await AssertTsigTimeVerdict(DnsTsigError.BADTIME, DateTime.UtcNow.AddSeconds(301), 300);
        }

        async Task AssertTsigTimeVerdict(DnsTsigError expectedError, DateTime utcTime, ushort fudge)
        {
            string suffix = Guid.NewGuid().ToString("n")[..8];
            string zone = "tsig-fudge-" + suffix + ".example";
            string keyName = "fudge-key-" + suffix + ".example";
            _dns.CreateZone(zone);

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram request = Query(zone);
                ulong timeSigned = (ulong)(utcTime - DateTime.UnixEpoch).TotalSeconds;
                byte[] mac = ComputeRequestMac(request, key, timeSigned, fudge);
                DnsDatagram signed = new DnsDatagram(request.Identifier, false, request.OPCODE, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, null, null, [
                    new DnsResourceRecord(key.KeyName, DnsResourceRecordType.TSIG, DnsClass.ANY, 0, new DnsTSIGRecordData(key.AlgorithmName, timeSigned, fudge, mac, request.Identifier, DnsTsigError.NoError, Array.Empty<byte>()))
                ]);
                DnsDatagram parsed = Read(Write(signed));

                DnsDatagram response = await _dns.Server.ProcessRequestAsync(parsed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                if (expectedError == DnsTsigError.NoError)
                {
                    Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                    Assert.Equal(DnsTsigError.NoError, response.TsigError);
                }
                else
                {
                    Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
                    Assert.Equal(expectedError, response.TsigError);
                }
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task ExpiredTsigTimeIsBadTime()
        {
            const string zone = "tsig-badtime.example";
            const string keyName = "badtime-key.example";
            _dns.CreateZone(zone);

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram request = Query(zone);
                ulong oldTime = (ulong)(DateTime.UtcNow.AddHours(-2) - DateTime.UnixEpoch).TotalSeconds;
                byte[] mac = ComputeRequestMac(request, key, oldTime, 300);
                DnsDatagram signed = new DnsDatagram(request.Identifier, false, request.OPCODE, false, false, request.RecursionDesired, false, false, false, DnsResponseCode.NoError, request.Question, null, null, [
                    new DnsResourceRecord(key.KeyName, DnsResourceRecordType.TSIG, DnsClass.ANY, 0, new DnsTSIGRecordData(key.AlgorithmName, oldTime, 300, mac, request.Identifier, DnsTsigError.NoError, Array.Empty<byte>()))
                ]);
                DnsDatagram parsed = Read(Write(signed));

                DnsDatagram response = await _dns.Server.ProcessRequestAsync(parsed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NotAuth, response.RCODE);
                Assert.Equal(DnsTsigError.BADTIME, response.TsigError);
                Assert.True(response.IsSigned);
                AssertServerTimeSigned(response);

                DnsTSIGRecordData tsig = (DnsTSIGRecordData)response.Additional[response.Additional.Count - 1].RDATA;
                Assert.Equal(6, tsig.OtherData.Length);
                Assert.Equal(tsig.TimeSigned, ReadUInt48(tsig.OtherData));
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        static void AssertServerTimeSigned(DnsDatagram response)
        {
            DnsTSIGRecordData tsig = (DnsTSIGRecordData)response.Additional[response.Additional.Count - 1].RDATA;
            ulong now = (ulong)(DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds;
            Assert.InRange(tsig.TimeSigned, now - 5, now + 5);
        }

        static ulong ReadUInt48(byte[] data)
        {
            return ((ulong)data[0] << 40) | ((ulong)data[1] << 32) | ((ulong)data[2] << 24) | ((ulong)data[3] << 16) | ((ulong)data[4] << 8) | data[5];
        }

        [Fact]
        public async Task MultiMessageAxfrMacChainVerifies()
        {
            const string zone = "tsig-axfr-chain.example";
            const string keyName = "axfr-chain-key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string> { keyName };

            for (int i = 0; i < 80; i++)
                _dns.Add(zone, "h" + i + "." + zone, DnsResourceRecordType.TXT, new DnsTXTRecordData(new string('x', 200)));

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram signedRequest = Read(Write(new DnsDatagram(8, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]).SignRequest(key, 300)));
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signedRequest, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.True(response.IsSigned);
                Assert.NotNull(response.NextDatagram);
                Assert.True(response.NextDatagram.IsSigned);

                DnsDatagram wireResponse = RoundTripChain(response);
                bool verified = wireResponse.VerifySignedResponse(signedRequest, key, out DnsDatagram unsigned, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out _);

                Assert.True(verified);
                Assert.False(requestFailed);
                Assert.Equal(DnsResponseCode.NoError, rCode);
                Assert.Equal(DnsTsigError.NoError, error);
                Assert.NotNull(unsigned.NextDatagram);
                Assert.Equal(DnsResourceRecordType.SOA, DnsTest.AllAnswers(unsigned)[0].Type);
                Assert.Equal(DnsResourceRecordType.SOA, DnsTest.AllAnswers(unsigned)[^1].Type);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        static byte[] Write(DnsDatagram message)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                message.WriteTo(stream);
                return stream.ToArray();
            }
        }

        static DnsDatagram Read(byte[] wire)
        {
            using (MemoryStream stream = new MemoryStream(wire))
                return DnsDatagram.ReadFrom(stream);
        }

        static DnsDatagram Query(string name)
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)]);
        }

        static byte[] ComputeRequestMac(DnsDatagram request, TsigKey key, ulong timeSigned, ushort fudge)
        {
            MethodInfo method = typeof(DnsDatagram).GetMethod("ComputeTsigRequestMac", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(method);
            return Assert.IsType<byte[]>(method.Invoke(request, [key.KeyName, key.AlgorithmName, timeSigned, fudge, DnsTsigError.NoError, Array.Empty<byte>(), key.SharedSecret, 0]));
        }

        static DnsDatagram RoundTripChain(DnsDatagram first)
        {
            DnsDatagram head = null;
            DnsDatagram last = null;

            for (DnsDatagram current = first; current is not null; current = current.NextDatagram)
            {
                DnsDatagram parsed = Read(Write(current));
                if (head is null)
                    head = parsed;
                else
                    last.NextDatagram = parsed;

                last = parsed;
            }

            return head;
        }
    }
}
