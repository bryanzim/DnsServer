using System;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7873 / RFC 9018 DNS Cookies
    // https://www.rfc-editor.org/rfc/rfc7873
    // https://www.rfc-editor.org/rfc/rfc9018
    public sealed class Rfc7873DnsCookies : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc7873DnsCookies(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task ClientCookieReceivesAServerCookie()
        {
            const string zone = "cookie.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.70")));

            byte[] clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
            DnsDatagram request = Query("www." + zone, CookieOption(clientCookie));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            byte[] option = FindCookie(response);
            Assert.NotNull(option);
            Assert.True(option.Length > 8);
            Assert.Equal(clientCookie, option.AsSpan(0, 8).ToArray());
        }

        [Fact]
        public async Task InvalidServerCookieIsBadCookie()
        {
            const string zone = "bad-cookie.example";
            _dns.CreateZone(zone);

            byte[] clientCookie = [9, 8, 7, 6, 5, 4, 3, 2];
            byte[] bogusServer = new byte[20];
            bogousFill(bogusServer);
            DnsDatagram request = Query(zone, CookieOption(Concat(clientCookie, bogusServer)));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.BADCOOKIE, response.RCODE);
            byte[] option = FindCookie(response);
            Assert.NotNull(option);
            Assert.Equal(clientCookie, option.AsSpan(0, 8).ToArray());
            Assert.True(option.Length > 8);
        }

        [Fact]
        public async Task ValidServerCookieIsAccepted()
        {
            const string zone = "good-cookie.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.71")));

            byte[] clientCookie = [11, 12, 13, 14, 15, 16, 17, 18];
            DnsDatagram first = await _dns.Server.ProcessRequestAsync(Query("www." + zone, CookieOption(clientCookie)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);
            byte[] issued = FindCookie(first);
            Assert.NotNull(issued);

            DnsDatagram second = await _dns.Server.ProcessRequestAsync(Query("www." + zone, CookieOption(issued)), new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, second.RCODE);
            Assert.NotNull(DnsTest.Find(second.Answer, DnsResourceRecordType.A, "www." + zone));
            Assert.NotEqual(DnsResponseCode.BADCOOKIE, second.RCODE);
        }

        [Fact]
        public async Task MalformedCookieIsFormatError()
        {
            const string zone = "malformed-cookie.example";
            _dns.CreateZone(zone);

            DnsDatagram request = Query(zone, new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData([1, 2, 3])));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task BadCookieOverTcpIsProcessedWithAFreshCookie()
        {
            const string zone = "tcp-bad-cookie.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.73")));

            byte[] clientCookie = [51, 52, 53, 54, 55, 56, 57, 58];
            byte[] bogusServer = new byte[20];
            for (int i = 0; i < bogusServer.Length; i++)
                bogusServer[i] = (byte)(i + 1);

            DnsDatagram request = Query("www." + zone, CookieOption(Concat(clientCookie, bogusServer)));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tcp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.A, "www." + zone));
            byte[] option = FindCookie(response);
            Assert.NotNull(option);
            Assert.Equal(clientCookie, option.AsSpan(0, 8).ToArray());
            Assert.True(option.Length > 8);
        }

        [Fact]
        public async Task CookieOnlyQueryWithNoQuestionReturnsNoErrorAndAServerCookie()
        {
            byte[] clientCookie = [81, 82, 83, 84, 85, 86, 87, 88];
            DnsDatagram request = new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [], udpPayloadSize: 1232, options: [CookieOption(clientCookie)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Empty(response.Answer);
            byte[] option = FindCookie(response);
            Assert.NotNull(option);
            Assert.Equal(clientCookie, option.AsSpan(0, 8).ToArray());
            Assert.True(option.Length > 8);
        }

        [Fact]
        public async Task BadCookieOverUdpProxyIsBadCookie()
        {
            const string zone = "udp-proxy-bad-cookie.example";
            _dns.CreateZone(zone);

            byte[] clientCookie = [61, 62, 63, 64, 65, 66, 67, 68];
            byte[] bogusServer = new byte[20];
            bogousFill(bogusServer);
            DnsDatagram request = Query(zone, CookieOption(Concat(clientCookie, bogusServer)));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.UdpProxy, true);

            Assert.Equal(DnsResponseCode.BADCOOKIE, response.RCODE);
            byte[] option = FindCookie(response);
            Assert.NotNull(option);
            Assert.Equal(clientCookie, option.AsSpan(0, 8).ToArray());
        }

        [Fact]
        public async Task MultipleCookieOptionsAreFormatError()
        {
            const string zone = "multi-cookie.example";
            _dns.CreateZone(zone);

            byte[] clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [CookieOption(clientCookie), CookieOption(clientCookie)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task MalformedCookieOnATsigRequestIsFormatError()
        {
            const string zone = "tsig-cookie.example";
            const string keyName = "cookie-tsig.key";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.72")));

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram unsigned = Query("www." + zone, new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData([1, 2, 3])));
                DnsDatagram signed = unsigned.SignRequest(key, 300);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
                Assert.False(response.IsSigned);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public async Task BadCookieOnATsigRequestIsBadCookie()
        {
            const string zone = "tsig-bad-cookie.example";
            const string keyName = "bad-cookie-tsig.key";
            _dns.CreateZone(zone);

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                byte[] clientCookie = [41, 42, 43, 44, 45, 46, 47, 48];
                byte[] bogusServer = new byte[20];
                bogousFill(bogusServer);
                DnsDatagram unsigned = Query(zone, CookieOption(Concat(clientCookie, bogusServer)));
                DnsDatagram signed = unsigned.SignRequest(key, 300);
                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.BADCOOKIE, response.RCODE);
                Assert.False(response.IsSigned);
                byte[] option = FindCookie(response);
                Assert.NotNull(option);
                Assert.Equal(clientCookie, option.AsSpan(0, 8).ToArray());
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public void ServerCookieIsBoundToTheClientAddress()
        {
            byte[] secret = new byte[16];
            for (int i = 0; i < secret.Length; i++)
                secret[i] = (byte)i;

            byte[] clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
            byte[] serverCookie = DnsCookies.GenerateServerCookie(secret, clientCookie, IPAddress.Loopback);
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _));
            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Parse("192.0.2.1"), secret, out _, out _));
        }

        [Fact]
        public void ServerCookieWithLastHashByteFlippedIsBadCookie()
        {
            byte[] secret = new byte[16];
            for (int i = 0; i < secret.Length; i++)
                secret[i] = (byte)(i + 3);

            byte[] clientCookie = [31, 32, 33, 34, 35, 36, 37, 38];
            byte[] serverCookie = DnsCookies.GenerateServerCookie(secret, clientCookie, IPAddress.Loopback);
            serverCookie[serverCookie.Length - 1] ^= 0xff;
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _));
        }

        [Fact]
        public void Ipv4MappedAddressSharesTheIpv4ServerCookie()
        {
            byte[] secret = new byte[16];
            for (int i = 0; i < secret.Length; i++)
                secret[i] = (byte)(i + 1);

            byte[] clientCookie = [21, 22, 23, 24, 25, 26, 27, 28];
            IPAddress ipv4 = IPAddress.Parse("192.0.2.50");
            IPAddress mapped = IPAddress.Parse("::ffff:192.0.2.50");
            byte[] serverCookie = DnsCookies.GenerateServerCookie(secret, clientCookie, ipv4);
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), mapped, secret, out _, out _));
            Assert.Equal(ipv4, DnsCookies.NormalizeClientAddress(mapped));
        }

        [Fact]
        public void FreshServerCookieIsEchoedUnchanged()
        {
            byte[] secret = Secret(7);
            byte[] clientCookie = [51, 52, 53, 54, 55, 56, 57, 58];
            byte[] serverCookie = DnsCookies.GenerateServerCookieAt(secret, clientCookie, IPAddress.Loopback, DateTime.UtcNow.AddMinutes(-5));
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out byte[] response));
            Assert.Equal(option, response);
        }

        [Fact]
        public void ServerCookiePastHalfLifeIsRefreshed()
        {
            byte[] secret = Secret(9);
            byte[] clientCookie = [61, 62, 63, 64, 65, 66, 67, 68];
            byte[] serverCookie = DnsCookies.GenerateServerCookieAt(secret, clientCookie, IPAddress.Loopback, DateTime.UtcNow.AddMinutes(-31));
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out byte[] response));
            Assert.Equal(clientCookie, response.AsSpan(0, 8).ToArray());
            Assert.NotEqual(serverCookie, response.AsSpan(8).ToArray());
            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(response), IPAddress.Loopback, secret, out _, out _));
        }

        [Fact]
        public void ServerCookieAFewMinutesInTheFutureIsAccepted()
        {
            byte[] secret = Secret(11);
            byte[] clientCookie = [71, 72, 73, 74, 75, 76, 77, 78];
            byte[] serverCookie = DnsCookies.GenerateServerCookieAt(secret, clientCookie, IPAddress.Loopback, DateTime.UtcNow.AddMinutes(3));
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _));
        }

        [Fact]
        public void ServerCookieOlderThanOneHourIsBadCookie()
        {
            byte[] secret = Secret(12);
            byte[] clientCookie = [71, 72, 73, 74, 75, 76, 77, 78];
            byte[] serverCookie = DnsCookies.GenerateServerCookieAt(secret, clientCookie, IPAddress.Loopback, DateTime.UtcNow.AddMinutes(-61));
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out byte[] response));
            Assert.Equal(DnsCookies.SERVER_COOKIE_VERSION, response[8]);
        }

        [Fact]
        public async Task ServerCookieOlderThanOneHourOverUdpIsBadCookie()
        {
            const string zone = "stale-cookie.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.74")));

            byte[] clientCookie = [91, 92, 93, 94, 95, 96, 97, 98];
            FieldInfo secretField = typeof(DnsServerCore.Dns.DnsServer).GetField("_dnsCookieSecret", BindingFlags.Instance | BindingFlags.NonPublic);
            byte[] secret = Assert.IsType<byte[]>(secretField.GetValue(_dns.Server));
            byte[] serverCookie = DnsCookies.GenerateServerCookieAt(secret, clientCookie, IPAddress.Loopback, DateTime.UtcNow.AddMinutes(-61));
            DnsDatagram request = Query("www." + zone, CookieOption(Concat(clientCookie, serverCookie)));
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.BADCOOKIE, response.RCODE);
        }

        [Fact]
        public async Task ZeroQuestionWithoutCookieIsFormatError()
        {
            DnsDatagram request = new DnsDatagram(9, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [], udpPayloadSize: 1232);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public void ServerCookieTooFarInTheFutureIsBadCookie()
        {
            byte[] secret = Secret(13);
            byte[] clientCookie = [81, 82, 83, 84, 85, 86, 87, 88];
            byte[] serverCookie = DnsCookies.GenerateServerCookieAt(secret, clientCookie, IPAddress.Loopback, DateTime.UtcNow.AddMinutes(30));
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out byte[] response));
            Assert.Equal(DnsCookies.SERVER_COOKIE_VERSION, response[8]);
            Assert.Equal(DnsCookies.COOKIE_OPTION_VERSION1_LENGTH, response.Length);
        }

        [Fact]
        public void VersionOneServerCookieIsSixteenOctetsWithSipHash()
        {
            byte[] secret = Secret(15);
            byte[] clientCookie = [91, 92, 93, 94, 95, 96, 97, 98];
            byte[] serverCookie = DnsCookies.GenerateServerCookie(secret, clientCookie, IPAddress.Loopback);

            Assert.Equal(DnsCookies.SERVER_COOKIE_LENGTH, serverCookie.Length);
            Assert.Equal(DnsCookies.SERVER_COOKIE_VERSION, serverCookie[0]);
            Assert.Equal(0, serverCookie[1]);
            Assert.Equal(0, serverCookie[2]);
            Assert.Equal(0, serverCookie[3]);

            byte[] option = Concat(clientCookie, serverCookie);
            Assert.Equal(DnsCookies.COOKIE_OPTION_VERSION1_LENGTH, option.Length);
            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _));
        }

        [Fact]
        public void WrongServerCookieVersionAtLengthTwentyFourIsBadCookie()
        {
            byte[] secret = Secret(17);
            byte[] clientCookie = [101, 102, 103, 104, 105, 106, 107, 108];
            byte[] serverCookie = DnsCookies.GenerateServerCookie(secret, clientCookie, IPAddress.Loopback);
            serverCookie[0] = 2; // not Version-1
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.COOKIE_OPTION_VERSION1_LENGTH, option.Length);
            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out byte[] response));
            Assert.Equal(DnsCookies.SERVER_COOKIE_VERSION, response[8]);
        }

        [Theory]
        [InlineData(9)]
        [InlineData(15)]
        [InlineData(16)]
        [InlineData(23)]
        public void CookieOptionLengthsBetweenNineAndTwentyThreeAreRejected(int length)
        {
            byte[] secret = Secret(19);
            byte[] option = new byte[length];
            for (int i = 0; i < option.Length; i++)
                option[i] = (byte)(i + 1);

            DnsCookies.CookieCheck check = DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _);
            if (length < 16)
                Assert.Equal(DnsCookies.CookieCheck.Malformed, check);
            else
                Assert.Equal(DnsCookies.CookieCheck.BadCookie, check);
        }

        [Theory]
        [InlineData(25)]
        [InlineData(32)]
        [InlineData(40)]
        public void CookieOptionLengthsAboveTwentyFourAreBadCookie(int length)
        {
            byte[] secret = Secret(21);
            byte[] option = new byte[length];
            for (int i = 0; i < option.Length; i++)
                option[i] = (byte)(i + 2);

            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _));
        }

        [Fact]
        public void Ipv6ClientAddressBindsTheServerCookie()
        {
            byte[] secret = Secret(23);
            byte[] clientCookie = [111, 112, 113, 114, 115, 116, 117, 118];
            IPAddress ipv6 = IPAddress.Parse("2001:db8::53");
            byte[] serverCookie = DnsCookies.GenerateServerCookie(secret, clientCookie, ipv6);
            byte[] option = Concat(clientCookie, serverCookie);

            Assert.Equal(DnsCookies.CookieCheck.Valid, DnsCookies.Inspect(Edns(option), ipv6, secret, out _, out _));
            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Parse("2001:db8::54"), secret, out _, out _));
            Assert.Equal(DnsCookies.CookieCheck.BadCookie, DnsCookies.Inspect(Edns(option), IPAddress.Loopback, secret, out _, out _));
        }

        static byte[] Secret(byte seed)
        {
            byte[] secret = new byte[16];
            for (int i = 0; i < secret.Length; i++)
                secret[i] = (byte)(seed + i);

            return secret;
        }

        static void bogousFill(byte[] buffer)
        {
            for (int i = 0; i < buffer.Length; i++)
                buffer[i] = (byte)(0xaa + i);
        }

        static DnsDatagram Query(string name, EDnsOption cookie)
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [cookie]);
        }

        static EDnsOption CookieOption(byte[] data)
        {
            return new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(data));
        }

        static DnsDatagramEdns Edns(byte[] cookie)
        {
            return Query("example", CookieOption(cookie)).EDNS;
        }

        static byte[] FindCookie(DnsDatagram response)
        {
            Assert.NotNull(response.EDNS);
            foreach (EDnsOption option in response.EDNS.Options)
            {
                if ((option.Code == EDnsOptionCode.COOKIE) && (option.Data is EDnsUnknownOptionData data))
                    return data.Data;
            }

            return null;
        }

        static byte[] Concat(byte[] left, byte[] right)
        {
            byte[] result = new byte[left.Length + right.Length];
            Buffer.BlockCopy(left, 0, result, 0, left.Length);
            Buffer.BlockCopy(right, 0, result, left.Length, right.Length);
            return result;
        }
    }
}
