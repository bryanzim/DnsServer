using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 7830 / RFC 8467: pad responses when the query carried Padding on encrypted transports.
    public sealed class Rfc7830EdnsPadding : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc7830EdnsPadding(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Theory]
        [InlineData(464, 0)]
        [InlineData(465, 467)]
        [InlineData(468, 464)]
        public void PaddingLengthAlignsTo468(int messageSize, int expectedPad)
        {
            Assert.Equal(expectedPad, DnsServerCore.Dns.DnsServer.GetEdnsPaddingLength(messageSize));
        }

        [Fact]
        public void EncryptedTransportsAreDetected()
        {
            Assert.True(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Tls));
            Assert.True(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Https));
            Assert.True(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Quic));
            Assert.False(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Udp));
            Assert.False(DnsServerCore.Dns.DnsServer.IsEncryptedDnsTransport(DnsTransportProtocol.Tcp));
        }

        [Fact]
        public async Task PaddedTlsResponseUsesZeroPaddingOctets()
        {
            const string zone = "pad-zero.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tls, true);

            EDnsOption padding = Assert.Single(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);
            byte[] padBytes = ((EDnsUnknownOptionData)padding.Data).Data;
            Assert.NotEmpty(padBytes);
            Assert.All(padBytes, b => Assert.Equal(0, b));
        }

        [Fact]
        public async Task UnpaddedTlsQueryDoesNotGetPadded()
        {
            const string zone = "no-pad-tls.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tls, true);

            Assert.NotNull(response.EDNS);
            Assert.DoesNotContain(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);
        }

        [Fact]
        public async Task PaddedTlsQueryGetsPaddedResponse()
        {
            const string zone = "pad-tls.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);
            Assert.True(DnsServerCore.Dns.DnsServer.RequestHasPaddingOption(request));

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tls, true);

            Assert.NotNull(response.EDNS);
            Assert.Contains(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);

            int size;
            using (MemoryStream stream = new MemoryStream())
            {
                response.WriteTo(stream);
                size = (int)stream.Length;
            }

            Assert.Equal(0, size % DnsServerCore.Dns.DnsServer.EdnsResponsePaddingBlockSize);
        }

        [Fact]
        public async Task PaddedUdpQueryDoesNotGetPadded()
        {
            const string zone = "pad-udp.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.NotNull(response.EDNS);
            Assert.DoesNotContain(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);
        }

        [Fact]
        public void PaddingLengthAccountsForTsigTrailer()
        {
            Assert.Equal(0, DnsServerCore.Dns.DnsServer.GetEdnsPaddingLength(400, reservedTrailerBytes: 64));
            Assert.Equal(467, DnsServerCore.Dns.DnsServer.GetEdnsPaddingLength(401, reservedTrailerBytes: 64));
        }

        [Fact]
        public void FirstMessageOnlyDropsXfrChain()
        {
            DnsDatagram first = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("xfr.example", DnsResourceRecordType.AXFR, DnsClass.IN)], [new DnsResourceRecord("xfr.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.xfr.example", "hostmaster.xfr.example", 1, 3600, 600, 86400, 60))]);
            DnsDatagram second = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, first.Question, [new DnsResourceRecord("www.xfr.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.1")))]);
            first.NextDatagram = second;

            DnsDatagram only = DnsServerCore.Dns.DnsServer.FirstMessageOnly(first);

            Assert.Null(only.NextDatagram);
            Assert.Same(first.Answer[0], only.Answer[0]);
            Assert.NotNull(first.NextDatagram);
        }

        [Fact]
        public void MeasureTsigTrailerIgnoresXfrChain()
        {
            const string keyName = "xfr-pad-key.example";
            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            Dictionary<string, TsigKey> keys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            DnsDatagram first = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("xfr.example", DnsResourceRecordType.AXFR, DnsClass.IN)], [new DnsResourceRecord("xfr.example", DnsResourceRecordType.SOA, DnsClass.IN, 60, new DnsSOARecordData("ns.xfr.example", "hostmaster.xfr.example", 1, 3600, 600, 86400, 60))], udpPayloadSize: 1232);
            DnsDatagram second = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, first.Question, [new DnsResourceRecord("www.xfr.example", DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.1")))]);
            first.NextDatagram = second;

            DnsDatagram signedRequest;
            using (MemoryStream write = new MemoryStream())
            {
                new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, first.Question).SignRequest(key, 300).WriteTo(write);
                write.Position = 0;
                signedRequest = DnsDatagram.ReadFrom(write);
            }

            int chained = DnsServerCore.Dns.DnsServer.MeasureTsigResponseTrailerLength(first, signedRequest, keys);
            int firstOnly = DnsServerCore.Dns.DnsServer.MeasureTsigResponseTrailerLength(DnsServerCore.Dns.DnsServer.FirstMessageOnly(first), signedRequest, keys);

            Assert.Equal(firstOnly, chained);
            Assert.True(chained > 0);
        }

        [Fact]
        public async Task PaddedTlsBadVersReplyIsAligned()
        {
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("badvers-pad.example", DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);

            //force EDNS version 1 via CloneWithEDns
            request = request.CloneWithEDns(1232, DnsResponseCode.NoError, 1, EDnsHeaderFlags.None, [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tls, true);

            Assert.Equal(DnsResponseCode.BADVERS, response.RCODE);
            Assert.Contains(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);

            int size;
            using (MemoryStream stream = new MemoryStream())
            {
                response.WriteTo(stream);
                size = (int)stream.Length;
            }

            Assert.Equal(0, size % DnsServerCore.Dns.DnsServer.EdnsResponsePaddingBlockSize);
        }

        [Fact]
        public async Task PaddedTlsTsigResponseStaysAlignedAfterSigning()
        {
            const string zone = "pad-tsig.example";
            const string keyName = "pad-tsig-key.example";
            _dns.CreateZone(zone);

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram unsigned = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.PADDING, new EDnsUnknownOptionData(new byte[8]))]);
                DnsDatagram signed;
                using (MemoryStream write = new MemoryStream())
                {
                    unsigned.SignRequest(key, 300).WriteTo(write);
                    write.Position = 0;
                    signed = DnsDatagram.ReadFrom(write);
                }

                DnsDatagram response = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Tls, true);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.True(response.IsSigned);
                Assert.Contains(response.EDNS.Options, option => option.Code == EDnsOptionCode.PADDING);

                int size;
                using (MemoryStream stream = new MemoryStream())
                {
                    response.WriteTo(stream);
                    size = (int)stream.Length;
                }

                Assert.Equal(0, size % DnsServerCore.Dns.DnsServer.EdnsResponsePaddingBlockSize);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }
    }
}
