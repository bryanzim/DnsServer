using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 8945: QPM UDP truncation (slip) replies must still carry TSIG when the query was signed.
    public sealed class QpmTcTsig : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public QpmTcTsig(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void QpmTruncationSignsWhenRequestWasSigned()
        {
            const string keyName = "qpm-tc-tsig.key";
            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsDatagram unsigned = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("qpm-tc-tsig.example", DnsResourceRecordType.A, DnsClass.IN)]);
                DnsDatagram signedRequest = Read(Write(unsigned.SignRequest(key, 300)));

                DnsDatagram response = _dns.Server.CreateQpmTruncationResponse(signedRequest, new IPEndPoint(IPAddress.Loopback, 5353), true);
                response = _dns.Server.TrySignUdpResponse(signedRequest, response);

                Assert.True(response.Truncation);
                Assert.True(response.IsSigned);
                Assert.Equal(keyName, response.TsigKeyName);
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
    }
}
