using System;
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
    // RFC 6891: Extension Mechanisms for DNS (EDNS(0))
    // https://www.rfc-editor.org/rfc/rfc6891
    public sealed class Rfc6891Edns : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc6891Edns(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void DuplicateOptRecordThrowsFormatException()
        {
            DnsResourceRecord opt = DnsDatagramEdns.GetOPTFor(1232, DnsResponseCode.NoError, 0, EDnsHeaderFlags.None, null);

            FormatException ex = Assert.Throws<FormatException>(() => DnsDatagramEdns.ReadOPTFrom([opt, opt], DnsResponseCode.NoError));
            Assert.Contains("more than one OPT", ex.Message);
        }

        [Fact]
        public async Task DuplicateOptOnTheWireIsFormatError()
        {
            const string zone = "dup-opt.example";
            _dns.CreateZone(zone);

            DnsDatagram request = WithDuplicateOpt(zone);
            Assert.NotNull(request.ParsingException);
            Assert.IsType<FormatException>(request.ParsingException);

            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task UnknownEdnsOptionIsIgnoredOnResponse()
        {
            const string zone = "unknown-opt.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.44")));

            EDnsOption unknown = new EDnsOption((EDnsOptionCode)65518, new EDnsUnknownOptionData([1, 2, 3, 4]));
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, options: [unknown]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.A, "www." + zone));
            Assert.DoesNotContain(response.EDNS.Options, option => option.Code == (EDnsOptionCode)65518);
        }

        [Fact]
        public async Task QueryWithoutOptGetsNoOptInResponse()
        {
            const string zone = "no-opt.example";
            _dns.CreateZone(zone);
            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.45")));

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Null(response.EDNS);
            Assert.DoesNotContain(response.Additional ?? [], record => record.Type == DnsResourceRecordType.OPT);
        }

        static DnsDatagram WithDuplicateOpt(string name)
        {
            DnsDatagram withOne = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232);
            DnsResourceRecord extraOpt = DnsDatagramEdns.GetOPTFor(1232, DnsResponseCode.NoError, 0, EDnsHeaderFlags.None, null);

            using (MemoryStream stream = new MemoryStream())
            {
                withOne.WriteTo(stream);
                extraOpt.WriteTo(stream);

                byte[] bytes = stream.ToArray();
                ushort arcount = (ushort)((bytes[10] << 8) | bytes[11]);
                arcount++;
                bytes[10] = (byte)(arcount >> 8);
                bytes[11] = (byte)arcount;

                using (MemoryStream read = new MemoryStream(bytes))
                    return DnsDatagram.ReadFrom(read);
            }
        }
    }
}
