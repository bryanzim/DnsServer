using System;
using System.IO;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class DnsBlockListParsing
    {
        [Fact]
        public void WildcardAppRecordSuffixParsesTheFullReversedIpv4()
        {
            Assert.True(DnsBlockList.App.TryParseDnsblDomain("2.0.0.127.dnsbl.example", "*.dnsbl.example", out IPAddress address, out string domain));
            Assert.Equal(IPAddress.Parse("127.0.0.2"), address);
            Assert.Null(domain);
        }

        [Fact]
        public void ExactAppRecordSuffixStillParsesIpv4()
        {
            Assert.True(DnsBlockList.App.TryParseDnsblDomain("2.0.0.127.dnsbl.example", "dnsbl.example", out IPAddress address, out _));
            Assert.Equal(IPAddress.Parse("127.0.0.2"), address);
        }

        [Fact]
        public void SingleNibbleIpv6LabelsAreAccepted()
        {
            //2001:db8::1 as RFC 5782 nibble form under dnsbl.example
            string qname = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.dnsbl.example";
            Assert.True(DnsBlockList.App.TryParseDnsblDomain(qname, "dnsbl.example", out IPAddress address, out _));
            Assert.Equal(IPAddress.Parse("2001:db8::1"), address);
        }

        [Fact]
        public void MultiCharacterIpv6NibbleLabelsAreNotParsedAsAnAddress()
        {
            string qname = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.ff.dnsbl.example";
            Assert.True(DnsBlockList.App.TryParseDnsblDomain(qname, "dnsbl.example", out IPAddress address, out string domain));
            Assert.Null(address);
            Assert.NotNull(domain);
        }

        [Fact]
        public async Task ListedAddressReturnsAAndTxtWireAnswers()
        {
            //RFC 5782: a listed address answers A (127.0.0.2 by convention) and optional TXT
            string folder = Path.Combine(Path.GetTempPath(), "dnsbl-" + Guid.NewGuid().ToString("n"));
            Directory.CreateDirectory(folder);
            string blockListFile = Path.Combine(folder, "empty.txt");
            await File.WriteAllTextAsync(blockListFile, "");

            try
            {
                using DnsBlockList.App app = new DnsBlockList.App();
                StubDns dns = new StubDns(folder);
                await app.InitializeAsync(dns, @"{
  ""dnsBlockLists"": [
    {
      ""name"": ""test"",
      ""type"": ""Ip"",
      ""enabled"": true,
      ""responseA"": ""127.0.0.2"",
      ""responseTXT"": ""listed {ip}"",
      ""blockListFile"": ""empty.txt""
    }
  ]
}");

                await WaitForBlockListLoadAsync(app, "dnsbl.example");

                const string listed = "2.0.0.127.dnsbl.example"; //built-in 127.0.0.2 test entry
                const string appData = "{ \"dnsBlockLists\": [ \"test\" ] }";
                DnsDatagram a = await app.ProcessRequestAsync(Question(listed, DnsResourceRecordType.A), Endpoint(), DnsTransportProtocol.Udp, false, "dnsbl.example", "dnsbl.example", 30, appData);
                Assert.NotNull(a);
                Assert.Equal(DnsResponseCode.NoError, a.RCODE);
                Assert.Equal(IPAddress.Parse("127.0.0.2"), ((DnsARecordData)DnsTest.Find(a.Answer, DnsResourceRecordType.A, listed).RDATA).Address);

                DnsDatagram txt = await app.ProcessRequestAsync(Question(listed, DnsResourceRecordType.TXT), Endpoint(), DnsTransportProtocol.Udp, false, "dnsbl.example", "dnsbl.example", 30, appData);
                Assert.NotNull(txt);
                //built-in RFC 5782 127.0.0.2 test entry carries its own TXT
                Assert.Equal("rfc5782 test entry", ((DnsTXTRecordData)DnsTest.Find(txt.Answer, DnsResourceRecordType.TXT, listed).RDATA).GetText());
            }
            finally
            {
                Directory.Delete(folder, true);
            }
        }

        [Fact]
        public async Task NotListedAddressDeclinesSoTheZoneCanAnswerNxDomain()
        {
            //RFC 5782: not-listed queries should produce NXDOMAIN; the app declines (null) so the zone path answers
            string folder = Path.Combine(Path.GetTempPath(), "dnsbl-" + Guid.NewGuid().ToString("n"));
            Directory.CreateDirectory(folder);
            string blockListFile = Path.Combine(folder, "empty.txt");
            await File.WriteAllTextAsync(blockListFile, "");

            try
            {
                using DnsBlockList.App app = new DnsBlockList.App();
                StubDns dns = new StubDns(folder);
                await app.InitializeAsync(dns, @"{
  ""dnsBlockLists"": [
    {
      ""name"": ""test"",
      ""type"": ""Ip"",
      ""enabled"": true,
      ""responseA"": ""127.0.0.2"",
      ""blockListFile"": ""empty.txt""
    }
  ]
}");

                await WaitForBlockListLoadAsync(app, "dnsbl.example");

                const string notListed = "1.0.0.127.dnsbl.example"; //127.0.0.1 is not the built-in test entry
                DnsDatagram response = await app.ProcessRequestAsync(Question(notListed, DnsResourceRecordType.A), Endpoint(), DnsTransportProtocol.Udp, false, "dnsbl.example", "dnsbl.example", 30, "{ \"dnsBlockLists\": [ \"test\" ] }");
                Assert.Null(response);
            }
            finally
            {
                Directory.Delete(folder, true);
            }
        }

        static async Task WaitForBlockListLoadAsync(DnsBlockList.App app, string zone)
        {
            //ReloadConfig arms a 0ms timer that loads the built-in 127.0.0.2 test entry
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline)
            {
                DnsDatagram probe = await app.ProcessRequestAsync(Question("2.0.0.127." + zone, DnsResourceRecordType.A), Endpoint(), DnsTransportProtocol.Udp, false, zone, zone, 30, "{ \"dnsBlockLists\": [ \"test\" ] }");
                if (probe is not null)
                    return;

                await Task.Delay(50);
            }
        }

        static DnsDatagram Question(string name, DnsResourceRecordType type)
        {
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)]);
        }

        static IPEndPoint Endpoint()
        {
            return new IPEndPoint(IPAddress.Loopback, 1);
        }

        sealed class StubDns : IDnsServer
        {
            public StubDns(string folder)
            {
                ApplicationFolder = folder;
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                DnsResourceRecord soa = new DnsResourceRecord(question.Name, DnsResourceRecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 300));
                return Task.FromResult(new DnsDatagram(0, true, DnsOpcode.StandardQuery, true, false, false, true, false, false, DnsResponseCode.NoError, [question], [soa]));
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                return DirectQueryAsync(request.Question[0], timeout, cancellationToken);
            }

            public Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                return DirectQueryAsync(request.Question[0], timeout, cancellationToken);
            }

            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
            {
                throw new NotSupportedException();
            }

            public bool IsLocallyServedZone(string domain)
            {
                return false;
            }

            public void WriteLog(string message)
            { }

            public void WriteLog(Exception ex)
            { }

            public void WriteLog(string message, Exception ex)
            { }

            public string ApplicationName => "dnsbl-test";
            public string ApplicationFolder { get; }
            public string ServerDomain => "ns.example";
            public MailAddress ResponsiblePerson => null;
            public IDnsCache DnsCache => null;
            public NetProxy Proxy => null;
            public IPv6Mode IPv6Mode => IPv6Mode.Enabled;
            public ushort UdpPayloadSize => 1232;
            public bool AllowInsecureDohUpstreams => false;
        }
    }
}
