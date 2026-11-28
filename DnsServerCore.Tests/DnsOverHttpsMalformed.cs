using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class DnsOverHttpsMalformed : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public DnsOverHttpsMalformed(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task MalformedGetDnsMessageIsHttp400()
        {
            //12-byte header with QDCOUNT=1 but no question section → ParsingException
            byte[] truncated = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            string dns = Convert.ToBase64String(truncated).TrimEnd('=').Replace('+', '-').Replace('/', '_');

            DefaultHttpContext context = new DefaultHttpContext();
            context.Request.Method = "GET";
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("dns.example");
            context.Request.Path = "/dns-query";
            context.Request.QueryString = new QueryString("?dns=" + dns);
            context.Request.Headers.Accept = "application/dns-message";
            context.Response.Body = new MemoryStream();

            await _dns.Server.ProcessDoHRequestAsync(context, CancellationToken.None);

            Assert.Equal(400, context.Response.StatusCode);
        }

        [Fact]
        public async Task ValidGetDnsMessageIsHttp200()
        {
            const string zone = "doh-ok.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)]);
            byte[] wire;
            using (MemoryStream stream = new MemoryStream())
            {
                request.WriteTo(stream);
                wire = stream.ToArray();
            }

            string dns = Convert.ToBase64String(wire).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            DefaultHttpContext context = new DefaultHttpContext();
            context.Request.Method = "GET";
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("dns.example");
            context.Request.Path = "/dns-query";
            context.Request.QueryString = new QueryString("?dns=" + dns);
            context.Request.Headers.Accept = "application/dns-message";
            context.Response.Body = new MemoryStream();

            await _dns.Server.ProcessDoHRequestAsync(context, CancellationToken.None);

            Assert.Equal(200, context.Response.StatusCode);
            Assert.Equal("application/dns-message", context.Response.ContentType);
        }
    }
}
