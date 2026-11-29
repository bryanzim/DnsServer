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
    public sealed class DnsOverHttpsAccept : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public DnsOverHttpsAccept(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("*/*")]
        [InlineData("application/dns-message")]
        [InlineData("text/html, application/dns-message")]
        [InlineData("application/dns-message;q=0.9")]
        [InlineData("application/*")]
        public void AcceptHeaderRecognizesDnsMessage(string accept)
        {
            Assert.True(DnsServerCore.Dns.DnsServer.AcceptsDnsMessageMediaType(accept));
        }

        [Theory]
        [InlineData("text/html")]
        [InlineData("application/json")]
        public void AcceptHeaderRejectsNonDnsMessage(string accept)
        {
            Assert.False(DnsServerCore.Dns.DnsServer.AcceptsDnsMessageMediaType(accept));
        }

        [Theory]
        [InlineData("application/dns-message")]
        [InlineData("application/dns-message;charset=utf-8")]
        [InlineData("Application/DNS-Message; charset=utf-8")]
        public void ContentTypeRecognizesDnsMessage(string contentType)
        {
            Assert.True(DnsServerCore.Dns.DnsServer.IsDnsMessageContentType(contentType));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("application/json")]
        [InlineData("text/plain")]
        public void ContentTypeRejectsNonDnsMessage(string contentType)
        {
            Assert.False(DnsServerCore.Dns.DnsServer.IsDnsMessageContentType(contentType));
        }

        [Fact]
        public async Task ValidPostWithContentTypeParametersIsHttp200()
        {
            const string zone = "doh-post-ctype.example";
            _dns.CreateZone(zone);

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)]);
            byte[] wire;
            using (MemoryStream stream = new MemoryStream())
            {
                request.WriteTo(stream);
                wire = stream.ToArray();
            }

            DefaultHttpContext context = new DefaultHttpContext();
            context.Request.Method = "POST";
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("dns.example");
            context.Request.Path = "/dns-query";
            context.Request.ContentType = "application/dns-message; charset=utf-8";
            context.Request.Body = new MemoryStream(wire);
            context.Response.Body = new MemoryStream();

            await _dns.Server.ProcessDoHRequestAsync(context, CancellationToken.None);

            Assert.Equal(200, context.Response.StatusCode);
            Assert.Equal("application/dns-message", context.Response.ContentType);
        }

        [Theory]
        [InlineData("star", "*/*")]
        [InlineData("spaced", "text/html, application/dns-message")]
        [InlineData("qvalue", "application/dns-message;q=0.9")]
        public async Task ValidGetWithLooseAcceptIsHttp200(string label, string accept)
        {
            string zone = "doh-accept-" + label + ".example";
            _dns.CreateZone(zone);

            DefaultHttpContext context = BuildGetContext(zone, accept);
            await _dns.Server.ProcessDoHRequestAsync(context, CancellationToken.None);

            Assert.Equal(200, context.Response.StatusCode);
            Assert.Equal("application/dns-message", context.Response.ContentType);
        }

        static DefaultHttpContext BuildGetContext(string zone, string accept)
        {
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
            context.Request.Headers.Accept = accept;
            context.Response.Body = new MemoryStream();
            return context;
        }
    }
}
