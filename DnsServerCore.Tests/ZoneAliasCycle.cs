using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;
using Xunit;

namespace DnsServerCore.Tests
{
    public sealed class ZoneAliasCycle
    {
        [Fact]
        public void MutualAliasesAreDetectedAsACycle()
        {
            Dictionary<string, string> aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["a.example"] = "b.example",
                ["b.example"] = "a.example"
            };

            Assert.True(ZoneAlias.App.HasAliasCycle(aliases));
        }

        [Fact]
        public void AliasToRealZoneIsNotACycle()
        {
            Dictionary<string, string> aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["alias.example"] = "real.example"
            };

            Assert.False(ZoneAlias.App.HasAliasCycle(aliases));
        }

        [Fact]
        public void AliasChainWithoutLoopIsNotACycle()
        {
            Dictionary<string, string> aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["a.example"] = "b.example",
                ["b.example"] = "real.example"
            };

            Assert.False(ZoneAlias.App.HasAliasCycle(aliases));
        }

        [Fact]
        public async Task InitializeRejectsCyclicConfig()
        {
            ZoneAlias.App app = new ZoneAlias.App();

            FormatException ex = await Assert.ThrowsAsync<FormatException>(() => app.InitializeAsync(new StubDns(), """
            {
              "enableAliasing": true,
              "zoneAliases": {
                "a.example": [ "b.example" ],
                "b.example": [ "a.example" ]
              }
            }
            """));

            Assert.Contains("cycle", ex.Message, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public async Task RuntimeGuardReturnsServFailOnReentry()
        {
            ZoneAlias.App app = new ZoneAlias.App();
            await app.InitializeAsync(new ReentrantDns(app), """
            {
              "enableAliasing": true,
              "zoneAliases": {
                "real.example": [ "alias.example" ]
              }
            }
            """);

            DnsDatagram response = await app.ProcessRequestAsync(
                new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("alias.example", DnsResourceRecordType.A, DnsClass.IN)]),
                new IPEndPoint(IPAddress.Loopback, 5353),
                DnsTransportProtocol.Udp,
                true);

            Assert.Equal(DnsResponseCode.ServerFailure, response.RCODE);
        }

        class StubDns : IDnsServer
        {
            public virtual Task<DnsDatagram> DirectQueryAsync(DnsQuestionRecord question, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public virtual Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public virtual Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            public bool IsLocallyServedZone(string domain) => false;
            public void WriteLog(string message) { }
            public void WriteLog(Exception ex) { }
            public void WriteLog(string message, Exception ex) { }
            public string ApplicationName => "zone-alias-test";
            public string ApplicationFolder { get; set; }
            public string ServerDomain => "ns.example";
            public MailAddress ResponsiblePerson => null;
            public IDnsCache DnsCache => null;
            public NetProxy Proxy => null;
            public IPv6Mode IPv6Mode => IPv6Mode.Enabled;
            public ushort UdpPayloadSize => 1232;
            public bool AllowInsecureDohUpstreams => false;
        }

        sealed class ReentrantDns : StubDns
        {
            readonly ZoneAlias.App _app;

            public ReentrantDns(ZoneAlias.App app)
            {
                _app = app;
            }

            public override Task<DnsDatagram> DirectQueryAsync(DnsDatagram request, IPEndPoint remoteEP, int timeout = 4000, CancellationToken cancellationToken = default)
            {
                //re-enter ZoneAlias for the same alias while it is still active
                DnsDatagram reentry = new DnsDatagram(request.Identifier, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("alias.example", DnsResourceRecordType.A, DnsClass.IN)]);
                return _app.ProcessRequestAsync(reentry, remoteEP, DnsTransportProtocol.Udp, true);
            }
        }
    }
}
