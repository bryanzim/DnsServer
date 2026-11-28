using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 1996: A Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY)
    // https://www.rfc-editor.org/rfc/rfc1996
    public sealed class Rfc1996Notify : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc1996Notify(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task NotifyIsAcceptedFromThePrimaryAndRefusedFromAnywhereElse()
        {
            const string zone = "notify.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsDatagram notify = Notify(zone, 1);

            DnsDatagram refused = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Parse("192.0.2.8"), 5353), 10000);
            DnsDatagram accepted = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.Refused, refused.RCODE);
            Assert.Equal(DnsOpcode.Notify, refused.OPCODE);
            Assert.Equal(DnsResponseCode.NoError, accepted.RCODE);
            Assert.Equal(DnsOpcode.Notify, accepted.OPCODE);
        }

        [Fact]
        public async Task NotifyWithAnOlderSerialIsStillNoError()
        {
            const string zone = "notify-older.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsResourceRecord localSoa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint serial = ((DnsSOARecordData)localSoa.RDATA).Serial;
            DnsDatagram response = await _dns.Server.DirectQueryAsync(Notify(zone, serial == 0 ? uint.MaxValue : serial - 1u), new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(DnsOpcode.Notify, response.OPCODE);
        }

        [Fact]
        public async Task NotifyWithAnEmptyAnswerIsAccepted()
        {
            const string zone = "notify-empty.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsDatagram notify = new DnsDatagram(1, false, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(DnsOpcode.Notify, response.OPCODE);
        }

        [Fact]
        public async Task NotifyWithoutAnSoaQuestionIsFormatError()
        {
            const string zone = "notify-format.example";
            NameServerAddress primary = new NameServerAddress(new IPEndPoint(IPAddress.Loopback, 1), DnsTransportProtocol.Tcp);
            Assert.NotNull(await _dns.Server.AuthZoneManager.CreateSecondaryZoneAsync(zone, [primary], DnsTransportProtocol.Tcp, null, false, true));

            DnsDatagram notify = new DnsDatagram(1, false, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.DirectQueryAsync(notify, new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task NotifyAgainstAPrimaryZoneIsRefused()
        {
            const string zone = "notify-primary.example";
            _dns.CreateZone(zone);

            DnsDatagram response = await _dns.Server.DirectQueryAsync(Notify(zone, 2), new IPEndPoint(IPAddress.Loopback, 5353), 10000);

            Assert.Equal(DnsResponseCode.Refused, response.RCODE);
        }

        [Fact]
        public void OutboundNotifyIsAuthoritativeAndCarriesTheSoa()
        {
            const string zone = "notify-out.example";
            _dns.CreateZone(zone);
            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];

            //RFC 1996 section 3.7 / 4.4: master sets AA and includes the current SOA in Answer
            DnsDatagram notify = new DnsDatagram(0, false, DnsOpcode.Notify, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], [soa]);

            Assert.True(notify.AuthoritativeAnswer);
            Assert.Equal(DnsOpcode.Notify, notify.OPCODE);
            Assert.Equal(DnsResourceRecordType.SOA, notify.Answer[0].Type);
            Assert.Equal(zone, notify.Answer[0].Name, ignoreCase: true);
        }

        [Fact]
        public void OutboundNotifyIsSignedWhenAZoneTransferTsigKeyIsConfigured()
        {
            const string zone = "notify-tsig.example";
            const string keyName = "notify-key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string> { keyName };

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
                DnsDatagram notify = new DnsDatagram(0, false, DnsOpcode.Notify, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], [soa]);

                //mirrors ApexZone.NotifyNameServerAsync: sign with the first configured zone-transfer TSIG key
                foreach (string configured in info.ApexZone.ZoneTransferTsigKeyNames)
                {
                    if (_dns.Server.TsigKeys.TryGetValue(configured, out TsigKey configuredKey))
                    {
                        notify = notify.SignRequest(configuredKey, 300);
                        break;
                    }
                }

                Assert.True(notify.IsSigned);
                Assert.Equal(keyName, notify.Additional[notify.Additional.Count - 1].Name, ignoreCase: true);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        static DnsDatagram Notify(string zone, uint serial)
        {
            return new DnsDatagram(1, false, DnsOpcode.Notify, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN)], [new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 0, new DnsSOARecordData("ns.example", "hostmaster.example", serial, 300, 60, 86400, 300))]);
        }
    }
}
