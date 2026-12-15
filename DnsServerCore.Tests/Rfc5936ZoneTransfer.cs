using DnsServerCore.Dns;
using DnsServerCore.Dns.ResourceRecords;
using DnsServerCore.Dns.Zones;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 5936: DNS Zone Transfer Protocol (AXFR)
    // https://www.rfc-editor.org/rfc/rfc5936
    public sealed class Rfc5936ZoneTransfer : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc5936ZoneTransfer(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async System.Threading.Tasks.Task AxfrBracketsTheZoneAndSendsEachAddressOnce()
        {
            const string zone = "axfr.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            string inZoneServer = "ns1." + zone;
            IPAddress inZoneAddress = IPAddress.Parse("192.0.2.10");
            _dns.Add(zone, zone, DnsResourceRecordType.NS, new DnsNSRecordData(inZoneServer));
            _dns.Add(zone, inZoneServer, DnsResourceRecordType.A, new DnsARecordData(inZoneAddress), 60);
            Glue(zone, zone, inZoneServer, "192.0.2.10");

            const string externalServer = "ns.example.net";
            IPAddress externalAddress = IPAddress.Parse("192.0.2.11");
            _dns.Add(zone, zone, DnsResourceRecordType.NS, new DnsNSRecordData(externalServer));
            Glue(zone, zone, externalServer, "192.0.2.11");

            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)], udpPayloadSize: 1232, options: [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            List<DnsResourceRecord> answers = DnsTest.AllAnswers(response);
            Assert.Equal(DnsResourceRecordType.SOA, answers[0].Type);
            Assert.Equal(DnsResourceRecordType.SOA, answers[answers.Count - 1].Type);
            Assert.Equal(((DnsSOARecordData)soa.RDATA).Serial, ((DnsSOARecordData)answers[0].RDATA).Serial);
            Assert.Equal(((DnsSOARecordData)answers[0].RDATA).Serial, ((DnsSOARecordData)answers[answers.Count - 1].RDATA).Serial);

            DnsResourceRecord inZone = FindAddress(answers, inZoneServer, inZoneAddress);
            Assert.NotNull(inZone);
            Assert.Equal(60u, inZone.TTL);
            Assert.Equal(1, CountAddress(answers, inZoneServer, inZoneAddress));
            Assert.Equal(1, CountAddress(answers, externalServer, externalAddress));

            EDnsExpireOptionData expire = FindExpire(response);
            Assert.NotNull(expire);
            Assert.Equal(((DnsSOARecordData)soa.RDATA).Expire, expire.Expire);
        }

        [Fact]
        public async System.Threading.Tasks.Task GlueAddressDoesNotAuthorizeZoneTransfer()
        {
            const string zone = "glue-acl.example";
            _dns.CreateZone(zone);

            string nameServer = "ns2." + zone;
            _dns.Add(zone, zone, DnsResourceRecordType.NS, new DnsNSRecordData(nameServer));
            _dns.Add(zone, nameServer, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.51")));
            Glue(zone, zone, nameServer, "192.0.2.50");

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);

            DnsDatagram glueResponse = await _dns.Server.DirectQueryAsync(request, new IPEndPoint(IPAddress.Parse("192.0.2.50"), 53), 10000);
            Assert.Equal(DnsResponseCode.Refused, glueResponse.RCODE);

            DnsDatagram resolvedResponse = await _dns.Server.DirectQueryAsync(request, new IPEndPoint(IPAddress.Parse("192.0.2.51"), 53), 10000);
            Assert.Equal(DnsResponseCode.NoError, resolvedResponse.RCODE);
            Assert.Equal(DnsResourceRecordType.SOA, DnsTest.AllAnswers(resolvedResponse)[0].Type);
        }

        [Fact]
        public async Task AxfrEmitsAnIpv4MappedGlueAddressOnlyOnce()
        {
            const string zone = "axfr-mapped-glue.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            const string externalServer = "ns.mapped.example.net";
            IPAddress ipv4 = IPAddress.Parse("192.0.2.12");
            _dns.Add(zone, zone, DnsResourceRecordType.NS, new DnsNSRecordData(externalServer));
            Glue(zone, zone, externalServer, "192.0.2.12,::ffff:192.0.2.12");

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsDatagram response = await _dns.QueryAsync(request);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);

            List<DnsResourceRecord> answers = DnsTest.AllAnswers(response);
            int addressCount = 0;

            foreach (DnsResourceRecord record in answers)
            {
                if (!record.Name.Equals(externalServer, System.StringComparison.OrdinalIgnoreCase))
                    continue;

                IPAddress address = null;
                if ((record.Type == DnsResourceRecordType.A) && (record.RDATA is DnsARecordData a))
                    address = a.Address;
                else if ((record.Type == DnsResourceRecordType.AAAA) && (record.RDATA is DnsAAAARecordData aaaa))
                    address = aaaa.Address;

                if ((address is not null) && DnsServer.SameAddress(address, ipv4))
                    addressCount++;
            }

            Assert.Equal(1, addressCount);
        }

        [Fact]
        public async System.Threading.Tasks.Task SyncZoneTransferRecordsDropsBelowZoneCutKeepsOutOfBailiwickGlue()
        {
            const string zone = "axfr-sync-skip.example";
            const string delegation = "child." + zone;
            const string belowCut = "host." + delegation;
            const string externalServer = "ns.external-sync.example.net";
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsResourceRecord delegationNs = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns1." + delegation));
            DnsResourceRecord belowCutAddress = new DnsResourceRecord(belowCut, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.201")));
            DnsResourceRecord childDelegation = new DnsResourceRecord(delegation, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns1." + delegation));
            DnsResourceRecord externalNs = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData(externalServer));
            DnsResourceRecord externalGlue = new DnsResourceRecord(externalServer, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.202")));
            DnsResourceRecord stray = new DnsResourceRecord("stray.outside.example", DnsResourceRecordType.TXT, DnsClass.IN, 300, new DnsTXTRecordData("ignore"));

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [current, delegationNs, belowCutAddress, childDelegation, externalNs, externalGlue, stray, current]);

            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, belowCut, DnsResourceRecordType.A));
            List<DnsResourceRecord> synced = new List<DnsResourceRecord>();
            _dns.Server.AuthZoneManager.ListAllZoneRecords(zone, synced);
            Assert.DoesNotContain(synced, record => record.Name.Equals("stray.outside.example", System.StringComparison.OrdinalIgnoreCase));
            DnsResourceRecord storedExternalNs = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.NS), record => ((DnsNSRecordData)record.RDATA).NameServer.Equals(externalServer, System.StringComparison.OrdinalIgnoreCase));
            IReadOnlyList<DnsResourceRecord> glue = storedExternalNs.GetAuthNSRecordInfo().GlueRecords;
            Assert.NotNull(glue);
            Assert.Equal(IPAddress.Parse("192.0.2.202"), ((DnsARecordData)Assert.Single(glue, record => record.Type == DnsResourceRecordType.A).RDATA).Address);
        }

        [Theory]
        [InlineData(DnsTransportProtocol.Udp)]
        [InlineData(DnsTransportProtocol.Https)]
        public async Task AxfrOverUdpOrDohIsFormatError(DnsTransportProtocol protocol)
        {
            string zone = "axfr-transport-" + protocol.ToString().ToLowerInvariant() + ".example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            DnsDatagram request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.AXFR, DnsClass.IN)]);
            DnsDatagram response = await _dns.Server.ProcessRequestAsync(request, new IPEndPoint(IPAddress.Loopback, 5353), protocol, true);

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        void Glue(string zone, string owner, string nameServer, string address)
        {
            foreach (DnsResourceRecord record in _dns.Server.AuthZoneManager.GetRecords(zone, owner, DnsResourceRecordType.NS))
            {
                if (((DnsNSRecordData)record.RDATA).NameServer.Equals(nameServer, System.StringComparison.OrdinalIgnoreCase))
                {
                    record.SetGlueRecords(address);
                    return;
                }
            }

            Assert.Fail("NS record was not stored: " + nameServer);
        }

        static int CountAddress(IReadOnlyList<DnsResourceRecord> records, string name, IPAddress address)
        {
            int count = 0;

            foreach (DnsResourceRecord record in records)
            {
                if (FindAddress([record], name, address) is not null)
                    count++;
            }

            return count;
        }

        static DnsResourceRecord FindAddress(IReadOnlyList<DnsResourceRecord> records, string name, IPAddress address)
        {
            foreach (DnsResourceRecord record in records)
            {
                if (!record.Name.Equals(name, System.StringComparison.OrdinalIgnoreCase))
                    continue;

                if ((record.Type == DnsResourceRecordType.A) && (record.RDATA is DnsARecordData ipv4) && ipv4.Address.Equals(address))
                    return record;
            }

            return null;
        }

        static EDnsExpireOptionData FindExpire(DnsDatagram response)
        {
            if ((response.EDNS is null) || (response.EDNS.Options is null))
                return null;

            foreach (EDnsOption option in response.EDNS.Options)
            {
                if (option.Code == EDnsOptionCode.EDNS_EXPIRE)
                    return option.Data as EDnsExpireOptionData;
            }

            return null;
        }
    }
}
