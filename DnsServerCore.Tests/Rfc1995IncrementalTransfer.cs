using DnsServerCore.Dns;
using DnsServerCore.Dns.Zones;
using System;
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
    public sealed class Rfc1995IncrementalTransfer : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc1995IncrementalTransfer(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void SerialWrapUsesSequenceSpaceArithmetic()
        {
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(0xfffffff0u, 0x10u));
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(uint.MaxValue, 1u));
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(10u, 11u));
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(10u, 9u));
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(1u, 1u));
            Assert.False(DnsSOARecordData.IsZoneUpdateAvailable(1u, (1u << 31) + 2u));
        }

        [Fact]
        public void NewerClientSerialReturnsOnlyTheCurrentSoa()
        {
            const string zone = "ixfr-newer.example";
            _dns.CreateZone(zone);
            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord newerClient = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 10, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            IReadOnlyList<DnsResourceRecord> answers = _dns.Server.AuthZoneManager.QueryIncrementalZoneTransferRecords(zone, newerClient);

            DnsResourceRecord answer = Assert.Single(answers);
            Assert.Equal(DnsResourceRecordType.SOA, answer.Type);
            Assert.Equal(soa.Serial, ((DnsSOARecordData)answer.RDATA).Serial);
        }

        [Fact]
        public async Task IxfrWithAMismatchedAuthoritySoaOwnerIsFormatError()
        {
            const string zone = "ixfr-owner.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;
            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord wrongOwner = new DnsResourceRecord("other.example", DnsResourceRecordType.SOA, DnsClass.IN, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            DnsDatagram response = await _dns.QueryAsync(Ixfr(zone, wrongOwner, false));

            Assert.Equal(DnsResponseCode.FormatError, response.RCODE);
        }

        [Fact]
        public async Task IxfrReturnsTheDeltaAndThenOnlyTheCurrentSoa()
        {
            const string zone = "ixfr.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;

            DnsResourceRecord before = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint oldSerial = ((DnsSOARecordData)before.RDATA).Serial;
            DnsResourceRecord clientSoa = CopySoa(before);

            _dns.Add(zone, "www." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.40")));

            DnsResourceRecord after = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            uint newSerial = ((DnsSOARecordData)after.RDATA).Serial;
            Assert.True(DnsSOARecordData.IsZoneUpdateAvailable(oldSerial, newSerial));

            DnsDatagram delta = await _dns.QueryAsync(Ixfr(zone, clientSoa, true));
            Assert.Equal(DnsResponseCode.NoError, delta.RCODE);

            List<DnsResourceRecord> answers = DnsTest.AllAnswers(delta);
            Assert.NotNull(DnsTest.Find(answers, DnsResourceRecordType.A, "www." + zone));
            Assert.NotNull(FindSoa(answers, oldSerial));
            Assert.NotNull(FindSoa(answers, newSerial));

            EDnsExpireOptionData expire = FindExpire(delta);
            Assert.NotNull(expire);
            Assert.Equal(((DnsSOARecordData)after.RDATA).Expire, expire.Expire);

            DnsDatagram current = await _dns.QueryAsync(Ixfr(zone, CopySoa(after), false));
            List<DnsResourceRecord> currentAnswers = DnsTest.AllAnswers(current);
            Assert.Equal(DnsResponseCode.NoError, current.RCODE);
            Assert.Single(currentAnswers);
            Assert.Equal(newSerial, ((DnsSOARecordData)currentAnswers[0].RDATA).Serial);
        }

        [Fact]
        public void UdpIxfrOverflowReturnsASingleCurrentSoa()
        {
            const string zone = "ixfr-udp-overflow.example";
            DnsResourceRecord currentSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 42, 3600, 600, 86400, 60));
            DnsResourceRecord oldSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 41, 3600, 600, 86400, 60));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.44")));

            DnsDatagram request = new DnsDatagram(7, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram oversized = new DnsDatagram(7, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, [currentSoa, oldSoa, address, currentSoa], udpPayloadSize: 1232);

            DnsDatagram truncated = DnsServer.CreateIxfrUdpOverflowResponse(request, oversized, 1232);

            Assert.False(truncated.Truncation);
            Assert.Equal(DnsResponseCode.NoError, truncated.RCODE);
            Assert.True(truncated.DnssecOk);
            DnsResourceRecord answer = Assert.Single(truncated.Answer);
            Assert.Equal(DnsResourceRecordType.SOA, answer.Type);
            Assert.Equal(42u, ((DnsSOARecordData)answer.RDATA).Serial);
        }

        [Fact]
        public void UdpIxfrOverflowKeepsCookieAndExpireOptions()
        {
            const string zone = "ixfr-udp-options.example";
            DnsResourceRecord currentSoa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns." + zone, "hostmaster." + zone, 7, 3600, 600, 86400, 60));
            byte[] cookie = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
            EDnsOption cookieOption = new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(cookie));
            EDnsOption expireOption = new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData(86400u));

            DnsDatagram request = new DnsDatagram(8, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK, options: [cookieOption]);
            DnsDatagram oversized = new DnsDatagram(8, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, request.Question, [currentSoa], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK, [cookieOption, expireOption]);

            DnsDatagram truncated = DnsServer.CreateIxfrUdpOverflowResponse(request, oversized, 1232);

            Assert.False(truncated.Truncation);
            Assert.True(truncated.DnssecOk);
            Assert.NotNull(truncated.EDNS);
            Assert.Contains(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.COOKIE);
            Assert.Contains(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE);
            Assert.Equal(86400u, ((EDnsExpireOptionData)Assert.Single(truncated.EDNS.Options, option => option.Code == EDnsOptionCode.EDNS_EXPIRE).Data).Expire);
        }

        [Fact]
        public async Task SignedUdpIxfrOverflowStaysSignedWithASingleSoa()
        {
            const string zone = "ixfr-tsig-overflow.example";
            const string keyName = "ixfr-overflow-key.example";
            AuthZoneInfo info = _dns.CreateZone(zone);
            info.ZoneTransfer = AuthZoneTransfer.Allow;
            info.ApexZone.ZoneTransferTsigKeyNames = new HashSet<string> { keyName };

            TsigKey key = new TsigKey(keyName, Convert.ToBase64String(new byte[32]), TsigAlgorithm.HMAC_SHA256);
            IReadOnlyDictionary<string, TsigKey> previous = _dns.Server.TsigKeys;
            _dns.Server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) { [keyName] = key };

            try
            {
                DnsResourceRecord before = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
                for (int i = 0; i < 80; i++)
                    _dns.Add(zone, "h" + i + "." + zone, DnsResourceRecordType.TXT, new DnsTXTRecordData(new string('x', 200)));

                DnsResourceRecord after = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
                DnsDatagram signed = DnsTest.RoundTrip(Ixfr(zone, CopySoa(before), false).SignRequest(key, 300));
                DnsDatagram oversized = await _dns.Server.ProcessRequestAsync(signed, new IPEndPoint(IPAddress.Loopback, 5353), DnsTransportProtocol.Udp, true);

                Assert.Equal(DnsResponseCode.NoError, oversized.RCODE);
                Assert.NotNull(oversized.NextDatagram); // multi-message IXFR would not fit on UDP

                // ProcessUdpRequestAsync applies this before sending: RFC 1995 single SOA, still TSIG-signed
                DnsDatagram response = DnsServer.CreateIxfrUdpOverflowResponse(signed, oversized, 1232).SignResponse(signed, _dns.Server.TsigKeys);

                Assert.Equal(DnsResponseCode.NoError, response.RCODE);
                Assert.False(response.Truncation);
                Assert.True(response.IsSigned);
                Assert.Equal(DnsTsigError.NoError, response.TsigError);
                Assert.Null(response.NextDatagram);
                DnsResourceRecord answer = Assert.Single(response.Answer);
                Assert.Equal(DnsResourceRecordType.SOA, answer.Type);
                Assert.Equal(((DnsSOARecordData)after.RDATA).Serial, ((DnsSOARecordData)answer.RDATA).Serial);
            }
            finally
            {
                _dns.Server.TsigKeys = previous;
            }
        }

        [Fact]
        public void IncrementalTransferAppliesALegalDifference()
        {
            const string zone = "ixfr-apply.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.40")));

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord updated = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));

            _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, new DnsResourceRecord[]
            {
                updated,
                current,
                new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.40"))),
                updated,
                new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.41"))),
                updated
            });

            DnsResourceRecord address = Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.A));
            Assert.Equal(IPAddress.Parse("192.0.2.41"), ((DnsARecordData)address.RDATA).Address);
            Assert.Equal(soa.Serial + 1, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
        }

        static DnsDatagram Ixfr(string zone, DnsResourceRecord clientSoa, bool askExpire)
        {
            // A secondary refresh needs a peer. The primary still answers EXPIRE when the request asks.
            IReadOnlyList<EDnsOption> options = askExpire ? [new EDnsOption(EDnsOptionCode.EDNS_EXPIRE, new EDnsExpireOptionData((uint?)null))] : null;
            return new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(zone, DnsResourceRecordType.IXFR, DnsClass.IN)], null, [clientSoa], udpPayloadSize: 1232, options: options);
        }

        static DnsResourceRecord CopySoa(DnsResourceRecord soa)
        {
            DnsSOARecordData data = (DnsSOARecordData)soa.RDATA;
            return new DnsResourceRecord(soa.Name, DnsResourceRecordType.SOA, DnsClass.IN, soa.TTL, new DnsSOARecordData(data.PrimaryNameServer, data.ResponsiblePerson, data.Serial, data.Refresh, data.Retry, data.Expire, data.Minimum));
        }

        static DnsResourceRecord FindSoa(IReadOnlyList<DnsResourceRecord> records, uint serial)
        {
            foreach (DnsResourceRecord record in records)
            {
                if ((record.Type == DnsResourceRecordType.SOA) && (((DnsSOARecordData)record.RDATA).Serial == serial))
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
