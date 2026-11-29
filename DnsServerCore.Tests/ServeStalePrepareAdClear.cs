using System.Net;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 8767 / 4035: PrepareRecursiveResolveResponse must not resurrect AD on stale/expiry-reset answers.
    public sealed class ServeStalePrepareAdClear : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ServeStalePrepareAdClear(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void ExpiryResetSecureAnswerDoesNotGetAuthenticData()
        {
            const string name = "www.prepare-stale-ad.example";
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 30, new DnsARecordData(IPAddress.Parse("192.0.2.70")));
            DnsDatagram cacheResponse = SecureAnswer(name, address);
            address.SetExpiry(30, 86400, 3600, 30);
            address.ResetExpiry(30);
            Assert.True(address.WasExpiryReset);
            Assert.False(DnsServer.AreRecordsSecureAndFresh(cacheResponse.Answer));

            DnsDatagram prepared = _dns.Server.PrepareRecursiveResolveResponse(DnssecQuery(1, name), new DnsServer.RecursiveResolveResponse(cacheResponse, cacheResponse));

            Assert.Equal(DnsResponseCode.NoError, prepared.RCODE);
            Assert.False(prepared.AuthenticData);
            Assert.NotNull(DnsTest.Find(prepared.Answer, DnsResourceRecordType.A, name));
        }

        [Fact]
        public void FreshSecureAnswerKeepsAuthenticData()
        {
            const string name = "www.prepare-fresh-ad.example";
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.71")));
            DnsDatagram cacheResponse = SecureAnswer(name, address);
            address.SetExpiry(300, 86400, 3600, 30);
            Assert.True(DnsServer.AreRecordsSecureAndFresh(cacheResponse.Answer));

            DnsDatagram prepared = _dns.Server.PrepareRecursiveResolveResponse(DnssecQuery(2, name), new DnsServer.RecursiveResolveResponse(cacheResponse, cacheResponse));

            Assert.True(prepared.AuthenticData);
        }

        [Fact]
        public void StaleAuthorityProofClearsAuthenticDataDespiteFreshAnswer()
        {
            const string name = "www.prepare-stale-auth.example";
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.74")));
            DnsResourceRecord nsec = new DnsResourceRecord(name, DnsResourceRecordType.NSEC, DnsClass.IN, 30, new DnsNSECRecordData("z." + name, [DnsResourceRecordType.A, DnsResourceRecordType.RRSIG, DnsResourceRecordType.NSEC]));
            DnsDatagram cacheResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address], [nsec], null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            cacheResponse.SetDnssecStatusForAllRecords(DnssecStatus.Secure);

            address.SetExpiry(300, 86400, 3600, 30);
            nsec.SetExpiry(30, 86400, 3600, 30);
            nsec.ResetExpiry(30);
            Assert.True(DnsServer.AreRecordsSecureAndFresh(cacheResponse.Answer));
            Assert.False(DnsServer.AreRecordsSecureAndFresh(cacheResponse.Authority));
            Assert.False(DnsServer.AreResponseSectionsSecureAndFresh(cacheResponse.Answer, cacheResponse.Authority));

            DnsDatagram prepared = _dns.Server.PrepareRecursiveResolveResponse(DnssecQuery(3, name), new DnsServer.RecursiveResolveResponse(cacheResponse, cacheResponse));

            Assert.False(prepared.AuthenticData);
            Assert.NotNull(DnsTest.Find(prepared.Answer, DnsResourceRecordType.A, name));
            Assert.NotNull(DnsTest.Find(prepared.Authority, DnsResourceRecordType.NSEC, name));
        }

        [Fact]
        public void BogusCompanionRrSigDoesNotClearAuthenticData()
        {
            const string name = "www.prepare-bogus-rrsig.example";
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.75")));
            DnsResourceRecord signature = new DnsResourceRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN, 300, new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 300, 0, 0, 1, "ns.example", new byte[64]));

            DnsDatagram secureAnswer = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            secureAnswer.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            DnsDatagram bogusSignature = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN)], [signature], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            bogusSignature.SetDnssecStatusForAllRecords(DnssecStatus.Bogus);

            address.SetExpiry(300, 86400, 3600, 30);
            signature.SetExpiry(300, 86400, 3600, 30);
            Assert.Equal(DnssecStatus.Secure, address.DnssecStatus);
            Assert.Equal(DnssecStatus.Bogus, signature.DnssecStatus);
            Assert.True(DnsServer.AreRecordsSecureAndFresh([address, signature]));

            DnsDatagram cacheResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address, signature], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram prepared = _dns.Server.PrepareRecursiveResolveResponse(DnssecQuery(4, name), new DnsServer.RecursiveResolveResponse(cacheResponse, cacheResponse));

            Assert.True(prepared.AuthenticData);
            Assert.NotNull(DnsTest.Find(prepared.Answer, DnsResourceRecordType.A, name));
            Assert.NotNull(DnsTest.Find(prepared.Answer, DnsResourceRecordType.RRSIG, name));
        }

        [Fact]
        public void StaleCompanionRrSigClearsAuthenticData()
        {
            const string name = "www.prepare-stale-rrsig.example";
            DnsResourceRecord address = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.76")));
            DnsResourceRecord signature = new DnsResourceRecord(name, DnsResourceRecordType.RRSIG, DnsClass.IN, 30, new DnsRRSIGRecordData(DnsResourceRecordType.A, DnssecAlgorithm.ECDSAP256SHA256, 2, 30, 0, 0, 1, "ns.example", new byte[64]));
            DnsDatagram cacheResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address, signature], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            cacheResponse.SetDnssecStatusForAllRecords(DnssecStatus.Secure);

            address.SetExpiry(300, 86400, 3600, 30);
            signature.SetExpiry(30, 86400, 3600, 30);
            signature.ResetExpiry(30);
            Assert.False(DnsServer.AreRecordsSecureAndFresh([address, signature]));

            DnsDatagram prepared = _dns.Server.PrepareRecursiveResolveResponse(DnssecQuery(5, name), new DnsServer.RecursiveResolveResponse(cacheResponse, cacheResponse));

            Assert.False(prepared.AuthenticData);
        }

        static DnsDatagram SecureAnswer(string name, DnsResourceRecord address)
        {
            DnsDatagram response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, true, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], [address], null, null, 1232, EDnsHeaderFlags.DNSSEC_OK);
            response.SetDnssecStatusForAllRecords(DnssecStatus.Secure);
            return response;
        }

        static DnsDatagram DnssecQuery(ushort id, string name)
        {
            return new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: 1232, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
        }
    }
}
