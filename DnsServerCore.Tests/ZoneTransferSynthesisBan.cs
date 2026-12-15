using System.Net;
using System.Threading.Tasks;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 4035: AXFR/IXFR must not install ANAME/ALIAS/APP into a DNSKEY-signed zone.
    public sealed class ZoneTransferSynthesisBan : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public ZoneTransferSynthesisBan(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public async Task AxfrRejectsDnsKeyPlusAliasAndLeavesZoneUnchanged()
        {
            const string zone = "axfr-alias-ban.example";
            const string name = "www." + zone;
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soaData = (DnsSOARecordData)soa.RDATA;
            DnsResourceRecord ns = Ns(zone);
            DnsResourceRecord keep = new DnsResourceRecord("keep." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.90")));
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [soa, ns, keep, soa]);

            DnsResourceRecord updatedSoa = new DnsResourceRecord(soa.Name, DnsResourceRecordType.SOA, soa.Class, soa.TTL, new DnsSOARecordData(soaData.PrimaryNameServer, soaData.ResponsiblePerson, soaData.Serial + 1, soaData.Refresh, soaData.Retry, soaData.Expire, soaData.Minimum));
            DnsResourceRecord dnskey = SampleDnsKey(zone);
            DnsResourceRecord alias = new DnsResourceRecord(name, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [updatedSoa, dnskey, alias, updatedSoa]));

            Assert.Contains("ALIAS", ex.Message);
            Assert.Equal(soaData.Serial, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.ALIAS));
            Assert.Equal(IPAddress.Parse("192.0.2.90"), ((DnsARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, "keep." + zone, DnsResourceRecordType.A)[0].RDATA).Address);
        }

        [Fact]
        public async Task IxfrRejectsAddingAliasIntoSignedZone()
        {
            const string zone = "ixfr-alias-ban.example";
            const string name = "www." + zone;
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord current = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soa = (DnsSOARecordData)current.RDATA;
            DnsResourceRecord ns = Ns(zone);
            DnsResourceRecord dnskey = SampleDnsKey(zone);
            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [current, ns, dnskey, current]);

            DnsResourceRecord updated = new DnsResourceRecord(current.Name, DnsResourceRecordType.SOA, current.Class, current.TTL, new DnsSOARecordData(soa.PrimaryNameServer, soa.ResponsiblePerson, soa.Serial + 1, soa.Refresh, soa.Retry, soa.Expire, soa.Minimum));
            DnsResourceRecord alias = new DnsResourceRecord(name, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));

            DnsServerException ex = Assert.Throws<DnsServerException>(() =>
                _dns.Server.AuthZoneManager.SyncIncrementalZoneTransferRecords(zone, [updated, current, updated, alias, updated]));

            Assert.Contains("ALIAS", ex.Message);
            Assert.Equal(soa.Serial, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
            Assert.Empty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.ALIAS));
        }

        [Fact]
        public async Task AxfrAllowsAliasWithoutDnsKey()
        {
            const string zone = "axfr-alias-unsigned.example";
            const string name = "www." + zone;
            await _dns.CreateSecondaryZoneAsync(zone);

            DnsResourceRecord soa = _dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0];
            DnsSOARecordData soaData = (DnsSOARecordData)soa.RDATA;
            DnsResourceRecord updatedSoa = new DnsResourceRecord(soa.Name, DnsResourceRecordType.SOA, soa.Class, soa.TTL, new DnsSOARecordData(soaData.PrimaryNameServer, soaData.ResponsiblePerson, soaData.Serial + 1, soaData.Refresh, soaData.Retry, soaData.Expire, soaData.Minimum));
            DnsResourceRecord ns = Ns(zone);
            DnsResourceRecord alias = new DnsResourceRecord(name, DnsResourceRecordType.ALIAS, DnsClass.IN, 300, new DnsALIASRecordData(DnsResourceRecordType.A, "target.example.net"));

            _dns.Server.AuthZoneManager.SyncZoneTransferRecords(zone, [updatedSoa, ns, alias, updatedSoa]);

            Assert.NotEmpty(_dns.Server.AuthZoneManager.GetRecords(zone, name, DnsResourceRecordType.ALIAS));
        }

        static DnsResourceRecord Ns(string zone)
        {
            return new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 300, new DnsNSRecordData("ns.example"));
        }

        static DnsResourceRecord SampleDnsKey(string zone)
        {
            DnssecPrivateKey key = DnssecPrivateKey.Create(DnssecAlgorithm.ED25519, DnssecPrivateKeyType.ZoneSigningKey);
            return new DnsResourceRecord(zone, DnsResourceRecordType.DNSKEY, DnsClass.IN, 300, key.DnsKey);
        }
    }
}
