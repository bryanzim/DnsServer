using System.Net;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // DNS Client AXFR import (WebServiceApi): RCODE/shape gates + ImportRecords SOA bookends
    public sealed class WebAxfrImport : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public WebAxfrImport(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void ErrorRcodeIsRejectedBeforeImport()
        {
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.ServerFailure, [new DnsQuestionRecord("import.example", DnsResourceRecordType.AXFR, DnsClass.IN)]);

            DnsServerException error = Assert.Throws<DnsServerException>(() => DnsWebService.EnsureImportResponseSucceeded(response));
            Assert.Contains("RCODE", error.Message);
        }

        [Fact]
        public void MismatchedClosingSoaIsRejected()
        {
            DnsResourceRecord openingSoa = new DnsResourceRecord("closing.example", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord closingSoa = new DnsResourceRecord("closing.example", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 2, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord("closing.example", DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsDatagram response = new DnsDatagram(2, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("closing.example", DnsResourceRecordType.AXFR, DnsClass.IN)], [openingSoa, ns, closingSoa]);

            DnsServerException error = Assert.Throws<DnsServerException>(() => DnsWebService.EnsureValidAxfrImportShape(response, "closing.example"));
            Assert.Contains("invalid AXFR", error.Message);
        }

        [Fact]
        public void MissingSoaBookendsAreRejected()
        {
            DnsResourceRecord soa = new DnsResourceRecord("shape.example", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord("shape.example", DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("shape.example", DnsResourceRecordType.AXFR, DnsClass.IN)], [soa, ns]);

            DnsServerException error = Assert.Throws<DnsServerException>(() => DnsWebService.EnsureValidAxfrImportShape(response, "shape.example"));
            Assert.Contains("invalid AXFR", error.Message);
        }

        [Fact]
        public void ValidSoaBookendsPassTheShapeGate()
        {
            DnsResourceRecord soa = new DnsResourceRecord("ok.example", DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns.example", "hostmaster.example", 1, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord("ok.example", DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns.example"));
            DnsDatagram response = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("ok.example", DnsResourceRecordType.AXFR, DnsClass.IN)], [soa, ns, soa]);

            DnsWebService.EnsureImportResponseSucceeded(response);
            DnsWebService.EnsureValidAxfrImportShape(response, "ok.example");
        }

        [Fact]
        public void ImportRecordsCollapsesAxfrSoaBookends()
        {
            const string zone = "axfr-import.example";
            _dns.CreateZone(zone);

            DnsResourceRecord soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 900, new DnsSOARecordData("ns1." + zone, "hostmaster." + zone, 7, 900, 300, 604800, 900));
            DnsResourceRecord ns = new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, 900, new DnsNSRecordData("ns1." + zone));
            DnsResourceRecord address = new DnsResourceRecord("www." + zone, DnsResourceRecordType.A, DnsClass.IN, 300, new DnsARecordData(IPAddress.Parse("192.0.2.70")));

            _dns.Server.AuthZoneManager.ImportRecords(zone, [soa, ns, address, soa], true, true, true);

            Assert.Single(_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA));
            Assert.Equal(7u, ((DnsSOARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, zone, DnsResourceRecordType.SOA)[0].RDATA).Serial);
            Assert.Equal(IPAddress.Parse("192.0.2.70"), ((DnsARecordData)_dns.Server.AuthZoneManager.GetRecords(zone, "www." + zone, DnsResourceRecordType.A)[0].RDATA).Address);
        }
    }
}
