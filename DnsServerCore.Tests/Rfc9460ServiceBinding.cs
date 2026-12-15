using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 9460: Service Binding and Parameter Specification via the DNS (SVCB and HTTPS)
    // https://www.rfc-editor.org/rfc/rfc9460
    public sealed class Rfc9460ServiceBinding : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc9460ServiceBinding(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void ServiceModeWithAMissingMandatoryKeyCannotBeWritten()
        {
            DnsSVCBRecordData data = new DnsSVCBRecordData(1, "svc.example.net", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                [DnsSvcParamKey.Mandatory] = new DnsSvcMandatoryParamValue([DnsSvcParamKey.IPv4Hint])
            });
            DnsResourceRecord record = new DnsResourceRecord("svc.example", DnsResourceRecordType.SVCB, DnsClass.IN, 300, data);

            using (MemoryStream stream = new MemoryStream())
            {
                DnsClientException ex = Assert.Throws<DnsClientException>(() => record.WriteTo(stream));
                Assert.Contains("mandatory", ex.Message);
            }
        }

        [Fact]
        public void ServiceModeWithItsMandatoryKeyRoundTrips()
        {
            IPAddress hint = IPAddress.Parse("192.0.2.1");
            DnsSVCBRecordData data = new DnsSVCBRecordData(1, "svc.example.net", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                [DnsSvcParamKey.Mandatory] = new DnsSvcMandatoryParamValue([DnsSvcParamKey.IPv4Hint]),
                [DnsSvcParamKey.IPv4Hint] = new DnsSvcIPv4HintParamValue([hint])
            });
            DnsResourceRecord record = new DnsResourceRecord("svc.example", DnsResourceRecordType.HTTPS, DnsClass.IN, 300, data);
            DnsDatagram message = new DnsDatagram(1, true, DnsOpcode.StandardQuery, true, false, false, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("svc.example", DnsResourceRecordType.HTTPS, DnsClass.IN)], [record]);

            DnsDatagram read = DnsTest.RoundTrip(message);
            DnsSVCBRecordData rdata = (DnsSVCBRecordData)read.Answer[0].RDATA;

            Assert.Equal(1, rdata.SvcPriority);
            Assert.Equal("svc.example.net", rdata.TargetName, ignoreCase: true);
            Assert.Contains(DnsSvcParamKey.IPv4Hint, ((DnsSvcMandatoryParamValue)rdata.SvcParams[DnsSvcParamKey.Mandatory]).Keys);
            Assert.Equal(hint, Assert.Single(((DnsSvcIPv4HintParamValue)rdata.SvcParams[DnsSvcParamKey.IPv4Hint]).Addresses));
        }

        [Fact]
        public void AliasModeSkipsTheMandatoryKeyCheck()
        {
            DnsSVCBRecordData data = new DnsSVCBRecordData(0, "alias.example.net", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>
            {
                [DnsSvcParamKey.Mandatory] = new DnsSvcMandatoryParamValue([DnsSvcParamKey.IPv4Hint])
            });
            DnsResourceRecord record = new DnsResourceRecord("svc.example", DnsResourceRecordType.SVCB, DnsClass.IN, 300, data);

            using (MemoryStream stream = new MemoryStream())
            {
                record.WriteTo(stream);
                Assert.True(stream.Length > 0);
            }
        }

        [Fact]
        public async Task AliasModeChasesTheTargetIntoAdditional()
        {
            const string zone = "svcb-alias.example";
            _dns.CreateZone(zone);
            _dns.Set(zone, "alias." + zone, DnsResourceRecordType.SVCB, new DnsSVCBRecordData(0, "target." + zone, new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            _dns.Set(zone, "target." + zone, DnsResourceRecordType.SVCB, new DnsSVCBRecordData(1, ".", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            _dns.Add(zone, "target." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.91")));

            DnsDatagram response = await _dns.QueryAsync("alias." + zone, DnsResourceRecordType.SVCB);

            Assert.True(response.RCODE == DnsResponseCode.NoError, DnsTest.Describe(response));
            Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.SVCB, "alias." + zone));
            Assert.NotNull(DnsTest.Find(response.Additional, DnsResourceRecordType.SVCB, "target." + zone));
            Assert.NotNull(DnsTest.Find(response.Additional, DnsResourceRecordType.A, "target." + zone));
        }

        [Fact]
        public async Task ServiceModeAttachesAddressHintsForTheTarget()
        {
            const string zone = "svcb-service.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Set(zone, name, DnsResourceRecordType.SVCB, new DnsSVCBRecordData(1, "svc." + zone, new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            _dns.Add(zone, "svc." + zone, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.92")));
            _dns.Add(zone, "svc." + zone, DnsResourceRecordType.AAAA, new DnsAAAARecordData(IPAddress.Parse("2001:db8::92")));

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.SVCB);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.SVCB, name));
            Assert.NotNull(DnsTest.Find(response.Additional, DnsResourceRecordType.A, "svc." + zone));
            Assert.NotNull(DnsTest.Find(response.Additional, DnsResourceRecordType.AAAA, "svc." + zone));
        }

        [Fact]
        public async Task ServiceModeDotTargetUsesOwnerAddresses()
        {
            const string zone = "svcb-dot-owner.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Set(zone, name, DnsResourceRecordType.SVCB, new DnsSVCBRecordData(1, ".", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.94")));
            _dns.Add(zone, name, DnsResourceRecordType.AAAA, new DnsAAAARecordData(IPAddress.Parse("2001:db8::94")));

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.SVCB);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(DnsTest.Find(response.Additional, DnsResourceRecordType.A, name));
            Assert.NotNull(DnsTest.Find(response.Additional, DnsResourceRecordType.AAAA, name));
        }

        [Fact]
        public async Task HttpsRecordIsNotReturnedForSvcbQuery()
        {
            const string zone = "svcb-https-only.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Set(zone, name, DnsResourceRecordType.HTTPS, new DnsSVCBRecordData(1, ".", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.SVCB);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Null(DnsTest.Find(response.Answer, DnsResourceRecordType.SVCB, name));
            Assert.Null(DnsTest.Find(response.Answer, DnsResourceRecordType.HTTPS, name));
            Assert.NotNull(DnsTest.Find(response.Authority, DnsResourceRecordType.SOA, zone));
        }

        [Fact]
        public async Task AliasModeDotMeansTheServiceIsUnavailable()
        {
            const string zone = "svcb-dot.example";
            _dns.CreateZone(zone);
            _dns.Set(zone, zone, DnsResourceRecordType.HTTPS, new DnsSVCBRecordData(0, "", new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()));

            DnsDatagram response = await _dns.QueryAsync(zone, DnsResourceRecordType.HTTPS);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.NotNull(DnsTest.Find(response.Answer, DnsResourceRecordType.HTTPS, zone));
            Assert.True((response.Additional is null) || (response.Additional.Count == 0) || !DnsTest.ContainsType(response.Additional, DnsResourceRecordType.A));
        }
    }
}
