using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 9156: DNS Query Name Minimisation to Improve Privacy
    // https://www.rfc-editor.org/rfc/rfc9156
    public sealed class Rfc9156QnameMinimization : IClassFixture<DnsServerFixture>
    {
        readonly DnsServerFixture _dns;

        public Rfc9156QnameMinimization(DnsServerFixture dns)
        {
            _dns = dns;
        }

        [Fact]
        public void QnameMinimizationIsEnabledByDefault()
        {
            Assert.True(_dns.Server.QnameMinimization);
        }

        [Fact]
        public void QnameMinimizationCanBeDisabled()
        {
            bool previous = _dns.Server.QnameMinimization;
            try
            {
                _dns.Server.QnameMinimization = false;
                Assert.False(_dns.Server.QnameMinimization);
            }
            finally
            {
                _dns.Server.QnameMinimization = previous;
            }
        }

        [Fact]
        public void RootZoneCutMinimizesToTheNextLabel()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.TXT, DnsClass.IN);
            SetZoneCut(question, "");

            Assert.Equal("com", GetMinimizedName(question));
            Assert.Equal(DnsResourceRecordType.A, GetMinimizedType(question));

            SetZoneCut(question, "com");
            Assert.Equal("example.com", GetMinimizedName(question));

            SetZoneCut(question, "example.com");
            Assert.Equal("www.example.com", GetMinimizedName(question));
            Assert.Equal(DnsResourceRecordType.TXT, GetMinimizedType(question));
        }

        [Fact]
        public void DsQueryKeepsDsAsTheMinimizedType()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("example.com", DnsResourceRecordType.DS, DnsClass.IN);
            SetZoneCut(question, "");

            Assert.Equal("com", GetMinimizedName(question));
            Assert.Equal(DnsResourceRecordType.DS, GetMinimizedType(question));
        }

        [Fact]
        public async Task AuthoritativeAnswersStillUseTheFullQnameWhenMinimizationIsOn()
        {
            Assert.True(_dns.Server.QnameMinimization);

            const string zone = "qname-local.example";
            const string name = "www." + zone;
            _dns.CreateZone(zone);
            _dns.Add(zone, name, DnsResourceRecordType.A, new DnsARecordData(IPAddress.Parse("192.0.2.90")));

            DnsDatagram response = await _dns.QueryAsync(name, DnsResourceRecordType.A);

            Assert.Equal(DnsResponseCode.NoError, response.RCODE);
            Assert.Equal(name, response.Question[0].Name, ignoreCase: true);
            DnsResourceRecord answer = DnsTest.Find(response.Answer, DnsResourceRecordType.A, name);
            Assert.NotNull(answer);
            Assert.Equal(IPAddress.Parse("192.0.2.90"), ((DnsARecordData)answer.RDATA).Address);
        }

        [Fact]
        public void DeepLabelsAdvanceOneLabelPerZoneCut()
        {
            DnsQuestionRecord question = new DnsQuestionRecord("a.b.c.example", DnsResourceRecordType.A, DnsClass.IN);

            SetZoneCut(question, "");
            Assert.Equal("example", GetMinimizedName(question));
            Assert.Equal(DnsResourceRecordType.A, GetMinimizedType(question));

            SetZoneCut(question, "example");
            Assert.Equal("c.example", GetMinimizedName(question));

            SetZoneCut(question, "c.example");
            Assert.Equal("b.c.example", GetMinimizedName(question));

            SetZoneCut(question, "b.c.example");
            Assert.Equal("a.b.c.example", GetMinimizedName(question));
            Assert.Equal(DnsResourceRecordType.A, GetMinimizedType(question));
        }

        [Fact]
        public void IntermediateStepsUseAExceptForDsAndAaaa()
        {
            DnsQuestionRecord mx = new DnsQuestionRecord("mail.example.org", DnsResourceRecordType.MX, DnsClass.IN);
            SetZoneCut(mx, "");
            Assert.Equal("org", GetMinimizedName(mx));
            Assert.Equal(DnsResourceRecordType.A, GetMinimizedType(mx));

            DnsQuestionRecord aaaa = new DnsQuestionRecord("www.example.org", DnsResourceRecordType.AAAA, DnsClass.IN);
            SetZoneCut(aaaa, "");
            Assert.Equal("org", GetMinimizedName(aaaa));
            Assert.Equal(DnsResourceRecordType.AAAA, GetMinimizedType(aaaa));

            DnsQuestionRecord ds = new DnsQuestionRecord("example.org", DnsResourceRecordType.DS, DnsClass.IN);
            SetZoneCut(ds, "");
            Assert.Equal("org", GetMinimizedName(ds));
            Assert.Equal(DnsResourceRecordType.DS, GetMinimizedType(ds));
        }

        [Fact]
        public void FinalLabelUsesTheOriginalQtype()
        {
            DnsQuestionRecord mx = new DnsQuestionRecord("mail.example.org", DnsResourceRecordType.MX, DnsClass.IN);
            SetZoneCut(mx, "example.org");
            Assert.Equal("mail.example.org", GetMinimizedName(mx));
            Assert.Equal(DnsResourceRecordType.MX, GetMinimizedType(mx));

            DnsQuestionRecord txt = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.TXT, DnsClass.IN);
            SetZoneCut(txt, "example.com");
            Assert.Equal("www.example.com", GetMinimizedName(txt));
            Assert.Equal(DnsResourceRecordType.TXT, GetMinimizedType(txt));
        }

        [Fact]
        public void FinalLabelNeverNeedsADisableAndRequeryForQtype()
        {
            // After MinimizedType returns the original QTYPE at the final label, Type == MinimizedType is always true.
            // DnsClient no longer keeps a dead "disable QNAME min and re-query" arm for that case.
            foreach (DnsResourceRecordType type in new[] { DnsResourceRecordType.MX, DnsResourceRecordType.TXT, DnsResourceRecordType.SRV, DnsResourceRecordType.A, DnsResourceRecordType.AAAA, DnsResourceRecordType.DS })
            {
                DnsQuestionRecord question = new DnsQuestionRecord("host.example.org", type, DnsClass.IN);
                SetZoneCut(question, "example.org");
                Assert.Equal(question.Name, GetMinimizedName(question), ignoreCase: true);
                Assert.Equal(type, GetMinimizedType(question));
                Assert.Equal(question.Type, GetMinimizedType(question));
            }
        }

        [Fact]
        public void IntermediateMxStepStillQueriesASoAnAAnswerIsNotTheFinalMxAnswer()
        {
            // Documents the RFC 9156 intermediate case: MX at www.example.com with zone cut "com"
            // queries A for example.com. That A answer must advance the cut (handled in TechnitiumLibrary),
            // not be treated as the final MX answer.
            DnsQuestionRecord question = new DnsQuestionRecord("www.example.com", DnsResourceRecordType.MX, DnsClass.IN);
            SetZoneCut(question, "com");
            Assert.Equal("example.com", GetMinimizedName(question));
            Assert.Equal(DnsResourceRecordType.A, GetMinimizedType(question));
            Assert.NotEqual(question.Type, GetMinimizedType(question));
        }

        static void SetZoneCut(DnsQuestionRecord question, string zoneCut)
        {
            PropertyInfo property = typeof(DnsQuestionRecord).GetProperty("ZoneCut", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(property);
            property.SetValue(question, zoneCut);
        }

        static string GetMinimizedName(DnsQuestionRecord question)
        {
            PropertyInfo property = typeof(DnsQuestionRecord).GetProperty("MinimizedName", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(property);
            return Assert.IsType<string>(property.GetValue(question));
        }

        static DnsResourceRecordType GetMinimizedType(DnsQuestionRecord question)
        {
            PropertyInfo property = typeof(DnsQuestionRecord).GetProperty("MinimizedType", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(property);
            return Assert.IsType<DnsResourceRecordType>(property.GetValue(question));
        }
    }
}
