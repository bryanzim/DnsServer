/*
Technitium DNS Server
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using DnsServerCore.ApplicationCommon;
using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading.Tasks;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace AutoPtr
{
    public sealed class App : IDnsApplication, IDnsAppRecordRequestHandler
    {
        #region variables

        readonly static JsonDocumentOptions _jsonParseOptions = new JsonDocumentOptions() { CommentHandling = JsonCommentHandling.Skip };

        IDnsServer _dnsServer;

        #endregion

        #region IDisposable

        public void Dispose()
        {
            //do nothing
        }

        #endregion

        #region private

        static async Task<DnsDatagram> NodataAsync(IDnsServer dnsServer, DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, string zoneName)
        {
            DnsDatagram soaResponse = await dnsServer.DirectQueryAsync(new DnsQuestionRecord(zoneName, DnsResourceRecordType.SOA, DnsClass.IN));

            return new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, true, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, null, NegativeCache.WithNegativeCacheTtl(soaResponse.Answer));
        }

        //RFC 8020: empty non-terminals under a reverse APP record must not be NXDOMAIN
        internal static bool IsUnderAppRecord(string qname, string appRecordName)
        {
            return qname.Equals(appRecordName, StringComparison.OrdinalIgnoreCase)
                || qname.EndsWith("." + appRecordName, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsReverseAppRecord(string appRecordName)
        {
            return appRecordName.Equals("in-addr.arpa", StringComparison.OrdinalIgnoreCase)
                || appRecordName.EndsWith(".in-addr.arpa", StringComparison.OrdinalIgnoreCase)
                || appRecordName.Equals("ip6.arpa", StringComparison.OrdinalIgnoreCase)
                || appRecordName.EndsWith(".ip6.arpa", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsValidReversePrefix(string qname, string appRecordName)
        {
            if (!IsReverseAppRecord(appRecordName) || !IsUnderAppRecord(qname, appRecordName))
                return false;

            if (qname.Length == appRecordName.Length)
                return true;

            string relative = qname.Substring(0, qname.Length - appRecordName.Length - 1);
            bool ipv6 = appRecordName.Equals("ip6.arpa", StringComparison.OrdinalIgnoreCase)
                || appRecordName.EndsWith(".ip6.arpa", StringComparison.OrdinalIgnoreCase);

            string[] labels = relative.Split('.');
            if (labels.Length == 0)
                return false;

            if (ipv6)
            {
                foreach (string label in labels)
                {
                    if ((label.Length != 1) || !byte.TryParse(label, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _))
                        return false;
                }

                return true;
            }

            foreach (string label in labels)
            {
                if ((label.Length == 0) || (label.Length > 3) || ((label.Length > 1) && (label[0] == '0')) || !byte.TryParse(label, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                    return false;
            }

            return true;
        }

        #endregion

        #region public

        public Task InitializeAsync(IDnsServer dnsServer, string config)
        {
            _dnsServer = dnsServer;

            return Task.CompletedTask;
        }

        public async Task<DnsDatagram> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed, string zoneName, string appRecordName, uint appRecordTtl, string appRecordData)
        {
            DnsQuestionRecord question = request.Question[0];
            string qname = question.Name;

            if (!IsUnderAppRecord(qname, appRecordName))
                return null;

            bool isCompleteAddress = IPAddressExtensions.TryParseReverseDomain(qname.ToLowerInvariant(), out IPAddress address);

            if (!isCompleteAddress)
            {
                if (IsValidReversePrefix(qname, appRecordName))
                    return await NodataAsync(_dnsServer, request, remoteEP, protocol, isRecursionAllowed, zoneName);

                if (IsReverseAppRecord(appRecordName))
                    return null; //invalid label under the reverse tree → NXDOMAIN for every type (RFC 8020)

                if (question.Type != DnsResourceRecordType.PTR)
                    return await NodataAsync(_dnsServer, request, remoteEP, protocol, isRecursionAllowed, zoneName);

                return null;
            }

            if (question.Type != DnsResourceRecordType.PTR)
                return await NodataAsync(_dnsServer, request, remoteEP, protocol, isRecursionAllowed, zoneName);

            string domain = null;

            using (JsonDocument jsonDocument = JsonDocument.Parse(appRecordData, _jsonParseOptions))
            {
                JsonElement jsonAppRecordData = jsonDocument.RootElement;

                string ipSeparator;

                if (jsonAppRecordData.TryGetProperty("ipSeparator", out JsonElement jsonSeparator) && (jsonSeparator.ValueKind != JsonValueKind.Null))
                    ipSeparator = jsonSeparator.ToString();
                else
                    ipSeparator = string.Empty;

                switch (address.AddressFamily)
                {
                    case AddressFamily.InterNetwork:
                        {
                            byte[] buffer = address.GetAddressBytes();

                            foreach (byte b in buffer)
                            {
                                if (domain is null)
                                    domain = b.ToString();
                                else
                                    domain += ipSeparator + b.ToString();
                            }
                        }
                        break;

                    case AddressFamily.InterNetworkV6:
                        {
                            byte[] buffer = address.GetAddressBytes();

                            for (int i = 0; i < buffer.Length; i += 2)
                            {
                                if (domain is null)
                                    domain = buffer[i].ToString("x2") + buffer[i + 1].ToString("x2");
                                else
                                    domain += ipSeparator + buffer[i].ToString("x2") + buffer[i + 1].ToString("x2");
                            }
                        }
                        break;

                    default:
                        return null;
                }

                if (jsonAppRecordData.TryGetProperty("prefix", out JsonElement jsonPrefix) && (jsonPrefix.ValueKind != JsonValueKind.Null))
                    domain = jsonPrefix.GetString() + domain;

                if (jsonAppRecordData.TryGetProperty("suffix", out JsonElement jsonSuffix) && (jsonSuffix.ValueKind != JsonValueKind.Null))
                    domain += jsonSuffix.GetString();
            }

            DnsResourceRecord[] answer = new DnsResourceRecord[] { new DnsResourceRecord(qname, DnsResourceRecordType.PTR, DnsClass.IN, appRecordTtl, new DnsPTRRecordData(domain)) };

            return new DnsDatagram(request.Identifier, true, request.OPCODE, true, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, answer);
        }

        #endregion

        #region properties

        public string Description
        { get { return "Returns automatically generated response for a PTR request for both IPv4 and IPv6."; } }

        public string ApplicationRecordDataTemplate
        {
            get
            {
                return @"{
  ""prefix"": """",
  ""suffix"": "".example.com"",
  ""ipSeparator"": ""-""
}";
            }
        }

        #endregion
    }
}
