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
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading.Tasks;
using TechnitiumLibrary;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using DnsResponseCode = TechnitiumLibrary.Net.Dns.DnsResponseCode;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace Dns64
{
    // DNS64: DNS Extensions for Network Address Translation from IPv6 Clients to IPv4 Servers
    // https://www.rfc-editor.org/rfc/rfc6147

    public sealed class App : IDnsApplication, IDnsPostProcessor, IDnsAuthoritativeRequestHandler, IDnsApplicationPreference
    {
        #region variables

        readonly static JsonDocumentOptions _jsonParseOptions = new JsonDocumentOptions() { CommentHandling = JsonCommentHandling.Skip };

        //RFC 6052 section 3.1
        readonly static NetworkAddress _wellKnownPrefix = NetworkAddress.Parse("64:ff9b::/96");
        readonly static NetworkAddress[] _nonGlobalIpv4 =
        [
            NetworkAddress.Parse("0.0.0.0/8"),
            NetworkAddress.Parse("10.0.0.0/8"),
            NetworkAddress.Parse("100.64.0.0/10"),
            NetworkAddress.Parse("127.0.0.0/8"),
            NetworkAddress.Parse("169.254.0.0/16"),
            NetworkAddress.Parse("172.16.0.0/12"),
            NetworkAddress.Parse("192.0.0.0/24"),
            NetworkAddress.Parse("192.0.2.0/24"),
            NetworkAddress.Parse("192.168.0.0/16"),
            NetworkAddress.Parse("198.18.0.0/15"),
            NetworkAddress.Parse("198.51.100.0/24"),
            NetworkAddress.Parse("203.0.113.0/24"),
            NetworkAddress.Parse("224.0.0.0/4"),
            NetworkAddress.Parse("240.0.0.0/4")
        ];

        IDnsServer _dnsServer;

        byte _appPreference;

        bool _enableDns64;
        Dictionary<NetworkAddress, string> _networkGroupMap;
        Dictionary<string, Group> _groups;

        #endregion

        #region IDisposable

        public void Dispose()
        {
            //do nothing
        }

        #endregion

        #region public

        public Task InitializeAsync(IDnsServer dnsServer, string config)
        {
            _dnsServer = dnsServer;

            using JsonDocument jsonDocument = JsonDocument.Parse(config, _jsonParseOptions);
            JsonElement jsonConfig = jsonDocument.RootElement;

            _appPreference = Convert.ToByte(jsonConfig.GetPropertyValue("appPreference", 30));

            _enableDns64 = jsonConfig.GetProperty("enableDns64").GetBoolean();

            _networkGroupMap = jsonConfig.ReadObjectAsMap("networkGroupMap", delegate (string network, JsonElement group)
            {
                if (!NetworkAddress.TryParse(network, out NetworkAddress networkAddress))
                    throw new InvalidOperationException("Network group map contains an invalid network address: " + network);

                return new Tuple<NetworkAddress, string>(networkAddress, group.GetString());
            });

            _groups = jsonConfig.ReadArrayAsMap("groups", delegate (JsonElement jsonGroup)
            {
                Group group = new Group(jsonGroup);
                return new Tuple<string, Group>(group.Name, group);
            });

            return Task.CompletedTask;
        }

        public async Task<DnsDatagram> PostProcessAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, DnsDatagram response)
        {
            if (!_enableDns64)
                return response;

            if (request.DnssecOk)
                return response;

            if ((request.Question.Count != 1) || (request.Question[0].Type != DnsResourceRecordType.AAAA))
                return response;

            //RFC 6147 section 5.1.2: NXDOMAIN is returned unchanged. Another RCODE from the AAAA lookup is treated as an empty answer.
            //REFUSED is this server declining the query. Upstream refusals arrive as SERVFAIL. DirectQuery forces recursion, so a refusal must not be synthesized.
            if ((response.RCODE == DnsResponseCode.NxDomain) || (response.RCODE == DnsResponseCode.Refused))
                return response;

            bool aaaaAnswerIsEmpty = response.RCODE != DnsResponseCode.NoError;
            DnsQuestionRecord question = request.Question[0];

            IPAddress remoteIP = remoteEP.Address;
            NetworkAddress network = null;
            string groupName = null;

            foreach (KeyValuePair<NetworkAddress, string> entry in _networkGroupMap)
            {
                if (entry.Key.Contains(remoteIP) && ((network is null) || (entry.Key.PrefixLength > network.PrefixLength)))
                {
                    network = entry.Key;
                    groupName = entry.Value;
                }
            }

            if ((groupName is null) || !_groups.TryGetValue(groupName, out Group group) || !group.EnableDns64)
                return response;

            List<DnsResourceRecord> newAnswer = new List<DnsResourceRecord>(aaaaAnswerIsEmpty ? 4 : response.Answer.Count);

            bool synthesizeAAAA = true;

            //RFC 6147 section 5.1.2: the answer section of an error other than NXDOMAIN is ignored
            if (!aaaaAnswerIsEmpty && (group.ExcludedIpv6.Length == 0))
            {
                //no exclusions configured
                foreach (DnsResourceRecord answer in response.Answer)
                {
                    newAnswer.Add(answer);

                    if (answer.Type == DnsResourceRecordType.AAAA)
                        synthesizeAAAA = false; //found an AAAA record so no need to synthesize AAAA
                }
            }
            else if (!aaaaAnswerIsEmpty)
            {
                //check for exclusions
                foreach (DnsResourceRecord answer in response.Answer)
                {
                    if (answer.Type != DnsResourceRecordType.AAAA)
                    {
                        //keep non-AAAA record, most probably a CNAME record, in answer list
                        newAnswer.Add(answer);
                        continue;
                    }

                    IPAddress ipv6Address = (answer.RDATA as DnsAAAARecordData).Address;
                    bool isExcluded = false;

                    foreach (NetworkAddress excludedIpv6 in group.ExcludedIpv6)
                    {
                        if (excludedIpv6.Contains(ipv6Address))
                        {
                            isExcluded = true;
                            break;
                        }
                    }

                    if (!isExcluded)
                    {
                        //found non-excluded AAAA record so no need to synthesize AAAA
                        newAnswer.Add(answer);
                        synthesizeAAAA = false;
                    }
                }
            }

            if (!synthesizeAAAA)
            {
                //RFC 4035: dropping excluded AAAA mutates the answer — clear AD and echo CD from the request
                bool answerChanged = newAnswer.Count != response.Answer.Count;
                return new DnsDatagram(response.Identifier, true, response.OPCODE, response.AuthoritativeAnswer, response.Truncation, response.RecursionDesired, response.RecursionAvailable, answerChanged ? false : response.AuthenticData, answerChanged ? request.CheckingDisabled : response.CheckingDisabled, response.RCODE, response.Question, newAnswer, response.Authority, response.Additional) { Tag = response.Tag };
            }

            //side A lookup must keep the client's CD so DNSSEC validation matches the AAAA request
            DnsDatagram aRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, request.CheckingDisabled, DnsResponseCode.NoError, [new DnsQuestionRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN)]);
            DnsDatagram newResponse = await _dnsServer.DirectQueryAsync(aRequest, remoteEP, 2000);
            if (newResponse?.Answer is null)
                return response;

            uint soaTtl;
            {
                DnsResourceRecord soa = response.FindFirstAuthorityRecord();
                if ((soa is not null) && (soa.Type == DnsResourceRecordType.SOA))
                    soaTtl = soa.TTL;
                else
                    soaTtl = 600;
            }

            bool synthesizedAAAA = false;

            foreach (DnsResourceRecord answer in newResponse.Answer)
            {
                if (answer.Type != DnsResourceRecordType.A)
                    continue;

                IPAddress ipv4Address = (answer.RDATA as DnsARecordData).Address;
                NetworkAddress ipv4Network = null;
                NetworkAddress dns64Prefix = null;

                foreach (KeyValuePair<NetworkAddress, NetworkAddress> dns64PrefixEntry in group.Dns64PrefixMap)
                {
                    if (dns64PrefixEntry.Key.Contains(ipv4Address) && ((ipv4Network is null) || (dns64PrefixEntry.Key.PrefixLength > ipv4Network.PrefixLength)))
                    {
                        ipv4Network = dns64PrefixEntry.Key;
                        dns64Prefix = dns64PrefixEntry.Value;
                    }
                }

                if ((dns64Prefix is null) || !MayEmbedIpv4(ipv4Address, dns64Prefix))
                    continue;

                IPAddress ipv6Address = ipv4Address.MapToIPv6(dns64Prefix);

                newAnswer.Add(new DnsResourceRecord(answer.Name, DnsResourceRecordType.AAAA, answer.Class, Math.Min(answer.TTL, soaTtl), new DnsAAAARecordData(ipv6Address)));
                synthesizedAAAA = true;
            }

            if (!synthesizedAAAA)
            {
                //RFC 6147 section 5.1.6: an A-query error is the response. An empty A answer is also the response when the AAAA answer was itself an error.
                if (aaaaAnswerIsEmpty || (newResponse.RCODE != DnsResponseCode.NoError))
                    return SynthesizedResponse(newResponse, newAnswer);

                //an AAAA NODATA stays NODATA; an excluded AAAA answer is still replaced below
                bool originalHadAAAA = false;

                foreach (DnsResourceRecord originalAnswer in response.Answer)
                {
                    if (originalAnswer.Type == DnsResourceRecordType.AAAA)
                    {
                        originalHadAAAA = true;
                        break;
                    }
                }

                if (!originalHadAAAA)
                    return response;
            }

            return SynthesizedResponse(newResponse, newAnswer);

            //RFC 6147 section 5.5: a synthesized AAAA is not DNSSEC secure, so the AD bit must not be copied
            DnsDatagram SynthesizedResponse(DnsDatagram aResponse, List<DnsResourceRecord> answer)
            {
                return new DnsDatagram(response.Identifier, true, response.OPCODE, response.AuthoritativeAnswer, response.Truncation, response.RecursionDesired, response.RecursionAvailable, false, request.CheckingDisabled, aResponse.RCODE, response.Question, answer, aResponse.Authority, aResponse.Additional) { Tag = response.Tag };
            }
        }

        public Task<DnsDatagram> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, bool isRecursionAllowed)
        {
            if (!_enableDns64)
                return Task.FromResult<DnsDatagram>(null);

            if (request.DnssecOk)
                return Task.FromResult<DnsDatagram>(null);

            if (request.Question.Count != 1)
                return Task.FromResult<DnsDatagram>(null);

            DnsQuestionRecord question = request.Question[0];
            if ((question.Type != DnsResourceRecordType.PTR) || !question.Name.EndsWith(".ip6.arpa", StringComparison.OrdinalIgnoreCase))
                return Task.FromResult<DnsDatagram>(null);

            IPAddress remoteIP = remoteEP.Address;
            NetworkAddress network = null;
            string groupName = null;

            foreach (KeyValuePair<NetworkAddress, string> entry in _networkGroupMap)
            {
                if (entry.Key.Contains(remoteIP) && ((network is null) || (entry.Key.PrefixLength > network.PrefixLength)))
                {
                    network = entry.Key;
                    groupName = entry.Value;
                }
            }

            if ((groupName is null) || !_groups.TryGetValue(groupName, out Group group) || !group.EnableDns64)
                return Task.FromResult<DnsDatagram>(null);

            if (!IPAddressExtensions.TryParseReverseDomain(question.Name, out IPAddress ipv6Address) || (ipv6Address.AddressFamily != AddressFamily.InterNetworkV6))
                return Task.FromResult<DnsDatagram>(null);

            NetworkAddress dns64Prefix = null;

            foreach (KeyValuePair<NetworkAddress, NetworkAddress> dns64PrefixEntry in group.Dns64PrefixMap)
            {
                if ((dns64PrefixEntry.Value is not null) && dns64PrefixEntry.Value.Contains(ipv6Address) && ((dns64Prefix is null) || (dns64PrefixEntry.Value.PrefixLength > dns64Prefix.PrefixLength)))
                    dns64Prefix = dns64PrefixEntry.Value;
            }

            if (dns64Prefix is null)
                return Task.FromResult<DnsDatagram>(null);

            IPAddress ipv4Address = ipv6Address.MapToIPv4(dns64Prefix.PrefixLength);

            //mirror forward synthesis: longest-match IPv4 key (null = excluded) and MayEmbedIpv4 for 64:ff9b::/96
            NetworkAddress ipv4Network = null;
            NetworkAddress forwardPrefix = null;

            foreach (KeyValuePair<NetworkAddress, NetworkAddress> dns64PrefixEntry in group.Dns64PrefixMap)
            {
                if (dns64PrefixEntry.Key.Contains(ipv4Address) && ((ipv4Network is null) || (dns64PrefixEntry.Key.PrefixLength > ipv4Network.PrefixLength)))
                {
                    ipv4Network = dns64PrefixEntry.Key;
                    forwardPrefix = dns64PrefixEntry.Value;
                }
            }

            if ((forwardPrefix is null) || !forwardPrefix.Equals(dns64Prefix) || !MayEmbedIpv4(ipv4Address, dns64Prefix))
                return Task.FromResult<DnsDatagram>(null);

            IReadOnlyList<DnsResourceRecord> answer = new DnsResourceRecord[] { new DnsResourceRecord(question.Name, DnsResourceRecordType.CNAME, question.Class, 600, new DnsCNAMERecordData(ipv4Address.GetReverseDomain())) };

            return Task.FromResult(new DnsDatagram(request.Identifier, true, request.OPCODE, true, false, request.RecursionDesired, isRecursionAllowed, false, request.CheckingDisabled, DnsResponseCode.NoError, request.Question, answer));
        }

        #endregion

        #region properties

        //RFC 6052 section 3.1: 64:ff9b::/96 must not represent an IPv4 address that is not global unicast
        public static bool MayEmbedIpv4(IPAddress ipv4Address, NetworkAddress ipv6Prefix)
        {
            if ((ipv4Address is null) || (ipv4Address.AddressFamily != AddressFamily.InterNetwork) || (ipv6Prefix is null))
                return false;

            if (!ipv6Prefix.Equals(_wellKnownPrefix))
                return true;

            foreach (NetworkAddress nonGlobal in _nonGlobalIpv4)
            {
                if (nonGlobal.Contains(ipv4Address))
                    return false;
            }

            return true;
        }

        public string Description
        { get { return "Enables DNS64 function for both authoritative and recursive resolver responses for use by IPv6 only clients."; } }

        public byte Preference
        { get { return _appPreference; } }

        #endregion

        class Group
        {
            #region variables

            readonly string _name;
            readonly bool _enableDns64;
            readonly Dictionary<NetworkAddress, NetworkAddress> _dns64PrefixMap;
            readonly NetworkAddress[] _excludedIpv6;

            #endregion

            #region constructor

            public Group(JsonElement jsonGroup)
            {
                _name = jsonGroup.GetProperty("name").GetString();
                _enableDns64 = jsonGroup.GetProperty("enableDns64").GetBoolean();

                _dns64PrefixMap = jsonGroup.ReadObjectAsMap("dns64PrefixMap", delegate (string strNetwork, JsonElement jsonDns64Prefix)
                {
                    string strDns64Prefix = jsonDns64Prefix.GetString();

                    NetworkAddress network = NetworkAddress.Parse(strNetwork);
                    NetworkAddress dns64Prefix = null;

                    if (strDns64Prefix is not null)
                    {
                        dns64Prefix = NetworkAddress.Parse(strDns64Prefix);

                        switch (dns64Prefix.PrefixLength)
                        {
                            case 32:
                            case 40:
                            case 48:
                            case 56:
                            case 64:
                            case 96:
                                break;

                            default:
                                throw new NotSupportedException("DNS64 prefix can have only the following prefixes: 32, 40, 48, 56, 64, or 96.");
                        }
                    }

                    return new Tuple<NetworkAddress, NetworkAddress>(network, dns64Prefix);
                });

                if (!jsonGroup.TryReadArray("excludedIpv6", delegate (string strNetworkAddress)
                {
                    //keep ::ffff:0:0/96 as IPv6 — default Parse remaps mapped addresses to IPv4 for ACL matching
                    NetworkAddress networkAddress = NetworkAddress.Parse(strNetworkAddress, false);
                    if (networkAddress.Address.AddressFamily != AddressFamily.InterNetworkV6)
                        throw new InvalidOperationException("An IPv6 network address is expected for 'excludedIpv6' array.");

                    return networkAddress;
                }, out NetworkAddress[] excludedIpv6) || (excludedIpv6 is null))
                    _excludedIpv6 = [];
                else
                    _excludedIpv6 = excludedIpv6;
            }

            #endregion

            #region properties

            public string Name
            { get { return _name; } }

            public bool EnableDns64
            { get { return _enableDns64; } }

            public Dictionary<NetworkAddress, NetworkAddress> Dns64PrefixMap
            { get { return _dns64PrefixMap; } }

            public NetworkAddress[] ExcludedIpv6
            { get { return _excludedIpv6; } }

            #endregion
        }
    }
}