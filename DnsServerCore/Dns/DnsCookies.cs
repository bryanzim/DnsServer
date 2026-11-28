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

using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;

namespace DnsServerCore.Dns
{
    //RFC 7873 / RFC 9018 DNS Cookies
    static class DnsCookies
    {
        public const int CLIENT_COOKIE_LENGTH = 8;
        public const int SERVER_COOKIE_LENGTH = 16;
        public const int COOKIE_OPTION_MIN = CLIENT_COOKIE_LENGTH;
        public const int COOKIE_OPTION_MAX = CLIENT_COOKIE_LENGTH + 32;
        static readonly TimeSpan SERVER_COOKIE_LIFETIME = TimeSpan.FromHours(1);
        static readonly TimeSpan SERVER_COOKIE_REFRESH_AGE = TimeSpan.FromMinutes(30); //RFC 9018: refresh after half lifetime

        public enum CookieCheck
        {
            Absent,
            ClientOnly,
            Valid,
            BadCookie,
            Malformed
        }

        public static CookieCheck Inspect(DnsDatagramEdns edns, IPAddress clientAddress, byte[] secret, out byte[] clientCookie, out byte[] responseCookieOption)
        {
            clientCookie = null;
            responseCookieOption = null;

            if (edns?.Options is null)
                return CookieCheck.Absent;

            EDnsUnknownOptionData cookieData = null;
            int cookieCount = 0;

            foreach (EDnsOption option in edns.Options)
            {
                if (option.Code != EDnsOptionCode.COOKIE)
                    continue;

                cookieCount++;
                if (cookieCount > 1)
                    return CookieCheck.Malformed; //RFC 7873 section 5.2: more than one COOKIE option is FORMERR

                if (option.Data is EDnsUnknownOptionData unknown)
                    cookieData = unknown;
            }

            if (cookieData is null)
                return CookieCheck.Absent;

            byte[] raw = cookieData.Data;
            if ((raw is null) || (raw.Length < COOKIE_OPTION_MIN) || (raw.Length > COOKIE_OPTION_MAX) || ((raw.Length > CLIENT_COOKIE_LENGTH) && (raw.Length < CLIENT_COOKIE_LENGTH + 8)))
                return CookieCheck.Malformed;

            clientCookie = new byte[CLIENT_COOKIE_LENGTH];
            Buffer.BlockCopy(raw, 0, clientCookie, 0, CLIENT_COOKIE_LENGTH);

            if (raw.Length == CLIENT_COOKIE_LENGTH)
            {
                responseCookieOption = BuildOption(clientCookie, GenerateServerCookie(secret, clientCookie, clientAddress));
                return CookieCheck.ClientOnly;
            }

            byte[] serverCookie = new byte[raw.Length - CLIENT_COOKIE_LENGTH];
            Buffer.BlockCopy(raw, CLIENT_COOKIE_LENGTH, serverCookie, 0, serverCookie.Length);

            if (!IsServerCookieValid(secret, clientCookie, clientAddress, serverCookie, out TimeSpan age))
            {
                responseCookieOption = BuildOption(clientCookie, GenerateServerCookie(secret, clientCookie, clientAddress));
                return CookieCheck.BadCookie;
            }

            //RFC 9018: SHOULD return a fresh server cookie once past half its lifetime
            byte[] responseServerCookie = (age >= SERVER_COOKIE_REFRESH_AGE)
                ? GenerateServerCookie(secret, clientCookie, clientAddress)
                : serverCookie;

            responseCookieOption = BuildOption(clientCookie, responseServerCookie);
            return CookieCheck.Valid;
        }

        public static EDnsOption ToOption(byte[] optionData)
        {
            return new EDnsOption(EDnsOptionCode.COOKIE, new EDnsUnknownOptionData(optionData));
        }

        static byte[] BuildOption(byte[] clientCookie, byte[] serverCookie)
        {
            byte[] option = new byte[clientCookie.Length + serverCookie.Length];
            Buffer.BlockCopy(clientCookie, 0, option, 0, clientCookie.Length);
            Buffer.BlockCopy(serverCookie, 0, option, clientCookie.Length, serverCookie.Length);
            return option;
        }

        public static byte[] GenerateServerCookie(byte[] secret, byte[] clientCookie, IPAddress clientAddress)
        {
            byte[] timestamp = BitConverter.GetBytes(ToUnixTime(DateTime.UtcNow));
            if (BitConverter.IsLittleEndian)
                Array.Reverse(timestamp);

            byte[] hash = ComputeHash(secret, clientCookie, clientAddress, timestamp);
            byte[] serverCookie = new byte[4 + SERVER_COOKIE_LENGTH];
            Buffer.BlockCopy(timestamp, 0, serverCookie, 0, 4);
            Buffer.BlockCopy(hash, 0, serverCookie, 4, SERVER_COOKIE_LENGTH);
            return serverCookie;
        }

        static bool IsServerCookieValid(byte[] secret, byte[] clientCookie, IPAddress clientAddress, byte[] serverCookie, out TimeSpan age)
        {
            age = TimeSpan.Zero;

            if (serverCookie.Length != 4 + SERVER_COOKIE_LENGTH)
                return false;

            byte[] timestamp = new byte[4];
            Buffer.BlockCopy(serverCookie, 0, timestamp, 0, 4);

            byte[] expected = ComputeHash(secret, clientCookie, clientAddress, timestamp);
            //compare the full hash without early exit (timing side channel)
            if (!CryptographicOperations.FixedTimeEquals(serverCookie.AsSpan(4, SERVER_COOKIE_LENGTH), expected))
                return false;

            byte[] tsBytes = new byte[4];
            Buffer.BlockCopy(timestamp, 0, tsBytes, 0, 4);
            if (BitConverter.IsLittleEndian)
                Array.Reverse(tsBytes);

            DateTime issued = FromUnixTime(BitConverter.ToUInt32(tsBytes, 0));
            age = DateTime.UtcNow - issued;
            if (age < TimeSpan.Zero)
                age = -age;

            return age <= SERVER_COOKIE_LIFETIME;
        }

        //test helper: build a server cookie with an explicit unix timestamp
        internal static byte[] GenerateServerCookieAt(byte[] secret, byte[] clientCookie, IPAddress clientAddress, DateTime utcIssued)
        {
            byte[] timestamp = BitConverter.GetBytes(ToUnixTime(utcIssued));
            if (BitConverter.IsLittleEndian)
                Array.Reverse(timestamp);

            byte[] hash = ComputeHash(secret, clientCookie, clientAddress, timestamp);
            byte[] serverCookie = new byte[4 + SERVER_COOKIE_LENGTH];
            Buffer.BlockCopy(timestamp, 0, serverCookie, 0, 4);
            Buffer.BlockCopy(hash, 0, serverCookie, 4, SERVER_COOKIE_LENGTH);
            return serverCookie;
        }

        static byte[] ComputeHash(byte[] secret, byte[] clientCookie, IPAddress clientAddress, byte[] timestamp)
        {
            byte[] addressBytes = NormalizeClientAddress(clientAddress).GetAddressBytes();
            byte[] message = new byte[clientCookie.Length + addressBytes.Length + timestamp.Length];
            Buffer.BlockCopy(clientCookie, 0, message, 0, clientCookie.Length);
            Buffer.BlockCopy(addressBytes, 0, message, clientCookie.Length, addressBytes.Length);
            Buffer.BlockCopy(timestamp, 0, message, clientCookie.Length + addressBytes.Length, timestamp.Length);

            using (HMACSHA256 hmac = new HMACSHA256(secret))
            {
                byte[] full = hmac.ComputeHash(message);
                byte[] truncated = new byte[SERVER_COOKIE_LENGTH];
                Buffer.BlockCopy(full, 0, truncated, 0, SERVER_COOKIE_LENGTH);
                return truncated;
            }
        }

        //RFC 9018: bind the cookie to a stable client IP; map IPv4-mapped IPv6 to IPv4
        internal static IPAddress NormalizeClientAddress(IPAddress clientAddress)
        {
            if ((clientAddress.AddressFamily == AddressFamily.InterNetworkV6) && clientAddress.IsIPv4MappedToIPv6)
                return clientAddress.MapToIPv4();

            return clientAddress;
        }

        static uint ToUnixTime(DateTime utc)
        {
            return (uint)(utc - DateTime.UnixEpoch).TotalSeconds;
        }

        static DateTime FromUnixTime(uint seconds)
        {
            return DateTime.UnixEpoch.AddSeconds(seconds);
        }
    }
}
