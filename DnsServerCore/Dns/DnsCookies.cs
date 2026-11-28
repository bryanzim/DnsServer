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
using System.Buffers.Binary;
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
        public const int SERVER_COOKIE_LENGTH = 16; //RFC 9018 Version-1 server cookie
        public const int COOKIE_OPTION_MIN = CLIENT_COOKIE_LENGTH;
        public const int COOKIE_OPTION_MAX = CLIENT_COOKIE_LENGTH + 32;
        public const int COOKIE_OPTION_VERSION1_LENGTH = CLIENT_COOKIE_LENGTH + SERVER_COOKIE_LENGTH; //24
        public const byte SERVER_COOKIE_VERSION = 1;
        static readonly TimeSpan SERVER_COOKIE_LIFETIME = TimeSpan.FromHours(1);
        static readonly TimeSpan SERVER_COOKIE_FUTURE_SKEW = TimeSpan.FromMinutes(5); //RFC 9018 §4.3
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

            //RFC 9018 §4.4: Version-1 COOKIE option length MUST be precisely 24 bytes
            if (raw.Length != COOKIE_OPTION_VERSION1_LENGTH)
            {
                responseCookieOption = BuildOption(clientCookie, GenerateServerCookie(secret, clientCookie, clientAddress));
                return CookieCheck.BadCookie;
            }

            byte[] serverCookie = new byte[SERVER_COOKIE_LENGTH];
            Buffer.BlockCopy(raw, CLIENT_COOKIE_LENGTH, serverCookie, 0, SERVER_COOKIE_LENGTH);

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
            return GenerateServerCookieAt(secret, clientCookie, clientAddress, DateTime.UtcNow);
        }

        //test helper: build a Version-1 server cookie with an explicit unix timestamp
        internal static byte[] GenerateServerCookieAt(byte[] secret, byte[] clientCookie, IPAddress clientAddress, DateTime utcIssued)
        {
            uint timestamp = ToUnixTime(utcIssued);
            Span<byte> serverCookie = stackalloc byte[SERVER_COOKIE_LENGTH];
            serverCookie[0] = SERVER_COOKIE_VERSION;
            serverCookie[1] = 0;
            serverCookie[2] = 0;
            serverCookie[3] = 0;
            BinaryPrimitives.WriteUInt32BigEndian(serverCookie.Slice(4, 4), timestamp);

            Span<byte> hash = stackalloc byte[8];
            ComputeSipHash(secret, clientCookie, serverCookie.Slice(0, 8), clientAddress, hash);
            hash.CopyTo(serverCookie.Slice(8, 8));

            return serverCookie.ToArray();
        }

        static bool IsServerCookieValid(byte[] secret, byte[] clientCookie, IPAddress clientAddress, byte[] serverCookie, out TimeSpan age)
        {
            age = TimeSpan.Zero;

            if ((serverCookie.Length != SERVER_COOKIE_LENGTH) || (serverCookie[0] != SERVER_COOKIE_VERSION))
                return false;

            Span<byte> expected = stackalloc byte[8];
            ComputeSipHash(secret, clientCookie, serverCookie.AsSpan(0, 8), clientAddress, expected);
            if (!CryptographicOperations.FixedTimeEquals(serverCookie.AsSpan(8, 8), expected))
                return false;

            uint timestamp = BinaryPrimitives.ReadUInt32BigEndian(serverCookie.AsSpan(4, 4));
            DateTime issued = FromUnixTime(timestamp);
            DateTime now = DateTime.UtcNow;
            age = now - issued;

            //RFC 9018 §4.3: allow ~1 hour past and ~5 minutes future
            if (age < TimeSpan.Zero)
            {
                if ((-age) > SERVER_COOKIE_FUTURE_SKEW)
                    return false;

                age = TimeSpan.Zero; //treat near-future as fresh for refresh decisions
                return true;
            }

            return age <= SERVER_COOKIE_LIFETIME;
        }

        static void ComputeSipHash(byte[] secret, byte[] clientCookie, ReadOnlySpan<byte> versionReservedTimestamp, IPAddress clientAddress, Span<byte> hashOut)
        {
            IPAddress normalized = NormalizeClientAddress(clientAddress);
            byte[] addressBytes = normalized.GetAddressBytes();

            //RFC 9018: Client Cookie | Version | Reserved | Timestamp | Client-IP → 20 (IPv4) or 32 (IPv6) bytes
            Span<byte> message = stackalloc byte[CLIENT_COOKIE_LENGTH + 8 + addressBytes.Length];
            clientCookie.CopyTo(message);
            versionReservedTimestamp.CopyTo(message.Slice(CLIENT_COOKIE_LENGTH, 8));
            addressBytes.CopyTo(message.Slice(CLIENT_COOKIE_LENGTH + 8));

            SipHash24(secret, message, hashOut);
        }

        //SipHash-2-4 (https://www.aumasson.jp/siphash/siphash.pdf) — RFC 9018 default PRF
        static void SipHash24(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> hashOut)
        {
            if (key.Length < 16)
                throw new ArgumentException("SipHash key must be 16 bytes.", nameof(key));

            ulong k0 = BinaryPrimitives.ReadUInt64LittleEndian(key);
            ulong k1 = BinaryPrimitives.ReadUInt64LittleEndian(key.Slice(8));

            ulong v0 = 0x736f6d6570736575UL ^ k0;
            ulong v1 = 0x646f72616e646f6dUL ^ k1;
            ulong v2 = 0x6c7967656e657261UL ^ k0;
            ulong v3 = 0x7465646279746573UL ^ k1;

            int length = message.Length;
            int offset = 0;

            while (offset + 8 <= length)
            {
                ulong m = BinaryPrimitives.ReadUInt64LittleEndian(message.Slice(offset, 8));
                v3 ^= m;
                SipRound(ref v0, ref v1, ref v2, ref v3);
                SipRound(ref v0, ref v1, ref v2, ref v3);
                v0 ^= m;
                offset += 8;
            }

            ulong last = ((ulong)length) << 56;
            switch (length & 7)
            {
                case 7: last |= ((ulong)message[offset + 6]) << 48; goto case 6;
                case 6: last |= ((ulong)message[offset + 5]) << 40; goto case 5;
                case 5: last |= ((ulong)message[offset + 4]) << 32; goto case 4;
                case 4: last |= ((ulong)message[offset + 3]) << 24; goto case 3;
                case 3: last |= ((ulong)message[offset + 2]) << 16; goto case 2;
                case 2: last |= ((ulong)message[offset + 1]) << 8; goto case 1;
                case 1: last |= message[offset]; break;
            }

            v3 ^= last;
            SipRound(ref v0, ref v1, ref v2, ref v3);
            SipRound(ref v0, ref v1, ref v2, ref v3);
            v0 ^= last;

            v2 ^= 0xff;
            SipRound(ref v0, ref v1, ref v2, ref v3);
            SipRound(ref v0, ref v1, ref v2, ref v3);
            SipRound(ref v0, ref v1, ref v2, ref v3);
            SipRound(ref v0, ref v1, ref v2, ref v3);

            ulong hash = v0 ^ v1 ^ v2 ^ v3;
            BinaryPrimitives.WriteUInt64LittleEndian(hashOut, hash);
        }

        static void SipRound(ref ulong v0, ref ulong v1, ref ulong v2, ref ulong v3)
        {
            v0 += v1;
            v1 = RotateLeft(v1, 13);
            v1 ^= v0;
            v0 = RotateLeft(v0, 32);
            v2 += v3;
            v3 = RotateLeft(v3, 16);
            v3 ^= v2;
            v0 += v3;
            v3 = RotateLeft(v3, 21);
            v3 ^= v0;
            v2 += v1;
            v1 = RotateLeft(v1, 17);
            v1 ^= v2;
            v2 = RotateLeft(v2, 32);
        }

        static ulong RotateLeft(ulong value, int bits)
        {
            return (value << bits) | (value >> (64 - bits));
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
