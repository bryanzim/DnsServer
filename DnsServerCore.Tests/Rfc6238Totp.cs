using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using DnsServerCore.Auth;
using TechnitiumLibrary.Security.OTP;
using Xunit;

namespace DnsServerCore.Tests
{
    // RFC 6238: TOTP — User._totpLastAcceptedStep persist/compare (replay floor)
    public sealed class Rfc6238Totp
    {
        [Fact]
        public void TryAcceptTotpRejectsReplayOfTheSameStep()
        {
            User user = User.CreateLocalUser("Totp User", "totp-replay", "password");
            AuthenticatorKeyUri keyUri = user.InitializedTOTP("dnsserver.example");

            string code;
            using (Authenticator authenticator = new Authenticator(keyUri))
                code = authenticator.GetTOTP();

            user.EnableTOTP(code);
            Assert.True(user.TOTPEnabled);
            Assert.True(user.TotpLastAcceptedStep >= 0);

            Assert.False(user.TryAcceptTotp(code, out _));
        }

        [Fact]
        public void TotpLastAcceptedStepPersistsAcrossWriteToRoundTrip()
        {
            User user = User.CreateLocalUser("Totp Persist", "totp-persist", "password");
            AuthenticatorKeyUri keyUri = user.InitializedTOTP("dnsserver.example");

            string code;
            using (Authenticator authenticator = new Authenticator(keyUri))
                code = authenticator.GetTOTP();

            user.EnableTOTP(code);
            long step = user.TotpLastAcceptedStep;
            Assert.True(step >= 0);

            using MemoryStream stream = new MemoryStream();
            using (BinaryWriter writer = new BinaryWriter(stream, Encoding.UTF8, true))
                user.WriteTo(writer);

            stream.Position = 0;
            User restored;
            using (BinaryReader reader = new BinaryReader(stream, Encoding.UTF8, true))
                restored = new User(reader, new Dictionary<string, Group>(StringComparer.OrdinalIgnoreCase));

            Assert.True(restored.TOTPEnabled);
            Assert.Equal(step, restored.TotpLastAcceptedStep);
            Assert.False(restored.TryAcceptTotp(code, out _));
        }

        [Fact]
        public void SetTotpLastAcceptedStepDoesNotMoveTheFloorBackward()
        {
            User user = User.CreateLocalUser("Totp Floor", "totp-floor", "password");
            user.SetTotpLastAcceptedStep(100);
            Assert.Equal(100, user.TotpLastAcceptedStep);

            user.SetTotpLastAcceptedStep(50);
            Assert.Equal(100, user.TotpLastAcceptedStep);

            user.SetTotpLastAcceptedStep(101);
            Assert.Equal(101, user.TotpLastAcceptedStep);
        }
    }
}
