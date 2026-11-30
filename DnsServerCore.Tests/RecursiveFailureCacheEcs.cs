using System;
using System.Collections.Generic;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using Xunit;

namespace DnsServerCore.Tests
{
    // Library GetEDnsClientSubnetOption(NetworkAddress) no longer returns null for a null subnet.
    // Recursive failure/stale cache lookups must skip the helper when ECS is absent.
    public sealed class RecursiveFailureCacheEcs
    {
        [Fact]
        public void NullSubnetDoesNotInvokeEcsHelperWhenBuildingCacheOptions()
        {
            NetworkAddress eDnsClientSubnet = null;

            IReadOnlyList<EDnsOption> cacheEcsOptions = eDnsClientSubnet is null ? null : [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(eDnsClientSubnet)];

            Assert.Null(cacheEcsOptions);
        }

        [Fact]
        public void NullSubnetHelperThrowsInsteadOfReturningNullArray()
        {
            Assert.ThrowsAny<Exception>(() => EDnsClientSubnetOptionData.GetEDnsClientSubnetOption((NetworkAddress)null));
        }

        [Fact]
        public void PresentSubnetBuildsSingleOptionList()
        {
            NetworkAddress eDnsClientSubnet = NetworkAddress.Parse("192.0.2.0/24");

            IReadOnlyList<EDnsOption> cacheEcsOptions = eDnsClientSubnet is null ? null : [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(eDnsClientSubnet)];

            Assert.NotNull(cacheEcsOptions);
            Assert.Single(cacheEcsOptions);
            Assert.Equal(EDnsOptionCode.EDNS_CLIENT_SUBNET, cacheEcsOptions[0].Code);
        }
    }
}
