using System.Net;

namespace AspNetCore.SecurityKey.Tests;

public class SecurityKeyWhitelistParsingTests
{
    [Theory]
    [InlineData("10.0.0.0/-8")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("::/-1")]
    public void IsIpInNetwork_NegativePrefix_ReturnsFalse(string network)
    {
        // a negative prefix used to match every address of the same family
        Assert.False(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("8.8.8.8"), network));
        Assert.False(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("2001:db8::1"), network));
    }

    [Theory]
    [InlineData("10.0.0.0/33")]
    [InlineData("2001:db8::/129")]
    public void IsIpInNetwork_PrefixLongerThanAddress_ReturnsFalse(string network)
    {
        Assert.False(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("10.0.0.1"), network));
        Assert.False(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("2001:db8::1"), network));
    }

    [Theory]
    [InlineData("192.168.1.5/24", "192.168.1.200", true)]
    [InlineData("192.168.1.5/24", "192.168.2.1", false)]
    [InlineData("2001:db8::1/32", "2001:db8:ffff::1", true)]
    public void IsIpInNetwork_HostBitsInBaseAddress_AreIgnored(string network, string address, bool expected)
    {
        Assert.Equal(expected, SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse(address), network));
    }

    [Theory]
    [InlineData(" 10.0.0.0/8 ")]
    [InlineData("10.0.0.0/ 8")]
    [InlineData("10.0.0.0/+8")]
    public void IsIpInNetwork_AcceptsWhitespaceAndSign(string network)
    {
        Assert.True(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("10.1.2.3"), network));
    }

    [Fact]
    public void IsIpInNetwork_IPv4MappedAddress_MatchesIPv4Network()
    {
        Assert.True(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("::ffff:10.1.2.3"), "10.0.0.0/8"));
        Assert.False(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("::ffff:11.1.2.3"), "10.0.0.0/8"));
    }

    [Fact]
    public void IsIpInNetwork_IPv4MappedNetwork_StillMatchesMappedAddress()
    {
        Assert.True(SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse("::ffff:10.1.2.3"), "::ffff:10.0.0.0/104"));
    }

    [Theory]
    [InlineData("::ffff:10.0.0.0/104", "10.1.2.3", true)]
    [InlineData("::ffff:10.0.0.0/104", "11.1.2.3", false)]
    [InlineData("::ffff:10.1.2.0/120", "10.1.2.200", true)]
    [InlineData("::ffff:10.1.2.0/120", "10.1.3.1", false)]
    [InlineData("::ffff:10.1.2.3/128", "10.1.2.3", true)]
    [InlineData("::ffff:0.0.0.0/96", "203.0.113.9", true)]
    public void IsIpInNetwork_IPv4MappedNetwork_MatchesIPv4Address(string network, string address, bool expected)
    {
        // a client on an IPv4-only listener is reported as plain IPv4
        Assert.Equal(expected, SecurityKeyWhitelist.IsIpInNetwork(IPAddress.Parse(address), network));
    }

    [Fact]
    public void IsIpAllowed_IPv4MappedNetwork_MatchesIPv4Address()
    {
        // the same as an IPv4-mapped entry in AllowedAddresses
        Assert.True(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("10.0.0.5"), null, ["::ffff:10.0.0.0/104"]));
        Assert.True(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("10.0.0.5"), ["::ffff:10.0.0.5"], null));
    }

    [Fact]
    public void IsIpAllowed_IPv4MappedAddresses_MatchIPv4Entries()
    {
        Assert.True(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("::ffff:10.1.2.3"), ["10.1.2.3"], null));
        Assert.True(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("10.1.2.3"), ["::ffff:10.1.2.3"], null));
        Assert.True(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("::ffff:10.1.2.3"), null, ["10.0.0.0/8"]));
        Assert.True(SecurityKeyWhitelist.IsIpAllowed("::ffff:10.1.2.3", ["10.1.2.3"], null));
    }

    [Fact]
    public void IsIpAllowed_IPv4MappedUnspecifiedAddress_ReturnsFalse()
    {
        Assert.False(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("::ffff:0.0.0.0"), null, ["0.0.0.0/0"]));
    }

    [Fact]
    public void IsIpAllowed_NegativePrefix_DoesNotAllowEveryAddress()
    {
        Assert.False(SecurityKeyWhitelist.IsIpAllowed(IPAddress.Parse("8.8.8.8"), null, ["10.0.0.0/-8"]));
    }
}
