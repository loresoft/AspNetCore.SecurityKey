using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace AspNetCore.SecurityKey.Tests;

public class SecurityKeyExtractorTests
{

    [Fact]
    public void GetKey_FromHeader_ReturnsHeaderValue()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Append(securityKeyOptions.HeaderName, "test-security-key");

        var securityKeyExtractor = new SecurityKeyExtractor(options);

        var extractedKey = securityKeyExtractor.GetKey(httpContext);

        Assert.NotNull(extractedKey);
        Assert.Equal("test-security-key", extractedKey);
    }

    [Fact]
    public void GetKey_FromQuery_ReturnsQueryValue()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);

        var httpContext = new DefaultHttpContext();

        // set query string
        var queryString = $"?{securityKeyOptions.QueryName}=test-security-key";
        httpContext.Request.QueryString = new QueryString(queryString);

        var securityKeyExtractor = new SecurityKeyExtractor(options);

        var extractedKey = securityKeyExtractor.GetKey(httpContext);

        Assert.NotNull(extractedKey);
        Assert.Equal("test-security-key", extractedKey);
    }

    [Fact]
    public void GetKey_HeaderAndQueryPresent_ReturnsHeaderValue()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Append(securityKeyOptions.HeaderName, "test-security-header");

        // set query string
        var queryString = $"?{securityKeyOptions.QueryName}=test-security-query";
        httpContext.Request.QueryString = new QueryString(queryString);

        var securityKeyExtractor = new SecurityKeyExtractor(options);

        var extractedKey = securityKeyExtractor.GetKey(httpContext);

        Assert.NotNull(extractedKey);

        // should use header first
        Assert.Equal("test-security-header", extractedKey);
    }

    [Fact]
    public void GetRemoteAddress_FromConnectionRemoteIp_ReturnsRemoteIpAddress()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);

        var httpContext = new DefaultHttpContext();
        httpContext.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.168.1.1");
        httpContext.Request.Headers.Append(securityKeyOptions.HeaderName, "test-security-key");

        var securityKeyExtractor = new SecurityKeyExtractor(options);

        var remoteAddress = securityKeyExtractor.GetRemoteAddress(httpContext);

        Assert.NotNull(remoteAddress);
        Assert.Equal(System.Net.IPAddress.Parse("192.168.1.1"), remoteAddress);
    }

    [Fact]
    public void GetRemoteAddress_WithNullContext_ReturnsNull()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);
        var securityKeyExtractor = new SecurityKeyExtractor(options);

        var remoteAddress = securityKeyExtractor.GetRemoteAddress(null);

        Assert.Null(remoteAddress);
    }

    [Fact]
    public void GetRemoteAddress_WithNoRemoteIpAddress_ReturnsNull()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);
        var httpContext = new DefaultHttpContext();
        var securityKeyExtractor = new SecurityKeyExtractor(options);

        var remoteAddress = securityKeyExtractor.GetRemoteAddress(httpContext);

        Assert.Null(remoteAddress);
    }

    [Fact]
    public void GetRemoteAddress_WithLoopbackAddresses_ReturnsLoopbackAddresses()
    {
        var securityKeyOptions = new SecurityKeyOptions();
        var options = new OptionsWrapper<SecurityKeyOptions>(securityKeyOptions);
        var securityKeyExtractor = new SecurityKeyExtractor(options);

        // Test IPv4 loopback
        var httpContext1 = new DefaultHttpContext();
        httpContext1.Connection.RemoteIpAddress = System.Net.IPAddress.Loopback;

        var remoteAddress1 = securityKeyExtractor.GetRemoteAddress(httpContext1);

        Assert.NotNull(remoteAddress1);
        Assert.Equal(System.Net.IPAddress.Loopback, remoteAddress1);

        // Test IPv6 loopback
        var httpContext2 = new DefaultHttpContext();
        httpContext2.Connection.RemoteIpAddress = System.Net.IPAddress.IPv6Loopback;

        var remoteAddress2 = securityKeyExtractor.GetRemoteAddress(httpContext2);

        Assert.NotNull(remoteAddress2);
        Assert.Equal(System.Net.IPAddress.IPv6Loopback, remoteAddress2);
    }

    [Theory]
    [InlineData("203.0.113.195")]
    [InlineData("203.0.113.195, 198.51.100.178, 192.168.1.1")]
    [InlineData("2001:db8::1")]
    [InlineData("  203.0.113.195  ,  198.51.100.178  ")]
    [InlineData("invalid-ip")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(",,")]
    public void GetRemoteAddress_IgnoresForwardedForHeader(string forwardedFor)
    {
        // the forwarded headers middleware resolves proxies; the extractor never trusts the raw header
        var options = new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions());
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Append("x-forwarded-for", forwardedFor);
        httpContext.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.168.1.1");

        var remoteAddress = new SecurityKeyExtractor(options).GetRemoteAddress(httpContext);

        Assert.Equal(System.Net.IPAddress.Parse("192.168.1.1"), remoteAddress);
    }

    [Fact]
    public void GetRemoteAddress_ForwardedForWithoutRemoteIp_ReturnsNull()
    {
        var options = new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions());
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Append("X-Forwarded-For", "203.0.113.195");

        Assert.Null(new SecurityKeyExtractor(options).GetRemoteAddress(httpContext));
    }

    [Fact]
    public void GetRemoteAddress_IgnoresClientAddressHeaders()
    {
        var options = new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions());
        var httpContext = new DefaultHttpContext();
        httpContext.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.9");
        httpContext.Request.Headers["X-Forwarded-For"] = "10.1.2.3";
        httpContext.Request.Headers["CF-Connecting-IP"] = "10.1.2.4";

        Assert.Equal(System.Net.IPAddress.Parse("203.0.113.9"), new SecurityKeyExtractor(options).GetRemoteAddress(httpContext));
    }

    [Fact]
    public void DerivedExtractor_CanOverrideKeyOnly()
    {
        var extractor = new BearerKeyExtractor(new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions()));
        var httpContext = new DefaultHttpContext();
        httpContext.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("198.51.100.7");
        httpContext.Request.Headers.Authorization = "Bearer abc";

        Assert.Equal("abc", extractor.GetKey(httpContext));
        Assert.Equal(System.Net.IPAddress.Parse("198.51.100.7"), extractor.GetRemoteAddress(httpContext));
    }

    private sealed class BearerKeyExtractor(IOptions<SecurityKeyOptions> options) : SecurityKeyExtractor(options)
    {
        public override string? GetKey(HttpContext? context)
        {
            var authorization = context?.Request.Headers.Authorization.ToString();
            return authorization?.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) == true
                ? authorization["Bearer ".Length..]
                : base.GetKey(context);
        }
    }
}
