using System.Net;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AspNetCore.SecurityKey.Tests;

[Collection(DiagnosticsCollection.Name)]
public class ForwardedHeadersTests
{
    private const string CloudflareEdge = "173.245.48.5";      // inside 173.245.48.0/20
    private const string CloudflareEdgeV6 = "2400:cb00::1";    // inside 2400:cb00::/32
    private const string RealClient = "198.51.100.7";
    private const string DirectAttacker = "203.0.113.50";

    // ---------- ConfigureForwardedHeaders ----------

    [Fact]
    public void ConfigureForwardedHeaders_MissingSection_LeavesDefaults()
    {
        var options = GetOptions([]);
        var defaults = new ForwardedHeadersOptions();

        Assert.Equal(ForwardedHeaders.None, options.ForwardedHeaders);
        Assert.Equal(defaults.KnownProxies, options.KnownProxies);
        Assert.Equal(defaults.KnownIPNetworks, options.KnownIPNetworks);
    }

    [Fact]
    public void ConfigureForwardedHeaders_Cloudflare()
    {
        var options = GetOptions(CloudflareSettings());

        Assert.Equal(ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto, options.ForwardedHeaders);
        Assert.Equal("CF-Connecting-IP", options.ForwardedForHeaderName);
        Assert.Contains(System.Net.IPNetwork.Parse("173.245.48.0/20"), options.KnownIPNetworks);
        Assert.Contains(System.Net.IPNetwork.Parse("2400:cb00::/32"), options.KnownIPNetworks);

        // the ASP.NET Core loopback defaults are kept
        Assert.Contains(IPAddress.IPv6Loopback, options.KnownProxies);
        Assert.Contains(System.Net.IPNetwork.Parse("127.0.0.0/8"), options.KnownIPNetworks);
    }

    [Fact]
    public void ConfigureForwardedHeaders_AllSettings()
    {
        var options = GetOptions(new()
        {
            ["ForwardedHeaders:ForwardedHeaders"] = "XForwardedFor, XForwardedHost",
            ["ForwardedHeaders:ForwardedForHeaderName"] = "X-Real-IP",
            ["ForwardedHeaders:ForwardedProtoHeaderName"] = "X-Scheme",
            ["ForwardedHeaders:ForwardedHostHeaderName"] = "X-Original-Host-Name",
            ["ForwardedHeaders:ForwardedPrefixHeaderName"] = "X-Path-Base",
            ["ForwardedHeaders:ForwardLimit"] = "2",
            ["ForwardedHeaders:RequireHeaderSymmetry"] = "true",
            ["ForwardedHeaders:KnownProxies:0"] = "10.0.0.2",
            ["ForwardedHeaders:KnownProxies:1"] = "::ffff:10.0.0.3",
            ["ForwardedHeaders:KnownNetworks"] = "172.16.0.0/12; 192.168.1.5/24",
            ["ForwardedHeaders:KnownIPNetworks:0"] = "2001:db8::/32",
            ["ForwardedHeaders:AllowedHosts:0"] = "api.example.com",
        });

        Assert.Equal(ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedHost, options.ForwardedHeaders);
        Assert.Equal("X-Real-IP", options.ForwardedForHeaderName);
        Assert.Equal("X-Scheme", options.ForwardedProtoHeaderName);
        Assert.Equal("X-Original-Host-Name", options.ForwardedHostHeaderName);
        Assert.Equal("X-Path-Base", options.ForwardedPrefixHeaderName);
        Assert.Equal(2, options.ForwardLimit);
        Assert.True(options.RequireHeaderSymmetry);
        Assert.Contains(IPAddress.Parse("10.0.0.2"), options.KnownProxies);
        Assert.Contains(IPAddress.Parse("10.0.0.3"), options.KnownProxies);
        Assert.Contains(System.Net.IPNetwork.Parse("172.16.0.0/12"), options.KnownIPNetworks);
        Assert.Contains(System.Net.IPNetwork.Parse("192.168.1.0/24"), options.KnownIPNetworks); // host bits cleared
        Assert.Contains(System.Net.IPNetwork.Parse("2001:db8::/32"), options.KnownIPNetworks);
        Assert.Equal(["api.example.com"], options.AllowedHosts);
    }

    [Theory]
    [InlineData(null, 1)]
    [InlineData("", null)]
    [InlineData("null", null)]
    [InlineData("3", 3)]
    public void ConfigureForwardedHeaders_ForwardLimit(string? value, int? expected)
    {
        var settings = CloudflareSettings();
        if (value is not null)
            settings["ForwardedHeaders:ForwardLimit"] = value;

        Assert.Equal(expected, GetOptions(settings).ForwardLimit);
    }

    [Theory]
    [InlineData("ForwardedHeaders:KnownNetworks:9", "173.245.48.0/-20")]
    [InlineData("ForwardedHeaders:KnownNetworks:9", "173.245.48.0")]
    [InlineData("ForwardedHeaders:KnownIPNetworks:0", "not-a-network/8")]
    [InlineData("ForwardedHeaders:KnownProxies:0", "not-an-address")]
    [InlineData("ForwardedHeaders:ForwardLimit", "0")]
    [InlineData("ForwardedHeaders:ForwardLimit", "many")]
    [InlineData("ForwardedHeaders:ForwardedHeaders", "XForwardedEverything")]
    [InlineData("ForwardedHeaders:RequireHeaderSymmetry", "maybe")]
    public void ConfigureForwardedHeaders_InvalidValue_Throws(string key, string value)
    {
        var settings = CloudflareSettings();
        settings[key] = value;

        var exception = Assert.Throws<InvalidOperationException>(() => GetOptions(settings));

        // the message names the value and the setting, without the array index
        Assert.Contains(value, exception.Message);
        Assert.Contains(System.Text.RegularExpressions.Regex.Replace(key, @":\d+$", ""), exception.Message);
    }

    [Fact]
    public void ConfigureForwardedHeaders_CustomSectionName()
    {
        var options = GetOptions(
            new() { ["Hosting:Proxies:ForwardedForHeaderName"] = "CF-Connecting-IP" },
            services => services.ConfigureForwardedHeaders("Hosting:Proxies"));

        Assert.Equal("CF-Connecting-IP", options.ForwardedForHeaderName);
    }

    [Fact]
    public void ConfigureForwardedHeaders_ConfigurationSection()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Edge:KnownProxies:0"] = "10.0.0.2" })
            .Build();

        var options = GetOptions([], services => services.ConfigureForwardedHeaders(configuration.GetSection("Edge")));

        Assert.Contains(IPAddress.Parse("10.0.0.2"), options.KnownProxies);
    }

    // ---------- end to end through the forwarded headers middleware ----------

    [Theory]
    [InlineData(CloudflareEdge, RealClient, null, true)]                              // partner through Cloudflare
    [InlineData(CloudflareEdgeV6, RealClient, null, true)]                            // partner through Cloudflare over IPv6
    [InlineData("::ffff:173.245.48.5", RealClient, null, true)]                       // dual-stack listener
    [InlineData(CloudflareEdge, "192.0.2.1", null, false)]                            // stolen key through Cloudflare
    [InlineData(CloudflareEdge, "192.0.2.1", "198.51.100.7, 192.0.2.1", false)]       // stolen key plus spoofed X-Forwarded-For
    [InlineData(DirectAttacker, RealClient, null, false)]                             // spoofed header without Cloudflare
    public async Task ApiKeyRestrictions_BehindCloudflare(string connection, string connectingIp, string? forwardedFor, bool expected)
    {
        var settings = CloudflareSettings();
        settings["SecurityKey:AllowedKeys:0"] = "partner-key";
        settings["SecurityKey:AllowedNetworks:0"] = "198.51.100.0/24";

        var request = CreateRequest(connection, ("CF-Connecting-IP", connectingIp), ("x-api-key", "partner-key"));
        if (forwardedFor is not null)
            request.Request.Headers["X-Forwarded-For"] = forwardedFor;

        var result = await AuthorizeAsync(settings, request);

        Assert.Equal(expected, result.Succeeded);
    }

    [Theory]
    [InlineData("198.51.100.0/24", true)]   // the client is 198.51.100.7
    [InlineData("10.0.0.0/8", false)]       // neither nginx nor the spoofed 10.9.9.9 counts as the client
    public async Task ProxyChain_CloudflareThenNginx(string allowedNetwork, bool expected)
    {
        // client -> Cloudflare -> nginx (10.0.0.2) -> app; the client prepended 10.9.9.9
        var settings = new Dictionary<string, string?>
        {
            ["ForwardedHeaders:ForwardLimit"] = "2",
            ["ForwardedHeaders:KnownProxies:0"] = "10.0.0.2",
            ["ForwardedHeaders:KnownNetworks:0"] = "173.245.48.0/20",
            ["SecurityKey:AllowedKeys:0"] = "partner-key",
            ["SecurityKey:AllowedNetworks:0"] = allowedNetwork,
        };

        var request = CreateRequest("10.0.0.2", ("X-Forwarded-For", $"10.9.9.9, {RealClient}, {CloudflareEdge}"), ("x-api-key", "partner-key"));
        var result = await AuthorizeAsync(settings, request);

        Assert.Equal(expected, result.Succeeded);
    }

    [Fact]
    public async Task EndpointFilter_UsesForwardedClientAddress()
    {
        var settings = CloudflareSettings();
        settings["SecurityKey:AllowedKeys:0"] = "partner-key";
        settings["SecurityKey:AllowedNetworks:0"] = "198.51.100.0/24";

        await using var provider = BuildServices(settings).BuildServiceProvider();
        var filter = ActivatorUtilities.CreateInstance<SecurityKeyEndpointFilter>(provider);

        var allowed = CreateRequest(CloudflareEdge, ("CF-Connecting-IP", RealClient), ("x-api-key", "partner-key"));
        var spoofed = CreateRequest(DirectAttacker, ("CF-Connecting-IP", RealClient), ("x-api-key", "partner-key"));

        await RunForwardedHeadersAsync(provider, allowed);
        await RunForwardedHeadersAsync(provider, spoofed);

        var allowedResult = await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(allowed), _ => ValueTask.FromResult<object?>("ok"));
        var spoofedResult = await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(spoofed), _ => ValueTask.FromResult<object?>("ok"));

        Assert.Equal("ok", allowedResult);
        Assert.NotEqual("ok", spoofedResult);
    }

    [Fact]
    public async Task InvalidKey_LogsForwardedClientAddress()
    {
        var logs = new TestLoggerProvider();
        var settings = CloudflareSettings();
        settings["SecurityKey:AllowedKeys:0"] = "partner-key";

        var result = await AuthorizeAsync(
            settings,
            CreateRequest(CloudflareEdge, ("CF-Connecting-IP", RealClient), ("x-api-key", "wrong-key")),
            logs);

        Assert.False(result.Succeeded);

        var log = Assert.Single(logs.Entries, e => e.Message.StartsWith("Invalid security key", StringComparison.Ordinal));
        Assert.Contains(RealClient, log.Message);
        Assert.DoesNotContain(CloudflareEdge, log.Message);
    }

    // ---------- validator configuration cache ----------

    [Fact]
    public async Task Validator_ScopedPerRequest_LoadsConfigurationOnce()
    {
        var logs = new TestLoggerProvider();
        var settings = new Dictionary<string, string?> { ["SecurityKey"] = "valid-key" };

        await using var provider = BuildServices(settings, logs).BuildServiceProvider();

        for (var i = 0; i < 3; i++)
        {
            await using var scope = provider.CreateAsyncScope();
            var validator = scope.ServiceProvider.GetRequiredKeyedService<ISecurityKeyValidator>(SecurityKeyAuthenticationDefaults.AuthenticationScheme);
            Assert.True(await validator.Validate("valid-key", cancellationToken: TestContext.Current.CancellationToken));
        }

        Assert.Single(logs.Entries, e => e.Message.StartsWith("Loaded 1 valid security API keys", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Validator_ConfigurationReload_IsApplied()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["SecurityKey"] = "old-key" })
            .Build();

        var options = new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions());
        var ct = TestContext.Current.CancellationToken;

        var before = new SecurityKeyValidator(configuration, options, NullLogger<SecurityKeyValidator>.Instance);
        Assert.True(await before.Validate("old-key", cancellationToken: ct));

        configuration["SecurityKey"] = "new-key";
        configuration.Reload();

        var after = new SecurityKeyValidator(configuration, options, NullLogger<SecurityKeyValidator>.Instance);
        Assert.True(await after.Validate("new-key", cancellationToken: ct));
        Assert.False(await after.Validate("old-key", cancellationToken: ct));
    }

    // ---------- helpers ----------

    private static Dictionary<string, string?> CloudflareSettings() => new()
    {
        ["ForwardedHeaders:ForwardedForHeaderName"] = "CF-Connecting-IP",
        ["ForwardedHeaders:KnownNetworks:0"] = "173.245.48.0/20",
        ["ForwardedHeaders:KnownNetworks:1"] = "2400:cb00::/32",
    };

    private static ForwardedHeadersOptions GetOptions(
        Dictionary<string, string?> settings,
        Action<IServiceCollection>? configure = null)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings)
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);

        if (configure is null)
            services.ConfigureForwardedHeaders();
        else
            configure(services);

        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<ForwardedHeadersOptions>>().Value;
    }

    private static DefaultHttpContext CreateRequest(string connectionAddress, params (string Name, string Value)[] headers)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Path = "/proxy";
        httpContext.Connection.RemoteIpAddress = IPAddress.Parse(connectionAddress);

        foreach (var (name, value) in headers)
            httpContext.Request.Headers.Append(name, value);

        return httpContext;
    }

    private static ServiceCollection BuildServices(Dictionary<string, string?> settings, TestLoggerProvider? logs = null)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings)
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddLogging(builder =>
        {
            if (logs is not null)
                builder.AddProvider(logs);
        });
        services.ConfigureForwardedHeaders();
        services.AddAuthorization();
        services.AddAuthentication().AddSecurityKey();

        return services;
    }

    // runs the real ASP.NET Core forwarded headers middleware, as app.UseForwardedHeaders() would
    private static Task RunForwardedHeadersAsync(IServiceProvider services, HttpContext httpContext)
    {
        var middleware = new ForwardedHeadersMiddleware(
            _ => Task.CompletedTask,
            services.GetRequiredService<ILoggerFactory>(),
            services.GetRequiredService<IOptions<ForwardedHeadersOptions>>());

        return middleware.Invoke(httpContext);
    }

    // authenticates with the SecurityKey scheme, as [Authorize] on an endpoint using that scheme would
    private static async Task<PolicyAuthorizationResult> AuthorizeAsync(
        Dictionary<string, string?> settings,
        DefaultHttpContext httpContext,
        TestLoggerProvider? logs = null)
    {
        await using var provider = BuildServices(settings, logs).BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        await using var scope = provider.CreateAsyncScope();

        httpContext.RequestServices = scope.ServiceProvider;
        await RunForwardedHeadersAsync(provider, httpContext);

        var policy = new AuthorizationPolicyBuilder(SecurityKeyAuthenticationDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .Build();

        var evaluator = scope.ServiceProvider.GetRequiredService<IPolicyEvaluator>();
        var authenticateResult = await evaluator.AuthenticateAsync(policy, httpContext);

        return await evaluator.AuthorizeAsync(policy, authenticateResult, httpContext, httpContext);
    }
}
