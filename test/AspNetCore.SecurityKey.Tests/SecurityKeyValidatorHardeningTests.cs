using System.Net;
using System.Security.Claims;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AspNetCore.SecurityKey.Tests;

[Collection(DiagnosticsCollection.Name)]
public class SecurityKeyValidatorHardeningTests
{
    // ---------- API key IP restrictions ----------

    [Fact]
    public async Task Validate_KeyAddressRestrictionsWithOnlyInvalidEntries_RejectEveryAddress()
    {
        // an unusable restriction list must not lift the restriction
        var validator = CreateValidator(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "valid-key",
            ["SecurityKey:AllowedAddresses:0"] = "not-an-address",
            ["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/-8",
        });

        var ct = TestContext.Current.CancellationToken;

        Assert.False(await validator.Validate("valid-key", IPAddress.Parse("203.0.113.1"), ct));
        Assert.False(await validator.Validate("valid-key", IPAddress.Parse("10.1.2.3"), ct));
    }

    [Fact]
    public async Task Validate_KeyAddressRestrictions_AcceptIPv4MappedAddress()
    {
        var validator = CreateValidator(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "valid-key",
            ["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/8",
        });

        Assert.True(await validator.Validate("valid-key", IPAddress.Parse("::ffff:10.1.2.3"), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Validate_AddressesWithoutAllowedKeys_UsesLegacyFormat()
    {
        // only the AllowedKeys section selects the enhanced format, as before
        var validator = CreateValidator(new()
        {
            ["SecurityKey:AllowedAddresses:0"] = "10.1.2.3",
        });

        Assert.False(await validator.Validate("anything", IPAddress.Parse("10.1.2.3"), TestContext.Current.CancellationToken));
    }

    // ---------- key comparison ----------

    [Theory]
    [InlineData("clé-ключ-鍵-🔑")]
    [InlineData("k")]
    public async Task Validate_NonAsciiAndShortKeys(string key)
    {
        var validator = CreateValidator(new() { ["SecurityKey:AllowedKeys:0"] = key });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await validator.Validate(key, cancellationToken: ct));
        Assert.False(await validator.Validate(key + "x", cancellationToken: ct));
        Assert.False(await validator.Validate(key[..^1] + "?", cancellationToken: ct));
    }

    [Fact]
    public async Task Validate_LongKey_UsesPooledBuffer()
    {
        var longKey = new string('a', 300) + "🔑";

        var validator = CreateValidator(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "short-key",
            ["SecurityKey:AllowedKeys:1"] = longKey,
        });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await validator.Validate(longKey, cancellationToken: ct));
        Assert.True(await validator.Validate("short-key", cancellationToken: ct));
        Assert.False(await validator.Validate(new string('a', 301), cancellationToken: ct));
    }

    [Fact]
    public async Task Validate_OversizedValue_ReturnsFalse()
    {
        var validator = CreateValidator(new() { ["SecurityKey:AllowedKeys:0"] = "valid-key" });

        Assert.False(await validator.Validate(new string('x', 64 * 1024), cancellationToken: TestContext.Current.CancellationToken));
    }

    // ---------- extensibility ----------

    [Fact]
    public async Task Authenticate_DerivedValidator_OverrideIsUsedThroughInterface()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["SecurityKey"] = "partner-key" })
            .Build();

        // the authentication handler calls the validator through the interface
        ISecurityKeyValidator validator = new PartnerSecurityKeyValidator(configuration);

        var ct = TestContext.Current.CancellationToken;

        var allowed = await validator.Authenticate("partner-key", cancellationToken: ct);
        Assert.Equal("partner", allowed.Name);
        Assert.True(allowed.HasClaim(ClaimTypes.Role, "partner"));

        // the configuration-based key check is inherited
        var rejected = await validator.Authenticate("other-key", cancellationToken: ct);
        Assert.False(rejected.IsAuthenticated);
    }

    // ---------- startup logging ----------

    [Fact]
    public void Constructor_NothingConfigured_LogsWarning()
    {
        var logs = new TestLoggerProvider();

        CreateValidator([], logger: logs.CreateLogger<SecurityKeyValidator>());

        var warning = Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains("No valid security API keys configured", warning.Message);
    }

    [Fact]
    public void Constructor_KeysConfigured_DoesNotWarn()
    {
        var logs = new TestLoggerProvider();

        CreateValidator(new() { ["SecurityKey"] = "valid-key" }, logger: logs.CreateLogger<SecurityKeyValidator>());

        Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Warning);
    }

    [Fact]
    public void Constructor_InvalidNetwork_LogsWarning()
    {
        var logs = new TestLoggerProvider();

        CreateValidator(
            new()
            {
                ["SecurityKey:AllowedKeys:0"] = "valid-key",
                ["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/-8",
            },
            logger: logs.CreateLogger<SecurityKeyValidator>());

        var warning = Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains("10.0.0.0/-8", warning.Message);
    }

    // ---------- endpoint filter logging ----------

    [Fact]
    public async Task EndpointFilter_InvalidKey_LogsHashInsteadOfKey()
    {
        const string invalidKey = "leaked-production-key";

        var logs = new TestLoggerProvider();
        var options = new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions());
        var filter = new SecurityKeyEndpointFilter(
            new SecurityKeyExtractor(options),
            CreateValidator(new() { ["SecurityKey"] = "valid-key" }),
            logs.CreateLogger<SecurityKeyEndpointFilter>());

        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["x-api-key"] = invalidKey;

        await filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(httpContext), _ => ValueTask.FromResult<object?>(null));

        var log = Assert.Single(logs.Entries);
        Assert.DoesNotContain(invalidKey, log.Message);
        Assert.StartsWith("Invalid security key ", log.Message);
    }

    private static SecurityKeyValidator CreateValidator(
        Dictionary<string, string?> settings,
        SecurityKeyOptions? options = null,
        ILogger<SecurityKeyValidator>? logger = null)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings)
            .Build();

        return new SecurityKeyValidator(
            configuration,
            new OptionsWrapper<SecurityKeyOptions>(options ?? new SecurityKeyOptions()),
            logger ?? NullLogger<SecurityKeyValidator>.Instance);
    }

    private sealed class PartnerSecurityKeyValidator(IConfiguration configuration)
        : SecurityKeyValidator(configuration, new OptionsWrapper<SecurityKeyOptions>(new SecurityKeyOptions()), NullLogger<SecurityKeyValidator>.Instance)
    {
        public override async ValueTask<ClaimsIdentity> Authenticate(string? value, IPAddress? ipAddress = null, string? scheme = null, CancellationToken cancellationToken = default)
        {
            var identity = await base.Authenticate(value, ipAddress, scheme, cancellationToken);
            if (!identity.IsAuthenticated)
                return identity;

            return new ClaimsIdentity(
                [
                    new Claim(ClaimTypes.Name, "partner"),
                    new Claim(ClaimTypes.Role, "partner"),
                ],
                identity.AuthenticationType);
        }
    }
}
