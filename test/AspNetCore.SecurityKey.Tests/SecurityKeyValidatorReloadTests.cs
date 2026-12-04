using System.Net;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AspNetCore.SecurityKey.Tests;

/// <summary>
/// Covers the parsed configuration that validators share per <see cref="IConfiguration"/> instance
/// and <see cref="SecurityKeyOptions.ConfigurationName"/>, and its rebuild after a configuration reload.
/// </summary>
public class SecurityKeyValidatorReloadTests
{
    private static readonly IPAddress OfficeAddress = IPAddress.Parse("192.168.1.100");
    private static readonly IPAddress PartnerAddress = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress InternalAddress = IPAddress.Parse("10.1.2.3");

    // ---------- sharing ----------

    [Fact]
    public async Task Constructor_SameConfiguration_LoadsConfigurationOnce()
    {
        var (root, _) = CreateConfiguration(new() { ["SecurityKey:AllowedKeys:0"] = "valid-key" });
        var logs = new TestLoggerProvider();

        var first = CreateValidator(root, logger: logs.CreateLogger<SecurityKeyValidator>());
        var second = CreateValidator(root, logger: logs.CreateLogger<SecurityKeyValidator>());

        // only the first validator parses and logs the configuration
        Assert.Single(logs.Entries, e => e.Message.StartsWith("Loaded 1 valid security API keys"));

        var ct = TestContext.Current.CancellationToken;
        Assert.True(await first.Validate("valid-key", cancellationToken: ct));
        Assert.True(await second.Validate("valid-key", cancellationToken: ct));
    }

    [Fact]
    public void Constructor_AfterReload_LoadsConfigurationOnceMore()
    {
        var (root, source) = CreateConfiguration(new() { ["SecurityKey:AllowedKeys:0"] = "old-key" });
        var logs = new TestLoggerProvider();

        CreateValidator(root, logger: logs.CreateLogger<SecurityKeyValidator>());

        source.Settings["SecurityKey:AllowedKeys:1"] = "new-key";
        root.Reload();

        CreateValidator(root, logger: logs.CreateLogger<SecurityKeyValidator>());
        CreateValidator(root, logger: logs.CreateLogger<SecurityKeyValidator>());

        // one load before the reload, one after it, shared by both later validators
        Assert.Collection(
            logs.Entries,
            e => Assert.StartsWith("Loaded 1 valid security API keys", e.Message),
            e => Assert.StartsWith("Loaded 2 valid security API keys", e.Message));
    }

    // ---------- key rotation ----------

    [Theory]
    [InlineData(ConfigurationKind.Root)]
    [InlineData(ConfigurationKind.Manager)]
    public async Task Validate_KeysRotatedAndReloaded_NewValidatorRejectsOldKey(ConfigurationKind kind)
    {
        var (root, source) = CreateConfiguration(
            new()
            {
                ["SecurityKey:AllowedKeys:0"] = "old-key",
                ["SecurityKey:AllowedKeys:1"] = "kept-key",
            },
            kind);

        var ct = TestContext.Current.CancellationToken;

        var before = CreateValidator(root);
        Assert.True(await before.Validate("old-key", cancellationToken: ct));
        Assert.True(await before.Validate("kept-key", cancellationToken: ct));
        Assert.False(await before.Validate("new-key", cancellationToken: ct));

        source.Settings.Clear();
        source.Settings["SecurityKey:AllowedKeys:0"] = "kept-key";
        source.Settings["SecurityKey:AllowedKeys:1"] = "new-key";
        root.Reload();

        var after = CreateValidator(root);
        Assert.False(await after.Validate("old-key", cancellationToken: ct));
        Assert.True(await after.Validate("kept-key", cancellationToken: ct));
        Assert.True(await after.Validate("new-key", cancellationToken: ct));

        var identity = await after.Authenticate("old-key", cancellationToken: ct);
        Assert.False(identity.IsAuthenticated);
    }

    [Fact]
    public async Task Validate_LegacyKeysRotatedAndReloaded_NewValidatorRejectsOldKey()
    {
        var (root, source) = CreateConfiguration(new() { ["SecurityKey"] = "old-key;kept-key" });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await CreateValidator(root).Validate("old-key", cancellationToken: ct));

        source.Settings["SecurityKey"] = "kept-key;new-key";
        root.Reload();

        var after = CreateValidator(root);
        Assert.False(await after.Validate("old-key", cancellationToken: ct));
        Assert.True(await after.Validate("kept-key", cancellationToken: ct));
        Assert.True(await after.Validate("new-key", cancellationToken: ct));
    }

    [Fact]
    public async Task Validate_AllKeysRemovedAndReloaded_NewValidatorRejectsEveryKey()
    {
        var (root, source) = CreateConfiguration(new() { ["SecurityKey:AllowedKeys:0"] = "old-key" });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await CreateValidator(root).Validate("old-key", cancellationToken: ct));

        source.Settings.Clear();
        root.Reload();

        var logs = new TestLoggerProvider();
        var after = CreateValidator(root, logger: logs.CreateLogger<SecurityKeyValidator>());

        Assert.False(await after.Validate("old-key", cancellationToken: ct));
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("No valid security API keys configured"));
    }

    [Fact]
    public async Task Validate_FormatSwitchedToLegacyAndReloaded_DropsAddressRestrictions()
    {
        var (root, source) = CreateConfiguration(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "old-key",
            ["SecurityKey:AllowedAddresses:0"] = OfficeAddress.ToString(),
        });

        var ct = TestContext.Current.CancellationToken;

        var before = CreateValidator(root);
        Assert.True(await before.Validate("old-key", OfficeAddress, ct));
        Assert.False(await before.Validate("old-key", PartnerAddress, ct));

        // replacing the section with a plain string selects the legacy format, which has no IP restrictions
        source.Settings.Clear();
        source.Settings["SecurityKey"] = "new-key";
        root.Reload();

        var after = CreateValidator(root);
        Assert.False(await after.Validate("old-key", OfficeAddress, ct));
        Assert.True(await after.Validate("new-key", PartnerAddress, ct));
    }

    // ---------- IP restrictions ----------

    [Fact]
    public async Task Validate_AllowedAddressesChangedAndReloaded_NewValidatorUsesNewAddresses()
    {
        var (root, source) = CreateConfiguration(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "valid-key",
            ["SecurityKey:AllowedAddresses:0"] = OfficeAddress.ToString(),
        });

        var ct = TestContext.Current.CancellationToken;

        var before = CreateValidator(root);
        Assert.True(await before.Validate("valid-key", OfficeAddress, ct));
        Assert.False(await before.Validate("valid-key", PartnerAddress, ct));

        source.Settings["SecurityKey:AllowedAddresses:0"] = PartnerAddress.ToString();
        root.Reload();

        var after = CreateValidator(root);
        Assert.False(await after.Validate("valid-key", OfficeAddress, ct));
        Assert.True(await after.Validate("valid-key", PartnerAddress, ct));
    }

    [Fact]
    public async Task Validate_AllowedNetworksChangedAndReloaded_NewValidatorUsesNewNetworks()
    {
        var (root, source) = CreateConfiguration(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "valid-key",
            ["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/8",
        });

        var ct = TestContext.Current.CancellationToken;

        var before = CreateValidator(root);
        Assert.True(await before.Validate("valid-key", InternalAddress, ct));
        Assert.False(await before.Validate("valid-key", PartnerAddress, ct));

        source.Settings["SecurityKey:AllowedNetworks:0"] = "203.0.113.0/24";
        root.Reload();

        var after = CreateValidator(root);
        Assert.False(await after.Validate("valid-key", InternalAddress, ct));
        Assert.True(await after.Validate("valid-key", PartnerAddress, ct));
    }

    [Fact]
    public async Task Validate_RestrictionAddedAndReloaded_NewValidatorRejectsOtherAddresses()
    {
        var (root, source) = CreateConfiguration(new() { ["SecurityKey:AllowedKeys:0"] = "valid-key" });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await CreateValidator(root).Validate("valid-key", PartnerAddress, ct));

        source.Settings["SecurityKey:AllowedAddresses:0"] = OfficeAddress.ToString();
        root.Reload();

        var after = CreateValidator(root);
        Assert.True(await after.Validate("valid-key", OfficeAddress, ct));
        Assert.False(await after.Validate("valid-key", PartnerAddress, ct));
        Assert.False(await after.Validate("valid-key", cancellationToken: ct));
    }

    [Fact]
    public async Task Validate_RestrictionRemovedAndReloaded_NewValidatorAcceptsAnyAddress()
    {
        var (root, source) = CreateConfiguration(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "valid-key",
            ["SecurityKey:AllowedAddresses:0"] = OfficeAddress.ToString(),
            ["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/8",
        });

        var ct = TestContext.Current.CancellationToken;

        Assert.False(await CreateValidator(root).Validate("valid-key", PartnerAddress, ct));

        source.Settings.Remove("SecurityKey:AllowedAddresses:0");
        source.Settings.Remove("SecurityKey:AllowedNetworks:0");
        root.Reload();

        var after = CreateValidator(root);
        Assert.True(await after.Validate("valid-key", PartnerAddress, ct));
        Assert.True(await after.Validate("valid-key", cancellationToken: ct));
    }

    [Fact]
    public async Task Validate_RestrictionReplacedWithInvalidEntriesAndReloaded_NewValidatorFailsClosed()
    {
        var (root, source) = CreateConfiguration(new()
        {
            ["SecurityKey:AllowedKeys:0"] = "valid-key",
            ["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/8",
        });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await CreateValidator(root).Validate("valid-key", InternalAddress, ct));

        // a typo in a reloaded restriction must not lift the restriction
        source.Settings["SecurityKey:AllowedNetworks:0"] = "10.0.0.0/-8";
        root.Reload();

        var after = CreateValidator(root);
        Assert.False(await after.Validate("valid-key", InternalAddress, ct));
        Assert.False(await after.Validate("valid-key", PartnerAddress, ct));
    }

    // ---------- ConfigurationName isolation ----------

    [Fact]
    public async Task Validate_SameConfigurationDifferentNames_KeepSectionsApart()
    {
        var (root, _) = CreateConfiguration(new()
        {
            ["PublicKeys:AllowedKeys:0"] = "public-key",
            ["PartnerKeys:AllowedKeys:0"] = "partner-key",
            ["PartnerKeys:AllowedAddresses:0"] = PartnerAddress.ToString(),
        });

        var ct = TestContext.Current.CancellationToken;

        // build the public validator first, so a cache keyed only by configuration would hand its keys to the partner validator
        var publicValidator = CreateValidator(root, "PublicKeys");
        var partnerValidator = CreateValidator(root, "PartnerKeys");

        Assert.True(await publicValidator.Validate("public-key", OfficeAddress, ct));
        Assert.False(await publicValidator.Validate("partner-key", PartnerAddress, ct));

        Assert.True(await partnerValidator.Validate("partner-key", PartnerAddress, ct));
        Assert.False(await partnerValidator.Validate("partner-key", OfficeAddress, ct));
        Assert.False(await partnerValidator.Validate("public-key", PartnerAddress, ct));

        // the partner section's restrictions do not leak into the unrestricted public section
        Assert.True(await CreateValidator(root, "PublicKeys").Validate("public-key", OfficeAddress, ct));
    }

    [Fact]
    public async Task Validate_OneSectionRotatedAndReloaded_OtherSectionUnchanged()
    {
        var (root, source) = CreateConfiguration(new()
        {
            ["PublicKeys:AllowedKeys:0"] = "public-key",
            ["PartnerKeys:AllowedKeys:0"] = "old-partner-key",
            ["PartnerKeys:AllowedAddresses:0"] = PartnerAddress.ToString(),
        });

        var ct = TestContext.Current.CancellationToken;

        Assert.True(await CreateValidator(root, "PublicKeys").Validate("public-key", OfficeAddress, ct));
        Assert.True(await CreateValidator(root, "PartnerKeys").Validate("old-partner-key", PartnerAddress, ct));

        source.Settings["PartnerKeys:AllowedKeys:0"] = "new-partner-key";
        source.Settings["PartnerKeys:AllowedAddresses:0"] = OfficeAddress.ToString();
        root.Reload();

        var partnerValidator = CreateValidator(root, "PartnerKeys");
        Assert.False(await partnerValidator.Validate("old-partner-key", PartnerAddress, ct));
        Assert.False(await partnerValidator.Validate("new-partner-key", PartnerAddress, ct));
        Assert.True(await partnerValidator.Validate("new-partner-key", OfficeAddress, ct));

        // the public section reloads too, but its keys and lack of restrictions are unchanged
        var publicValidator = CreateValidator(root, "PublicKeys");
        Assert.True(await publicValidator.Validate("public-key", PartnerAddress, ct));
        Assert.True(await publicValidator.Validate("public-key", OfficeAddress, ct));
        Assert.False(await publicValidator.Validate("new-partner-key", OfficeAddress, ct));
    }

    [Fact]
    public async Task Validate_SameNameDifferentConfigurations_DoNotShareCache()
    {
        var (firstRoot, _) = CreateConfiguration(new() { ["SecurityKey:AllowedKeys:0"] = "first-key" });
        var (secondRoot, _) = CreateConfiguration(new() { ["SecurityKey:AllowedKeys:0"] = "second-key" });

        var ct = TestContext.Current.CancellationToken;

        var first = CreateValidator(firstRoot);
        var second = CreateValidator(secondRoot);

        Assert.True(await first.Validate("first-key", cancellationToken: ct));
        Assert.False(await first.Validate("second-key", cancellationToken: ct));

        Assert.True(await second.Validate("second-key", cancellationToken: ct));
        Assert.False(await second.Validate("first-key", cancellationToken: ct));
    }

    // ---------- helpers ----------

    public enum ConfigurationKind
    {
        Root,
        Manager,
    }

    private static (IConfigurationRoot Root, ReloadableSource Source) CreateConfiguration(
        Dictionary<string, string?> settings,
        ConfigurationKind kind = ConfigurationKind.Root)
    {
        var source = new ReloadableSource(settings);

        if (kind == ConfigurationKind.Manager)
        {
            // the configuration type WebApplicationBuilder uses
            var manager = new ConfigurationManager();
            ((IConfigurationBuilder)manager).Add(source);
            return (manager, source);
        }

        var root = new ConfigurationBuilder()
            .Add(source)
            .Build();

        return (root, source);
    }

    private static SecurityKeyValidator CreateValidator(
        IConfiguration configuration,
        string? configurationName = null,
        ILogger<SecurityKeyValidator>? logger = null)
    {
        var options = new SecurityKeyOptions();
        if (configurationName is not null)
            options.ConfigurationName = configurationName;

        return new SecurityKeyValidator(
            configuration,
            new OptionsWrapper<SecurityKeyOptions>(options),
            logger ?? NullLogger<SecurityKeyValidator>.Instance);
    }

    /// <summary>
    /// An in-memory source that, like a file source, re-reads its settings when the configuration is reloaded.
    /// </summary>
    private sealed class ReloadableSource(Dictionary<string, string?> settings) : IConfigurationSource
    {
        public Dictionary<string, string?> Settings { get; } = new(settings, StringComparer.OrdinalIgnoreCase);

        public IConfigurationProvider Build(IConfigurationBuilder builder) => new Provider(this);

        private sealed class Provider(ReloadableSource source) : ConfigurationProvider
        {
            public override void Load()
                => Data = new Dictionary<string, string?>(source.Settings, StringComparer.OrdinalIgnoreCase);
        }
    }
}
