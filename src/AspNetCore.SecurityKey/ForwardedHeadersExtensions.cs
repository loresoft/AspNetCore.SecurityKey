using System.Globalization;

using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

using ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Loads <see cref="ForwardedHeadersOptions"/> from configuration, so the proxies in front of the application
/// (Cloudflare, a load balancer, or a reverse proxy) can be described in <c>appsettings.json</c>.
/// </summary>
/// <remarks>
/// <para>
/// The forwarded headers middleware (<c>app.UseForwardedHeaders()</c>) replaces
/// <see cref="Microsoft.AspNetCore.Http.ConnectionInfo.RemoteIpAddress"/> with the client address reported by a
/// known proxy. SecurityKey IP checks, and the rest of the application, then see the real client address.
/// </para>
/// <para>Supported configuration keys, all optional:</para>
/// <list type="table">
/// <item><term><c>ForwardedHeaders</c></term><description>Headers to process, such as <c>XForwardedFor, XForwardedProto</c>. Defaults to <c>XForwardedFor, XForwardedProto</c> when the section exists.</description></item>
/// <item><term><c>ForwardedForHeaderName</c></term><description>Header with the client address, such as <c>CF-Connecting-IP</c> for Cloudflare. Default <c>X-Forwarded-For</c>.</description></item>
/// <item><term><c>ForwardedProtoHeaderName</c>, <c>ForwardedHostHeaderName</c>, <c>ForwardedPrefixHeaderName</c></term><description>Other header names.</description></item>
/// <item><term><c>ForwardLimit</c></term><description>Maximum number of proxy entries to process. Default 1. Empty or <c>null</c> removes the limit.</description></item>
/// <item><term><c>KnownProxies</c></term><description>Proxy IP addresses, as an array or a comma or semicolon separated string.</description></item>
/// <item><term><c>KnownNetworks</c> (or <c>KnownIPNetworks</c>)</term><description>Proxy networks in CIDR notation.</description></item>
/// <item><term><c>AllowedHosts</c></term><description>Allowed values for the forwarded host header.</description></item>
/// <item><term><c>RequireHeaderSymmetry</c></term><description>Require the same number of entries in every processed header.</description></item>
/// </list>
/// <para>
/// Configured proxies and networks are added to the ASP.NET Core defaults, which trust the loopback addresses.
/// Invalid values throw an <see cref="InvalidOperationException"/> when the options are first used, normally at startup.
/// </para>
/// </remarks>
public static class ForwardedHeadersExtensions
{
    /// <summary>
    /// The default configuration section name, <c>ForwardedHeaders</c>.
    /// </summary>
    public const string DefaultConfigurationName = "ForwardedHeaders";

    /// <summary>
    /// Configures <see cref="ForwardedHeadersOptions"/> from the named section of the application configuration.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configurationName">The configuration section name. Default is <c>ForwardedHeaders</c>.</param>
    /// <returns>The service collection for chaining.</returns>
    /// <remarks>
    /// Nothing is changed when the section does not exist. Call <c>app.UseForwardedHeaders()</c> before
    /// <c>UseSecurityKey()</c>, <c>UseAuthentication()</c>, and <c>UseAuthorization()</c>.
    /// </remarks>
    public static IServiceCollection ConfigureForwardedHeaders(
        this IServiceCollection services,
        string configurationName = DefaultConfigurationName)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(configurationName);

        services
            .AddOptions<ForwardedHeadersOptions>()
            .Configure<IConfiguration>((options, configuration) => Apply(options, configuration.GetSection(configurationName)));

        return services;
    }

    /// <summary>
    /// Configures <see cref="ForwardedHeadersOptions"/> from the specified configuration section.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The configuration section holding the forwarded headers settings.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection ConfigureForwardedHeaders(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.Configure<ForwardedHeadersOptions>(options => Apply(options, configuration));

        return services;
    }

    internal static void Apply(ForwardedHeadersOptions options, IConfiguration configuration)
    {
        var path = (configuration as IConfigurationSection)?.Path;

        if (configuration is IConfigurationSection section && !section.Exists())
            return;

        var forwardedHeaders = configuration[nameof(ForwardedHeadersOptions.ForwardedHeaders)];

        if (string.IsNullOrWhiteSpace(forwardedHeaders))
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        else if (Enum.TryParse<ForwardedHeaders>(forwardedHeaders, ignoreCase: true, out var parsedHeaders))
            options.ForwardedHeaders = parsedHeaders;
        else
            throw InvalidValue(path, nameof(ForwardedHeadersOptions.ForwardedHeaders), forwardedHeaders, "Use values such as \"XForwardedFor, XForwardedProto\".");

        if (configuration[nameof(ForwardedHeadersOptions.ForwardedForHeaderName)] is { Length: > 0 } forHeader)
            options.ForwardedForHeaderName = forHeader.Trim();

        if (configuration[nameof(ForwardedHeadersOptions.ForwardedProtoHeaderName)] is { Length: > 0 } protoHeader)
            options.ForwardedProtoHeaderName = protoHeader.Trim();

        if (configuration[nameof(ForwardedHeadersOptions.ForwardedHostHeaderName)] is { Length: > 0 } hostHeader)
            options.ForwardedHostHeaderName = hostHeader.Trim();

        if (configuration[nameof(ForwardedHeadersOptions.ForwardedPrefixHeaderName)] is { Length: > 0 } prefixHeader)
            options.ForwardedPrefixHeaderName = prefixHeader.Trim();

        // absent keeps the default; an empty value (JSON null) or "null" removes the limit
        if (configuration[nameof(ForwardedHeadersOptions.ForwardLimit)] is { } forwardLimit)
        {
            var value = forwardLimit.Trim();
            if (value.Length == 0 || value.Equals("null", StringComparison.OrdinalIgnoreCase))
                options.ForwardLimit = null;
            else if (int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var limit) && limit > 0)
                options.ForwardLimit = limit;
            else
                throw InvalidValue(path, nameof(ForwardedHeadersOptions.ForwardLimit), forwardLimit, "Use a positive number, or null for no limit.");
        }

        if (configuration[nameof(ForwardedHeadersOptions.RequireHeaderSymmetry)] is { Length: > 0 } symmetry)
        {
            if (!bool.TryParse(symmetry, out var requireSymmetry))
                throw InvalidValue(path, nameof(ForwardedHeadersOptions.RequireHeaderSymmetry), symmetry, "Use true or false.");

            options.RequireHeaderSymmetry = requireSymmetry;
        }

        foreach (var value in ReadList(configuration, nameof(ForwardedHeadersOptions.KnownProxies)))
        {
            if (!SecurityKeyWhitelist.TryParseAddress(value, out var address))
                throw InvalidValue(path, nameof(ForwardedHeadersOptions.KnownProxies), value, "Use an IP address such as 10.0.0.2.");

            options.KnownProxies.Add(address);
        }

        foreach (var key in (ReadOnlySpan<string>)["KnownNetworks", nameof(ForwardedHeadersOptions.KnownIPNetworks)])
        {
            foreach (var value in ReadList(configuration, key))
            {
                if (!SecurityKeyWhitelist.TryParseNetwork(value, out var network))
                    throw InvalidValue(path, key, value, "Use CIDR notation such as 173.245.48.0/20.");

                options.KnownIPNetworks.Add(network);
            }
        }

        foreach (var value in ReadList(configuration, nameof(ForwardedHeadersOptions.AllowedHosts)))
            options.AllowedHosts.Add(value);
    }

    // accepts an array or a single comma or semicolon separated string
    private static IEnumerable<string> ReadList(IConfiguration configuration, string key)
    {
        var section = configuration.GetSection(key);

        if (!string.IsNullOrWhiteSpace(section.Value))
            return section.Value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return section
            .GetChildren()
            .Select(child => child.Value)
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value!.Trim());
    }

    private static InvalidOperationException InvalidValue(string? path, string key, string value, string hint)
    {
        var fullKey = string.IsNullOrEmpty(path) ? key : $"{path}:{key}";
        return new InvalidOperationException($"Invalid forwarded headers configuration value '{value}' for '{fullKey}'. {hint}");
    }
}
