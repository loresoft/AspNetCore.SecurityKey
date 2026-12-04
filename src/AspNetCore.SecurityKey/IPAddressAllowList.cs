using System.Net;

using Microsoft.Extensions.Logging;

namespace AspNetCore.SecurityKey;

/// <summary>
/// A pre-parsed list of allowed IP addresses and networks. Entries are parsed once so request
/// checks do not re-parse configuration strings.
/// </summary>
internal sealed class IPAddressAllowList
{
    public static readonly IPAddressAllowList Empty = new([], [], isConfigured: false);

    private readonly IPAddress[] _addresses;
    private readonly IPNetwork[] _networks;

    private IPAddressAllowList(IPAddress[] addresses, IPNetwork[] networks, bool isConfigured)
    {
        _addresses = addresses;
        _networks = networks;
        IsConfigured = isConfigured;
    }

    /// <summary>
    /// Gets a value indicating whether any address or network entry was configured.
    /// </summary>
    /// <remarks>
    /// Entries that could not be parsed still count, so a list made up only of invalid
    /// entries rejects every address instead of allowing all of them.
    /// </remarks>
    public bool IsConfigured { get; }

    /// <summary>
    /// Gets the number of valid addresses in the list.
    /// </summary>
    public int AddressCount => _addresses.Length;

    /// <summary>
    /// Gets the number of valid networks in the list.
    /// </summary>
    public int NetworkCount => _networks.Length;

    /// <summary>
    /// Creates an allow list from configured address and network strings, logging entries that cannot be parsed.
    /// </summary>
    public static IPAddressAllowList Create(
        IReadOnlyList<string>? addresses,
        IReadOnlyList<string>? networks,
        ILogger? logger = null,
        string? configurationName = null)
    {
        var addressCount = addresses?.Count ?? 0;
        var networkCount = networks?.Count ?? 0;

        if (addressCount == 0 && networkCount == 0)
            return Empty;

        var parsedAddresses = new List<IPAddress>(addressCount);
        for (var i = 0; i < addressCount; i++)
        {
            var value = addresses![i];
            if (SecurityKeyWhitelist.TryParseAddress(value, out var address))
                parsedAddresses.Add(address);
            else
                logger?.LogWarning("Ignoring invalid IP address '{Address}' in '{ConfigurationName}'.", value, configurationName);
        }

        var parsedNetworks = new List<IPNetwork>(networkCount);
        for (var i = 0; i < networkCount; i++)
        {
            var value = networks![i];
            if (SecurityKeyWhitelist.TryParseNetwork(value, out var network))
                parsedNetworks.Add(network);
            else
                logger?.LogWarning("Ignoring invalid network '{Network}' in '{ConfigurationName}'. Use CIDR notation such as 10.0.0.0/8.", value, configurationName);
        }

        return new IPAddressAllowList([.. parsedAddresses], [.. parsedNetworks], isConfigured: true);
    }

    /// <summary>
    /// Determines whether the address matches an allowed address or falls within an allowed network.
    /// </summary>
    /// <remarks>
    /// Returns <see langword="false"/> for <see langword="null"/> and unspecified (<c>0.0.0.0</c>, <c>::</c>) addresses.
    /// IPv4-mapped IPv6 addresses are compared in their IPv4 form.
    /// </remarks>
    public bool Contains(IPAddress? ipAddress)
    {
        if (ipAddress is null)
            return false;

        var normalized = SecurityKeyWhitelist.Normalize(ipAddress);
        if (SecurityKeyWhitelist.IsUnspecified(normalized))
            return false;

        foreach (var address in _addresses)
        {
            if (address.Equals(normalized))
                return true;
        }

        foreach (var network in _networks)
        {
            if (SecurityKeyWhitelist.NetworkContains(network, ipAddress))
                return true;
        }

        return false;
    }
}
