// Ignore Spelling: Whitelist

using System.Globalization;
using System.Net;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Provides methods to check if an IP address is allowed based on a whitelist of addresses and networks.
/// </summary>
/// <remarks>
/// This class provides IP address filtering capabilities for security purposes, supporting both individual
/// IP addresses and CIDR network ranges for IPv4 and IPv6 addresses.
/// </remarks>
public static class SecurityKeyWhitelist
{
    /// <summary>
    /// Determines whether the specified IP address string is allowed based on the provided allowed addresses and networks.
    /// </summary>
    /// <param name="ipAddress">The IP address string to check. Can be null or empty.</param>
    /// <param name="allowedAddresses">A list of allowed IP addresses in string format. Can be null or empty.</param>
    /// <param name="allowedNetworks">A list of allowed networks in CIDR notation (e.g., "192.168.1.0/24"). Can be null or empty.</param>
    /// <returns>
    /// <c>true</c> if the IP address is allowed; otherwise, <c>false</c>.
    /// Returns <c>true</c> if no restrictions are configured (both lists are null or empty).
    /// Returns <c>false</c> if the IP address is null, empty, or cannot be parsed as a valid IP address.
    /// </returns>
    /// <remarks>
    /// <para>
    /// This is a convenience method that parses the IP address string and delegates to the
    /// <see cref="IsIpAllowed(IPAddress?, IReadOnlyList{string}?, IReadOnlyList{string}?)"/> overload.
    /// </para>
    /// <para>
    /// If no IP restrictions are configured (both <paramref name="allowedAddresses"/> and
    /// <paramref name="allowedNetworks"/> are null or empty), all IP addresses are allowed.
    /// </para>
    /// <para>
    /// If the IP address string cannot be parsed as a valid IPv4 or IPv6 address, the method returns <c>false</c>.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// var allowedIPs = new[] { "192.168.1.100", "10.0.0.1" };
    /// var allowedNetworks = new[] { "192.168.0.0/16", "10.0.0.0/8" };
    ///
    /// bool isAllowed1 = SecurityKeyWhitelist.IsIpAllowed("192.168.1.50", allowedIPs, allowedNetworks);
    /// // Returns true because 192.168.1.50 is in the 192.168.0.0/16 network
    ///
    /// bool isAllowed2 = SecurityKeyWhitelist.IsIpAllowed("invalid-ip", allowedIPs, allowedNetworks);
    /// // Returns false because "invalid-ip" cannot be parsed as an IP address
    ///
    /// bool isAllowed3 = SecurityKeyWhitelist.IsIpAllowed("203.0.113.1", null, null);
    /// // Returns true because no restrictions are configured
    /// </code>
    /// </example>
    public static bool IsIpAllowed(string? ipAddress, IReadOnlyList<string>? allowedAddresses, IReadOnlyList<string>? allowedNetworks)
    {
        // If no IP restrictions are configured, allow all
        if (!(allowedAddresses?.Count > 0 || allowedNetworks?.Count > 0))
            return true;

        if (ipAddress == null)
            return false;

        if (IPAddress.TryParse(ipAddress, out var parsedIp))
            return IsIpAllowed(parsedIp, allowedAddresses, allowedNetworks);

        // If parsing fails, treat as not allowed
        return false;
    }

    /// <summary>
    /// Determines whether the specified IP address is allowed based on the provided allowed addresses and networks.
    /// </summary>
    /// <param name="ipAddress">The IP address to check. Can be null.</param>
    /// <param name="allowedAddresses">A list of allowed IP addresses in string format. Can be null or empty.</param>
    /// <param name="allowedNetworks">A list of allowed networks in CIDR notation (e.g., "192.168.1.0/24"). Can be null or empty.</param>
    /// <returns>
    /// <c>true</c> if the IP address is allowed; otherwise, <c>false</c>.
    /// Returns <c>true</c> if no restrictions are configured (both lists are null or empty).
    /// Returns <c>false</c> if the IP address is null, or represents any address (0.0.0.0 or ::).
    /// </returns>
    /// <remarks>
    /// <para>
    /// If no IP restrictions are configured (both <paramref name="allowedAddresses"/> and
    /// <paramref name="allowedNetworks"/> are null or empty), all IP addresses are allowed.
    /// </para>
    /// <para>
    /// The method first checks individual addresses, then network ranges. If the IP address
    /// matches any allowed address or falls within any allowed network, it is considered allowed.
    /// </para>
    /// <para>
    /// IPv4 and IPv6 addresses are supported. Network comparisons ensure address family compatibility.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// var allowedIPs = new[] { "192.168.1.100", "10.0.0.1" };
    /// var allowedNetworks = new[] { "192.168.0.0/16", "10.0.0.0/8" };
    /// var clientIP = IPAddress.Parse("192.168.1.50");
    ///
    /// bool isAllowed = SecurityKeyWhitelist.IsIpAllowed(clientIP, allowedIPs, allowedNetworks);
    /// // Returns true because 192.168.1.50 is in the 192.168.0.0/16 network
    /// </code>
    /// </example>
    public static bool IsIpAllowed(IPAddress? ipAddress, IReadOnlyList<string>? allowedAddresses, IReadOnlyList<string>? allowedNetworks)
    {
        // If no IP restrictions are configured, allow all
        if (!(allowedAddresses?.Count > 0 || allowedNetworks?.Count > 0))
            return true;

        if (ipAddress == null)
            return false;

        var normalized = Normalize(ipAddress);
        if (IsUnspecified(normalized))
            return false;

        // Check AllowedAddresses
        if (allowedAddresses?.Count > 0)
        {
            for (var i = 0; i < allowedAddresses.Count; i++)
            {
                if (TryParseAddress(allowedAddresses[i], out var allowed) && allowed.Equals(normalized))
                    return true;
            }
        }

        // Check AllowedNetworks (CIDR)
        if (allowedNetworks?.Count > 0)
        {
            for (var i = 0; i < allowedNetworks.Count; i++)
            {
                if (TryParseNetwork(allowedNetworks[i], out var network) && NetworkContains(network, ipAddress))
                    return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether the specified IP address is within the given network range.
    /// </summary>
    /// <param name="ipAddress">The IP address to check. Can be null.</param>
    /// <param name="network">
    /// The network in CIDR notation (e.g., "192.168.1.0/24" for IPv4 or "2001:db8::/32" for IPv6).
    /// Can be null or empty.
    /// </param>
    /// <returns>
    /// <c>true</c> if the IP address is within the specified network range; otherwise, <c>false</c>.
    /// Returns <c>false</c> if either parameter is null, empty, or if parsing fails.
    /// </returns>
    /// <remarks>
    /// <para>
    /// This method supports both IPv4 and IPv6 CIDR notation. The network parameter must be in the
    /// format "baseIP/prefixLength" where prefixLength represents the number of leading bits that
    /// define the network portion.
    /// </para>
    /// <para>
    /// Both the IP address and network base address must be of the same address family (IPv4 or IPv6)
    /// for comparison to succeed.
    /// </para>
    /// <para>
    /// The method performs bitwise comparison of the network portion of the addresses based on the
    /// prefix length specified in the CIDR notation.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// var ipAddress = IPAddress.Parse("192.168.1.100");
    /// bool result1 = SecurityKeyWhitelist.IsIpInNetwork(ipAddress, "192.168.1.0/24");
    /// // Returns true - IP is in the 192.168.1.0/24 network
    ///
    /// bool result2 = SecurityKeyWhitelist.IsIpInNetwork(ipAddress, "10.0.0.0/8");
    /// // Returns false - IP is not in the 10.0.0.0/8 network
    ///
    /// var ipv6Address = IPAddress.Parse("2001:db8::1");
    /// bool result3 = SecurityKeyWhitelist.IsIpInNetwork(ipv6Address, "2001:db8::/32");
    /// // Returns true - IPv6 address is in the specified network
    /// </code>
    /// </example>
    /// <exception cref="ArgumentException">
    /// Not thrown directly, but malformed CIDR notation will result in <c>false</c> being returned.
    /// </exception>
    public static bool IsIpInNetwork(IPAddress? ipAddress, string? network)
    {
        if (string.IsNullOrWhiteSpace(network) || ipAddress == null)
            return false;

        return TryParseNetwork(network, out var parsed)
            && NetworkContains(parsed, ipAddress);
    }

    /// <summary>
    /// Parses an IP address, converting IPv4-mapped IPv6 addresses to IPv4.
    /// </summary>
    internal static bool TryParseAddress(
        string? value,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IPAddress? address)
    {
        address = null;

        if (string.IsNullOrWhiteSpace(value))
            return false;

        var span = value.AsSpan().Trim();
        if (!IPAddress.TryParse(span, out var parsed))
            return false;

        address = Normalize(parsed);
        return true;
    }

    /// <summary>
    /// Parses a network in CIDR notation (e.g., <c>192.168.1.0/24</c>).
    /// </summary>
    /// <remarks>
    /// The prefix length must be between zero and the number of bits in the address. Host bits set in the
    /// base address are ignored, so <c>192.168.1.5/24</c> is treated as <c>192.168.1.0/24</c>.
    /// </remarks>
    internal static bool TryParseNetwork(
        string? value,
        out IPNetwork network)
    {
        network = default;

        if (string.IsNullOrWhiteSpace(value))
            return false;

        var span = value.AsSpan().Trim();
        var separator = span.IndexOf('/');
        if (separator <= 0)
            return false;

        if (!IPAddress.TryParse(span[..separator].Trim(), out var baseAddress))
            return false;

        if (!int.TryParse(span[(separator + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var prefixLength))
            return false;

        // An IPv4-mapped network such as ::ffff:10.0.0.0/104 is the IPv4 network 10.0.0.0/8, the same way
        // TryParseAddress converts a mapped address, so it also matches clients reported as plain IPv4.
        if (baseAddress.IsIPv4MappedToIPv6 && prefixLength >= 96)
        {
            baseAddress = baseAddress.MapToIPv4();
            prefixLength -= 96;
        }

        var bytes = baseAddress.GetAddressBytes();
        if (prefixLength < 0 || prefixLength > bytes.Length * 8)
            return false;

        // clear host bits, IPNetwork requires a canonical base address
        for (var i = 0; i < bytes.Length; i++)
        {
            var remainingBits = prefixLength - (i * 8);
            if (remainingBits >= 8)
                continue;

            bytes[i] = remainingBits <= 0
                ? (byte)0
                : (byte)(bytes[i] & (0xFF << (8 - remainingBits)));
        }

        IPAddress ipAddress = new(bytes);
        network = new IPNetwork(ipAddress, prefixLength);

        return true;
    }

    /// <summary>
    /// Converts an IPv4-mapped IPv6 address (e.g., <c>::ffff:10.0.0.1</c>) to its IPv4 form.
    /// Dual-stack listeners report IPv4 clients this way.
    /// </summary>
    internal static IPAddress Normalize(IPAddress ipAddress)
        => ipAddress.IsIPv4MappedToIPv6 ? ipAddress.MapToIPv4() : ipAddress;

    internal static bool IsUnspecified(IPAddress ipAddress)
        => ipAddress.Equals(IPAddress.Any) || ipAddress.Equals(IPAddress.IPv6Any);

    internal static bool NetworkContains(IPNetwork network, IPAddress ipAddress)
        => network.Contains(ipAddress)
        || (ipAddress.IsIPv4MappedToIPv6 && network.Contains(ipAddress.MapToIPv4()));
}
