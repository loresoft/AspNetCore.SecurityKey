using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Provides the default implementation for validating and authenticating security API keys.
/// This validator retrieves valid keys from configuration, compares incoming keys using an exact, case-sensitive,
/// fixed-time comparison, and produces authentication identities for valid keys.
/// </summary>
/// <remarks>
/// Its members are virtual, so a derived class can change one part, such as the identity
/// <see cref="Authenticate"/> creates, and keep the configuration-based checks.
/// </remarks>
/// <seealso cref="AspNetCore.SecurityKey.ISecurityKeyValidator" />
public class SecurityKeyValidator : ISecurityKeyValidator
{
    // Inputs up to this many UTF-8 bytes are encoded on the stack; larger ones use a pooled buffer.
    private const int StackAllocThreshold = 256;

    private readonly IConfiguration _configuration;
    private readonly SecurityKeyOptions _securityKeyOptions;
    private readonly ILogger<SecurityKeyValidator> _logger;

    // Restricts where API keys may be used (SecurityKey:AllowedAddresses / AllowedNetworks).
    // When empty, API keys are accepted from any address.
    private readonly IPAddressAllowList _keyAddressRestrictions;

    // Keys are stored as pre-encoded UTF-8 bytes so they can be compared with
    // CryptographicOperations.FixedTimeEquals, which runs in constant time to prevent
    // timing attacks that could reveal a key one character at a time. Encoding once
    // at startup also avoids re-encoding configured values on every request.
    private readonly SecretList _allowedKeys;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityKeyValidator"/> class.
    /// </summary>
    /// <param name="configuration">The configuration source used to retrieve valid security API keys.</param>
    /// <param name="securityKeyOptions">The options specifying key extraction, comparison, and claim settings.</param>
    /// <param name="logger">The logger for diagnostic and error messages.</param>
    /// <exception cref="ArgumentNullException">
    /// Thrown if <paramref name="configuration"/>, <paramref name="securityKeyOptions"/>, or <paramref name="logger"/> is <c>null</c>.
    /// </exception>
    public SecurityKeyValidator(
        IConfiguration configuration,
        IOptions<SecurityKeyOptions> securityKeyOptions,
        ILogger<SecurityKeyValidator> logger)
    {
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _securityKeyOptions = securityKeyOptions?.Value ?? throw new ArgumentNullException(nameof(securityKeyOptions));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var loaded = GetConfiguration();
        _allowedKeys = loaded.AllowedKeys;
        _keyAddressRestrictions = loaded.KeyAddressRestrictions;
    }

    /// <summary>
    /// Asynchronously authenticates the specified security API key and produces a <see cref="ClaimsIdentity"/> if valid.
    /// </summary>
    /// <param name="value">The security API key to authenticate. May be <c>null</c> if not provided in the request.</param>
    /// <param name="ipAddress">The IP address of the client making the request.</param>
    /// <param name="scheme">The authentication scheme to use. If <c>null</c>, the default scheme from <see cref="SecurityKeyOptions"/> is used.</param>
    /// <param name="cancellationToken">A <see cref="CancellationToken"/> to observe while waiting for the task to complete.</param>
    /// <returns>
    /// A <see cref="ValueTask{ClaimsIdentity}"/> representing the result of the authentication.
    /// The returned <see cref="ClaimsIdentity"/> reflects the authenticated principal if the key is valid; otherwise, an empty identity.
    /// </returns>
    public virtual async ValueTask<ClaimsIdentity> Authenticate(
        string? value,
        IPAddress? ipAddress = null,
        string? scheme = null,
        CancellationToken cancellationToken = default)
    {
        var isValid = await Validate(value, ipAddress, cancellationToken);

        if (!isValid)
            return new ClaimsIdentity();

        var name = _securityKeyOptions.ConfigurationName;
        var address = ipAddress ?? IPAddress.None;
        var authenticationType = scheme ?? _securityKeyOptions.AuthenticationScheme;
        var authenticationInstant = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);

        // cache claims
        Claim[] claims = [
            new Claim(_securityKeyOptions.ClaimNameType, name),
            new Claim(_securityKeyOptions.ClaimIpAddressType, address.ToString()),
            new Claim(_securityKeyOptions.ClaimAuthenticationMethodType, authenticationType),
            new Claim(_securityKeyOptions.ClaimAuthenticationInstantType, authenticationInstant, ClaimValueTypes.DateTime)
        ];

        return new ClaimsIdentity(
            claims: claims,
            authenticationType: authenticationType,
            nameType: _securityKeyOptions.ClaimNameType,
            roleType: _securityKeyOptions.ClaimRoleType
        );
    }

    /// <summary>
    /// Asynchronously validates the specified security API key.
    /// </summary>
    /// <param name="value">The security API key to validate. May be <c>null</c> or whitespace if not provided in the request.</param>
    /// <param name="ipAddress">The IP address of the client making the request.</param>
    /// <param name="cancellationToken">A <see cref="CancellationToken"/> to observe while waiting for the task to complete.</param>
    /// <returns>
    /// A <see cref="ValueTask{Boolean}"/> that resolves to <c>true</c> if the security API key is valid; otherwise, <c>false</c>.
    /// </returns>
    /// <remarks>
    /// When <c>AllowedAddresses</c> or <c>AllowedNetworks</c> are configured under <see cref="SecurityKeyOptions.ConfigurationName"/>,
    /// the key is only valid when <paramref name="ipAddress"/> also matches one of them.
    /// </remarks>
    public virtual ValueTask<bool> Validate(
        string? value,
        IPAddress? ipAddress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(value))
            return ValueTask.FromResult(false);

        if (!_allowedKeys.Contains(value))
            return ValueTask.FromResult(false);

        if (_keyAddressRestrictions.IsConfigured && !_keyAddressRestrictions.Contains(ipAddress))
            return ValueTask.FromResult(false);

        return ValueTask.FromResult(true);
    }

    // Validators registered for an authentication scheme are scoped, so one can be created for every request.
    // Parsed configuration is shared per IConfiguration instance and only rebuilt after a configuration reload.
    private static readonly ConditionalWeakTable<IConfiguration, ConcurrentDictionary<string, LoadedConfiguration>> ConfigurationCache = [];

    private LoadedConfiguration GetConfiguration()
    {
        var cache = ConfigurationCache.GetValue(_configuration, static _ => new ConcurrentDictionary<string, LoadedConfiguration>());
        var key = _securityKeyOptions.ConfigurationName;

        if (cache.TryGetValue(key, out var cached) && !cached.ReloadToken.HasChanged)
            return cached;

        // take the token before reading so a reload during loading is not missed
        var reloadToken = _configuration.GetReloadToken();

        var (allowedKeys, keyAddressRestrictions) = LoadKeyConfiguration();
        var loaded = new LoadedConfiguration(reloadToken, allowedKeys, keyAddressRestrictions);

        cache[key] = loaded;
        LogConfiguration(loaded);

        return loaded;
    }

    private (SecretList allowedKeys, IPAddressAllowList keyAddressRestrictions) LoadKeyConfiguration()
    {
        string configurationName = _securityKeyOptions.ConfigurationName;

        // Check if the new format exists by looking for AllowedKeys section
        var allowedKeysSection = _configuration.GetSection($"{configurationName}:AllowedKeys");

        if (allowedKeysSection.Exists())
        {
            var allowedKeys = allowedKeysSection.Get<string[]>() ?? [];
            var allowedAddresses = _configuration.GetSection($"{configurationName}:AllowedAddresses").Get<string[]>() ?? [];
            var allowedNetworks = _configuration.GetSection($"{configurationName}:AllowedNetworks").Get<string[]>() ?? [];

            return (
                SecretList.Create(allowedKeys),
                IPAddressAllowList.Create(allowedAddresses, allowedNetworks, _logger, configurationName));
        }

        // Legacy format: single comma or semicolon separated string, no IP restrictions.
        var keys = _configuration.GetValue<string>(configurationName);
        return (SecretList.Create(keys?.Split([',', ';']) ?? []), IPAddressAllowList.Empty);
    }

    private void LogConfiguration(LoadedConfiguration loaded)
    {
        var allowedKeys = loaded.AllowedKeys;

        if (allowedKeys.Count > 0)
            _logger.LogInformation("Loaded {Count} valid security API keys from configuration.", allowedKeys.Count);
        else
            _logger.LogWarning("No valid security API keys configured. Please set the '{ConfigurationName}' configuration key.", _securityKeyOptions.ConfigurationName);
    }

    private sealed record LoadedConfiguration(
        IChangeToken ReloadToken,
        SecretList AllowedKeys,
        IPAddressAllowList KeyAddressRestrictions);

    /// <summary>
    /// A set of secrets stored as UTF-8 bytes and compared in fixed time.
    /// </summary>
    private sealed class SecretList
    {
        private readonly ReadOnlyMemory<byte>[] _values;
        private readonly int _maxByteCount;

        private SecretList(ReadOnlyMemory<byte>[] values)
        {
            _values = values;

            foreach (var value in values)
                _maxByteCount = Math.Max(_maxByteCount, value.Length);
        }

        public int Count => _values.Length;

        public static SecretList Create(string[] values)
        {
            var bytes = new List<ReadOnlyMemory<byte>>(values.Length);

            foreach (var value in values)
            {
                // blank entries can never match a request value
                if (string.IsNullOrWhiteSpace(value))
                    continue;

                bytes.Add(Encoding.UTF8.GetBytes(value.Trim()));
            }

            return new SecretList([.. bytes]);
        }

        public bool Contains(string? value)
        {
            if (string.IsNullOrEmpty(value) || _values.Length == 0)
                return false;

            // Every UTF-16 char encodes to at least one UTF-8 byte, so a longer value cannot match.
            // Rejecting it here avoids encoding oversized, attacker-supplied input.
            if (value.Length > _maxByteCount)
                return false;

            var maxByteCount = Encoding.UTF8.GetMaxByteCount(value.Length);

            byte[]? rented = null;
            Span<byte> buffer = maxByteCount <= StackAllocThreshold
                ? stackalloc byte[StackAllocThreshold]
                : (rented = ArrayPool<byte>.Shared.Rent(maxByteCount));

            var length = 0;
            try
            {
                length = Encoding.UTF8.GetBytes(value, buffer);
                var valueBytes = buffer[..length];

                // compare against every value so the time taken does not reveal which one matched
                var matched = false;
                foreach (var allowed in _values)
                    matched |= CryptographicOperations.FixedTimeEquals(valueBytes, allowed.Span);

                return matched;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer[..length]);

                if (rented is not null)
                    ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }
}
