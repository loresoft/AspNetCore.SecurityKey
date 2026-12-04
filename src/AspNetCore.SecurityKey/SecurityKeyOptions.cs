using System.Security.Claims;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Provides configuration options for security API key extraction, validation, and authentication.
/// These options control how the API key is retrieved from requests, how it is compared, and how claims are handled.
/// </summary>
public class SecurityKeyOptions
{
    /// <summary>
    /// Gets or sets the name of the HTTP header used to extract the security API key from incoming requests.
    /// </summary>
    /// <value>
    /// The header name used for API key extraction. Default is <c>x-api-key</c>.
    /// </value>
    public string HeaderName { get; set; } = "x-api-key";

    /// <summary>
    /// Gets or sets the name of the query string parameter used to extract the security API key from incoming requests.
    /// </summary>
    /// <value>
    /// The query string parameter name used for API key extraction. Default is <c>x-api-key</c>.
    /// </value>
    public string QueryName { get; set; } = "x-api-key";

    /// <summary>
    /// Gets or sets the name of the cookie used to extract the security API key from incoming requests.
    /// </summary>
    /// <value>
    /// The cookie name used for API key extraction. Default is <c>x-api-key</c>.
    /// </value>
    public string CookieName { get; set; } = "x-api-key";

    /// <summary>
    /// Gets or sets the configuration key name used to retrieve the valid security API key from application settings.
    /// </summary>
    /// <value>
    /// The configuration key name. Default is <c>SecurityKey</c>.
    /// </value>
    public string ConfigurationName { get; set; } = "SecurityKey";

    /// <summary>
    /// Gets or sets the authentication scheme name used for security API key authentication.
    /// </summary>
    /// <value>
    /// The authentication scheme name. Default is <see cref="SecurityKeyAuthenticationDefaults.AuthenticationScheme"/>.
    /// </value>
    public string AuthenticationScheme { get; set; } = SecurityKeyAuthenticationDefaults.AuthenticationScheme;

    /// <summary>
    /// Gets or sets the claim type used for the <see cref="ClaimsIdentity.Name"/> property.
    /// </summary>
    /// <value>
    /// The claim type for the user's name. Default is <see cref="ClaimTypes.Name"/>.
    /// </value>
    public string ClaimNameType { get; set; } = ClaimTypes.Name;

    /// <summary>
    /// Gets or sets the claim type used for role-based authorization via <see cref="ClaimsPrincipal.IsInRole"/>.
    /// </summary>
    /// <value>
    /// The claim type for user roles. Default is <see cref="ClaimTypes.Role"/>.
    /// </value>
    public string ClaimRoleType { get; set; } = ClaimTypes.Role;

    /// <summary>
    /// Gets or sets the claim type used to record the client IP address of the authenticated request.
    /// </summary>
    /// <value>
    /// The claim type for the client IP address. Default is <c>ipaddr</c>.
    /// </value>
    /// <remarks>
    /// This claim is always added. When no IP address is supplied to <see cref="ISecurityKeyValidator.Authenticate"/>,
    /// its value is <see cref="System.Net.IPAddress.None"/> (<c>255.255.255.255</c>).
    /// </remarks>
    public string ClaimIpAddressType { get; set; } = "ipaddr";

    /// <summary>
    /// Gets or sets the claim type used to record the authentication method (scheme) used to authenticate the request.
    /// </summary>
    /// <value>
    /// The claim type for the authentication method. Default is <see cref="ClaimTypes.AuthenticationMethod"/>.
    /// </value>
    public string ClaimAuthenticationMethodType { get; set; } = ClaimTypes.AuthenticationMethod;

    /// <summary>
    /// Gets or sets the claim type used to record the UTC instant at which the request was authenticated.
    /// </summary>
    /// <value>
    /// The claim type for the authentication instant. Default is <see cref="ClaimTypes.AuthenticationInstant"/>.
    /// </value>
    /// <remarks>
    /// This mirrors the claim WIF's <c>SecurityTokenDescriptor.AddAuthenticationClaims</c> adds alongside
    /// <see cref="ClaimAuthenticationMethodType"/>. The value is the UTC time, formatted with the round-trip
    /// ("o") specifier, and uses the <see cref="ClaimValueTypes.DateTime"/> value type.
    /// </remarks>
    public string ClaimAuthenticationInstantType { get; set; } = ClaimTypes.AuthenticationInstant;

    /// <summary>
    /// Gets or sets the duration for which claims are cached.
    /// </summary>
    /// <value>
    /// The time span for caching claims. If <c>null</c>, claims are not cached.
    /// </value>
    public TimeSpan? CacheTime { get; set; }
}
