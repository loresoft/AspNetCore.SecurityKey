using AspNetCore.SecurityKey;

using Microsoft.Extensions.Options;

namespace Sample.MinimalApi;

/// <summary>
/// Accepts the API key as a bearer token (<c>Authorization: Bearer {key}</c>) when the request does not carry
/// one in the default header, query string, or cookie. Client address handling is inherited.
/// </summary>
public class BearerSecurityKeyExtractor(IOptions<SecurityKeyOptions> options)
    : SecurityKeyExtractor(options)
{
    private const string BearerPrefix = "Bearer ";

    public override string? GetKey(HttpContext? context)
    {
        // The usual locations come first, so a bearer token meant for another scheme,
        // such as a JWT, does not hide a key sent in the x-api-key header.
        var key = base.GetKey(context);
        if (!string.IsNullOrEmpty(key))
            return key;

        var authorization = context?.Request.Headers.Authorization.ToString();
        if (authorization?.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase) != true)
            return null;

        var token = authorization[BearerPrefix.Length..].Trim();
        return token.Length > 0 ? token : null;
    }
}
