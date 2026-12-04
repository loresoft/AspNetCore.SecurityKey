using System.Net;

using Microsoft.AspNetCore.Http;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Defines a contract for extracting a security API key from an HTTP request context.
/// Implementations should provide logic to retrieve the API key from headers, query strings, cookies, or other sources.
/// </summary>
public interface ISecurityKeyExtractor
{
    /// <summary>
    /// Extracts the security API key from the specified <see cref="HttpContext"/>.
    /// </summary>
    /// <param name="context">The <see cref="HttpContext"/> representing the current HTTP request.</param>
    /// <returns>
    /// The extracted security API key if found; otherwise, <c>null</c>.
    /// </returns>
    string? GetKey(HttpContext? context);

    /// <summary>
    /// Retrieves the client IP address used for the IP restrictions on API keys.
    /// </summary>
    /// <param name="context">The HTTP context from which to extract the remote IP address. Can be <see langword="null"/>.</param>
    /// <returns>The remote IP address of the client, or <see langword="null"/> if the context is <see
    /// langword="null"/>  or the remote address is unavailable.</returns>
    /// <remarks>
    /// IP restrictions on API keys are only as reliable as this address, so implementations must not return
    /// values the client can set, such as an <c>X-Forwarded-For</c> entry. Return
    /// <see cref="ConnectionInfo.RemoteIpAddress"/> and let the forwarded headers middleware resolve proxies.
    /// </remarks>
    IPAddress? GetRemoteAddress(HttpContext? context);
}
