using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Provides extension methods for attaching <see cref="IEndpointFilter"/> implementations to endpoints.
/// </summary>
public static class EndpointFilterExtensions
{
    /// <summary>
    /// Adds an endpoint filter to the specified endpoint convention builder that enforces a security API key requirement.
    /// The filter uses <see cref="SecurityKeyEndpointFilter"/> to validate requests for the presence of a valid API key.
    /// </summary>
    /// <typeparam name="TBuilder">The type of the endpoint convention builder.</typeparam>
    /// <param name="builder">
    /// The endpoint convention builder to configure, for example a <see cref="RouteHandlerBuilder"/>,
    /// a <see cref="Microsoft.AspNetCore.Routing.RouteGroupBuilder"/>, or the <see cref="IEndpointConventionBuilder"/> returned by
    /// <c>MapMcp</c> and other <c>Map*</c> methods.
    /// </param>
    /// <returns>
    /// The same builder instance for further endpoint customization.
    /// </returns>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="builder"/> is <c>null</c>.
    /// </exception>
    /// <remarks>
    /// Endpoint filters run on endpoints created by minimal API <c>Map*</c> methods (including <see cref="RequestDelegate"/>
    /// endpoints and route groups) and on controller actions. Endpoint types that do not support endpoint filters
    /// should be protected with the SecurityKey authentication scheme and <c>RequireAuthorization()</c> instead.
    /// </remarks>
    public static TBuilder RequireSecurityKey<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddEndpointFilter<TBuilder, SecurityKeyEndpointFilter>();
        return builder;
    }
}
