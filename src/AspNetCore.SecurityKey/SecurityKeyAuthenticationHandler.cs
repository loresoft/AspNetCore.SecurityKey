using System.Diagnostics;
using System.Security.Claims;
using System.Text.Encodings.Web;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AspNetCore.SecurityKey;

/// <summary>
/// Provides an authentication handler for validating requests using a security API key.
/// This handler extracts the API key from the HTTP context and authenticates it using the configured validator.
/// </summary>
public class SecurityKeyAuthenticationHandler : AuthenticationHandler<SecurityKeyAuthenticationSchemeOptions>
{
    private static readonly AuthenticateResult InvalidSecurityKey = AuthenticateResult.Fail("Invalid Security Key");
    private static readonly AuthenticateResult AuthenticationError = AuthenticateResult.Fail("Authentication Error");

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityKeyAuthenticationHandler"/> class.
    /// </summary>
    /// <param name="options">The options monitor for <see cref="SecurityKeyAuthenticationSchemeOptions"/>.</param>
    /// <param name="logger">The factory for creating <see cref="ILogger"/> instances.</param>
    /// <param name="encoder">The <see cref="UrlEncoder"/> for encoding URLs.</param>
    public SecurityKeyAuthenticationHandler(
        IOptionsMonitor<SecurityKeyAuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : base(options, logger, encoder)
    { }

    /// <summary>
    /// Handles authentication for the current request by extracting and validating the security API key.
    /// If the key is valid, creates an <see cref="AuthenticationTicket"/> with the authenticated principal.
    /// </summary>
    /// <returns>
    /// An <see cref="AuthenticateResult"/> indicating success or failure of the authentication process.
    /// </returns>
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // taken first so an error while resolving providers or reading the key has a real duration
        var startTimestamp = Stopwatch.GetTimestamp();
        string? endpoint = null;
        Activity? activity = null;

        try
        {
            var keyExtractor = GetProvider<ISecurityKeyExtractor>();

            // Extract the security key from the request using the configured extractor
            var securityKey = keyExtractor.GetKey(Context);

            // If no security key is provided, return no result
            if (string.IsNullOrEmpty(securityKey))
                return AuthenticateResult.NoResult();

            endpoint = GetEndpoint();
            activity = StartActivity(endpoint);

            var ipAddress = keyExtractor.GetRemoteAddress(Context);
            var keyValidator = GetProvider<ISecurityKeyValidator>();

            // Authenticate the security key and get the claims identity
            var identity = await keyValidator.Authenticate(securityKey, ipAddress, Scheme.Name, Context.RequestAborted);

            if (!identity.IsAuthenticated)
            {
                SecurityKeyDiagnostics.LogInvalidSecurityKey(Logger, securityKey, ipAddress);

                return CompleteAuthentication(
                    result: InvalidSecurityKey,
                    activity: activity,
                    startTimestamp: startTimestamp,
                    authenticationResult: SecurityKeyDiagnostics.AuthenticationResultFailure,
                    securityKey: securityKey,
                    endpoint: endpoint,
                    failureReason: SecurityKeyDiagnostics.InvalidSecurityKeyFailureReason);
            }

            // create a user claim for the security key
            ClaimsPrincipal keyPrincipal = new(identity);
            AuthenticationTicket keyTicket = new(keyPrincipal, Scheme.Name);

            return CompleteAuthentication(
                result: AuthenticateResult.Success(keyTicket),
                activity: activity,
                startTimestamp: startTimestamp,
                authenticationResult: SecurityKeyDiagnostics.AuthenticationResultSuccess,
                securityKey: securityKey,
                endpoint: endpoint);

        }
        catch (OperationCanceledException) when (Context.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // includes cancellations the request did not ask for, such as a validator's own timeout,
            // and errors raised before the key was read, when there is no activity or endpoint yet
            endpoint ??= GetEndpoint();
            activity ??= StartActivity(endpoint);
            activity?.AddException(ex);

            return CompleteAuthentication(
                result: AuthenticationError,
                activity: activity,
                startTimestamp: startTimestamp,
                authenticationResult: SecurityKeyDiagnostics.AuthenticationResultFailure,
                endpoint: endpoint,
                failureReason: SecurityKeyDiagnostics.AuthenticationErrorFailureReason);
        }
        finally
        {
            activity?.Dispose();
        }
    }

    private AuthenticateResult CompleteAuthentication(
        AuthenticateResult result,
        Activity? activity,
        long startTimestamp,
        string authenticationResult,
        string? securityKey = null,
        string? endpoint = null,
        string? failureReason = null)
    {
        SecurityKeyDiagnostics.CompleteAuthentication(
            activity: activity,
            startTimestamp: startTimestamp,
            authenticationResult: authenticationResult,
            scheme: Scheme.Name,
            securityKey: securityKey,
            endpoint: endpoint,
            failureReason: failureReason);

        return result;
    }

    private T GetProvider<T>()
        where T : notnull
    {
        var services = Context.RequestServices;

        // AddSecurityKey sets ProviderServiceKey to the scheme name, which keys this scheme's providers;
        // without it, use the default registration.
        return string.IsNullOrEmpty(Options.ProviderServiceKey)
            ? services.GetRequiredService<T>()
            : services.GetRequiredKeyedService<T>(Options.ProviderServiceKey);
    }

    private Activity? StartActivity(string endpoint)
    {
        // Started before validation so work the validator traces is nested under it.
        var activity = SecurityKeyDiagnostics.ActivitySource.StartActivity(
            SecurityKeyDiagnostics.AuthenticationActivityName,
            ActivityKind.Server);

        activity?.SetTag(SecurityKeyDiagnostics.AuthenticationSchemeTagName, Scheme.Name);
        activity?.SetTag(SecurityKeyDiagnostics.EndpointTagName, endpoint);

        return activity;
    }

    private string GetEndpoint()
    {
        return Context.GetEndpoint()?.DisplayName
            ?? Request.Path.Value
            ?? "unknown";
    }
}
