using System.Security.Claims;

using AspNetCore.SecurityKey;

using Sample.Shared;

using Scalar.AspNetCore;

namespace Sample.MinimalApi;

public static class Program
{
    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        // proxies allowed to report the client address, from the "ForwardedHeaders" section
        builder.Services.ConfigureForwardedHeaders();

        // registers the "SecurityKey" scheme and the services used by the endpoint filter,
        // with an extractor that also accepts "Authorization: Bearer {key}"
        builder.Services
            .AddAuthentication()
            .AddSecurityKey<SecurityKeyValidator, BearerSecurityKeyExtractor>();

        builder.Services.AddAuthorization();

        builder.Services.AddOpenApi();

        var app = builder.Build();

        // first, so every check below sees the client address instead of the proxy's
        app.UseForwardedHeaders();

        app.UseHttpsRedirection();

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/weather", () => WeatherFaker.Instance.Generate(5))
            .WithName("GetWeatherForecast");

        app.MapGet("/users", () => UserFaker.Instance.Generate(10))
            .WithName("GetUsers")
            .RequireSecurityKey();

        app.MapGet("/addresses", () => AddressFaker.Instance.Generate(10))
            .WithName("GetAddresses")
            .RequireAuthorization();

        app.MapGet("/current", (ClaimsPrincipal? principal) =>
            {
                return new
                {
                    Name = principal?.Identity?.Name,
                    Data = WeatherFaker.Instance.Generate(5)
                };
            })
            .WithName("GetCurrentUser");

        // public, shows the client address resolved by UseForwardedHeaders(), the address used by IP restrictions
        app.MapGet("/client", (HttpContext context) => new { ClientAddress = context.Connection.RemoteIpAddress?.ToString() })
            .WithName("GetClient");

        app.MapOpenApi();
        app.MapScalarApiReference();

        app.Run();
    }
}
