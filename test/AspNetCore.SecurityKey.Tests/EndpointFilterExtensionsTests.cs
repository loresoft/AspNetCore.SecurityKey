using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AspNetCore.SecurityKey.Tests;

[Collection(DiagnosticsCollection.Name)]
public class EndpointFilterExtensionsTests
{
    private const string ValidKey = "valid-key";

    [Theory]
    [InlineData(ValidKey, StatusCodes.Status200OK, true)]
    [InlineData("invalid-key", StatusCodes.Status401Unauthorized, false)]
    [InlineData(null, StatusCodes.Status401Unauthorized, false)]
    public async Task RequireSecurityKey_EndpointConventionBuilder_ProtectsRequestDelegateEndpoints(string? key, int expectedStatus, bool expectedInvoked)
    {
        var invoked = false;

        await using var app = CreateApp();

        // mimics MapMcp, which only exposes IEndpointConventionBuilder for a group of RequestDelegate endpoints
        IEndpointConventionBuilder builder = MapRequestDelegateGroup(app, "/mcp", () => invoked = true);
        var returned = builder.RequireSecurityKey();

        Assert.Same(builder, returned);

        var endpoints = GetEndpoints(app);
        Assert.Equal(2, endpoints.Count);

        foreach (var endpoint in endpoints)
        {
            invoked = false;
            var context = await InvokeAsync(app, endpoint, key);

            Assert.Equal(expectedStatus, context.Response.StatusCode);
            Assert.Equal(expectedInvoked, invoked);
        }
    }

    [Theory]
    [InlineData(ValidKey, StatusCodes.Status200OK, true)]
    [InlineData("invalid-key", StatusCodes.Status401Unauthorized, false)]
    public async Task RequireSecurityKey_RouteGroupBuilder_ProtectsGroupEndpoints(string key, int expectedStatus, bool expectedInvoked)
    {
        var invoked = false;

        await using var app = CreateApp();

        RouteGroupBuilder group = app.MapGroup("/api").RequireSecurityKey();
        group.MapGet("/data", () =>
        {
            invoked = true;
            return "data";
        });

        var context = await InvokeAsync(app, Assert.Single(GetEndpoints(app)), key);

        Assert.Equal(expectedStatus, context.Response.StatusCode);
        Assert.Equal(expectedInvoked, invoked);
    }

    [Theory]
    [InlineData(ValidKey, StatusCodes.Status200OK, true)]
    [InlineData("invalid-key", StatusCodes.Status401Unauthorized, false)]
    public async Task RequireSecurityKey_RouteHandlerBuilder_ProtectsEndpoint(string key, int expectedStatus, bool expectedInvoked)
    {
        var invoked = false;

        await using var app = CreateApp();

        RouteHandlerBuilder handler = app
            .MapGet("/users", () =>
            {
                invoked = true;
                return "users";
            })
            .RequireSecurityKey()
            .WithName("GetUsers");

        var context = await InvokeAsync(app, Assert.Single(GetEndpoints(app)), key);

        Assert.Equal(expectedStatus, context.Response.StatusCode);
        Assert.Equal(expectedInvoked, invoked);
    }

    [Fact]
    public void RequireSecurityKey_NullBuilder_Throws()
    {
        IEndpointConventionBuilder builder = null!;

        Assert.Throws<ArgumentNullException>(() => builder.RequireSecurityKey());
    }

    private static WebApplication CreateApp()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Configuration["SecurityKey"] = ValidKey;
        builder.Services.AddSecurityKey();

        return builder.Build();
    }

    private static IEndpointConventionBuilder MapRequestDelegateGroup(IEndpointRouteBuilder endpoints, string pattern, Action onInvoke)
    {
        var group = endpoints.MapGroup(pattern);

        group.MapPost("", HandleAsync);
        group.MapGet("", HandleAsync);

        return group;

        Task HandleAsync(HttpContext context)
        {
            onInvoke();
            context.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        }
    }

    private static List<RouteEndpoint> GetEndpoints(WebApplication app)
        => ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(dataSource => dataSource.Endpoints)
            .OfType<RouteEndpoint>()
            .ToList();

    private static async Task<HttpContext> InvokeAsync(WebApplication app, Endpoint endpoint, string? key)
    {
        await using var scope = app.Services.CreateAsyncScope();

        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Response.Body = new MemoryStream();
        context.SetEndpoint(endpoint);

        if (key != null)
            context.Request.Headers["x-api-key"] = key;

        Assert.NotNull(endpoint.RequestDelegate);
        await endpoint.RequestDelegate(context);

        return context;
    }
}
