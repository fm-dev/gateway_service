using System.Net;
using FMDev.Gateway.Authentication;
using Microsoft.AspNetCore.Diagnostics;
using Yarp.ReverseProxy.Configuration;
using FMDev.Gateway.Configuration;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Yarp.ReverseProxy.Transforms;
using Yarp.ReverseProxy.Forwarder;

namespace FMDev.Gateway.Extensions;

internal static class GatewayExtensions
{
    internal static readonly string[] IdentityHeaders =
    [
        "Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host",
        "X-Forwarded-Proto", "X-Forwarded-Prefix", "X-Forwarded-Port",
        "X-Original-For", "X-Original-Host", "X-Original-Proto", "X-Original-Prefix",
        "X-Original-URL", "X-Rewrite-URL", "X-User-Id", "X-User", "X-User-Role",
        "X-User-Roles", "X-Authenticated-User", "X-Client-Cert", "X-Forwarded-Client-Cert"
    ];

    public static void AddGateway(this WebApplicationBuilder builder)
    {
        var services = builder.Services;
        var config = builder.Configuration;
        var maxBody = config.GetValue<long>("Gateway:MaxRequestBodySize");
        if (maxBody <= 0)
            throw new InvalidOperationException("Gateway:MaxRequestBodySize must be positive.");

        services.Configure<KestrelServerOptions>(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = maxBody;
        });
        var proxies = config.GetSection("Gateway:KnownProxies").Get<string[]>() ?? [];
        if (proxies.Length > 0)
        {
            services.Configure<ForwardedHeadersOptions>(options =>
            {
                options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
                options.KnownIPNetworks.Clear();
                options.KnownProxies.Clear();
                foreach (var proxy in proxies)
                    options.KnownProxies.Add(IPAddress.Parse(proxy));
            });
        }

        services.AddProblemDetails(options =>
        {
            options.CustomizeProblemDetails = context =>
                context.ProblemDetails.Extensions["correlationId"] = context.HttpContext.TraceIdentifier;
        });
        services.AddHealthChecks();
        services.AddRequestTimeouts();
        services.AddGatewaySecurity(config);
        builder.AddLogin();
        services.AddGatewayRateLimiting(config);
        builder.AddGatewayTelemetry();

        services.AddSingleton<IProxyConfigFilter, DefaultRouteAuthorization>();
        services.AddReverseProxy().LoadFromConfig(config.GetSection("ReverseProxy"))
            .AddTransforms(context =>
            {
                context.AddResponseTransform(response =>
                {
                    if (response.ProxyResponse is not null &&
                        response.HttpContext.Features.Get<IStatusCodePagesFeature>() is { } pages)
                    {
                        pages.Enabled = false;
                    }
                    return ValueTask.CompletedTask;
                });
                context.AddRequestTransform(request =>
                {
                    // Forwarded and identity headers were removed before routing. YARP
                    // can now construct its forwarding headers from the trusted connection.
                    request.ProxyRequest.Headers.Remove("X-Gateway-Key");
                    request.ProxyRequest.Headers.Remove("X-Correlation-ID");
                    request.ProxyRequest.Headers.TryAddWithoutValidation(
                        "X-Correlation-ID", request.HttpContext.TraceIdentifier);
                    return ValueTask.CompletedTask;
                });
            });
    }

    public static void UseGateway(this WebApplication app)
    {
        if (app.Configuration.GetSection("Gateway:KnownProxies").GetChildren().Any())
            app.UseForwardedHeaders();

        app.UseMiddleware<GatewayRequestMiddleware>();
        app.UseMiddleware<GatewayErrorMiddleware>();
        app.UseStatusCodePages(async status =>
            await GatewayErrorMiddleware.WriteProblem(status.HttpContext));
        app.UseRouting();
        app.UseCors();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.UseRequestTimeouts();
        app.Use(async (context, next) =>
        {
            await next(context);

            // YARP reports route deadline cancellation as a canceled request.
            if (!context.Response.HasStarted &&
                context.Features.Get<IForwarderErrorFeature>()?.Error == ForwarderError.RequestCanceled &&
                context.Features.Get<IHttpRequestTimeoutFeature>()?.RequestTimeoutToken.IsCancellationRequested == true)
            {
                context.Response.StatusCode = StatusCodes.Status504GatewayTimeout;
            }
        });

        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false })
            .AllowAnonymous();
        app.MapHealthChecks("/health/ready").AllowAnonymous();
        if (AuthenticationConfiguration.IsEnabled(app.Configuration))
        {
            _ = app.Services.GetRequiredService<JwtKeys>();
            app.MapControllers();
        }
        app.MapReverseProxy();
    }
}

