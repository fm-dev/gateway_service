using System.Diagnostics;
using Microsoft.AspNetCore.Routing;
using Yarp.ReverseProxy.Model;

namespace FMDev.Gateway.Extensions;

internal sealed class GatewayRequestMiddleware(RequestDelegate next, Serilog.ILogger logger)
{
    private readonly Serilog.ILogger requestLogger = logger.ForContext<GatewayRequestMiddleware>();

    public async Task InvokeAsync(HttpContext context)
    {
        foreach (var header in GatewayExtensions.IdentityHeaders)
            context.Request.Headers.Remove(header);

        // Generate identifiers locally so user-provided values never enter log fields.
        context.TraceIdentifier = Guid.NewGuid().ToString("N");
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;
            headers["X-Correlation-ID"] = context.TraceIdentifier;
            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            if (context.Request.IsHttps)
                headers["Strict-Transport-Security"] = "max-age=31536000";
            return Task.CompletedTask;
        });

        var start = Stopwatch.GetTimestamp();
        try
        {
            await next(context);
        }
        finally
        {
            var endpoint = context.GetEndpoint();
            var route = endpoint?.Metadata.GetMetadata<RouteModel>()?.Config;
            var method = context.Request.Method;
            if (method is not ("GET" or "POST" or "PUT" or "PATCH" or "DELETE" or "HEAD" or "OPTIONS"))
                method = "OTHER";
            requestLogger.Information(
                "Gateway request {Method} {Path} ended with {StatusCode} in {DurationMs} ms (route {RouteId}, cluster {ClusterId}, correlation {CorrelationId}, trace {TraceId})",
                method, (endpoint as RouteEndpoint)?.RoutePattern.RawText,
                context.Response.StatusCode, Stopwatch.GetElapsedTime(start).TotalMilliseconds,
                route?.RouteId, route?.ClusterId, context.TraceIdentifier, Activity.Current?.TraceId.ToString());
        }
    }
}
