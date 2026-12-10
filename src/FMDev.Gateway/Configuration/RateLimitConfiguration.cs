using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace FMDev.Gateway.Configuration;

internal static class RateLimitConfiguration
{
    public static void AddGatewayRateLimiting(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            foreach (var entry in configuration.GetSection("Gateway:RateLimits").GetChildren())
            {
                var factory = CreateLimiter(entry);
                var partitionBy = entry["PartitionBy"] ?? "User";
                if (partitionBy is not ("User" or "Ip"))
                    throw new InvalidOperationException($"Invalid rate-limit partition in '{entry.Key}'.");

                options.AddPolicy(entry.Key, context =>
                    RateLimitPartition.Get(GetPartitionKey(context, partitionBy), factory));
            }
        });
    }

    internal static string GetPartitionKey(HttpContext context, string partitionBy)
    {
        var subject = context.User.FindFirst("sub") ?? context.User.FindFirst(ClaimTypes.NameIdentifier);
        return partitionBy == "User" && context.User.Identity?.IsAuthenticated == true && subject is not null
            ? $"user:{subject.Issuer}:{subject.Value}"
            : $"ip:{context.Connection.RemoteIpAddress?.MapToIPv6()}";
    }

    private static Func<string, RateLimiter> CreateLimiter(IConfigurationSection config)
    {
        var permits = config.GetValue("PermitLimit", 100);
        var window = config.GetValue("Window", TimeSpan.FromMinutes(1));
        var segments = config.GetValue("SegmentsPerWindow", 4);
        var tokens = config.GetValue("TokensPerPeriod", permits);
        if (permits <= 0 || window <= TimeSpan.Zero || segments <= 0 || tokens <= 0 ||
            window.Ticks < segments)
            throw new InvalidOperationException($"Invalid rate limits in '{config.Path}'.");

        return config["Type"] switch
        {
            "FixedWindow" => _ => new FixedWindowRateLimiter(new()
                { PermitLimit = permits, Window = window, AutoReplenishment = false }),
            "SlidingWindow" => _ => new SlidingWindowRateLimiter(new()
                { PermitLimit = permits, Window = window, SegmentsPerWindow = segments, AutoReplenishment = false }),
            "TokenBucket" => _ => new TokenBucketRateLimiter(new()
                { TokenLimit = permits, ReplenishmentPeriod = window, TokensPerPeriod = tokens, AutoReplenishment = false }),
            "Concurrency" => _ => new ConcurrencyLimiter(new() { PermitLimit = permits }),
            _ => throw new InvalidOperationException($"Unknown rate limiter type in '{config.Path}'.")
        };
    }


}

