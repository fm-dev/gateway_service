using System.Net;
using System.Security.Claims;
using FMDev.Gateway.Configuration;
using Microsoft.AspNetCore.Http;
using Yarp.ReverseProxy.Configuration;

namespace FMDev.Gateway.UnitTests;

public sealed class RoutePolicyTests
{
    [Theory]
    [InlineData(null, "authenticated")]
    [InlineData("", "authenticated")]
    [InlineData("anonymous", "anonymous")]
    [InlineData("editor", "editor")]
    public async Task ProxyRoutesRequireExplicitOptOut(string? configured, string expected)
    {
        var route = new RouteConfig { RouteId = "test", AuthorizationPolicy = configured };
        var filter = new DefaultRouteAuthorization();
        Assert.Equal(expected, (await filter.ConfigureRouteAsync(route, null, default)).AuthorizationPolicy);
    }

    [Fact]
    public void PartitionUsesVerifiedSubjectOrConnectionAddress()
    {
        var context = new DefaultHttpContext();
        var ip = IPAddress.Parse("192.0.2.10");
        context.Connection.RemoteIpAddress = ip;
        context.Request.Headers["X-Forwarded-For"] = "192.0.2.200";

        Assert.Equal($"ip:{ip.MapToIPv6()}", RateLimitConfiguration.GetPartitionKey(context, "User"));
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "42", ClaimValueTypes.String, "issuer")], "Bearer"));
        Assert.Equal("user:issuer:42", RateLimitConfiguration.GetPartitionKey(context, "User"));
        Assert.Equal($"ip:{ip.MapToIPv6()}", RateLimitConfiguration.GetPartitionKey(context, "Ip"));
    }
}
