using Yarp.ReverseProxy.Configuration;

namespace FMDev.Gateway.Configuration;

internal sealed class DefaultRouteAuthorization : IProxyConfigFilter
{
    public ValueTask<RouteConfig> ConfigureRouteAsync(
        RouteConfig route, ClusterConfig? cluster, CancellationToken cancellationToken)
        => ValueTask.FromResult(string.IsNullOrWhiteSpace(route.AuthorizationPolicy)
            ? route with { AuthorizationPolicy = "authenticated" }
            : route);

    public ValueTask<ClusterConfig> ConfigureClusterAsync(
        ClusterConfig cluster, CancellationToken cancellationToken)
        => ValueTask.FromResult(cluster);
}
