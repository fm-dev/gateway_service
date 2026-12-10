# Configuration

Define services under `ReverseProxy:Clusters` and routes under `ReverseProxy:Routes`. Specify `ClusterId`, `Match:Path`, optional `Match:Methods`, transforms, and policy names. Add destinations under `Destinations:<name>:Address`. [YARP configuration](https://learn.microsoft.com/aspnet/core/fundamentals/servers/yarp/config-files)

The Development profile demonstrates collection and constrained item routes, prefix removal, path rewriting, and GraphQL method matching. For example, `/gateway/users/123` forwards to `http://localhost:5001/api/users/123`. YARP supports catch-alls for intentionally exposed subtrees. Configure a WebSocket route with the same path matching and authorization rules as HTTP. Use the cluster idle timeout for long-lived streams and leave the route's total timeout unset.

Environment variables override JSON. Double underscores separate configuration segments, as in `ReverseProxy__Clusters__user-service__Destinations__primary__Address`. ASP.NET Core merges keys individually, including list indices. The JSON provider supports live updates to YARP routes and clusters. Restart after changes to environment variables or gateway security, rate-limit, or telemetry settings.

- Set route `Timeout` for an overall HTTP deadline and cluster `HttpRequest:ActivityTimeout` for inactivity. [YARP timeouts](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/yarp/timeouts)
- Set `LoadBalancingPolicy` and enable `HealthCheck:Active` or `HealthCheck:Passive` per cluster. Active checks require a downstream health endpoint.
- Set `Gateway:MaxRequestBodySize` in bytes. Coordinate it with ingress body limits.
- Define named policies under `Gateway:RateLimits` and attach them with `RateLimiterPolicy`. Types include `FixedWindow`, `SlidingWindow`, `TokenBucket`, and `Concurrency`. All use `PermitLimit`. Replenishing limiters use `Window`. Sliding windows also use `SegmentsPerWindow`, and token buckets use `TokensPerPeriod`. `PartitionBy` accepts `User` (issuer and subject, with IP fallback) or `Ip`. A rejected request returns 429.
