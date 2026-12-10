# Security

The gateway issues RS256 access tokens after the configured Go GraphQL service validates credentials. Configure the issuer, audience, and matching PEM keys using the [login setup](authentication.md). The gateway validates the signature, algorithm, issuer, audience, expiration, and required user claims. The JWT role claim is `role`.

Proxy routes require authentication by default. YARP's `anonymous` keyword explicitly opens a route. Define role and claim policies under `Gateway:Authorization:Policies:<name>` and reference them with `AuthorizationPolicy`. `Roles` lists accepted roles. `Claims` maps a claim type to accepted values. An empty array requires the claim's presence.

For service authentication, set `Gateway__ApiKeySha256` to the hex SHA-256 digest of a high-entropy key. Declare a named policy using `Scheme: ApiKey`. Clients send `X-Gateway-Key` over TLS. The gateway strips the key before forwarding. Use environment secrets for credentials.

Define CORS under `Gateway:Cors:Policies:<name>` with explicit `Origins`, `Methods`, and `Headers`, then set the route's `CorsPolicy`. Configure host filtering using `AllowedHosts`. Put trusted ingress IPs under `Gateway:KnownProxies` to use client forwarding information from those hops. For TLS termination on an ingress without a stable trusted address, configure HSTS at the edge.

Expose explicit API paths and methods. Keep admin and internal endpoints outside the routing table and restrict direct access to downstream services. Downstream services enforce resource-level and business authorization. They should derive identity from the preserved Authorization header or a separate trusted identity mechanism.

Request logs include the configured route template and a generated correlation ID. The gateway propagates that ID in `X-Correlation-ID`. Request and response bodies, raw paths, query strings, and authentication headers are excluded from request logs.
