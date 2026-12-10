# Gateway login

Enable the endpoint and provide these settings using environment variables or the matching configuration sections. Restart the process after changing login configuration or key files.

| Environment variable | Value |
| --- | --- |
| `AuthenticationService__Enabled` | Set to `true` to enable login and JWT validation with the configured key pair. It defaults to `false` so the gateway can start before keys are provisioned. |
| `AuthenticationService__Endpoint` | HTTPS GraphQL endpoint. The base configuration points to the existing Railway service. |
| `AuthenticationService__OperationName` | Defaults to `Login`. Changes only the named operation in the embedded mutation. |
| `AuthenticationService__TimeoutSeconds` | Defaults to 5. |
| `AuthenticationService__ServiceBearerToken` | Optional secret for an upstream ingress that validates service Bearer tokens. |
| `Jwt__Issuer` / `Jwt__Audience` | Issuer and audience expected by the gateway and downstream services. |
| `Jwt__Algorithm` | `RS256`. |
| `Jwt__AccessTokenExpirationMinutes` | Defaults to 15. |
| `Jwt__PrivateKeyPath` / `Jwt__PublicKeyPath` | Paths to matching RSA PEM files of at least 2048 bits. Use readable files outside the image and repository. |
| `Jwt__PrivateKeyPem` / `Jwt__PublicKeyPem` | Full contents of the matching RSA PEM keys. Set the private key as a deployment secret. Each nonblank PEM value takes precedence over its corresponding file path. Multiline values and literal `\n` line breaks are supported. |

Send JSON with `username` and `password` to `POST /api/auth/login`. A successful response contains `accessToken`, `tokenType`, `expiresIn` in seconds, and `expiresAt` in UTC. Send the access token with `Authorization: Bearer <token>`. Downstream services receive only the verification key and independently enforce token validation and resource-level authorization. In gateway endpoints, inject `ICurrentUserService` to access the validated user identity.

The Go resolver returns a `User` directly. The gateway requires `id`, `username`, `fullName`, and `roleCode`, and maps them to `sub`, `username`, `name`, and `role`. The resolver does not expose role ID, email, tenant ID, or account status. The Go service returns the same `UNAUTHENTICATED` result for disabled accounts and invalid credentials. Both cases return HTTP 401.

The login rate limit defaults to five requests per minute per trusted client IP. Configure it under `Gateway:RateLimits:login`. Invalid request bodies return 400, rate-limited requests return 429, invalid upstream responses return 502, unavailable upstreams return 503, and upstream timeouts return 504. The error body follows Problem Details and includes the correlation ID.

Use private ingress for the Go service or enforce service authentication at its ingress before making the gateway the public entry point. Configuring the optional gateway service token requires a verifier at the upstream ingress. Distribute the public key through your deployment configuration. The token header includes a key ID derived from the public key. Keep refresh tokens, JWKS, and automated rotation for a separate phase.
