# Architecture

ASP.NET Core selects a route, applies CORS and authentication, authorizes the request, and acquires a rate-limit lease. YARP selects a destination and forwards the request. The gateway uses YARP's built-in load balancing, active and passive health checks, request cancellation, and streaming. Rate limits and destination health state are local to each gateway instance.

GraphQL GET and POST use the same proxy as REST. Generic WebSocket frames pass through the gateway. GraphQL subscription protocol testing, federation, REST-to-GraphQL conversion, circuit breaking, and any Redis-backed rate limiter are deferred.

Gateway errors use Problem Details with a correlation ID while the response is writable. Downstream errors retain their status, content type, and body, including empty bodies. A streaming connection can terminate once headers have been sent. The gateway configures no automatic application-level retries.
