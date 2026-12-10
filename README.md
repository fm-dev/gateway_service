# FMDev.Gateway

Configuration-driven .NET 10 API gateway built with YARP. It forwards REST, GraphQL over HTTP, and WebSocket upgrades using operator-defined routes and destinations.

```sh
dotnet run --project src/FMDev.Gateway
dotnet test FMDev.Gateway.sln
```

Use the address printed by the host. Check `/health/live` and `/health/ready` to verify startup. The Development profile maps users and credit endpoints to localhost ports 5001 and 5002. Configure gateway-issued JWTs and start those services to use the examples. Production starts with an empty proxy route table.

- [Architecture](docs/architecture.md)
- [Configuration](docs/configuration.md)
- [Security](docs/security.md)
- [Login and JWT setup](docs/authentication.md)
- [Deployment and observability](docs/deployment.md)
