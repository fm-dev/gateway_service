# Deployment and observability

```sh
docker build -t fmdev-gateway .
docker run --rm -p 8080:8080 fmdev-gateway
```

On Railway, connect the repository to a service so Railway detects the root Dockerfile. Set the service health check path to `/health/ready`. Supply downstream routing and secret values as environment variables, configure the [login and JWT options](authentication.md), and make the PEM files readable by the container user. Use private downstream addresses where available. The image listens on Railway's `PORT` or defaults to 8080. Gateway health endpoints report process health. YARP evaluates destination health independently. [Railway deployment configuration](https://docs.railway.com/infrastructure-as-code/reference)

The gateway emits Serilog JSON to stdout. Enable OTLP tracing and metrics with `Gateway__Telemetry__OtlpEnabled=true`. Configure `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_PROTOCOL`, and secret `OTEL_EXPORTER_OTLP_HEADERS` as needed.

Ship stdout through a collector or configure the bundled Elastic sink for background delivery. Provision the Elasticsearch data stream templates and writer permissions before enabling the direct sink. Use the configured stream in a Kibana data view. [Elastic sink configuration](https://www.elastic.co/docs/reference/ecs/logging/dotnet/serilog-data-shipper)

```text
Serilog__Using__0=Elastic.Serilog.Sinks
Serilog__WriteTo__0__Name=Elasticsearch
Serilog__WriteTo__0__Args__nodes__0=https://elastic.example
Serilog__WriteTo__0__Args__bootstrapMethod=None
Serilog__WriteTo__0__Args__dataStream=logs-dotnet-default
Serilog__WriteTo__0__Args__apiKey=<set as secret>
```

For SonarQube, wrap the solution build and test commands with the SonarScanner for .NET begin and end commands. Supply the scanner token through your CI secret store.
