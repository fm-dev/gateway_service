using System.Diagnostics;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Serilog;
using Serilog.Events;
using Serilog.Formatting;
using Serilog.Formatting.Json;

namespace FMDev.Gateway.Configuration;

internal static class TelemetryConfiguration
{
    private const string ApplicationName = "FMDev.Gateway";

    public static void AddGatewayTelemetry(this WebApplicationBuilder builder)
    {
        builder.Services.AddSerilog((_, logger) => logger
            .ReadFrom.Configuration(builder.Configuration)
            .Enrich.WithProperty("Application", ApplicationName)
            .Enrich.WithProperty("Environment", builder.Environment.EnvironmentName)
            .WriteTo.Console(new UtcJsonFormatter()));

        var exportEnabled = builder.Configuration.GetValue<bool>("Gateway:Telemetry:OtlpEnabled");
        builder.Services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService(ApplicationName))
            .WithTracing(tracing =>
            {
                tracing.AddAspNetCoreInstrumentation()
                    .AddHttpClientInstrumentation()
                    .AddProcessor(new RemoveSensitiveSpanAttributes());
                if (exportEnabled)
                    tracing.AddOtlpExporter();
            })
            .WithMetrics(metrics =>
            {
                metrics.AddAspNetCoreInstrumentation().AddHttpClientInstrumentation();
                if (exportEnabled)
                    metrics.AddOtlpExporter();
            });
    }

    private sealed class UtcJsonFormatter : ITextFormatter
    {
        private readonly JsonFormatter formatter = new(renderMessage: true);

        public void Format(LogEvent logEvent, TextWriter output)
        {
            var utcEvent = new LogEvent(logEvent.Timestamp.ToUniversalTime(), logEvent.Level,
                logEvent.Exception, logEvent.MessageTemplate,
                logEvent.Properties.Select(property => new LogEventProperty(property.Key, property.Value)),
                logEvent.TraceId ?? default, logEvent.SpanId ?? default);
            formatter.Format(utcEvent, output);
        }
    }

    private sealed class RemoveSensitiveSpanAttributes : BaseProcessor<Activity>
    {
        public override void OnEnd(Activity activity)
        {
            foreach (var name in new[] { "url.full", "url.path", "url.query", "http.url", "http.target", "user_agent.original" })
                activity.SetTag(name, null);
        }
    }
}
