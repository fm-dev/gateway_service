using Microsoft.AspNetCore.Http.Features;
using Yarp.ReverseProxy.Forwarder;

namespace FMDev.Gateway.Extensions;

internal sealed class GatewayErrorMiddleware(RequestDelegate next, Serilog.ILogger logger)
{
    private readonly Serilog.ILogger errorLogger = logger.ForContext<GatewayErrorMiddleware>();

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            var limit = context.Features.Get<IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize;
            if (limit is not null && context.Request.ContentLength > limit)
            {
                context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                await WriteProblem(context);
                return;
            }

            await next(context);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            context.Abort();
        }
        catch (Exception exception)
        {
            // Exception messages can include upstream URLs and input values.
            errorLogger.Error("Gateway exception {ExceptionType} for {CorrelationId}",
                exception.GetType().FullName, context.TraceIdentifier);

            if (context.Response.HasStarted)
            {
                context.Abort();
                return;
            }

            context.Response.Clear();
            context.Response.StatusCode = exception is BadHttpRequestException badRequest
                ? badRequest.StatusCode
                : StatusCodes.Status500InternalServerError;
            await WriteProblem(context);
        }
    }

    internal static async Task WriteProblem(HttpContext context)
    {
        var error = context.Features.Get<IForwarderErrorFeature>();
        if (error is not null)
        {
            for (var exception = error.Exception; exception is not null; exception = exception.InnerException)
            {
                if (exception is BadHttpRequestException badRequest)
                {
                    context.Response.StatusCode = badRequest.StatusCode;
                    break;
                }
            }
        }

        var problems = context.RequestServices.GetRequiredService<IProblemDetailsService>();
        if (!await problems.TryWriteAsync(new ProblemDetailsContext { HttpContext = context }))
        {
            await Results.Problem(statusCode: context.Response.StatusCode,
                extensions: new Dictionary<string, object?> { ["correlationId"] = context.TraceIdentifier })
                .ExecuteAsync(context);
        }
    }
}
