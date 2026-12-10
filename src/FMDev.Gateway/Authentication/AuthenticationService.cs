using System.Diagnostics;

namespace FMDev.Gateway.Authentication;

public interface IAuthenticationService
{
    Task<LoginResult> LoginAsync(LoginRequestDto credentials, CancellationToken cancellationToken);
}

internal sealed class AuthenticationService(
    GraphQLAuthClient upstream, IJwtTokenService tokens, IHttpContextAccessor contextAccessor, Serilog.ILogger logger)
    : IAuthenticationService
{
    public async Task<LoginResult> LoginAsync(LoginRequestDto credentials, CancellationToken cancellationToken)
    {
        var start = Stopwatch.GetTimestamp();
        var outcome = "Error";
        try
        {
            var result = await upstream.LoginAsync(credentials, cancellationToken);
            var token = result.Outcome == LoginOutcome.Success ? tokens.Issue(result.User!) : null;
            outcome = result.Outcome.ToString();
            return new(result.Outcome, token);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            outcome = "Canceled";
            throw;
        }
        finally
        {
            logger.ForContext<AuthenticationService>().Information(
                "Authentication {Outcome} via {UpstreamService} in {DurationMs} ms (correlation {CorrelationId}, trace {TraceId})",
                outcome, "GraphQL Authentication Service", Stopwatch.GetElapsedTime(start).TotalMilliseconds,
                contextAccessor.HttpContext?.TraceIdentifier, Activity.Current?.TraceId.ToString());
        }
    }
}
