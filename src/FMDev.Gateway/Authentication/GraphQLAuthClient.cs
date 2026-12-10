using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace FMDev.Gateway.Authentication;

internal sealed class GraphQLAuthClient(HttpClient client, IOptions<AuthenticationServiceOptions> options)
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false
    };

    private static readonly string LoginQuery = LoadQuery();

    public async Task<UpstreamLoginResult> LoginAsync(LoginRequestDto credentials, CancellationToken cancellationToken)
    {
        var settings = options.Value;
        var query = LoginQuery.Replace("mutation Login(", $"mutation {settings.OperationName}(", StringComparison.Ordinal);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, settings.Endpoint)
            {
                Content = JsonContent.Create(new
                {
                    query,
                    operationName = settings.OperationName,
                    variables = new { input = new { username = credentials.Username!.Trim(), password = credentials.Password } }
                })
            };
            request.Headers.Accept.ParseAdd("application/graphql-response+json");
            request.Headers.Accept.ParseAdd("application/json");
            if (settings.ServiceBearerToken is { Length: > 0 } token)
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            using var response = await client.SendAsync(request, cancellationToken);
            if (response.StatusCode == HttpStatusCode.GatewayTimeout)
                return new(LoginOutcome.Timeout);
            if (response.StatusCode is HttpStatusCode.ServiceUnavailable or HttpStatusCode.TooManyRequests)
                return new(LoginOutcome.Unavailable);
            if (!response.IsSuccessStatusCode)
                return new(LoginOutcome.InvalidUpstreamResponse);

            var body = await response.Content.ReadFromJsonAsync<GraphQLResponseDto>(JsonOptions, cancellationToken);
            if (body?.Errors is { Length: > 0 } errors)
            {
                var error = errors[0];
                return errors.Length == 1 && body.Data?.Login is null &&
                    error?.Path is ["login"] && error.Extensions?.Code == "UNAUTHENTICATED"
                    ? new(LoginOutcome.InvalidCredentials)
                    : new(LoginOutcome.InvalidUpstreamResponse);
            }

            return body?.Data?.Login is { IsComplete: true } user
                ? new(LoginOutcome.Success, user)
                : new(LoginOutcome.InvalidUpstreamResponse);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(LoginOutcome.Timeout);
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError is
            HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError)
        {
            return new(LoginOutcome.Unavailable);
        }
        catch (HttpRequestException)
        {
            return new(LoginOutcome.InvalidUpstreamResponse);
        }
        catch (JsonException)
        {
            return new(LoginOutcome.InvalidUpstreamResponse);
        }
        catch (InvalidOperationException)
        {
            return new(LoginOutcome.InvalidUpstreamResponse);
        }
    }

    private static string LoadQuery()
    {
        using var stream = typeof(GraphQLAuthClient).Assembly
            .GetManifestResourceStream("FMDev.Gateway.Authentication.Queries.Login.graphql")
            ?? throw new InvalidOperationException("The embedded Login operation is missing.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
