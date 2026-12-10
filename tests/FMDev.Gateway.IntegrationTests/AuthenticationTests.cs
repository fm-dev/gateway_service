using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using FMDev.Gateway.Authentication;
using FMDev.Gateway.Extensions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace FMDev.Gateway.IntegrationTests;

public sealed class AuthenticationTests : IClassFixture<AuthGatewayFixture>
{
    private readonly AuthGatewayFixture gateway;

    public AuthenticationTests(AuthGatewayFixture gateway) => this.gateway = gateway;

    [Fact]
    public async Task LoginIssuesAllowlistedTokenAcceptedByProtectedRestAndGraphQlRoutes()
    {
        using var client = gateway.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/protected/rest")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await client.PostAsJsonAsync("/protected/graphql", new { query = "{ status }" })).StatusCode);

        using var response = await Login(client, "writer");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var login = (await response.Content.ReadFromJsonAsync<LoginResponseDto>())!;
        Assert.Equal("Bearer", login.TokenType);
        Assert.Equal(900, login.ExpiresIn);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(login.AccessToken);
        Assert.Equal("RS256", jwt.Header.Alg);
        Assert.NotEmpty(jwt.Header.Kid);
        Assert.Equal(AuthGatewayFixture.Issuer, jwt.Issuer);
        Assert.Equal(AuthGatewayFixture.Audience, Assert.Single(jwt.Audiences));
        Assert.Equal("writer", jwt.Claims.Single(claim => claim.Type == "role").Value);
        Assert.Equal(login.ExpiresAt.ToUnixTimeSeconds(), jwt.Payload.Expiration);
        Assert.Equal(TimeSpan.FromMinutes(15), jwt.ValidTo - jwt.IssuedAt);
        Assert.Equal(
            new[] { "aud", "exp", "iat", "iss", "jti", "name", "nbf", "role", "sub", "username" },
            jwt.Claims.Select(claim => claim.Type).Order().ToArray());

        client.DefaultRequestHeaders.Authorization = new("Bearer", login.AccessToken);
        using var rest = await client.GetAsync("/protected/rest");
        using var graphql = await client.PostAsJsonAsync("/protected/graphql", new { query = "{ status }" });
        Assert.Equal(HttpStatusCode.OK, rest.StatusCode);
        Assert.Equal(HttpStatusCode.OK, graphql.StatusCode);
        Assert.Equal("Bearer " + login.AccessToken, await graphql.Content.ReadAsStringAsync());
        Assert.Equal(new CurrentUser("42", "writer", "Test User", "writer"),
            await client.GetFromJsonAsync<CurrentUser>("/test/current"));
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/protected/write")).StatusCode);
    }

    [Theory]
    [InlineData("wrong", 401)]
    [InlineData("disabled", 401)]
    [InlineData("graphql-error", 502)]
    [InlineData("partial", 502)]
    [InlineData("missing", 502)]
    [InlineData("malformed", 502)]
    [InlineData("unavailable", 503)]
    [InlineData("timeout", 504)]
    public async Task FailureReturnsSanitizedProblemAndNoToken(string username, int status)
    {
        using var client = gateway.CreateClient();
        using var response = await Login(client, username);
        await AssertProblem(response, status);
    }

    [Fact]
    public async Task RejectsMalformedLoginFormat()
    {
        using var client = gateway.CreateClient();
        using var response = await client.PostAsJsonAsync("/api/auth/login", new { username = "reader" });
        await AssertProblem(response, 400);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("expired")]
    [InlineData("signature")]
    [InlineData("algorithm")]
    [InlineData("claim")]
    public async Task RejectsInvalidTokens(string defect)
    {
        using var client = gateway.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", gateway.CreateInvalidToken(defect));
        using var response = await client.GetAsync("/protected/rest");
        await AssertProblem(response, 401);
    }

    [Fact]
    public async Task RoleComesFromResolverAndClientHeadersCannotOverrideIt()
    {
        using var client = gateway.CreateClient();
        using var response = await Login(client, "reader");
        var login = (await response.Content.ReadFromJsonAsync<LoginResponseDto>())!;
        client.DefaultRequestHeaders.Authorization = new("Bearer", login.AccessToken);
        client.DefaultRequestHeaders.Add("X-User-Role", "writer");
        using var refused = await client.GetAsync("/protected/write");
        await AssertProblem(refused, 403);
    }

    [Fact]
    public async Task LoginRateLimitUsesPeerAddressAndResistsSpoofedForwardedHeaders()
    {
        await using var limitedGateway = new AuthGatewayFixture(loginPermits: 1);
        await limitedGateway.InitializeAsync();
        using var client = limitedGateway.CreateClient();
        using var first = await Login(client, "wrong");
        await AssertProblem(first, 401);
        client.DefaultRequestHeaders.Add("X-Forwarded-For", "192.0.2.100");
        using var next = await Login(client, "wrong");
        await AssertProblem(next, 429);
    }

    private static Task<HttpResponseMessage> Login(HttpClient client, string username) =>
        client.PostAsJsonAsync("/api/auth/login", new { username, password = AuthGatewayFixture.TestPassword });

    private static async Task AssertProblem(HttpResponseMessage response, int status)
    {
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(response.Headers.GetValues("X-Correlation-ID").Single(), body);
        Assert.DoesNotContain("accessToken", body);
        Assert.DoesNotContain(AuthGatewayFixture.TestPassword, body);
        Assert.DoesNotContain("upstream-private-detail", body);
    }
}

public sealed class AuthGatewayFixture : IAsyncLifetime, IAsyncDisposable
{
    internal const string Issuer = "https://gateway.test";
    internal const string Audience = "gateway-tests";
    internal const string TestPassword = "test-pass-*\"";
    private readonly int loginPermits;
    private readonly RSA signing = RSA.Create(2048);
    private WebApplication? upstream;
    private WebApplication? gateway;

    public AuthGatewayFixture() : this(100) { }

    internal AuthGatewayFixture(int loginPermits) => this.loginPermits = loginPermits;

    public async Task InitializeAsync()
    {
        upstream = CreateBuilder().Build();
        upstream.MapPost("/login-override", (Delegate)MockLogin);
        upstream.Map("/echo", (HttpContext context) => Results.Text(context.Request.Headers.Authorization));
        await upstream.StartAsync();

        var builder = CreateBuilder();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:MaxRequestBodySize"] = "10485760",
            ["Gateway:RateLimits:login:Type"] = "FixedWindow",
            ["Gateway:RateLimits:login:PartitionBy"] = "Ip",
            ["Gateway:RateLimits:login:PermitLimit"] = loginPermits.ToString(),
            ["Gateway:Authorization:Policies:writer:Roles:0"] = "writer",
            ["AuthenticationService:Enabled"] = "true",
            ["AuthenticationService:Endpoint"] = "https://unused.test/graphql",
            ["AuthenticationService:OperationName"] = "Login",
            ["AuthenticationService:TimeoutSeconds"] = "1",
            ["Jwt:Issuer"] = Issuer,
            ["Jwt:Audience"] = Audience,
            ["ReverseProxy:Clusters:mock:Destinations:default:Address"] = AddressOf(upstream).AbsoluteUri,
            ["ReverseProxy:Routes:rest:Match:Path"] = "/protected/rest",
            ["ReverseProxy:Routes:rest:ClusterId"] = "mock",
            ["ReverseProxy:Routes:rest:Transforms:0:PathSet"] = "/echo",
            ["ReverseProxy:Routes:graphql:Match:Path"] = "/protected/graphql",
            ["ReverseProxy:Routes:graphql:Match:Methods:0"] = "POST",
            ["ReverseProxy:Routes:graphql:ClusterId"] = "mock",
            ["ReverseProxy:Routes:graphql:Transforms:0:PathSet"] = "/echo",
            ["ReverseProxy:Routes:writer:Match:Path"] = "/protected/write",
            ["ReverseProxy:Routes:writer:ClusterId"] = "mock",
            ["ReverseProxy:Routes:writer:AuthorizationPolicy"] = "writer",
            ["ReverseProxy:Routes:writer:Transforms:0:PathSet"] = "/echo"
        });

        var prefix = $"GATEWAY_TEST_{Guid.NewGuid():N}_";
        var endpointVariable = prefix + "AuthenticationService__Endpoint";
        var operationVariable = prefix + "AuthenticationService__OperationName";
        var privatePemVariable = prefix + "Jwt__PrivateKeyPem";
        var publicPemVariable = prefix + "Jwt__PublicKeyPem";
        try
        {
            Environment.SetEnvironmentVariable(endpointVariable, new Uri(AddressOf(upstream), "/login-override").AbsoluteUri);
            Environment.SetEnvironmentVariable(operationVariable, "GatewayLogin");
            Environment.SetEnvironmentVariable(privatePemVariable, signing.ExportPkcs8PrivateKeyPem().Replace("\n", "\\n", StringComparison.Ordinal));
            Environment.SetEnvironmentVariable(publicPemVariable, signing.ExportSubjectPublicKeyInfoPem());
            builder.Configuration.AddEnvironmentVariables(prefix);
        }
        finally
        {
            Environment.SetEnvironmentVariable(endpointVariable, null);
            Environment.SetEnvironmentVariable(operationVariable, null);
            Environment.SetEnvironmentVariable(privatePemVariable, null);
            Environment.SetEnvironmentVariable(publicPemVariable, null);
        }

        builder.AddGateway();
        gateway = builder.Build();
        gateway.UseGateway();
        gateway.MapGet("/test/current", (ICurrentUserService user) => user.User).RequireAuthorization();
        await gateway.StartAsync();
    }

    private static async Task<IResult> MockLogin(HttpContext context)
    {
        using var json = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: context.RequestAborted);
        var request = json.RootElement;
        var input = request.GetProperty("variables").GetProperty("input");
        var username = input.GetProperty("username").GetString();
        var query = request.GetProperty("query").GetString();
        if (request.GetProperty("operationName").GetString() != "GatewayLogin" ||
            input.GetProperty("password").GetString() != TestPassword ||
            query is null || !query.StartsWith("mutation GatewayLogin($input: LoginInput!)", StringComparison.Ordinal) ||
            query.Contains(TestPassword, StringComparison.Ordinal) || !query.Contains("login(input: $input)", StringComparison.Ordinal))
            return Results.BadRequest();

        const string success = """{"data":{"login":{"id":"42","username":"writer","fullName":"Test User","roleCode":"writer","passwordHash":"upstream-private-detail"}}}""";
        const string invalid = """{"data":null,"errors":[{"path":["login"],"extensions":{"code":"UNAUTHENTICATED"},"message":"upstream-private-detail"}]}""";
        if (username == "timeout")
            await Task.Delay(TimeSpan.FromSeconds(5), context.RequestAborted);

        return username switch
        {
            "wrong" or "disabled" => Results.Text(invalid, "application/json"),
            "graphql-error" => Results.Text("""{"errors":[{"path":["login"],"extensions":{"code":"INTERNAL"},"message":"upstream-private-detail"}]}""", "application/json"),
            "partial" => Results.Text(success[..^1] + ""","errors":[{"path":["login"],"extensions":{"code":"UNAUTHENTICATED"}}]}""", "application/json"),
            "missing" => Results.Text("""{"data":{"login":{"id":"42","username":"writer","fullName":"Test User","roleCode":null}}}""", "application/json"),
            "malformed" => Results.Text("upstream-private-detail", "application/json"),
            "unavailable" => Results.StatusCode(503),
            "reader" => Results.Text(success.Replace("writer", "reader", StringComparison.Ordinal), "application/json"),
            _ => Results.Text(success, "application/json")
        };
    }

    internal string CreateInvalidToken(string defect)
    {
        using var otherKey = RSA.Create(2048);
        var key = new RsaSecurityKey(defect == "signature" ? otherKey : signing);
        var algorithm = defect == "algorithm" ? SecurityAlgorithms.RsaSha512 : SecurityAlgorithms.RsaSha256;
        List<Claim> claims = [new("sub", "42"), new("username", "writer"), new("name", "Test User")];
        if (defect != "claim")
            claims.Add(new Claim("role", "writer"));
        var now = DateTime.UtcNow;
        var token = new JwtSecurityToken(defect == "issuer" ? "https://other.test" : Issuer,
            defect == "audience" ? "other-api" : Audience, claims, now.AddMinutes(-5),
            defect == "expired" ? now.AddMinutes(-1) : now.AddMinutes(5), new SigningCredentials(key, algorithm));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    internal HttpClient CreateClient() => new() { BaseAddress = AddressOf(gateway!), Timeout = TimeSpan.FromSeconds(15) };

    async Task IAsyncLifetime.DisposeAsync() => await DisposeAsync();

    public async ValueTask DisposeAsync()
    {
        if (gateway is not null)
        {
            await gateway.StopAsync();
            await gateway.DisposeAsync();
        }
        if (upstream is not null)
        {
            await upstream.StopAsync();
            await upstream.DisposeAsync();
        }
        signing.Dispose();
    }

    private static WebApplicationBuilder CreateBuilder()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing", Args = [] });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        return builder;
    }

    private static Uri AddressOf(WebApplication app) =>
        new(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
}
