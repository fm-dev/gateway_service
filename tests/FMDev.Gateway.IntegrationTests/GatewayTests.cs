using System.Net;
using System.Net.WebSockets;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using FMDev.Gateway.Extensions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace FMDev.Gateway.IntegrationTests;

public sealed class GatewayTests
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "gateway-tests";
    private static readonly RsaSecurityKey SigningKey = new(RSA.Create(2048));
    private static readonly string ApiKey = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    [Fact]
    public async Task ValidatesJwtAndRequiresConfiguredRoleAndClaim()
    {
        await WithGateway(async (client, _) =>
        {
            client.DefaultRequestHeaders.Authorization = new("Bearer", IssueToken("another-api", privileged: true));
            await AssertProblem(await client.GetAsync("/protected"), HttpStatusCode.Unauthorized);
            client.DefaultRequestHeaders.Authorization = new("Bearer", IssueToken(Audience, privileged: false));
            Assert.Equal("ok", await client.GetStringAsync("/protected"));
            await AssertProblem(await client.GetAsync("/writer"), HttpStatusCode.Forbidden);
            client.DefaultRequestHeaders.Authorization = new("Bearer", IssueToken(Audience, privileged: true));
            Assert.Equal("ok", await client.GetStringAsync("/writer"));
            await AssertProblem(await client.GetAsync("/service"), HttpStatusCode.Unauthorized);
            client.DefaultRequestHeaders.Add("X-Gateway-Key", ApiKey);
            Assert.Equal("ok", await client.GetStringAsync("/service"));
        });
    }

    [Fact]
    public async Task HandlesConfiguredCorsPreflightAndStreamsMultipartAndBinaryContent()
    {
        await WithGateway(async (client, _) =>
        {
            using var preflight = new HttpRequestMessage(HttpMethod.Options, "/gateway/graphql");
            preflight.Headers.Add("Origin", "https://app.example");
            preflight.Headers.Add("Access-Control-Request-Method", "POST");
            preflight.Headers.Add("Access-Control-Request-Headers", "authorization");
            using var preflightResponse = await client.SendAsync(preflight);
            Assert.Equal(HttpStatusCode.NoContent, preflightResponse.StatusCode);
            Assert.Equal("https://app.example", preflightResponse.Headers.GetValues("Access-Control-Allow-Origin").Single());

            byte[] data = [0, 255, 127, 3];
            using var form = new MultipartFormDataContent();
            form.Add(new ByteArrayContent(data), "asset", "test.bin");
            using var upload = await client.PostAsync("/gateway/files", form);
            Assert.Equal(HttpStatusCode.Created, upload.StatusCode);
            Assert.Equal("application/octet-stream", upload.Content.Headers.ContentType?.MediaType);
            Assert.Equal(data, await upload.Content.ReadAsByteArrayAsync());
        });
    }

    private static string IssueToken(string audience, bool privileged)
    {
        List<Claim> claims = [
            new("sub", "user-1"), new("username", "reader1"), new("name", "Test Reader"),
            new("role", privileged ? "writer" : "reader")
        ];
        if (privileged)
        {
            claims.Add(new Claim("scope", "write"));
        }
        var token = new JwtSecurityToken(Issuer, audience, claims, expires: DateTime.UtcNow.AddMinutes(2),
            signingCredentials: new SigningCredentials(SigningKey, SecurityAlgorithms.RsaSha256));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    [Fact]
    public async Task ForwardsGraphQlBodyAndHeadersAndPreservesDownstreamErrors()
    {
        await WithGateway(async (client, _) =>
        {
            const string payload = """{"query":"mutation Rename { rename }","variables":{"name":"test"},"operationName":"Rename"}""";
            using var request = new HttpRequestMessage(HttpMethod.Post, "/gateway/graphql?q=1");
            request.Content = new StringContent(payload, Encoding.UTF8, "application/json");
            request.Headers.Add("X-User-Id", "forged");
            request.Headers.Add("X-Correlation-ID", "forged");
            request.Headers.Add("Authorization", "Bearer example");

            using var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
            Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal(payload, await response.Content.ReadAsStringAsync());
            Assert.Equal("?q=1", response.Headers.GetValues("X-Test-Query").Single());
            Assert.Equal("Bearer example", response.Headers.GetValues("X-Test-Authorization").Single());
            Assert.Equal("false", response.Headers.GetValues("X-Test-Forged").Single());
            Assert.Equal(response.Headers.GetValues("X-Correlation-ID").Single(),
                response.Headers.GetValues("X-Test-Correlation").Single());

            using var emptyResponse = await client.GetAsync("/gateway/graphql?empty=1");
            Assert.Equal(HttpStatusCode.NotFound, emptyResponse.StatusCode);
            Assert.Empty(await emptyResponse.Content.ReadAsByteArrayAsync());
        });
    }

    [Fact]
    public async Task BalancesAcrossConfiguredDestinations()
    {
        await WithGateway(async (client, _) =>
        {
            var first = await client.GetStringAsync("/balanced");
            var second = await client.GetStringAsync("/balanced");
            Assert.Equal(new[] { "one", "two" }, new[] { first, second }.Order().ToArray());
        });
    }

    [Fact]
    public async Task ReturnsProblemDetailsForGatewayFailures()
    {
        await WithGateway(async (client, _) =>
        {
            await AssertProblem(await client.GetAsync("/protected"), HttpStatusCode.Unauthorized);
            await AssertProblem(await client.GetAsync("/internal/admin"), HttpStatusCode.NotFound);
            await AssertProblem(await client.GetAsync("/slow"), HttpStatusCode.GatewayTimeout);
            await AssertProblem(await client.GetAsync("/unavailable"), HttpStatusCode.ServiceUnavailable);
            using var oversized = new ByteArrayContent(new byte[8192]);
            await AssertProblem(await client.PostAsync("/gateway/graphql", oversized), HttpStatusCode.RequestEntityTooLarge);
            using var allowed = await client.GetAsync("/limited");
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
            client.DefaultRequestHeaders.Add("X-Forwarded-For", "192.0.2.100");
            await AssertProblem(await client.GetAsync("/limited"), HttpStatusCode.TooManyRequests);
        });
    }

    [Fact]
    public async Task ProxiesWebSocketFrames()
    {
        await WithGateway(async (_, address) =>
        {
            using var socket = new ClientWebSocket();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var uri = new UriBuilder(address) { Scheme = "ws", Path = "/socket" }.Uri;
            await socket.ConnectAsync(uri, timeout.Token);
            var hello = "hello"u8.ToArray();
            await socket.SendAsync(hello.AsMemory(), WebSocketMessageType.Text, true, timeout.Token);
            var buffer = new byte[32];
            var frame = await socket.ReceiveAsync(buffer.AsMemory(), timeout.Token);
            Assert.Equal("hello", Encoding.UTF8.GetString(buffer, 0, frame.Count));
            await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "", timeout.Token);
        });
    }

    private static async Task AssertProblem(HttpResponseMessage response, HttpStatusCode expected)
    {
        using (response)
        {
            Assert.Equal(expected, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            Assert.Contains(response.Headers.GetValues("X-Correlation-ID").Single(),
                await response.Content.ReadAsStringAsync());
        }
    }

    private static async Task WithGateway(Func<HttpClient, Uri, Task> verify)
    {
        await using var downstream = CreateBuilder().Build();
        downstream.UseWebSockets();
        downstream.MapMethods("/graphql", ["GET", "POST"], async (HttpContext context) =>
        {
            if (context.Request.Query.ContainsKey("empty"))
                return Results.StatusCode(404);

            context.Response.Headers["X-Test-Query"] = context.Request.QueryString.Value;
            context.Response.Headers["X-Test-Authorization"] = context.Request.Headers.Authorization;
            context.Response.Headers["X-Test-Correlation"] = context.Request.Headers["X-Correlation-ID"];
            context.Response.Headers["X-Test-Forged"] = context.Request.Headers.ContainsKey("X-User-Id") ? "true" : "false";
            using var reader = new StreamReader(context.Request.Body);
            return Results.Text(await reader.ReadToEndAsync(), "application/json", statusCode: 422);
        });
        downstream.MapGet("/ok", (HttpContext context) =>
            context.Request.Headers.ContainsKey("X-Gateway-Key") ? "leaked" : "ok");
        downstream.MapGet("/one/ok", () => "one");
        downstream.MapGet("/two/ok", () => "two");
        downstream.MapPost("/files", async (HttpContext context) =>
        {
            var form = await context.Request.ReadFormAsync();
            await using var file = form.Files["asset"]!.OpenReadStream();
            context.Response.StatusCode = 201;
            context.Response.ContentType = "application/octet-stream";
            await file.CopyToAsync(context.Response.Body, context.RequestAborted);
        });
        downstream.MapGet("/slow", async (CancellationToken cancellation) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), cancellation);
            return "slow";
        });
        downstream.Map("/echo", async (HttpContext context) =>
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync();
            var buffer = new byte[32];
            var frame = await socket.ReceiveAsync(buffer.AsMemory(), context.RequestAborted);
            await socket.SendAsync(buffer.AsMemory(0, frame.Count), frame.MessageType, frame.EndOfMessage,
                context.RequestAborted);
            await socket.ReceiveAsync(buffer.AsMemory(), context.RequestAborted);
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", context.RequestAborted);
        });
        await downstream.StartAsync();

        var builder = CreateBuilder();
        var config = new Dictionary<string, string?>
        {
            ["Gateway:MaxRequestBodySize"] = "4096",
            ["Gateway:ApiKeySha256"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ApiKey))),
            ["Gateway:Authorization:Policies:service:Scheme"] = "ApiKey",
            ["Gateway:Authorization:Policies:writer:Roles:0"] = "writer",
            ["Gateway:Authorization:Policies:writer:Claims:scope:0"] = "write",
            ["Gateway:Cors:Policies:browser:Origins:0"] = "https://app.example",
            ["Gateway:Cors:Policies:browser:Methods:0"] = "POST",
            ["Gateway:Cors:Policies:browser:Headers:0"] = "authorization",
            ["Gateway:RateLimits:one:Type"] = "FixedWindow",
            ["Gateway:RateLimits:one:PermitLimit"] = "1",
            ["Gateway:RateLimits:one:Window"] = "01:00:00",
            ["ReverseProxy:Clusters:local:Destinations:primary:Address"] = AddressOf(downstream).AbsoluteUri,
            ["ReverseProxy:Clusters:empty:LoadBalancingPolicy"] = "RoundRobin",
            ["ReverseProxy:Clusters:balanced:LoadBalancingPolicy"] = "RoundRobin",
            ["ReverseProxy:Clusters:balanced:Destinations:one:Address"] = new Uri(AddressOf(downstream), "/one/").AbsoluteUri,
            ["ReverseProxy:Clusters:balanced:Destinations:two:Address"] = new Uri(AddressOf(downstream), "/two/").AbsoluteUri,
            ["ReverseProxy:Routes:graphql:Match:Methods:0"] = "GET",
            ["ReverseProxy:Routes:graphql:Match:Methods:1"] = "POST",
            ["ReverseProxy:Routes:graphql:CorsPolicy"] = "browser",
            ["ReverseProxy:Routes:writer:AuthorizationPolicy"] = "writer",
            ["ReverseProxy:Routes:service:AuthorizationPolicy"] = "service",
            ["ReverseProxy:Routes:slow:Timeout"] = "00:00:00.250",
            ["ReverseProxy:Routes:limited:RateLimiterPolicy"] = "one"
        };
        AddRoute("graphql", "/gateway/graphql", "/graphql");
        AddRoute("protected", "/protected", "/ok", anonymous: false);
        AddRoute("writer", "/writer", "/ok", anonymous: false);
        AddRoute("service", "/service", "/ok", anonymous: false);
        AddRoute("files", "/gateway/files", "/files");
        AddRoute("limited", "/limited", "/ok");
        AddRoute("slow", "/slow", "/slow");
        AddRoute("socket", "/socket", "/echo");
        AddRoute("balanced", "/balanced", "/ok", cluster: "balanced");
        AddRoute("unavailable", "/unavailable", "/ok", cluster: "empty");

        builder.Configuration.AddInMemoryCollection(config);
        builder.AddGateway();
        builder.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
        {
            options.TokenValidationParameters.ValidIssuer = Issuer;
            options.TokenValidationParameters.ValidAudience = Audience;
            options.TokenValidationParameters.IssuerSigningKey = SigningKey;
        });
        await using var gateway = builder.Build();
        gateway.UseGateway();
        await gateway.StartAsync();
        var address = AddressOf(gateway);
        using var client = new HttpClient { BaseAddress = address, Timeout = TimeSpan.FromSeconds(10) };
        try
        {
            await verify(client, address);
        }
        finally
        {
            await gateway.StopAsync();
            await downstream.StopAsync();
        }

        void AddRoute(string name, string path, string target, bool anonymous = true, string cluster = "local")
        {
            var prefix = $"ReverseProxy:Routes:{name}:";
            config[prefix + "Match:Path"] = path;
            config[prefix + "ClusterId"] = cluster;
            config[prefix + "Transforms:0:PathSet"] = target;
            if (anonymous)
                config[prefix + "AuthorizationPolicy"] = "anonymous";
        }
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
