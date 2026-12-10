using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;

namespace FMDev.Gateway.Authentication;

internal static partial class AuthenticationConfiguration
{
    internal static bool IsEnabled(IConfiguration configuration) =>
        configuration.GetValue<bool>("AuthenticationService:Enabled");

    internal static void AddLogin(this WebApplicationBuilder builder)
    {
        var services = builder.Services;
        services.AddHttpContextAccessor();
        services.AddScoped<ICurrentUserService, CurrentUserService>();
        if (!IsEnabled(builder.Configuration))
            return;

        services.AddOptions<AuthenticationServiceOptions>()
            .BindConfiguration("AuthenticationService")
            .Validate(options =>
            {
                var endpoint = options.Endpoint;
                return endpoint is { IsAbsoluteUri: true, UserInfo.Length: 0, Fragment.Length: 0, Query.Length: 0 } &&
                    (endpoint.Scheme == Uri.UriSchemeHttps ||
                        (builder.Environment.IsEnvironment("Testing") && endpoint.IsLoopback && endpoint.Scheme == Uri.UriSchemeHttp));
            }, "AuthenticationService:Endpoint must be an absolute HTTPS endpoint.")
            .Validate(options => options.OperationName is not null && GraphQLName().IsMatch(options.OperationName),
                "AuthenticationService:OperationName must be a valid GraphQL name.")
            .Validate(options => options.TimeoutSeconds is >= 1 and <= 60,
                "AuthenticationService:TimeoutSeconds must be between 1 and 60.")
            .Validate(options => options.ServiceBearerToken is null || !options.ServiceBearerToken.Any(char.IsWhiteSpace),
                "AuthenticationService:ServiceBearerToken must contain no whitespace.")
            .ValidateOnStart();

        services.AddOptions<JwtOptions>()
            .BindConfiguration("Jwt")
            .Validate(options => !string.IsNullOrWhiteSpace(options.Issuer) &&
                !string.IsNullOrWhiteSpace(options.Audience) &&
                (!string.IsNullOrWhiteSpace(options.PrivateKeyPem) || !string.IsNullOrWhiteSpace(options.PrivateKeyPath)) &&
                (!string.IsNullOrWhiteSpace(options.PublicKeyPem) || !string.IsNullOrWhiteSpace(options.PublicKeyPath)) &&
                options.Algorithm == "RS256" && options.AccessTokenExpirationMinutes is >= 1 and <= 60,
                "Jwt requires an issuer, audience, matching PEM keys (content or file paths), RS256 and an expiration between 1 and 60 minutes.")
            .ValidateOnStart();

        services.AddSingleton<JwtKeys>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<IJwtTokenService, JwtTokenService>();
        services.AddScoped<IAuthenticationService, AuthenticationService>();
        services.AddHttpClient<GraphQLAuthClient>((provider, client) =>
        {
            client.Timeout = TimeSpan.FromSeconds(
                provider.GetRequiredService<IOptions<AuthenticationServiceOptions>>().Value.TimeoutSeconds);
            client.MaxResponseContentBufferSize = 64 * 1024;
        }).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false
        }).RemoveAllLoggers();

        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<JwtKeys, IOptions<JwtOptions>>((bearer, keys, options) =>
            {
                bearer.TokenValidationParameters.IssuerSigningKey = keys.VerificationKey;
                bearer.TokenValidationParameters.ValidIssuer = options.Value.Issuer;
                bearer.TokenValidationParameters.ValidAudience = options.Value.Audience;
            });

        services.AddControllers().AddApplicationPart(typeof(AuthController).Assembly).ConfigureApiBehaviorOptions(options =>
        {
            options.SuppressMapClientErrors = true;
            options.InvalidModelStateResponseFactory = _ => new Microsoft.AspNetCore.Mvc.BadRequestResult();
        });
    }

    [GeneratedRegex(@"\A[_A-Za-z][_0-9A-Za-z]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex GraphQLName();
}
