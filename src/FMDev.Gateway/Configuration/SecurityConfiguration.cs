
using System.Security.Claims;
using FMDev.Gateway.Authentication;
using FMDev.Gateway.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;

namespace FMDev.Gateway.Configuration;

internal static class SecurityConfiguration
{
    public static void AddGatewaySecurity(this IServiceCollection services, IConfiguration configuration)
    {
        var authentication = services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(options =>
            {
                options.IncludeErrorDetails = false;
                options.MapInboundClaims = false;
                options.Events = new JwtBearerEvents
                {
                    OnTokenValidated = context =>
                    {
                        if (context.Principal?.Identity is not ClaimsIdentity identity ||
                            !CurrentUserService.ReadIdentity(identity).IsComplete)
                        {
                            context.Fail("Required identity claims are missing.");
                        }
                        return Task.CompletedTask;
                    }
                };
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    IgnoreTrailingSlashWhenValidatingAudience = false,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ClockSkew = TimeSpan.Zero,
                    AuthenticationType = JwtBearerDefaults.AuthenticationScheme,
                    NameClaimType = "username",
                    RoleClaimType = "role"
                };
            });

        var apiKeyDigest = configuration["Gateway:ApiKeySha256"];
        if (!string.IsNullOrWhiteSpace(apiKeyDigest))
        {
            var digest = Convert.FromHexString(apiKeyDigest);
            if (digest.Length != 32)
                throw new InvalidOperationException("Gateway:ApiKeySha256 must be a 32-byte SHA-256 digest in hex.");

            authentication.AddScheme<ApiKeyOptions, ApiKeyHandler>(
                ApiKeyHandler.SchemeName, options => options.Digest = digest);
        }

        services.AddAuthorization(options =>
            {
                options.AddPolicy("authenticated", policy => policy.RequireAuthenticatedUser());
                foreach (var entry in configuration.GetSection("Gateway:Authorization:Policies").GetChildren())
                {
                    var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser();
                    var scheme = entry["Scheme"] ?? JwtBearerDefaults.AuthenticationScheme;
                    if (scheme != JwtBearerDefaults.AuthenticationScheme &&
                        (scheme != ApiKeyHandler.SchemeName || string.IsNullOrWhiteSpace(apiKeyDigest)))
                    {
                        throw new InvalidOperationException($"Invalid authentication scheme in policy '{entry.Key}'.");
                    }
                    policy.AddAuthenticationSchemes(scheme);

                    var roles = entry.GetSection("Roles").Get<string[]>() ?? [];
                    if (roles.Length > 0)
                        policy.RequireRole(roles);
                    foreach (var claim in entry.GetSection("Claims").GetChildren())
                    {
                        var values = claim.Get<string[]>() ?? [];
                        if (values.Length == 0)
                            policy.RequireClaim(claim.Key);
                        else
                            policy.RequireClaim(claim.Key, values);
                    }

                    options.AddPolicy(entry.Key, policy.Build());
                }
            });

        services.AddCors(options =>
        {
            foreach (var entry in configuration.GetSection("Gateway:Cors:Policies").GetChildren())
            {
                var origins = entry.GetSection("Origins").Get<string[]>() ?? [];
                if (origins.Length == 0 || origins.Contains("*"))
                    throw new InvalidOperationException($"CORS policy '{entry.Key}' needs explicit origins.");

                options.AddPolicy(entry.Key, policy => policy.WithOrigins(origins)
                    .WithMethods(entry.GetSection("Methods").Get<string[]>() ?? ["GET"])
                    .WithHeaders(entry.GetSection("Headers").Get<string[]>() ?? [])
                    .WithExposedHeaders("X-Correlation-ID"));
            }
        });
    }
}

