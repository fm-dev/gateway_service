using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace FMDev.Gateway.Security;

internal sealed class ApiKeyOptions : AuthenticationSchemeOptions
{
    public byte[] Digest { get; set; } = [];
}

internal sealed class ApiKeyHandler(
    IOptionsMonitor<ApiKeyOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<ApiKeyOptions>(options, logger, encoder)
{
    internal const string SchemeName = "ApiKey";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Gateway-Key", out var values))
            return Task.FromResult(AuthenticateResult.NoResult());

        if (values.Count != 1 || string.IsNullOrEmpty(values[0]) ||
            !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(values[0]!)), Options.Digest))
        {
            return Task.FromResult(AuthenticateResult.Fail("Invalid gateway key."));
        }

        var identity = new ClaimsIdentity([new Claim("sub", "gateway-service")], SchemeName);
        return Task.FromResult(AuthenticateResult.Success(
            new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
    }
}
