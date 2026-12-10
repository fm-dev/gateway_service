using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using FMDev.Gateway.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace FMDev.Gateway.UnitTests;

public sealed class AuthenticationTests
{
    [Fact]
    public void TokenServiceRejectsIncompleteIdentityAndIssuesUniqueTokens()
    {
        using var rsa = RSA.Create(2048);
        using var paths = new PemFiles(rsa, rsa);
        var settings = paths.Options;
        using var keys = new JwtKeys(settings);
        var tokens = new JwtTokenService(settings, keys, TimeProvider.System);
        Assert.Throws<ArgumentException>(() => tokens.Issue(new("1", "sample", "Sample User", null)));

        var user = new LoginUserDto("1", "sample", "Sample User", "reader");
        var reader = new JwtSecurityTokenHandler();
        var first = reader.ReadJwtToken(tokens.Issue(user).AccessToken);
        var second = reader.ReadJwtToken(tokens.Issue(user).AccessToken);
        Assert.NotEqual(first.Id, second.Id);
        Assert.Equal(keys.VerificationKey.KeyId, first.Header.Kid);
        Assert.Null(keys.VerificationKey.Parameters.D);
    }

    [Fact]
    public void KeyInitializationRejectsMismatchedPemFiles()
    {
        using var first = RSA.Create(2048);
        using var second = RSA.Create(2048);
        using var paths = new PemFiles(first, second);
        Assert.Throws<InvalidOperationException>(() => new JwtKeys(paths.Options));
    }

    [Fact]
    public void CurrentUserRequiresAuthenticatedBearerIdentity()
    {
        var context = new DefaultHttpContext();
        var service = new CurrentUserService(new HttpContextAccessor { HttpContext = context });
        Claim[] claims = [new("sub", "42"), new("username", "sample"), new("name", "Sample User"), new("role", "reader")];
        context.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "ApiKey"));
        Assert.Null(service.User);

        context.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        Assert.Equal(new CurrentUser("42", "sample", "Sample User", "reader"), service.User);
    }

    private sealed class PemFiles : IDisposable
    {
        private readonly string privatePath = Path.GetTempFileName();
        private readonly string publicPath = Path.GetTempFileName();

        public PemFiles(RSA signer, RSA verifier)
        {
            File.WriteAllText(privatePath, signer.ExportPkcs8PrivateKeyPem());
            File.WriteAllText(publicPath, verifier.ExportSubjectPublicKeyInfoPem());
            Options = Microsoft.Extensions.Options.Options.Create(new JwtOptions
            {
                Issuer = "issuer", Audience = "audience", PrivateKeyPath = privatePath, PublicKeyPath = publicPath
            });
        }

        public IOptions<JwtOptions> Options { get; }

        public void Dispose()
        {
            File.Delete(privatePath);
            File.Delete(publicPath);
        }
    }
}
