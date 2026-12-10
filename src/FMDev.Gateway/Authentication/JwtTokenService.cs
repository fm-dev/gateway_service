using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FMDev.Gateway.Authentication;

internal interface IJwtTokenService
{
    LoginResponseDto Issue(LoginUserDto user);
}

internal sealed class JwtTokenService(IOptions<JwtOptions> options, JwtKeys keys, TimeProvider clock) : IJwtTokenService
{
    public LoginResponseDto Issue(LoginUserDto user)
    {
        if (!user.IsComplete)
            throw new ArgumentException("A complete authenticated identity is required.", nameof(user));

        var settings = options.Value;
        var now = clock.GetUtcNow();
        var expires = now.AddMinutes(settings.AccessTokenExpirationMinutes);
        var token = new JwtSecurityToken(settings.Issuer, settings.Audience,
        [
            new Claim(JwtRegisteredClaimNames.Sub, user.Id!),
            new Claim("username", user.Username!),
            new Claim("name", user.FullName!),
            new Claim("role", user.RoleCode!),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
            new Claim(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
                ClaimValueTypes.Integer64)
        ], now.UtcDateTime, expires.UtcDateTime, new SigningCredentials(keys.SigningKey, settings.Algorithm));
        return new(new JwtSecurityTokenHandler().WriteToken(token), "Bearer",
            settings.AccessTokenExpirationMinutes * 60, DateTimeOffset.FromUnixTimeSeconds(expires.ToUnixTimeSeconds()));
    }
}

internal sealed class JwtKeys : IDisposable
{
    private readonly RSA privateKey = RSA.Create();
    private readonly RSA publicKey = RSA.Create();

    public JwtKeys(IOptions<JwtOptions> options)
    {
        var settings = options.Value;
        try
        {
            privateKey.ImportFromPem(ReadPem(settings.PrivateKeyPem, settings.PrivateKeyPath));
            var publicPem = ReadPem(settings.PublicKeyPem, settings.PublicKeyPath);
            if (publicPem.Contains("PRIVATE KEY-----", StringComparison.Ordinal))
                throw new InvalidOperationException();
            publicKey.ImportFromPem(publicPem);
            if (privateKey.KeySize < 2048 || !privateKey.ExportSubjectPublicKeyInfo().AsSpan()
                .SequenceEqual(publicKey.ExportSubjectPublicKeyInfo()))
                throw new InvalidOperationException();

            var fingerprint = Base64UrlEncoder.Encode(SHA256.HashData(publicKey.ExportSubjectPublicKeyInfo()));
            SigningKey = new RsaSecurityKey(privateKey) { KeyId = fingerprint };
            VerificationKey = new RsaSecurityKey(publicKey.ExportParameters(false)) { KeyId = fingerprint };
            var probe = privateKey.SignData("gateway-jwt-key-check"u8, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (!publicKey.VerifyData("gateway-jwt-key-check"u8, probe, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw new InvalidOperationException();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
            CryptographicException or ArgumentException or InvalidOperationException)
        {
            Dispose();
            throw new InvalidOperationException("Configure a matching RSA signing and verification PEM key pair of at least 2048 bits.");
        }
    }

    public RsaSecurityKey SigningKey { get; }
    public RsaSecurityKey VerificationKey { get; }

    private static string ReadPem(string? pem, string path) =>
        string.IsNullOrWhiteSpace(pem) ? File.ReadAllText(path) : pem.Replace("\\n", "\n", StringComparison.Ordinal);

    public void Dispose()
    {
        privateKey.Dispose();
        publicKey.Dispose();
    }
}
