namespace FMDev.Gateway.Authentication;

internal sealed class AuthenticationServiceOptions
{
    public bool Enabled { get; set; }
    public Uri? Endpoint { get; set; }
    public string OperationName { get; set; } = "Login";
    public int TimeoutSeconds { get; set; } = 5;
    public string? ServiceBearerToken { get; set; }
}

internal sealed class JwtOptions
{
    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "";
    public string Algorithm { get; set; } = "RS256";
    public int AccessTokenExpirationMinutes { get; set; } = 15;
    public string PrivateKeyPath { get; set; } = "";
    public string PublicKeyPath { get; set; } = "";
    public string? PrivateKeyPem { get; set; }
    public string? PublicKeyPem { get; set; }
}
