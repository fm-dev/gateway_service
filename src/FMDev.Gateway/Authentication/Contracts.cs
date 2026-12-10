using System.ComponentModel.DataAnnotations;
using System.Text;

namespace FMDev.Gateway.Authentication;

public sealed class LoginRequestDto : IValidatableObject
{
    [Required]
    public string? Username { get; init; }

    [Required(AllowEmptyStrings = true)]
    public string? Password { get; init; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Username is not null && Username.Trim().EnumerateRunes().Count() > 50)
            yield return new ValidationResult("Username exceeds 50 characters.", [nameof(Username)]);
        if (Password is not null && (Password.Length == 0 || Encoding.UTF8.GetByteCount(Password) > 72))
            yield return new ValidationResult("Password must contain between 1 and 72 UTF-8 bytes.", [nameof(Password)]);
    }
}

public sealed record LoginResponseDto(string AccessToken, string TokenType, int ExpiresIn, DateTimeOffset ExpiresAt);

internal sealed record LoginUserDto(string? Id, string? Username, string? FullName, string? RoleCode)
{
    internal bool IsComplete => !string.IsNullOrWhiteSpace(Id) &&
        !string.IsNullOrWhiteSpace(Username) && !string.IsNullOrWhiteSpace(FullName) &&
        !string.IsNullOrWhiteSpace(RoleCode);
}

internal sealed record GraphQLResponseDto(LoginDataDto? Data, GraphQLErrorDto?[]? Errors);
internal sealed record LoginDataDto(LoginUserDto? Login);
internal sealed record GraphQLErrorDto(string[]? Path, GraphQLErrorExtensionsDto? Extensions);
internal sealed record GraphQLErrorExtensionsDto(string? Code);

public enum LoginOutcome
{
    Success,
    InvalidCredentials,
    InvalidUpstreamResponse,
    Unavailable,
    Timeout
}

public sealed record LoginResult(LoginOutcome Outcome, LoginResponseDto? Token = null);
internal sealed record UpstreamLoginResult(LoginOutcome Outcome, LoginUserDto? User = null);
