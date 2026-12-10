using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace FMDev.Gateway.Authentication;

public sealed record CurrentUser(string Id, string Username, string Name, string Role);

public interface ICurrentUserService
{
    CurrentUser? User { get; }
}

internal sealed class CurrentUserService(IHttpContextAccessor contexts) : ICurrentUserService
{
    public CurrentUser? User
    {
        get
        {
            var identity = contexts.HttpContext?.User.Identities.FirstOrDefault(identity =>
                identity.IsAuthenticated && identity.AuthenticationType == JwtBearerDefaults.AuthenticationScheme);
            if (identity is null)
                return null;

            var user = ReadIdentity(identity);
            return user.IsComplete ? new(user.Id!, user.Username!, user.FullName!, user.RoleCode!) : null;
        }
    }

    internal static LoginUserDto ReadIdentity(ClaimsIdentity identity) =>
        new(ClaimValue(identity, "sub"), ClaimValue(identity, "username"),
            ClaimValue(identity, "name"), ClaimValue(identity, "role"));

    private static string? ClaimValue(ClaimsIdentity identity, string type) => identity.FindFirst(type)?.Value;
}
