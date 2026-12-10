using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace FMDev.Gateway.Authentication;

[ApiController]
[AllowAnonymous]
[EnableRateLimiting("login")]
[Route("api/auth")]
public sealed class AuthController(IAuthenticationService service) : ControllerBase
{
    [HttpPost("login")]
    [RequestSizeLimit(4096)]
    public async Task<IActionResult> Login(LoginRequestDto request, CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "no-store";
        var result = await service.LoginAsync(request, cancellationToken);
        return result.Outcome switch
        {
            LoginOutcome.Success => Ok(result.Token),
            LoginOutcome.InvalidCredentials => StatusCode(StatusCodes.Status401Unauthorized),
            LoginOutcome.Unavailable => StatusCode(StatusCodes.Status503ServiceUnavailable),
            LoginOutcome.Timeout => StatusCode(StatusCodes.Status504GatewayTimeout),
            _ => StatusCode(StatusCodes.Status502BadGateway)
        };
    }
}
