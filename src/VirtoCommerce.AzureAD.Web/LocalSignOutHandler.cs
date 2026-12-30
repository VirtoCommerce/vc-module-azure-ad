using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace VirtoCommerce.AzureAD.Web;

internal class LocalSignOutHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : SignOutAuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        return Task.FromResult(AuthenticateResult.NoResult());
    }

    protected override Task HandleSignOutAsync(AuthenticationProperties properties)
    {
        // The platform has already removed its own cookies (SignInManager.SignOutAsync)
        Response.Redirect(string.IsNullOrEmpty(properties.RedirectUri) ? BuildRedirectUri("/") : properties.RedirectUri);

        return Task.CompletedTask;
    }
}
