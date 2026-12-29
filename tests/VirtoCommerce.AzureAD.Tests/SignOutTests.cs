using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Xunit;

namespace VirtoCommerce.AzureAD.Tests;

public class SignOutTests
{
    private const string Scheme = "AzureAD";

    [Theory]
    [InlineData("/admin", "/admin")]
    [InlineData(null, "/")]
    public async Task SignOut_ByDefault_ReturnsToApplication(string redirectUri, string expectedLocation)
    {
        var context = await SignOut(GetOptions([]), redirectUri);

        Assert.True(context.Handled);
        Assert.Equal(expectedLocation, context.Response.Headers.Location);
    }

    [Fact]
    public async Task SignOut_WhenSignOutFromProviderIsEnabled_GoesToProvider()
    {
        var context = await SignOut(GetOptions(new() { ["SignOutFromProvider"] = "true" }), "/admin");

        Assert.False(context.Handled);
        Assert.False(context.Response.Headers.ContainsKey("Location"));
    }

    [Theory]
    [InlineData(null, "select_account")]
    [InlineData("login", "login")]
    [InlineData("", null)]
    public void Prompt_IsConfigurable(string configured, string expected)
    {
        var settings = new Dictionary<string, string>();
        if (configured != null)
        {
            settings["Prompt"] = configured;
        }

        Assert.Equal(expected, GetOptions(settings).Prompt);
    }

    private static async Task<RedirectContext> SignOut(OpenIdConnectOptions options, string redirectUri)
    {
        var context = new RedirectContext(
            new DefaultHttpContext(),
            new AuthenticationScheme(Scheme, Scheme, typeof(OpenIdConnectHandler)),
            options,
            new AuthenticationProperties { RedirectUri = redirectUri })
        {
            ProtocolMessage = new OpenIdConnectMessage(),
        };

        await options.Events.RedirectToIdentityProviderForSignOut(context);

        return context;
    }

    private static OpenIdConnectOptions GetOptions(Dictionary<string, string> settings)
    {
        var values = new Dictionary<string, string>
        {
            ["AzureAd:Enabled"] = "true",
            ["AzureAd:ApplicationId"] = "client-id",
            ["AzureAd:TenantId"] = "common",
        };

        foreach (var (key, value) in settings)
        {
            values[$"AzureAd:{key}"] = value;
        }

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication();

        new Web.Module { Configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build() }.Initialize(services);

        return services.BuildServiceProvider().GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(Scheme);
    }
}
