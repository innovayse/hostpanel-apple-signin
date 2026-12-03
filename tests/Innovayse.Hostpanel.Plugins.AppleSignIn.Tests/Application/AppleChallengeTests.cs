using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Application;

/// <summary>The plugin's provider key, its configured switch and the challenge it builds.</summary>
public sealed class AppleChallengeTests
{
    /// <summary>The provider key is the stable <c>apple</c>.</summary>
    [Fact]
    public void ProviderKey_IsApple()
    {
        Assert.Equal("apple", new PluginHarness().Plugin().ProviderKey);
    }

    /// <summary>With every setting the plugin is configured, and it contacts nobody to say so.</summary>
    [Fact]
    public void IsConfigured_IsTrueWithEverySetting()
    {
        var harness = new PluginHarness();

        Assert.True(harness.Plugin().IsConfigured);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>A missing or malformed setting leaves the plugin unconfigured, so the host shows no button.</summary>
    /// <param name="key">The setting.</param>
    /// <param name="value">Its value.</param>
    [Theory]
    [InlineData(AppleConfigKeys.ServicesId, null)]
    [InlineData(AppleConfigKeys.ServicesId, "not a services id")]
    [InlineData(AppleConfigKeys.TeamId, null)]
    [InlineData(AppleConfigKeys.TeamId, "short")]
    [InlineData(AppleConfigKeys.KeyId, "lowercase1")]
    [InlineData(AppleConfigKeys.PrivateKey, null)]
    [InlineData(AppleConfigKeys.PrivateKey, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")]
    public void IsConfigured_IsFalseForAMissingOrMalformedSetting(string key, string? value)
    {
        Assert.False(new PluginHarness().With(key, value).Plugin().IsConfigured);
    }

    /// <summary>The challenge is Apple's authorization address with form_post, answered as a form POST callback.</summary>
    [Fact]
    public async Task CreateChallenge_SendsTheBrowserToAppleWithFormPost()
    {
        var harness = new PluginHarness();
        var context = new SignInChallengeContext(AppleSamples.RedirectUri, "state-123", AppleSamples.Nonce, "challenge", null);

        var challenge = await harness.Plugin().CreateChallengeAsync(context, CancellationToken.None);
        var query = FormFields.Parse(challenge.AuthorizationUrl.Query);

        Assert.Equal(SignInResponseMode.FormPost, challenge.ResponseMode);
        Assert.Equal(Uri.UriSchemeHttps, challenge.AuthorizationUrl.Scheme);
        Assert.Equal(PluginHarness.Endpoints.Authorize.AbsolutePath, challenge.AuthorizationUrl.AbsolutePath);
        Assert.Equal("form_post", query["response_mode"]);
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("name email", query["scope"]);
        Assert.Equal(AppleSamples.ServicesId, query["client_id"]);
        Assert.Equal("state-123", query["state"]);
        Assert.Equal(AppleSamples.Nonce, query["nonce"]);
        Assert.Equal(AppleSamples.RedirectUri.AbsoluteUri, query["redirect_uri"]);
        Assert.Empty(harness.Server.Requests);
    }
}
