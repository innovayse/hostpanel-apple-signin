using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Domain;

/// <summary>The authorization address carries exactly the parameters Apple documents.</summary>
public sealed class AuthorizationRequestTests
{
    /// <summary>Every parameter is present and encoded; no PKCE or login hint parameter is sent.</summary>
    [Fact]
    public void Build_CarriesTheDocumentedParameters()
    {
        var context = new SignInChallengeContext(AppleSamples.RedirectUri, "st&ate=1", AppleSamples.Nonce, "challenge", "person@example.com");

        var address = AuthorizationRequest.Build(new Uri("https://appleid.apple.com/auth/authorize"), AppleSamples.ServicesId, context);
        var query = FormFields.Parse(address.Query);

        Assert.Equal("https://appleid.apple.com/auth/authorize", address.GetLeftPart(UriPartial.Path));
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("form_post", query["response_mode"]);
        Assert.Equal(AppleSamples.ServicesId, query["client_id"]);
        Assert.Equal(AppleSamples.RedirectUri.AbsoluteUri, query["redirect_uri"]);
        Assert.Equal("name email", query["scope"]);
        Assert.Equal("st&ate=1", query["state"]);
        Assert.Equal(AppleSamples.Nonce, query["nonce"]);
        Assert.Equal(7, query.Count);
        Assert.DoesNotContain("code_challenge", query.Keys);
        Assert.DoesNotContain("login_hint", query.Keys);
    }
}
