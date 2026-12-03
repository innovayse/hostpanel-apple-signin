using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Application;

/// <summary>Completing a sign-in: the code exchange, the id_token verification and the identity answered.</summary>
public sealed class AppleCompleteTests
{
    /// <summary>A first sign-in answers the verified identity with the name from the one-time user field.</summary>
    [Fact]
    public async Task Complete_FirstSignIn_AnswersTheIdentityWithTheName()
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow())));

        var result = await harness.Plugin().CompleteAsync(
            PluginHarness.Callback(AppleSamples.UserField("Ada", "Lovelace", AppleSamples.Email)), CancellationToken.None);

        Assert.Null(result.Failure);
        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Equal(AppleSamples.Subject, identity.Subject);
        Assert.Equal(AppleSamples.Email, identity.Email);
        Assert.True(identity.EmailVerified);
        Assert.Equal("Ada", identity.GivenName);
        Assert.Equal("Lovelace", identity.FamilyName);
    }

    /// <summary>The code exchange posts the documented form fields to the token endpoint, with an ES256 client secret.</summary>
    [Fact]
    public async Task Complete_PostsTheDocumentedTokenRequest()
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow())));

        await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        var request = Assert.Single(harness.Server.Requests, r => r.Path == PluginHarness.TokenPath);
        Assert.Equal(HttpMethod.Post, request.Method);
        var form = FormFields.Parse(request.Body);
        Assert.Equal(AppleSamples.ServicesId, form["client_id"]);
        Assert.Equal(AppleSamples.Code, form["code"]);
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal(AppleSamples.RedirectUri.AbsoluteUri, form["redirect_uri"]);
        Assert.Equal(3, form["client_secret"].Split('.').Length);
        Assert.DoesNotContain("code_verifier", form.Keys);
    }

    /// <summary>A returning sign-in has no user field: the identity comes without a name, the email still from the token.</summary>
    [Fact]
    public async Task Complete_ReturningSignIn_AnswersTheIdentityWithoutAName()
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow())));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Equal(AppleSamples.Subject, identity.Subject);
        Assert.Equal(AppleSamples.Email, identity.Email);
        Assert.Null(identity.GivenName);
        Assert.Null(identity.FamilyName);
    }

    /// <summary>The email in the unsigned user field is never used: the token's email wins.</summary>
    [Fact]
    public async Task Complete_NeverTrustsTheUserFieldEmail()
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow())));

        var result = await harness.Plugin().CompleteAsync(
            PluginHarness.Callback(AppleSamples.UserField("Ada", "Lovelace", "victim@example.com")), CancellationToken.None);

        Assert.Equal(AppleSamples.Email, result.Identity?.Email);
    }

    /// <summary>A token whose nonce is not the attempt's is refused.</summary>
    [Fact]
    public async Task Complete_WrongNonce_IsInvalidToken()
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow())));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(nonce: "another-nonce"), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
        Assert.Null(result.Identity);
    }

    /// <summary>A token without a nonce is refused.</summary>
    [Fact]
    public async Task Complete_MissingNonce_IsInvalidToken()
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims.Remove("nonce");
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>An expired token is refused, beyond the allowed clock skew.</summary>
    [Fact]
    public async Task Complete_ExpiredToken_IsInvalidToken()
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow().AddHours(-1));
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token signed by another key with the same key id is refused.</summary>
    [Fact]
    public async Task Complete_BadSignature_IsInvalidToken()
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow()), AppleSamples.OtherKey));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A token whose payload was changed after signing is refused.</summary>
    [Fact]
    public async Task Complete_TamperedPayload_IsInvalidToken()
    {
        var harness = new PluginHarness();
        var parts = AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow())).Split('.');
        var other = AppleSamples.Claims(harness.Time.GetUtcNow());
        other["sub"] = "someone-else";
        var forged = parts[0] + "." + AppleSamples.IdToken(other).Split('.')[1] + "." + parts[2];
        harness.Answers(forged);

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>An unsigned (<c>alg: none</c>) or HMAC token is refused before any key is looked up.</summary>
    /// <param name="algorithm">The header algorithm.</param>
    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("ES256")]
    public async Task Complete_OtherAlgorithm_IsInvalidToken(string algorithm)
    {
        var harness = new PluginHarness();
        harness.Answers(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow()), algorithm: algorithm));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
        Assert.Equal(0, harness.Server.Count(HttpMethod.Get, PluginHarness.KeysPath));
    }

    /// <summary>A token for another audience or from another issuer is refused.</summary>
    /// <param name="claim">The claim to change.</param>
    /// <param name="value">Its new value.</param>
    [Theory]
    [InlineData("aud", "com.example.other.app")]
    [InlineData("iss", "https://appleid.example.com")]
    public async Task Complete_WrongAudienceOrIssuer_IsInvalidToken(string claim, string value)
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims[claim] = value;
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary><c>email_verified</c> as a boolean or as the text Apple sometimes sends both work.</summary>
    /// <param name="flag">The claim value as JSON would hold it.</param>
    /// <param name="verified">The expected verification.</param>
    [Theory]
    [InlineData("true", true)]
    [InlineData("false", false)]
    [InlineData("TRUE", true)]
    [InlineData("yes", false)]
    public async Task Complete_ReadsEmailVerifiedAsText(string flag, bool verified)
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims["email_verified"] = flag;
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(verified, result.Identity?.EmailVerified);
    }

    /// <summary>An unverified email is answered as unverified; the host then never matches a client by it.</summary>
    [Fact]
    public async Task Complete_UnverifiedEmail_IsAnsweredUnverified()
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims["email_verified"] = false;
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Equal(AppleSamples.Email, identity.Email);
        Assert.False(identity.EmailVerified);
    }

    /// <summary>A private relay address with <c>is_private_email</c> as text is an ordinary verified address.</summary>
    [Fact]
    public async Task Complete_RelayEmail_IsAnOrdinaryVerifiedAddress()
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims["email"] = AppleSamples.RelayEmail;
        claims["email_verified"] = "true";
        claims["is_private_email"] = "true";
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Equal(AppleSamples.RelayEmail, identity.Email);
        Assert.True(identity.EmailVerified);
    }

    /// <summary>A token without an email answers the identity with no email, never a verified one.</summary>
    [Fact]
    public async Task Complete_NoEmail_IsAnsweredWithoutEmail()
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims.Remove("email");
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Null(identity.Email);
        Assert.False(identity.EmailVerified);
    }

    /// <summary>A token without a subject gives no identity the host may use.</summary>
    [Fact]
    public async Task Complete_NoSubject_IsIdentityIncomplete()
    {
        var harness = new PluginHarness();
        var claims = AppleSamples.Claims(harness.Time.GetUtcNow());
        claims.Remove("sub");
        harness.Answers(AppleSamples.IdToken(claims));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.IdentityIncomplete, result.Failure);
    }

    /// <summary>A code Apple refuses (invalid, expired or reused) is an invalid token.</summary>
    [Fact]
    public async Task Complete_InvalidGrant_IsInvalidToken()
    {
        var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, PluginHarness.TokenPath, HttpStatusCode.BadRequest, AppleSamples.ErrorAnswer("invalid_grant"));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A client Apple refuses is a configuration failure.</summary>
    [Fact]
    public async Task Complete_InvalidClient_IsNotConfigured()
    {
        var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, PluginHarness.TokenPath, HttpStatusCode.BadRequest, AppleSamples.ErrorAnswer("invalid_client"));

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.NotConfigured, result.Failure);
    }

    /// <summary>A 5xx from the token endpoint, or the key set endpoint, is provider unavailable.</summary>
    /// <param name="path">The endpoint that fails.</param>
    [Theory]
    [InlineData(PluginHarness.TokenPath)]
    [InlineData(PluginHarness.KeysPath)]
    public async Task Complete_Provider5xx_IsProviderUnavailable(string path)
    {
        var harness = new PluginHarness();
        if (path == PluginHarness.KeysPath)
        {
            harness.Server.Reply(
                HttpMethod.Post, PluginHarness.TokenPath, HttpStatusCode.OK,
                AppleSamples.TokenAnswer(AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow()))));
            harness.Server.Reply(HttpMethod.Get, path, HttpStatusCode.ServiceUnavailable, "{}");
        }
        else
        {
            harness.Server.Reply(HttpMethod.Post, path, HttpStatusCode.InternalServerError, "{}");
        }

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>An unreachable provider is provider unavailable, and nothing is thrown to the host.</summary>
    [Fact]
    public async Task Complete_Unreachable_IsProviderUnavailable()
    {
        var harness = new PluginHarness();
        harness.Server.Drop(HttpMethod.Post, PluginHarness.TokenPath);

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A token answer without an id_token is provider unavailable.</summary>
    [Fact]
    public async Task Complete_AnswerWithoutIdToken_IsProviderUnavailable()
    {
        var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, PluginHarness.TokenPath, HttpStatusCode.OK, "{\"access_token\":\"x\",\"token_type\":\"Bearer\"}");

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A malformed <c>.p8</c> is not configured, and Apple is never called.</summary>
    [Fact]
    public async Task Complete_MalformedPrivateKey_IsNotConfigured()
    {
        var harness = new PluginHarness().With(AppleConfigKeys.PrivateKey, "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----");

        var result = await harness.Plugin().CompleteAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal(SignInFailureReason.NotConfigured, result.Failure);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>A callback that carries an error (the person cancelled) is access denied, and Apple is never called.</summary>
    [Fact]
    public async Task Complete_CallbackError_IsAccessDenied()
    {
        var harness = new PluginHarness();
        var context = new SignInCallbackContext(
            AppleSamples.RedirectUri, AppleSamples.Code, "verifier", AppleSamples.Nonce,
            new Dictionary<string, string> { ["error"] = "user_cancelled_authorize" });

        var result = await harness.Plugin().CompleteAsync(context, CancellationToken.None);

        Assert.Equal(SignInFailureReason.AccessDenied, result.Failure);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>
    /// The private key, the client secret, the code and the tokens appear in no log line and in no printed object, on
    /// success and on failure.
    /// </summary>
    [Fact]
    public async Task Complete_NeverRevealsASecret()
    {
        var harness = new PluginHarness();
        var idToken = AppleSamples.IdToken(AppleSamples.Claims(harness.Time.GetUtcNow()));
        harness.Answers(idToken);
        var plugin = harness.Plugin();

        var success = await plugin.CompleteAsync(PluginHarness.Callback(), CancellationToken.None);
        var failure = await plugin.CompleteAsync(PluginHarness.Callback(nonce: "other"), CancellationToken.None);

        var clientSecret = FormFields.Parse(harness.Server.Requests.First(r => r.Path == PluginHarness.TokenPath).Body)["client_secret"];
        var keyBody = AppleSamples.ClientKeyPem.Split('\n')[1];
        var printed = string.Join(
            "\n", harness.Logger.AllText, success.ToString(), failure.ToString(), plugin.ToString(), PluginHarness.Callback().ToString());
        foreach (var secret in new[] { keyBody, clientSecret, AppleSamples.Code, idToken, AppleSamples.AccessToken, AppleSamples.RefreshToken, AppleSamples.Email })
        {
            Assert.DoesNotContain(secret, printed, StringComparison.Ordinal);
        }
    }
}
