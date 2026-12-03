using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Application;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Time.Testing;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

/// <summary>
/// The plugin wired to the stub Apple server, a capturing logger and a clock the test moves. The settings are valid by
/// default; a test overrides one with <see cref="With"/>. The key set answers the signing key unless a test replaces it.
/// </summary>
internal sealed class PluginHarness
{
    /// <summary>The path of the stub token endpoint.</summary>
    public const string TokenPath = "/auth/token";

    /// <summary>The path of the stub key set endpoint.</summary>
    public const string KeysPath = "/auth/keys";

    /// <summary>The stub endpoints, on a host only the stub answers.</summary>
    public static readonly AppleEndpoints Endpoints = new(
        new Uri("https://appleid.test/auth/authorize"),
        new Uri("https://appleid.test" + TokenPath),
        new Uri("https://appleid.test" + KeysPath));

    /// <summary>The settings, by key without the <c>integration:apple-signin:</c> prefix.</summary>
    private readonly Dictionary<string, string?> _settings = new()
    {
        [AppleConfigKeys.ServicesId] = AppleSamples.ServicesId,
        [AppleConfigKeys.TeamId] = AppleSamples.TeamId,
        [AppleConfigKeys.KeyId] = AppleSamples.KeyId,
        [AppleConfigKeys.PrivateKey] = AppleSamples.ClientKeyPem,
    };

    /// <summary>Gets the stub Apple server.</summary>
    public StubHttpServer Server { get; } = new();

    /// <summary>Gets the logger the plugin writes to.</summary>
    public CapturingLogger<AppleSignInPlugin> Logger { get; } = new();

    /// <summary>Gets the clock.</summary>
    public FakeTimeProvider Time { get; } = new(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>Changes one setting.</summary>
    /// <param name="key">The setting key.</param>
    /// <param name="value">The value, or <see langword="null"/> to remove it.</param>
    /// <returns>This harness.</returns>
    public PluginHarness With(string key, string? value)
    {
        _settings[key] = value;
        return this;
    }

    /// <summary>Makes the token endpoint answer a token signed from the given claims, and the key set the signing key.</summary>
    /// <param name="idToken">The id_token to answer.</param>
    /// <returns>This harness.</returns>
    public PluginHarness Answers(string idToken)
    {
        Server.Reply(HttpMethod.Post, TokenPath, HttpStatusCode.OK, AppleSamples.TokenAnswer(idToken));
        Server.Reply(HttpMethod.Get, KeysPath, HttpStatusCode.OK, AppleSamples.Jwks((AppleSamples.SigningKeyId, AppleSamples.SigningKey)));
        return this;
    }

    /// <summary>Builds the plugin on the current settings.</summary>
    /// <returns>The plugin.</returns>
    public AppleSignInPlugin Plugin()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(_settings.Select(s => new KeyValuePair<string, string?>("integration:apple-signin:" + s.Key, s.Value)))
            .Build();
        return new AppleSignInPlugin(configuration, Logger, new HttpClient(Server), Time, Endpoints);
    }

    /// <summary>Builds a callback context.</summary>
    /// <param name="user">The one-time <c>user</c> field, or <see langword="null"/> for a returning sign-in.</param>
    /// <param name="nonce">The attempt's nonce.</param>
    /// <returns>The context.</returns>
    public static SignInCallbackContext Callback(string? user = null, string nonce = AppleSamples.Nonce)
    {
        var parameters = new Dictionary<string, string>();
        if (user is not null)
        {
            parameters["user"] = user;
        }

        return new SignInCallbackContext(AppleSamples.RedirectUri, AppleSamples.Code, "verifier-not-used-by-apple", nonce, parameters);
    }
}
