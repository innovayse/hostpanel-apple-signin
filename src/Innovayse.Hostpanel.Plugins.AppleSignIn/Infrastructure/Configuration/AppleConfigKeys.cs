namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;

/// <summary>The keys of the settings declared in <c>plugin.json</c>, read as <c>integration:apple-signin:{key}</c>.</summary>
public static class AppleConfigKeys
{
    /// <summary>The Services ID, the <c>client_id</c> of every request.</summary>
    public const string ServicesId = "services_id";

    /// <summary>The 10 character team id.</summary>
    public const string TeamId = "team_id";

    /// <summary>The 10 character id of the Sign in with Apple key.</summary>
    public const string KeyId = "key_id";

    /// <summary>The <c>.p8</c> private key, a secret setting.</summary>
    public const string PrivateKey = "private_key";

    /// <summary>Gets every key the code reads.</summary>
    public static IReadOnlyList<string> All { get; } = [ServicesId, TeamId, KeyId, PrivateKey];
}
