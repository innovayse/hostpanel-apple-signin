namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// What the plugin signs in with: the Services ID, the team id, the key id and the private key. A class and not a record,
/// so no generated <c>ToString</c> can ever print the private key.
/// </summary>
public sealed class AppleCredentials
{
    /// <summary>Initializes a new instance of the <see cref="AppleCredentials"/> class.</summary>
    /// <param name="servicesId">The Services ID, the <c>client_id</c> of every request and the id_token audience.</param>
    /// <param name="teamId">The 10 character team id, the issuer of the client secret.</param>
    /// <param name="keyId">The 10 character id of the Sign in with Apple key.</param>
    /// <param name="privateKey">The PKCS #8 P-256 private key of the <c>.p8</c> file, PEM or bare base64.</param>
    public AppleCredentials(string servicesId, string teamId, string keyId, string privateKey)
    {
        ServicesId = servicesId;
        TeamId = teamId;
        KeyId = keyId;
        PrivateKey = privateKey;
    }

    /// <summary>Gets the Services ID.</summary>
    public string ServicesId { get; }

    /// <summary>Gets the team id.</summary>
    public string TeamId { get; }

    /// <summary>Gets the key id.</summary>
    public string KeyId { get; }

    /// <summary>Gets the private key text. Never logged, thrown or returned.</summary>
    public string PrivateKey { get; }
}
