namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>The fixed values of Sign in with Apple that the plugin's rules depend on.</summary>
public static class AppleConstants
{
    /// <summary>The provider key the host stores with every linked identity; stable forever.</summary>
    public const string ProviderKey = "apple";

    /// <summary>The issuer of every Apple id_token, and the audience of the client secret.</summary>
    public const string Issuer = "https://appleid.apple.com";

    /// <summary>The scopes requested: the name (sent once) and the email.</summary>
    public const string Scope = "name email";

    /// <summary>The response type of the authorization code flow.</summary>
    public const string ResponseType = "code";

    /// <summary>The response mode; Apple requires <c>form_post</c> whenever a scope is requested.</summary>
    public const string ResponseMode = "form_post";

    /// <summary>The only signature algorithm accepted on an id_token.</summary>
    public const string IdTokenAlgorithm = "RS256";

    /// <summary>The signature algorithm of the client secret.</summary>
    public const string ClientSecretAlgorithm = "ES256";

    /// <summary>The callback parameter that carries the one-time user JSON of a first authorization.</summary>
    public const string UserParameter = "user";

    /// <summary>The callback parameter that carries an error, for example <c>user_cancelled_authorize</c>.</summary>
    public const string ErrorParameter = "error";
}
