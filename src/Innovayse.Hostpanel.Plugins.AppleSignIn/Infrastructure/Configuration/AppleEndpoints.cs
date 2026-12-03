namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;

/// <summary>
/// Where Apple's identity service lives and the limits of a call to it. Production always uses
/// <see cref="Production"/>; another instance is built only by the tests, through the plugin's internal constructor.
/// </summary>
public sealed class AppleEndpoints
{
    /// <summary>How long one call may take.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    /// <summary>The largest answer read, in bytes.</summary>
    public const int MaxAnswerBytes = 64 * 1024;

    /// <summary>Initializes a new instance of the <see cref="AppleEndpoints"/> class.</summary>
    /// <param name="authorize">The authorization endpoint the browser is sent to.</param>
    /// <param name="token">The token endpoint the code is exchanged at.</param>
    /// <param name="keys">The JSON Web Key Set of Apple's id_token signing keys.</param>
    internal AppleEndpoints(Uri authorize, Uri token, Uri keys)
    {
        Authorize = authorize;
        Token = token;
        Keys = keys;
    }

    /// <summary>Gets Apple's production endpoints.</summary>
    public static AppleEndpoints Production { get; } = new(
        new Uri("https://appleid.apple.com/auth/authorize"),
        new Uri("https://appleid.apple.com/auth/token"),
        new Uri("https://appleid.apple.com/auth/keys"));

    /// <summary>Gets the authorization endpoint.</summary>
    public Uri Authorize { get; }

    /// <summary>Gets the token endpoint.</summary>
    public Uri Token { get; }

    /// <summary>Gets the key set endpoint.</summary>
    public Uri Keys { get; }
}
