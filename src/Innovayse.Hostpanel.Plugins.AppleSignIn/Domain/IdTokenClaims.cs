using System.Text.Json;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// The claims of an Apple id_token the plugin uses. A class and not a record, so no generated <c>ToString</c> prints the
/// email or the nonce.
/// </summary>
public sealed class IdTokenClaims
{
    /// <summary>Initializes a new instance of the <see cref="IdTokenClaims"/> class.</summary>
    /// <param name="payload">The verified payload object.</param>
    private IdTokenClaims(JsonElement payload)
    {
        Issuer = JsonValues.String(payload, "iss");
        Audiences = JsonValues.TextOrTexts(payload, "aud");
        Subject = JsonValues.String(payload, "sub");
        ExpiresAt = JsonValues.Number(payload, "exp");
        IssuedAt = JsonValues.Number(payload, "iat");
        Nonce = JsonValues.String(payload, "nonce");
        Email = JsonValues.String(payload, "email");
        EmailVerified = JsonValues.Flag(payload, "email_verified");
        IsPrivateEmail = JsonValues.Flag(payload, "is_private_email");
    }

    /// <summary>Gets the <c>iss</c> claim.</summary>
    public string? Issuer { get; }

    /// <summary>Gets the <c>aud</c> claim, one or more audiences.</summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>Gets the <c>sub</c> claim, Apple's stable id of the person for this team.</summary>
    public string? Subject { get; }

    /// <summary>Gets the <c>exp</c> claim in seconds since the Unix epoch.</summary>
    public long? ExpiresAt { get; }

    /// <summary>Gets the <c>iat</c> claim in seconds since the Unix epoch.</summary>
    public long? IssuedAt { get; }

    /// <summary>Gets the <c>nonce</c> claim, passed through by Apple as the authorization request gave it.</summary>
    public string? Nonce { get; }

    /// <summary>Gets the <c>email</c> claim, a real or a private relay address.</summary>
    public string? Email { get; }

    /// <summary>Gets whether Apple asserts the email is verified (a boolean or the text <c>"true"</c>).</summary>
    public bool EmailVerified { get; }

    /// <summary>Gets whether the email is a private relay address; it is treated like any other verified address.</summary>
    public bool IsPrivateEmail { get; }

    /// <summary>Reads the claims of a payload whose signature has been verified.</summary>
    /// <param name="payload">The payload object.</param>
    /// <returns>The claims.</returns>
    public static IdTokenClaims Read(JsonElement payload)
    {
        return new IdTokenClaims(payload);
    }
}
