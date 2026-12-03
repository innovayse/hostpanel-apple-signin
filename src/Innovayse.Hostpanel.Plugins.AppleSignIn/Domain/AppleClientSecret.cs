using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// Builds the client secret Apple's token endpoint requires: a JSON Web Token signed with ES256 by the Sign in with Apple
/// key. The header carries <c>alg</c> and <c>kid</c>; the claims are <c>iss</c> (the team id), <c>iat</c>, <c>exp</c>,
/// <c>aud</c> (<c>https://appleid.apple.com</c>) and <c>sub</c> (the Services ID). Apple accepts a lifetime of up to six
/// months; the plugin makes a fresh one for every exchange that lives a few minutes, so a leaked secret is worthless soon.
/// </summary>
public static class AppleClientSecret
{
    /// <summary>How long a client secret is valid.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>Builds and signs a client secret.</summary>
    /// <param name="credentials">The credentials to sign with.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The compact JWT. Never logged, thrown or returned to the host.</returns>
    /// <exception cref="AppleSignInException">The private key is not a PKCS #8 P-256 key (<see cref="SignInFailureReason.NotConfigured"/>).</exception>
    public static string Create(AppleCredentials credentials, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(credentials);

        using var key = ApplePrivateKey.TryImport(credentials.PrivateKey)
            ?? throw new AppleSignInException(
                SignInFailureReason.NotConfigured, "The private key is not a PKCS #8 P-256 key (.p8 file).");

        var header = Json(writer =>
        {
            writer.WriteString("alg", AppleConstants.ClientSecretAlgorithm);
            writer.WriteString("kid", credentials.KeyId);
        });
        var issuedAt = now.ToUnixTimeSeconds();
        var payload = Json(writer =>
        {
            writer.WriteString("iss", credentials.TeamId);
            writer.WriteNumber("iat", issuedAt);
            writer.WriteNumber("exp", issuedAt + (long)Lifetime.TotalSeconds);
            writer.WriteString("aud", AppleConstants.Issuer);
            writer.WriteString("sub", credentials.ServicesId);
        });

        var signingInput = Base64Url.Encode(header) + "." + Base64Url.Encode(payload);

        // ES256 is the raw r and s, 32 bytes each (IEEE P1363), never the DER sequence .NET can also produce.
        var signature = key.SignData(
            Encoding.ASCII.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return signingInput + "." + Base64Url.Encode(signature);
    }

    /// <summary>Writes one JSON object.</summary>
    /// <param name="members">Writes the members of the object.</param>
    /// <returns>The UTF-8 bytes of the object.</returns>
    private static byte[] Json(Action<Utf8JsonWriter> members)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            members(writer);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }
}
