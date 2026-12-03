using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

/// <summary>
/// Synthetic values and keys for the tests, shaped after Apple's documentation: an RSA key standing for Apple's id_token
/// signing key (published as a JWKS), and an EC P-256 key standing for the operator's <c>.p8</c>. Every key is generated
/// here; nothing is real.
/// </summary>
internal static class AppleSamples
{
    /// <summary>The Services ID the plugin is configured with.</summary>
    public const string ServicesId = "com.example.panel.signin";

    /// <summary>The team id the plugin is configured with.</summary>
    public const string TeamId = "A1B2C3D4E5";

    /// <summary>The key id the plugin is configured with.</summary>
    public const string KeyId = "F6G7H8I9J0";

    /// <summary>The key id of the RSA key that signs id_tokens.</summary>
    public const string SigningKeyId = "W6WcOKB";

    /// <summary>The subject Apple gives the person.</summary>
    public const string Subject = "001234.0f1e2d3c4b5a69788796a5b4c3d2e1f0.1234";

    /// <summary>The person's real email.</summary>
    public const string Email = "person@example.com";

    /// <summary>A private relay email.</summary>
    public const string RelayEmail = "abc123xyz@privaterelay.appleid.com";

    /// <summary>The nonce of the attempt.</summary>
    public const string Nonce = "n-0S6_WzA2Mj";

    /// <summary>The authorization code of the callback.</summary>
    public const string Code = "c1a2b3c4d5e6f7.0.abcd.Q1w2E3r4T5y6U7i8O9p0";

    /// <summary>The access token in Apple's token answer, never used by the plugin.</summary>
    public const string AccessToken = "a0b1c2d3e4f5.0.abcd.accessTokenSample";

    /// <summary>The refresh token in Apple's token answer, never used by the plugin.</summary>
    public const string RefreshToken = "r0b1c2d3e4f5.0.abcd.refreshTokenSample";

    /// <summary>The host's callback address.</summary>
    public static readonly Uri RedirectUri = new("https://panel.example.com/api/portal/auth/external/apple/callback");

    /// <summary>Gets the RSA key standing for Apple's id_token signing key.</summary>
    public static RSA SigningKey { get; } = RSA.Create(2048);

    /// <summary>Gets another RSA key, for tokens signed by somebody else.</summary>
    public static RSA OtherKey { get; } = RSA.Create(2048);

    /// <summary>Gets the EC P-256 key standing for the operator's <c>.p8</c>.</summary>
    public static ECDsa ClientKey { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>Gets the <c>.p8</c> PEM text of <see cref="ClientKey"/>.</summary>
    public static string ClientKeyPem { get; } = Pem(ClientKey.ExportPkcs8PrivateKey());

    /// <summary>Writes PKCS #8 bytes as a PEM block, the way a downloaded <c>.p8</c> looks.</summary>
    /// <param name="der">The PKCS #8 bytes.</param>
    /// <returns>The PEM text.</returns>
    public static string Pem(byte[] der)
    {
        return "-----BEGIN PRIVATE KEY-----\n"
            + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n", StringComparison.Ordinal)
            + "\n-----END PRIVATE KEY-----\n";
    }

    /// <summary>Builds Apple's key set answer holding the given RSA keys.</summary>
    /// <param name="keys">The key ids and keys.</param>
    /// <returns>The JSON of a <c>JWKSet</c>.</returns>
    public static string Jwks(params (string KeyId, RSA Key)[] keys)
    {
        var items = keys.Select(k =>
        {
            var parameters = k.Key.ExportParameters(false);
            return new Dictionary<string, string>
            {
                ["kty"] = "RSA",
                ["kid"] = k.KeyId,
                ["use"] = "sig",
                ["alg"] = "RS256",
                ["n"] = Base64Url.Encode(parameters.Modulus!),
                ["e"] = Base64Url.Encode(parameters.Exponent!),
            };
        });
        return JsonSerializer.Serialize(new { keys = items });
    }

    /// <summary>Builds the claims of a valid id_token for the given time, as Apple documents them.</summary>
    /// <param name="now">The current time.</param>
    /// <returns>The claims, which a test may change.</returns>
    public static Dictionary<string, object?> Claims(DateTimeOffset now)
    {
        var seconds = now.ToUnixTimeSeconds();
        return new Dictionary<string, object?>
        {
            ["iss"] = "https://appleid.apple.com",
            ["aud"] = ServicesId,
            ["exp"] = seconds + 600,
            ["iat"] = seconds,
            ["sub"] = Subject,
            ["nonce"] = Nonce,
            ["c_hash"] = "pOw8wy5qY2lcd5rJr2Kk2Q",
            ["email"] = Email,
            ["email_verified"] = true,
            ["is_private_email"] = false,
            ["auth_time"] = seconds,
            ["nonce_supported"] = true,
        };
    }

    /// <summary>Signs claims as an id_token.</summary>
    /// <param name="claims">The claims.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="keyId">The key id in the header.</param>
    /// <param name="algorithm">The algorithm in the header.</param>
    /// <returns>The compact token.</returns>
    public static string IdToken(
        Dictionary<string, object?> claims, RSA? key = null, string keyId = SigningKeyId, string algorithm = "RS256")
    {
        var header = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string> { ["kid"] = keyId, ["alg"] = algorithm }));
        var payload = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var input = header + "." + payload;
        var signature = (key ?? SigningKey).SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return input + "." + Base64Url.Encode(signature);
    }

    /// <summary>Builds Apple's token answer around an id_token, as Apple documents <c>TokenResponse</c>.</summary>
    /// <param name="idToken">The id_token.</param>
    /// <returns>The JSON.</returns>
    public static string TokenAnswer(string idToken)
    {
        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["access_token"] = AccessToken,
            ["expires_in"] = 3600,
            ["id_token"] = idToken,
            ["refresh_token"] = RefreshToken,
            ["token_type"] = "Bearer",
        });
    }

    /// <summary>Builds Apple's error answer, as Apple documents <c>ErrorResponse</c>.</summary>
    /// <param name="error">The error code.</param>
    /// <returns>The JSON.</returns>
    public static string ErrorAnswer(string error)
    {
        return JsonSerializer.Serialize(new Dictionary<string, string> { ["error"] = error });
    }

    /// <summary>The one-time <c>user</c> form field of a first authorization, as Apple documents it.</summary>
    /// <param name="firstName">The given name.</param>
    /// <param name="lastName">The family name.</param>
    /// <param name="email">The email in the field.</param>
    /// <returns>The JSON text.</returns>
    public static string UserField(string firstName, string lastName, string email)
    {
        return JsonSerializer.Serialize(new
        {
            name = new { firstName, lastName },
            email,
        });
    }
}
