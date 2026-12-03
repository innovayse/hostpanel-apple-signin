using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Dtos;

/// <summary>One of Apple's <c>JWKSet.Keys</c>: an RSA public key.</summary>
internal sealed class AppleJwkWire
{
    /// <summary>Gets or sets the key type, <c>RSA</c>.</summary>
    [JsonPropertyName("kty")]
    public string? KeyType { get; set; }

    /// <summary>Gets or sets the key id the id_token header names.</summary>
    [JsonPropertyName("kid")]
    public string? KeyId { get; set; }

    /// <summary>Gets or sets the intended use, <c>sig</c>.</summary>
    [JsonPropertyName("use")]
    public string? Use { get; set; }

    /// <summary>Gets or sets the algorithm, <c>RS256</c>.</summary>
    [JsonPropertyName("alg")]
    public string? Algorithm { get; set; }

    /// <summary>Gets or sets the modulus, base64url.</summary>
    [JsonPropertyName("n")]
    public string? Modulus { get; set; }

    /// <summary>Gets or sets the exponent, base64url.</summary>
    [JsonPropertyName("e")]
    public string? Exponent { get; set; }
}
