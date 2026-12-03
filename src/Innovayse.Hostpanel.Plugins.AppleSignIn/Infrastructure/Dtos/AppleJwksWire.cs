using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Dtos;

/// <summary>Apple's <c>JWKSet</c>: the public keys id_tokens are signed with.</summary>
internal sealed class AppleJwksWire
{
    /// <summary>Gets or sets the keys.</summary>
    [JsonPropertyName("keys")]
    public List<AppleJwkWire>? Keys { get; set; }
}
