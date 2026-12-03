using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Dtos;

/// <summary>Apple's <c>TokenResponse</c>; only the id_token is read, the access and refresh tokens are dropped.</summary>
internal sealed class AppleTokenWire
{
    /// <summary>Gets or sets the id_token, a JWT signed by Apple.</summary>
    [JsonPropertyName("id_token")]
    public string? IdToken { get; set; }
}
