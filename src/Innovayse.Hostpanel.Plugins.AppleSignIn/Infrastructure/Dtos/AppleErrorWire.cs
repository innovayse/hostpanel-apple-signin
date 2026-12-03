using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Dtos;

/// <summary>Apple's <c>ErrorResponse</c>; only the error code is read, for example <c>invalid_grant</c>.</summary>
internal sealed class AppleErrorWire
{
    /// <summary>Gets or sets the error code.</summary>
    [JsonPropertyName("error")]
    public string? Error { get; set; }
}
