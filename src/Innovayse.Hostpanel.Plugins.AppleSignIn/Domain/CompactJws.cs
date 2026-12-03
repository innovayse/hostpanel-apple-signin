using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// A JSON Web Signature in compact form, split into its decoded header, payload and signature. Parsing checks only the
/// shape; nothing in it is trusted until the signature is verified.
/// </summary>
public sealed class CompactJws
{
    /// <summary>The longest token read; an Apple id_token is about one kilobyte.</summary>
    public const int MaxTokenLength = 16 * 1024;

    /// <summary>Initializes a new instance of the <see cref="CompactJws"/> class.</summary>
    /// <param name="header">The decoded header object.</param>
    /// <param name="payload">The decoded payload object.</param>
    /// <param name="signingInput">The ASCII bytes of <c>header.payload</c>, which the signature covers.</param>
    /// <param name="signature">The decoded signature.</param>
    private CompactJws(JsonElement header, JsonElement payload, byte[] signingInput, byte[] signature)
    {
        Header = header;
        Payload = payload;
        SigningInput = signingInput;
        Signature = signature;
    }

    /// <summary>Gets the decoded header object.</summary>
    public JsonElement Header { get; }

    /// <summary>Gets the decoded payload object.</summary>
    public JsonElement Payload { get; }

    /// <summary>Gets the bytes the signature covers.</summary>
    public byte[] SigningInput { get; }

    /// <summary>Gets the decoded signature.</summary>
    public byte[] Signature { get; }

    /// <summary>Gets the <c>alg</c> of the header, or <see langword="null"/>.</summary>
    public string? Algorithm => JsonValues.String(Header, "alg");

    /// <summary>Gets the <c>kid</c> of the header, or <see langword="null"/>.</summary>
    public string? KeyId => JsonValues.String(Header, "kid");

    /// <summary>Splits and decodes a compact token.</summary>
    /// <param name="token">The token text.</param>
    /// <param name="jws">The parts, when the token has the right shape.</param>
    /// <returns><see langword="true"/> for three base64url parts whose first two are JSON objects.</returns>
    public static bool TryParse(string? token, [NotNullWhen(true)] out CompactJws? jws)
    {
        jws = null;
        if (string.IsNullOrEmpty(token) || token.Length > MaxTokenLength)
        {
            return false;
        }

        var parts = token.Split('.');
        if (parts.Length != 3
            || !Base64Url.TryDecode(parts[0], out var headerBytes)
            || !Base64Url.TryDecode(parts[1], out var payloadBytes)
            || !Base64Url.TryDecode(parts[2], out var signature)
            || !TryObject(headerBytes, out var header)
            || !TryObject(payloadBytes, out var payload))
        {
            return false;
        }

        jws = new CompactJws(header, payload, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature);
        return true;
    }

    /// <summary>Parses a JSON object.</summary>
    /// <param name="bytes">The UTF-8 bytes.</param>
    /// <param name="element">The object, detached from its document.</param>
    /// <returns><see langword="true"/> when the bytes are one JSON object.</returns>
    private static bool TryObject(byte[] bytes, out JsonElement element)
    {
        element = default;
        try
        {
            using var document = JsonDocument.Parse(bytes);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            element = document.RootElement.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
