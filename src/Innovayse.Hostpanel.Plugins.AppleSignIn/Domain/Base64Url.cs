using System.Diagnostics.CodeAnalysis;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>The base64url encoding without padding that JSON Web Tokens and keys use (RFC 7515, section 2).</summary>
public static class Base64Url
{
    /// <summary>Encodes bytes as base64url without padding.</summary>
    /// <param name="data">The bytes.</param>
    /// <returns>The text.</returns>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Decodes base64url text, with or without padding.</summary>
    /// <param name="text">The text.</param>
    /// <param name="bytes">The bytes, when the text is valid.</param>
    /// <returns><see langword="true"/> when the text is valid base64url.</returns>
    public static bool TryDecode(string? text, [NotNullWhen(true)] out byte[]? bytes)
    {
        bytes = null;
        if (text is null)
        {
            return false;
        }

        var trimmed = text.TrimEnd('=');
        if (trimmed.Length % 4 == 1)
        {
            return false;
        }

        foreach (var c in trimmed)
        {
            var valid = c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_';
            if (!valid)
            {
                return false;
            }
        }

        var standard = trimmed.Replace('-', '+').Replace('_', '/');
        standard = standard.PadRight(standard.Length + ((4 - (standard.Length % 4)) % 4), '=');
        try
        {
            bytes = Convert.FromBase64String(standard);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
