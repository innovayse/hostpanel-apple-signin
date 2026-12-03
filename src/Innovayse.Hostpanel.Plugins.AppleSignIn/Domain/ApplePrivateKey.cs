using System.Security.Cryptography;
using System.Text;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// Reads the <c>.p8</c> private key Apple issues: a PKCS #8 P-256 key, as a PEM block or as its bare base64 (an operator
/// may paste it into a one line field, which loses the line breaks; both forms are read).
/// </summary>
public static class ApplePrivateKey
{
    /// <summary>The first line of a PKCS #8 PEM block.</summary>
    private const string Begin = "-----BEGIN PRIVATE KEY-----";

    /// <summary>The last line of a PKCS #8 PEM block.</summary>
    private const string End = "-----END PRIVATE KEY-----";

    /// <summary>The size of a P-256 key in bits.</summary>
    private const int P256Bits = 256;

    /// <summary>The object identifier of the NIST P-256 curve (secp256r1), the only curve ES256 uses.</summary>
    private const string P256Oid = "1.2.840.10045.3.1.7";

    /// <summary>The longest key text read; a <c>.p8</c> file is about 250 characters.</summary>
    private const int MaxTextLength = 4096;

    /// <summary>Imports the key.</summary>
    /// <param name="text">The key text.</param>
    /// <returns>The key, which the caller disposes, or <see langword="null"/> when the text is not a PKCS #8 P-256 key.</returns>
    public static ECDsa? TryImport(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxTextLength)
        {
            return null;
        }

        var body = text.Trim();
        var begin = body.IndexOf(Begin, StringComparison.Ordinal);
        if (begin >= 0)
        {
            var end = body.IndexOf(End, begin + Begin.Length, StringComparison.Ordinal);
            if (end < 0)
            {
                return null;
            }

            body = body[(begin + Begin.Length)..end];
        }

        var base64 = new StringBuilder(body.Length);
        foreach (var c in body)
        {
            if (!char.IsWhiteSpace(c))
            {
                base64.Append(c);
            }
        }

        byte[] der;
        try
        {
            der = Convert.FromBase64String(base64.ToString());
        }
        catch (FormatException)
        {
            return null;
        }

        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(der, out var read);
            if (read != der.Length || key.KeySize != P256Bits || !IsP256(key))
            {
                key.Dispose();
                return null;
            }

            return key;
        }
        catch (CryptographicException)
        {
            key.Dispose();
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>Tells whether a key is on the NIST P-256 curve, which ES256 requires.</summary>
    /// <param name="key">The key.</param>
    /// <returns><see langword="true"/> for a P-256 key.</returns>
    private static bool IsP256(ECDsa key)
    {
        var curve = key.ExportParameters(includePrivateParameters: false).Curve;
        // Some platforms name the curve without its object identifier; the friendly names are the same curve.
        return curve.IsNamed
            && (curve.Oid.Value == P256Oid || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256" or "secp256r1");
    }
}
