namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

/// <summary>Reads an <c>application/x-www-form-urlencoded</c> body or query into its fields.</summary>
internal static class FormFields
{
    /// <summary>Parses the fields.</summary>
    /// <param name="text">The body, or a query with or without its leading <c>?</c>.</param>
    /// <returns>The fields by name.</returns>
    public static Dictionary<string, string> Parse(string text)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in text.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            fields[Decode(parts[0])] = parts.Length > 1 ? Decode(parts[1]) : string.Empty;
        }

        return fields;
    }

    /// <summary>Decodes one name or value.</summary>
    /// <param name="text">The encoded text.</param>
    /// <returns>The decoded text.</returns>
    private static string Decode(string text)
    {
        return Uri.UnescapeDataString(text.Replace('+', ' '));
    }
}
