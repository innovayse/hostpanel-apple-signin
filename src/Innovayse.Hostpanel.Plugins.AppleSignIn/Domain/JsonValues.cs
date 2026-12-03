using System.Text.Json;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>Reads members of a JSON object defensively: a missing member or one of another kind reads as absent.</summary>
public static class JsonValues
{
    /// <summary>Reads a text member.</summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns>The text, or <see langword="null"/>.</returns>
    public static string? String(JsonElement element, string name)
    {
        return element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty(name, out var member)
            && member.ValueKind == JsonValueKind.String
                ? member.GetString()
                : null;
    }

    /// <summary>Reads a whole number member, such as a NumericDate.</summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns>The number, or <see langword="null"/>.</returns>
    public static long? Number(JsonElement element, string name)
    {
        if (element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty(name, out var member)
            && member.ValueKind == JsonValueKind.Number
            && member.TryGetInt64(out var value))
        {
            return value;
        }

        return null;
    }

    /// <summary>
    /// Reads a flag that Apple sends either as a JSON boolean or as the text <c>"true"</c> or <c>"false"</c> (as it does
    /// for <c>email_verified</c> and <c>is_private_email</c>).
    /// </summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns><see langword="true"/> only for <c>true</c> or <c>"true"</c>; anything else, absence included, is <see langword="false"/>.</returns>
    public static bool Flag(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var member))
        {
            return false;
        }

        return member.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.String => string.Equals(member.GetString(), bool.TrueString, StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    /// <summary>Reads an audience, which a token may give as one text or as an array of texts.</summary>
    /// <param name="element">The object.</param>
    /// <param name="name">The member name.</param>
    /// <returns>The audiences; empty when there is none.</returns>
    public static IReadOnlyList<string> TextOrTexts(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var member))
        {
            return [];
        }

        if (member.ValueKind == JsonValueKind.String)
        {
            return [member.GetString() ?? string.Empty];
        }

        if (member.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var texts = new List<string>();
        foreach (var item in member.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                texts.Add(item.GetString() ?? string.Empty);
            }
        }

        return texts;
    }
}
