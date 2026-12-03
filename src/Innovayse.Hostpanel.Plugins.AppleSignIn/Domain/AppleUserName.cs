using System.Text.Json;
using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// The name from the one-time <c>user</c> form field Apple posts on a person's first authorization only:
/// <c>{"name":{"firstName":"…","lastName":"…"},"email":"…"}</c>. The field is not signed, so only the name is taken from
/// it; the email always comes from the verified id_token. Anything unexpected reads as no name. A class and not a record,
/// so no generated <c>ToString</c> prints a name.
/// </summary>
public sealed class AppleUserName
{
    /// <summary>The longest field read; a real one is a few hundred characters.</summary>
    public const int MaxFieldLength = 4096;

    /// <summary>Initializes a new instance of the <see cref="AppleUserName"/> class.</summary>
    /// <param name="givenName">The given name, or <see langword="null"/>.</param>
    /// <param name="familyName">The family name, or <see langword="null"/>.</param>
    private AppleUserName(string? givenName, string? familyName)
    {
        GivenName = givenName;
        FamilyName = familyName;
    }

    /// <summary>Gets the empty name of a returning sign-in.</summary>
    public static AppleUserName None { get; } = new(null, null);

    /// <summary>Gets the given name, or <see langword="null"/>.</summary>
    public string? GivenName { get; }

    /// <summary>Gets the family name, or <see langword="null"/>.</summary>
    public string? FamilyName { get; }

    /// <summary>Reads the field.</summary>
    /// <param name="field">The <c>user</c> form field, or <see langword="null"/> when the callback had none.</param>
    /// <returns>The name; <see cref="None"/> when the field is missing, too long or not the expected JSON.</returns>
    public static AppleUserName Parse(string? field)
    {
        if (string.IsNullOrWhiteSpace(field) || field.Length > MaxFieldLength)
        {
            return None;
        }

        try
        {
            using var document = JsonDocument.Parse(field);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("name", out var name)
                || name.ValueKind != JsonValueKind.Object)
            {
                return None;
            }

            return new AppleUserName(Clean(JsonValues.String(name, "firstName")), Clean(JsonValues.String(name, "lastName")));
        }
        catch (JsonException)
        {
            return None;
        }
    }

    /// <summary>Trims a name, drops one holding control characters, and cuts it to the length the host stores.</summary>
    /// <param name="value">The name.</param>
    /// <returns>The cleaned name, or <see langword="null"/>.</returns>
    private static string? Clean(string? value)
    {
        if (value is null)
        {
            return null;
        }

        var trimmed = value.Trim();
        if (trimmed.Length == 0 || trimmed.Any(char.IsControl))
        {
            return null;
        }

        return trimmed.Length > SignInLimits.MaxNameLength ? trimmed[..SignInLimits.MaxNameLength] : trimmed;
    }
}
