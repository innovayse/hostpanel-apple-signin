using System.Text.RegularExpressions;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;

/// <summary>
/// Reads and checks the plugin settings. A setting that is missing or malformed is an
/// <see cref="InvalidOperationException"/> whose message names the setting and never its value.
/// </summary>
public sealed class AppleSettingsReader
{
    /// <summary>The plugin id, the middle segment of every key.</summary>
    private const string PluginId = "apple-signin";

    /// <summary>The longest Services ID accepted.</summary>
    private const int MaxServicesIdLength = 255;

    /// <summary>A team id or key id: 10 upper case letters and digits.</summary>
    private static readonly Regex AppleId = new("^[A-Z0-9]{10}$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>A Services ID: a reverse domain identifier of letters, digits, dots and hyphens.</summary>
    private static readonly Regex ServicesIdPattern =
        new("^[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>The configuration the host gave the plugin.</summary>
    private readonly IConfiguration _configuration;

    /// <summary>Initializes a new instance of the <see cref="AppleSettingsReader"/> class.</summary>
    /// <param name="configuration">The configuration the host gave the plugin.</param>
    public AppleSettingsReader(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _configuration = configuration;
    }

    /// <summary>Reads the credentials and checks that the private key imports.</summary>
    /// <returns>The credentials.</returns>
    /// <exception cref="InvalidOperationException">A setting is missing or malformed.</exception>
    public AppleCredentials Read()
    {
        var servicesId = Read(AppleConfigKeys.ServicesId);
        if (servicesId is null || servicesId.Length > MaxServicesIdLength || !ServicesIdPattern.IsMatch(servicesId))
        {
            throw Invalid("The Services ID is missing or is not a reverse domain identifier.");
        }

        var teamId = Read(AppleConfigKeys.TeamId);
        if (teamId is null || !AppleId.IsMatch(teamId))
        {
            throw Invalid("The team id is missing or is not 10 upper case letters and digits.");
        }

        var keyId = Read(AppleConfigKeys.KeyId);
        if (keyId is null || !AppleId.IsMatch(keyId))
        {
            throw Invalid("The key id is missing or is not 10 upper case letters and digits.");
        }

        var privateKey = Read(AppleConfigKeys.PrivateKey);
        if (privateKey is null)
        {
            throw Invalid("The private key is missing.");
        }

        using (var key = ApplePrivateKey.TryImport(privateKey))
        {
            if (key is null)
            {
                throw Invalid("The private key is not a PKCS #8 P-256 key (.p8 file).");
            }
        }

        return new AppleCredentials(servicesId, teamId, keyId, privateKey);
    }

    /// <summary>Builds the failure of a setting.</summary>
    /// <param name="message">What is wrong, without the value.</param>
    /// <returns>The exception.</returns>
    private static InvalidOperationException Invalid(string message)
    {
        return new InvalidOperationException("Sign in with Apple: " + message);
    }

    /// <summary>Reads a setting, trimmed.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The value, or <see langword="null"/> when it is not set or blank.</returns>
    private string? Read(string key)
    {
        var value = _configuration[$"integration:{PluginId}:{key}"];
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
