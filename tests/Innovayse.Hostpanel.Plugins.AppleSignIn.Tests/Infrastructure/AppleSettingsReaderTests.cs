using Innovayse.Hostpanel.Plugins.AppleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Infrastructure;

/// <summary>The settings reader: valid settings read, a bad one is named without its value.</summary>
public sealed class AppleSettingsReaderTests
{
    /// <summary>Builds a reader over the given settings.</summary>
    /// <param name="privateKey">The private key setting.</param>
    /// <param name="teamId">The team id setting.</param>
    /// <returns>The reader.</returns>
    private static AppleSettingsReader Reader(string? privateKey, string? teamId = AppleSamples.TeamId)
    {
        var values = new Dictionary<string, string?>
        {
            ["integration:apple-signin:services_id"] = AppleSamples.ServicesId,
            ["integration:apple-signin:team_id"] = teamId,
            ["integration:apple-signin:key_id"] = AppleSamples.KeyId,
            ["integration:apple-signin:private_key"] = privateKey,
        };
        return new AppleSettingsReader(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
    }

    /// <summary>Valid settings read, and the credentials print no key.</summary>
    [Fact]
    public void Read_ReadsValidSettings()
    {
        var credentials = Reader(AppleSamples.ClientKeyPem).Read();

        Assert.Equal(AppleSamples.ServicesId, credentials.ServicesId);
        Assert.Equal(AppleSamples.TeamId, credentials.TeamId);
        Assert.Equal(AppleSamples.KeyId, credentials.KeyId);
        Assert.DoesNotContain("PRIVATE KEY", credentials.ToString() ?? string.Empty, StringComparison.Ordinal);
    }

    /// <summary>A malformed <c>.p8</c> fails with a message that names the setting and never shows the key.</summary>
    [Fact]
    public void Read_MalformedKey_NamesTheSettingWithoutTheValue()
    {
        const string body = "TUFMRk9STUVEIEtFWSBNQVRFUklBTA==";
        var reader = Reader("-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----");

        var ex = Assert.Throws<InvalidOperationException>(() => reader.Read());

        Assert.Contains("private key", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(body, ex.ToString(), StringComparison.Ordinal);
    }

    /// <summary>A malformed team id fails with a message that does not repeat it.</summary>
    [Fact]
    public void Read_MalformedTeamId_NamesTheSettingWithoutTheValue()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Reader(AppleSamples.ClientKeyPem, "bad-team-x").Read());

        Assert.Contains("team id", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("bad-team-x", ex.Message, StringComparison.Ordinal);
    }
}
