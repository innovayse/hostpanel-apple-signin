using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Domain;

/// <summary>The client secret is an ES256 JWT Apple accepts: right header, right claims, a raw 64 byte signature.</summary>
public sealed class AppleClientSecretTests
{
    /// <summary>The time the secret is made at.</summary>
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    /// <summary>The credentials of the samples.</summary>
    private static readonly AppleCredentials Credentials =
        new(AppleSamples.ServicesId, AppleSamples.TeamId, AppleSamples.KeyId, AppleSamples.ClientKeyPem);

    /// <summary>The signature verifies with the public key, in IEEE P1363 form, and is 64 bytes.</summary>
    [Fact]
    public void Create_SignsWithEs256InP1363Form()
    {
        var parts = AppleClientSecret.Create(Credentials, Now).Split('.');

        Assert.Equal(3, parts.Length);
        Assert.True(Base64Url.TryDecode(parts[2], out var signature));
        Assert.Equal(64, signature!.Length);
        Assert.True(AppleSamples.ClientKey.VerifyData(
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
            signature,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    /// <summary>The header names ES256 and the key id; the claims are the team, the times, Apple and the Services ID.</summary>
    [Fact]
    public void Create_CarriesTheClaimsAppleRequires()
    {
        var parts = AppleClientSecret.Create(Credentials, Now).Split('.');
        Assert.True(Base64Url.TryDecode(parts[0], out var headerBytes));
        Assert.True(Base64Url.TryDecode(parts[1], out var payloadBytes));
        using var header = JsonDocument.Parse(headerBytes!);
        using var payload = JsonDocument.Parse(payloadBytes!);

        Assert.Equal("ES256", header.RootElement.GetProperty("alg").GetString());
        Assert.Equal(AppleSamples.KeyId, header.RootElement.GetProperty("kid").GetString());
        Assert.Equal(AppleSamples.TeamId, payload.RootElement.GetProperty("iss").GetString());
        Assert.Equal("https://appleid.apple.com", payload.RootElement.GetProperty("aud").GetString());
        Assert.Equal(AppleSamples.ServicesId, payload.RootElement.GetProperty("sub").GetString());
        var issuedAt = payload.RootElement.GetProperty("iat").GetInt64();
        var expires = payload.RootElement.GetProperty("exp").GetInt64();
        Assert.Equal(Now.ToUnixTimeSeconds(), issuedAt);
        Assert.Equal(300, expires - issuedAt);
        Assert.True(expires - issuedAt <= 15777000, "Apple refuses a client secret living longer than six months.");
    }

    /// <summary>The key is read with or without the PEM lines, so a one line paste works too.</summary>
    [Fact]
    public void Create_ReadsBareBase64Keys()
    {
        var bare = Convert.ToBase64String(AppleSamples.ClientKey.ExportPkcs8PrivateKey());
        var credentials = new AppleCredentials(AppleSamples.ServicesId, AppleSamples.TeamId, AppleSamples.KeyId, bare);

        Assert.Equal(3, AppleClientSecret.Create(credentials, Now).Split('.').Length);
    }

    /// <summary>A malformed key, or a key on another curve, is a configuration failure that does not show the key.</summary>
    /// <param name="kind">Which bad key to use.</param>
    [Theory]
    [InlineData("garbage")]
    [InlineData("p384")]
    [InlineData("truncated")]
    public void Create_RefusesAMalformedKey(string kind)
    {
        var text = kind switch
        {
            "p384" => AppleSamples.Pem(ECDsa.Create(ECCurve.NamedCurves.nistP384).ExportPkcs8PrivateKey()),
            "truncated" => AppleSamples.ClientKeyPem[..80] + "\n-----END PRIVATE KEY-----",
            _ => "-----BEGIN PRIVATE KEY-----\nnot a key at all\n-----END PRIVATE KEY-----",
        };
        var credentials = new AppleCredentials(AppleSamples.ServicesId, AppleSamples.TeamId, AppleSamples.KeyId, text);

        var ex = Assert.Throws<AppleSignInException>(() => AppleClientSecret.Create(credentials, Now));

        Assert.Equal(SignInFailureReason.NotConfigured, ex.Reason);
        Assert.DoesNotContain(text.Trim(), ex.ToString(), StringComparison.Ordinal);
    }
}
