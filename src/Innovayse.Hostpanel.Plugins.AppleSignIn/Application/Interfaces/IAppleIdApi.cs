using System.Security.Cryptography;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Application.Interfaces;

/// <summary>The calls the plugin makes to Apple's identity service.</summary>
public interface IAppleIdApi
{
    /// <summary>Exchanges an authorization code for tokens at Apple's token endpoint.</summary>
    /// <param name="servicesId">The Services ID, sent as <c>client_id</c>.</param>
    /// <param name="clientSecret">The ES256 client secret.</param>
    /// <param name="code">The authorization code.</param>
    /// <param name="redirectUri">The redirect address the authorization used.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The id_token, not yet verified.</returns>
    /// <exception cref="AppleSignInException">Apple refused the code or the client, or could not be reached.</exception>
    Task<string> ExchangeCodeAsync(string servicesId, string clientSecret, string code, Uri redirectUri, CancellationToken ct);

    /// <summary>
    /// Finds Apple's public signing key by its key id, from Apple's published key set, refreshed when the id is unknown.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> of the id_token header.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The RSA public key, or <see langword="null"/> when Apple publishes no key with that id.</returns>
    /// <exception cref="AppleSignInException">The key set could not be read.</exception>
    Task<RSAParameters?> FindSigningKeyAsync(string keyId, CancellationToken ct);
}
