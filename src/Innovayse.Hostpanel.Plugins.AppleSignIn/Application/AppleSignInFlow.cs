using System.Security.Cryptography;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;
using Microsoft.Extensions.Logging;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Application;

/// <summary>
/// Completes one sign-in: signs a client secret, exchanges the code, verifies the id_token (RS256 against Apple's keys,
/// then issuer, audience, expiry and nonce) and answers the identity it vouches for, with the name from the one-time
/// <c>user</c> field when Apple sent one. Every failure is answered as a <see cref="SignInResult"/>; nothing throws to the
/// host, and nothing secret is logged.
/// </summary>
public sealed class AppleSignInFlow
{
    /// <summary>The calls to Apple.</summary>
    private readonly IAppleIdApi _api;

    /// <summary>The credentials.</summary>
    private readonly AppleCredentials _credentials;

    /// <summary>The clock the client secret and the token checks use.</summary>
    private readonly TimeProvider _time;

    /// <summary>Structured logger.</summary>
    private readonly ILogger _logger;

    /// <summary>Initializes a new instance of the <see cref="AppleSignInFlow"/> class.</summary>
    /// <param name="api">The calls to Apple.</param>
    /// <param name="credentials">The credentials.</param>
    /// <param name="time">The clock the client secret and the token checks use.</param>
    /// <param name="logger">Structured logger.</param>
    public AppleSignInFlow(IAppleIdApi api, AppleCredentials credentials, TimeProvider time, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(api);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);

        _api = api;
        _credentials = credentials;
        _time = time;
        _logger = logger;
    }

    /// <summary>Completes the sign-in.</summary>
    /// <param name="context">The callback values and the attempt's nonce.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The verified identity, or the reason there is none.</returns>
    public async Task<SignInResult> CompleteAsync(SignInCallbackContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Parameters.ContainsKey(AppleConstants.ErrorParameter))
        {
            // Apple posts error=user_cancelled_authorize when the person cancels; the error text is not logged.
            _logger.LogInformation("Apple sign-in was not completed: the callback carried an error.");
            return SignInResult.Failed(SignInFailureReason.AccessDenied);
        }

        if (string.IsNullOrEmpty(context.Code))
        {
            return SignInResult.Failed(SignInFailureReason.AccessDenied);
        }

        try
        {
            var clientSecret = AppleClientSecret.Create(_credentials, _time.GetUtcNow());
            var idToken = await _api.ExchangeCodeAsync(
                _credentials.ServicesId, clientSecret, context.Code, context.RedirectUri, ct);
            var claims = await VerifyAsync(idToken, context.Nonce, ct);

            context.Parameters.TryGetValue(AppleConstants.UserParameter, out var userField);
            var name = AppleUserName.Parse(userField);

            var email = claims.Email;
            if (email is not null && (email.Length == 0 || email.Length > SignInLimits.MaxEmailLength))
            {
                email = null;
            }

            // A private relay address is an ordinary address here: Apple verifies it and forwards to the person.
            var identity = new ExternalIdentity(
                claims.Subject ?? string.Empty,
                email,
                email is not null && claims.EmailVerified,
                name.GivenName,
                name.FamilyName);
            return SignInResult.Succeeded(identity);
        }
        catch (AppleSignInException ex)
        {
            _logger.LogWarning("Apple sign-in failed ({Reason}): {Detail}", ex.Reason, ex.Message);
            return SignInResult.Failed(ex.Reason);
        }
    }

    /// <summary>Verifies the id_token's signature and claims.</summary>
    /// <param name="idToken">The id_token from the token endpoint.</param>
    /// <param name="nonce">The attempt's nonce.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The verified claims.</returns>
    /// <exception cref="AppleSignInException">The token does not verify, or Apple's keys could not be read.</exception>
    private async Task<IdTokenClaims> VerifyAsync(string idToken, string nonce, CancellationToken ct)
    {
        if (!CompactJws.TryParse(idToken, out var jws))
        {
            throw new AppleSignInException(SignInFailureReason.InvalidToken, "The id_token is not a compact JWS.");
        }

        // Only RS256: "none", HMAC with the public key as secret and every other algorithm are refused.
        if (!string.Equals(jws.Algorithm, AppleConstants.IdTokenAlgorithm, StringComparison.Ordinal))
        {
            throw new AppleSignInException(SignInFailureReason.InvalidToken, "The id_token is not signed with RS256.");
        }

        var keyId = jws.KeyId;
        if (string.IsNullOrEmpty(keyId))
        {
            throw new AppleSignInException(SignInFailureReason.InvalidToken, "The id_token header has no key id.");
        }

        var parameters = await _api.FindSigningKeyAsync(keyId, ct)
            ?? throw new AppleSignInException(SignInFailureReason.InvalidToken, "Apple publishes no key with the id_token's key id.");

        using (var rsa = RSA.Create())
        {
            rsa.ImportParameters(parameters);
            if (!rsa.VerifyData(jws.SigningInput, jws.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            {
                throw new AppleSignInException(SignInFailureReason.InvalidToken, "The id_token signature does not verify.");
            }
        }

        var claims = IdTokenClaims.Read(jws.Payload);
        IdTokenRules.Check(claims, _credentials.ServicesId, nonce, _time.GetUtcNow());
        return claims;
    }
}
