using System.Security.Cryptography;
using System.Text;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// The checks an id_token's claims must pass after its signature: the issuer is Apple, the audience is the Services ID,
/// the token has not expired and was not issued in the future, the nonce is the attempt's, and the subject is usable.
/// </summary>
public static class IdTokenRules
{
    /// <summary>How far the plugin's clock and Apple's may disagree.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    /// <summary>Checks the claims.</summary>
    /// <param name="claims">The claims of a token whose signature verified.</param>
    /// <param name="servicesId">The Services ID, the expected audience.</param>
    /// <param name="nonce">The attempt's nonce.</param>
    /// <param name="now">The current time.</param>
    /// <exception cref="AppleSignInException">A check failed (<see cref="SignInFailureReason.InvalidToken"/>, or <see cref="SignInFailureReason.IdentityIncomplete"/> for an unusable subject).</exception>
    public static void Check(IdTokenClaims claims, string servicesId, string nonce, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(claims);

        if (!string.Equals(claims.Issuer, AppleConstants.Issuer, StringComparison.Ordinal))
        {
            throw Invalid("The id_token issuer is not Apple.");
        }

        if (claims.Audiences.Count != 1 || !string.Equals(claims.Audiences[0], servicesId, StringComparison.Ordinal))
        {
            throw Invalid("The id_token audience is not the Services ID.");
        }

        var seconds = now.ToUnixTimeSeconds();
        var skew = (long)ClockSkew.TotalSeconds;
        if (claims.ExpiresAt is not { } expires || seconds >= expires + skew)
        {
            throw Invalid("The id_token has expired.");
        }

        if (claims.IssuedAt is { } issued && issued > seconds + skew)
        {
            throw Invalid("The id_token was issued in the future.");
        }

        if (claims.Nonce is null || !FixedTimeEquals(claims.Nonce, nonce))
        {
            throw Invalid("The id_token nonce is not the attempt's.");
        }

        if (string.IsNullOrWhiteSpace(claims.Subject) || claims.Subject.Length > SignInLimits.MaxSubjectLength)
        {
            throw new AppleSignInException(SignInFailureReason.IdentityIncomplete, "The id_token has no usable subject.");
        }
    }

    /// <summary>Compares two texts in a time that does not depend on where they differ.</summary>
    /// <param name="left">One text.</param>
    /// <param name="right">The other text.</param>
    /// <returns><see langword="true"/> when they are equal.</returns>
    private static bool FixedTimeEquals(string left, string right)
    {
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));
    }

    /// <summary>Builds the failure of a token check.</summary>
    /// <param name="message">What failed, without any value.</param>
    /// <returns>The exception.</returns>
    private static AppleSignInException Invalid(string message)
    {
        return new AppleSignInException(SignInFailureReason.InvalidToken, message);
    }
}
