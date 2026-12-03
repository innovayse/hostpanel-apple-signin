using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain.Exceptions;

/// <summary>
/// A sign-in that cannot complete, with the reason the host is answered. The message is a fixed sentence written by the
/// plugin: it never holds a key, a secret, a code, a token or a provider response body.
/// </summary>
public sealed class AppleSignInException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="AppleSignInException"/> class.</summary>
    /// <param name="reason">The reason the host is answered.</param>
    /// <param name="message">A fixed sentence without any secret or provider text.</param>
    public AppleSignInException(SignInFailureReason reason, string message)
        : base(message)
    {
        Reason = reason;
    }

    /// <summary>Gets the reason the host is answered.</summary>
    public SignInFailureReason Reason { get; }
}
