using System.Text;
using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;

/// <summary>
/// Builds the address of Apple's authorization endpoint for one attempt: <c>response_type=code</c>,
/// <c>response_mode=form_post</c> (required because scopes are requested), <c>scope=name email</c>, the Services ID as
/// <c>client_id</c>, and the host's <c>redirect_uri</c>, <c>state</c> and <c>nonce</c> unchanged. Apple documents no PKCE
/// parameters and no login hint, so neither is sent.
/// </summary>
public static class AuthorizationRequest
{
    /// <summary>Builds the address.</summary>
    /// <param name="endpoint">Apple's authorization endpoint.</param>
    /// <param name="servicesId">The Services ID.</param>
    /// <param name="context">The values the host generated for the attempt.</param>
    /// <returns>The absolute address with every parameter in its query.</returns>
    public static Uri Build(Uri endpoint, string servicesId, SignInChallengeContext context)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(context);

        var parameters = new (string Name, string Value)[]
        {
            ("response_type", AppleConstants.ResponseType),
            ("response_mode", AppleConstants.ResponseMode),
            ("client_id", servicesId),
            ("redirect_uri", context.RedirectUri.AbsoluteUri),
            ("scope", AppleConstants.Scope),
            ("state", context.State),
            ("nonce", context.Nonce),
        };

        var query = new StringBuilder();
        foreach (var (name, value) in parameters)
        {
            query.Append(query.Length == 0 ? '?' : '&');
            query.Append(name).Append('=').Append(Uri.EscapeDataString(value));
        }

        return new Uri(endpoint.GetLeftPart(UriPartial.Path) + query);
    }
}
