# Hostpanel Sign in with Apple plugin

[Hostpanel](https://github.com/innovayse/hostpanel) |
[Documentation](https://hostpanel.innovayse.com/docs/) |
[Operator guide](docs/operator-guide.md) |
[Discord](https://discord.gg/NfqTkyTgD)

A sign-in provider for [Hostpanel](https://github.com/innovayse/hostpanel), owned and published by Innovayse. It lets
clients sign in with their Apple ID. It implements the SDK's sign-in contract (`ISignInPlugin` in
`Hostpanel.Sdk.Plugins.SignIn`, capability `signIn`). It is an external plugin: a separate .NET class library that
references only the published `Hostpanel.Sdk` package and is never added to the host.

- Plugin id: `apple-signin`, provider key `apple`, type `App`, manifest version 2, capability `signIn`.
- SDK: `Hostpanel.Sdk` **3.19.0** from nuget.org, pinned in `Directory.Packages.props`, the first release with
  `ISignInPlugin`. Minimum host 0.12.0.
- Target: `net8.0`.
- License: proprietary, all rights reserved by Innovayse (see `LICENSE`).

## Who does what

The host owns the flow around the plugin: it creates the state, the nonce and the PKCE verifier, stores them bound to
the browser, accepts the callback at `/api/portal/auth/external/apple/callback`, refuses a state it does not know or has
already used, and decides what an identity maps to (sign in through a linked identity, link while signed in, create a
client when the operator allows it, match by email only when the email is verified, never unlink the last way to sign
in). The plugin keeps no flow state and never decides about accounts.

| Step | Apple endpoint | What the plugin does |
|---|---|---|
| `IsConfigured` | none | True when the Services ID, team id, key id and a P-256 `.p8` key are set and well formed. |
| `CreateChallengeAsync` | `GET https://appleid.apple.com/auth/authorize` (the browser) | Builds the address with `response_type=code`, `response_mode=form_post`, `scope=name email`, `client_id`, `redirect_uri`, `state`, `nonce`; answers `SignInResponseMode.FormPost`. |
| `CompleteAsync` | `POST https://appleid.apple.com/auth/token` | Signs a client secret (ES256 JWT, five minutes) and exchanges the code (`grant_type=authorization_code`). |
| | `GET https://appleid.apple.com/auth/keys` | Verifies the id_token with RS256 against Apple's keys, then `iss`, `aud`, `exp`, `iat` and `nonce`. |

What the host is answered:

| Situation | Answer |
|---|---|
| The id_token verifies | `Succeeded`: subject `sub`, email from the token, `EmailVerified` from `email_verified` (boolean or text), the name from the `user` field when Apple sent it |
| A relay address (`…@privaterelay.appleid.com`) | An ordinary address, verified as Apple says |
| The callback carries `error` (the person cancelled) | `AccessDenied` |
| `invalid_grant`, a bad signature, another algorithm, wrong issuer or audience, expired, wrong nonce | `InvalidToken` |
| `invalid_client`, a missing setting or a malformed `.p8` | `NotConfigured` |
| Apple unreachable, a timeout, a 5xx, an unreadable answer | `ProviderUnavailable` |
| No subject in the token | `IdentityIncomplete` |

The settings and how to create the Apple identifiers are in the [operator guide](docs/operator-guide.md).

## Assumptions to verify

These come from Apple's public documentation as read for this release; confirm them against a real Apple Developer
account before the first production release.

1. **PKCE is not used.** Apple's "Request an authorization to the Sign in with Apple server" page documents no
   `code_challenge` / `code_challenge_method` parameter and the token request documents no `code_verifier`. The plugin
   sends neither and ignores the host's PKCE values; the single-use state, the nonce and the confidential client secret
   protect the flow.
2. **No login hint.** Apple documents no `login_hint`; the host's hint is not sent.
3. **The nonce is passed through unchanged.** Apple puts the `nonce` of the authorization request into the id_token as
   given (no hashing); the plugin compares it exactly.
4. **`email_verified` and `is_private_email` may be a boolean or the text `"true"`/`"false"`.** Both are read; any
   other value counts as false.
5. **The `user` form field** arrives only on the first authorization of a person for the Services ID, as JSON
   `{"name":{"firstName","lastName"},"email"}`. It is unsigned, so only the name is used (bounded to 4096 characters,
   names cut to 100); the email always comes from the verified id_token. The host must pass the field through in
   `SignInCallbackContext.Parameters["user"]`.
6. **The id_token email is present on every sign-in** while the person shares it (Apple includes `email` in the
   id_token, not only in the `user` field). If it is missing, the identity has no email and the host cannot match by
   email.
7. **The callback is a cross-site form POST** (`response_mode=form_post`). The host's callback must accept a POST from
   `https://appleid.apple.com` (a `SameSite=Lax` cookie is not sent on it, so the host's state binding must not rely on
   one).
8. **Error codes**: `invalid_grant` (code invalid, expired or reused) maps to `InvalidToken`, `invalid_client` to
   `NotConfigured`; every other error answer to `ProviderUnavailable`.
9. **Key sizes**: Apple's JWKS holds RSA keys of 2048 bits with `use: sig` and `alg: RS256`; keys outside 2048 to 8192
   bits are ignored, and at most 20 keys are read.
10. **Client secret lifetime**: Apple accepts up to 15777000 seconds (six months); the plugin uses five minutes and a
    fresh secret per exchange.
11. **The icon** (`assets/icon.png`) is a placeholder copied from another plugin; replace it with a square PNG that
    follows Apple's Sign in with Apple guidelines before release.
12. **The callback path** `/api/portal/auth/external/apple/callback` is the host's route for provider key `apple`; confirm it
    against the host release that ships the `signIn` capability.

## Layout

See [rules/plugin.md](rules/plugin.md). `src/` holds the plugin in `Domain/`, `Application/` and `Infrastructure/`;
`tests/` mirrors it, with `StubHttpServer` answering token and key set replies shaped after Apple's documentation and
signed by keys the tests generate.

## Building and releasing

Build and test in a container (see [rules/testing.md](rules/testing.md)). CI (`.github/workflows/ci.yml`) builds with
warnings as errors, runs the tests and stages the package. A version tag `vX.Y.Z` runs `release.yml`, which signs the
package in the protected `release` environment and uploads it to the marketplace (see
[rules/plugin.md](rules/plugin.md#signing-and-release)).
