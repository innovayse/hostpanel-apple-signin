# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the plugin follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added

- Sign in with Apple (`apple-signin`, type `App`, capability `signIn`, provider key `apple`) built on the SDK sign-in
  contract `ISignInPlugin` of `Hostpanel.Sdk` 3.19.0. Minimum host 0.12.0.
- The challenge sends the browser to Apple's authorization endpoint with `response_type=code`,
  `response_mode=form_post`, `scope=name email`, the Services ID and the host's state, nonce and callback address.
- The callback exchanges the code at Apple's token endpoint with a fresh ES256 client secret (five minutes) signed by
  the operator's `.p8` key, verifies the id_token with RS256 against Apple's published keys (cached, refreshed on an
  unknown key id at most once a minute) and checks the issuer, audience, expiry and nonce.
- The identity carries Apple's stable subject, the email from the verified token (a private relay address is an
  ordinary verified address; `email_verified` is read as a boolean or as text), and the name from the one-time `user`
  field of a first authorization.
- A refused code is `InvalidToken`, a refused client or a malformed key `NotConfigured`, an unreachable or failing Apple
  `ProviderUnavailable`, a cancelled authorization `AccessDenied`. The private key is a secret setting and never
  appears in a log line, an exception or a printed object.
