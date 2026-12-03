# Sign in with Apple: operator guide

This plugin lets clients sign in to the panel with their Apple ID. You need an Apple Developer Program membership and
four values from it: a Services ID, your Team ID, a Key ID and the key's `.p8` file.

## 1. Create an App ID with Sign in with Apple

1. Sign in to the Apple Developer account and open **Certificates, Identifiers & Profiles**, then **Identifiers**.
2. Add an identifier of type **App IDs** (type **App**), give it a description and an explicit bundle id such as
   `com.example.panel`.
3. Under **Capabilities**, tick **Sign in with Apple** (keep it as a primary App ID) and register it.

## 2. Create a Services ID and register the domain and return URL

1. In **Identifiers**, add an identifier of type **Services IDs**. Give it a description (clients see it on Apple's
   consent screen) and an identifier such as `com.example.panel.signin`. This identifier is the **Services ID**
   setting; it is the `client_id` Apple sees.
2. Open the new Services ID, tick **Sign in with Apple** and choose **Configure**.
3. Choose the App ID from step 1 as the primary App ID.
4. Under **Domains and Subdomains**, enter the panel's host name, for example `panel.example.com` (no scheme, no path).
5. Under **Return URLs**, enter exactly:

   ```
   https://<panel host>/api/portal/auth/external/apple/callback
   ```

   for example `https://panel.example.com/api/portal/auth/external/apple/callback`. `apple` is the plugin's provider key. It
   must be `https`, and it must match the address the panel uses character for character.
6. Save, then continue and register.

Apple returns to this address with a **cross-site form POST** (`response_mode=form_post`), not a redirect: a proxy, a
web application firewall or a CSRF filter in front of the panel must let a `POST` from `https://appleid.apple.com` reach
that path.

## 3. Create the key and download the .p8

1. Open **Keys** and add a key. Name it, tick **Sign in with Apple**, choose **Configure** and select the primary App ID
   from step 1. Save and register.
2. **Download** the key. Apple offers the `.p8` file once only; keep it somewhere safe. If it is lost, revoke the key
   and create a new one.
3. Note the **Key ID** shown for the key (10 characters).
4. Note your **Team ID**, shown at the top right of the account and under **Membership details** (10 characters).

## 4. Configure the plugin

In the panel's admin area open **Integrations**, then **Sign in with Apple**, and enter:

| Setting | Value |
|---|---|
| Services ID | the Services ID identifier from step 2, for example `com.example.panel.signin` |
| Team ID | the 10 character Team ID |
| Key ID | the 10 character Key ID from step 3 |
| Private key (.p8) | the whole content of the downloaded `.p8` file, including the `-----BEGIN PRIVATE KEY-----` and `-----END PRIVATE KEY-----` lines |

The private key is stored encrypted, is never shown again and is never written to a log. The Sign in with Apple button
appears on the client login page only when all four settings are present and the key reads as a P-256 key.

## How it behaves

- Apple gives the client's name only on the very first sign-in to this Services ID; the panel stores it then.
- A client who chose **Hide My Email** signs in with a `…@privaterelay.appleid.com` address. It is a verified address
  that forwards to the client. To send email to it, register the panel's sending domain or address under **Sign in
  with Apple for Email Communication** in the Apple Developer account.
- Which client an Apple ID signs in to, whether a new client is created on the first sign-in, linking from the profile
  page and unlinking are decided by the panel, not the plugin. An Apple ID is never linked to an existing client by an
  unverified email.
- When Apple cannot be reached, or its answer does not verify, the sign-in fails and the client stays signed out.

## Rotating the key

Create a new key (step 3), put its Key ID and `.p8` content into the settings, check that a sign-in works, then revoke
the old key in the Apple Developer account. Existing links are unaffected: they are keyed by Apple's subject, which does
not change with the key.
