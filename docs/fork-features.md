# Fork features

This fork (`v0.1.1`, based on upstream PocketBase `v0.43.3`) adds the following features to upstream PocketBase. Most of them were ported from PgBase.

| Feature | Where to turn it on |
|---|---|
| [Dashboard extension pages](#dashboard-extension-pages) | Go code (`ServeEvent.UIExtensions`) |
| [Sign-in with a stale token](#sign-in-with-a-stale-token) | Always on |
| [Passkeys](#passkeys) | Auth collection → Options → **Passkeys** |
| [OAuth2 and OpenID Connect server](#oauth2-and-openid-connect-server) | Auth collection → Options → **OAuth2 server** |
| [Hosted sign-in page](#hosted-sign-in-page) | Part of the OAuth2 server |
| [Popup SSO for your own frontend](#popup-sso-for-your-own-frontend) | OAuth2 server → **Popup sign-in** |

Passkeys and the OAuth2 server are not available on the `_superusers` collection.

---

## Dashboard extension pages

A Go app can add its own pages to the superuser dashboard. It ships a `main.js` (and any assets) in an `fs.FS` and registers it on serve:

```go
//go:embed adminui
var adminUI embed.FS

func registerAdminUI(app core.App) {
    app.OnServe().BindFunc(func(e *core.ServeEvent) error {
        assets, err := fs.Sub(adminUI, "adminui")
        if err != nil {
            return err
        }
        e.UIExtensions = append(e.UIExtensions, core.UIExtension{Name: "myapp", FS: assets})
        return e.Next()
    })
}
```

In `adminui/main.js`, register pages with an app-specific ID:

```js
// a page under Settings → Extensions  (/_/#/settings/extensions/myapp-settings)
app.routes.settingsPage(
    { id: "myapp-settings", label: "My app", icon: "ri-settings-3-line" },
    () => t.section({ className: "block" }, t.p(null, "My app settings")),
);

// a full page in the top navigation's Extensions dropdown  (/_/#/extensions/myapp-jobs)
app.routes.extensionPage(
    { id: "myapp-jobs", label: "Jobs", icon: "ri-task-line" },
    () => t.div({ className: "page" }, t.div({ className: "page-content" }, "Jobs")),
);
```

- A renderer can return an element or a promise of one.
- Pass `inExtensions: true` to `settingsPage()` to list the same page in both menus.
- The Extensions dropdown only appears once a page is registered there.
- Use `app.pb.send(...)` to load and save settings through your own API routes. Protect those routes with `apis.RequireSuperuserAuth()`.
- The scripts of all extensions are combined at `/_/extensions.js` and are never cached, so changes show up on reload. Other assets are served at `/_/extensions/<name>/...`.
- Extension assets are public, so keep secrets out of them. The scripts run as trusted code in the dashboard and share its signed-in client.

See [ui/README.md](../ui/README.md#add-an-app-settings-page) for more.

## Sign-in with a stale token

Upstream rejects any request with an expired, invalid, or unknown `Authorization` token. In this fork the requests that start a new session ignore a stale token instead:

- `auth-with-password`, `auth-with-oauth2`, `auth-with-otp`, `request-otp`, `auth-with-passkey`, `request-passkey`
- `request-password-reset`, `confirm-password-reset`, `request-verification`, `confirm-verification`, `confirm-email-change`, and `auth-methods`
- a realtime connection that only subscribes to the OAuth2 sign-in topic

A client with an old token in its auth store can therefore sign in again or recover an account without clearing the store first. Every other route still rejects an unknown token with 401.

## Passkeys

Enable **Passkeys** in an auth collection's options for WebAuthn sign-in without an email or username. Passkeys are discoverable credentials and always require user verification.

Settings (`passkey` in the collection options):

| Field | Meaning |
|---|---|
| `enabled` | turns passkeys on |
| `rpId` | relying party ID (a domain). Defaults to the Application URL host. Required when you set custom origins. |
| `rpName` | name shown by the authenticator |
| `origins` | allowed page origins. Defaults to the Application URL origin. Hosts are normalized without default ports; explicit `:80` / `:443` ports are rejected. |

Endpoints (under `/api/collections/{collection}`):

| Endpoint | Auth | Body → response |
|---|---|---|
| `POST /request-passkey-registration` | signed-in user | → `{sessionId, options}` |
| `POST /confirm-passkey-registration` | signed-in user | `{sessionId, name, credential}` |
| `POST /request-passkey` | none | → `{sessionId, options}` |
| `POST /auth-with-passkey` | none | `{sessionId, credential}` → regular auth response |

`options` holds the WebAuthn options under `publicKey`, and `credential` is the browser's `PublicKeyCredential` serialized with `toJSON()`:

```js
// register (while signed in)
const reg = await pb.send("/api/collections/users/request-passkey-registration", { method: "POST" });
const created = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(reg.options.publicKey),
});
await pb.send("/api/collections/users/confirm-passkey-registration", {
    method: "POST",
    body: { sessionId: reg.sessionId, name: "My laptop", credential: created.toJSON() },
});

// sign in
const req = await pb.send("/api/collections/users/request-passkey", { method: "POST" });
const assertion = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(req.options.publicKey),
});
const auth = await pb.send("/api/collections/users/auth-with-passkey", {
    method: "POST",
    body: { sessionId: req.sessionId, credential: assertion.toJSON() },
});
pb.authStore.save(auth.token, auth.record);
```

- Credentials are stored in the `_passkeys` system collection. Users can list and delete their own passkeys through its records API.
- A passkey counts as an MFA method (`passkey`). `auth-methods` reports `passkey.enabled`.
- Rate limit tags: `requestPasskeyRegistration`, `confirmPasskeyRegistration`, `requestPasskey`, `authWithPasskey` (plus `auth`).

## OAuth2 and OpenID Connect server

An auth collection can act as an identity provider, so other apps can sign in its users ("Sign in with My App"). Enable **OAuth2 server** in the collection options and set the **Application URL** to the server's public URL.

**Issuer:** `<Application URL>/api/collections/<collection>/oauth2-server`. You can pin it with `issuerURL`. Otherwise it is the public origin the client used (and discovery responses include `Cache-Control: no-store` and `Vary: Host, X-Forwarded-Proto`), so set `issuerURL` to keep one identity across several hostnames.

| Endpoint (relative to the issuer) | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | discovery, also at `/.well-known/openid-configuration<issuer path>` and `/.well-known/oauth-authorization-server<issuer path>` |
| `GET /authorize` | authorization code flow, with the hosted sign-in page |
| `POST /token` | exchanges an authorization code (`grant_type=authorization_code`) |
| `GET/POST /userinfo` | OpenID claims for the access token |
| `GET /jwks` | RS256 keys for verifying ID tokens |
| `POST /register` | dynamic client registration (when enabled) |
| `GET/POST /logout` | clears the remembered account and optionally redirects back to the app |

Settings (`oauth2Server` in the collection options):

| Field | Meaning |
|---|---|
| `enabled` | turns the server on |
| `clients` | registered apps: `id`, `name`, `secret` (confidential clients), `public`, `redirectURIs` (exact matches) |
| `codeDuration` | authorization code lifetime in seconds |
| `sessionDuration` | how long the hosted page remembers the last account, in seconds (0 turns it off) |
| `issuerURL` | optional fixed issuer |
| `rootDiscovery` | also serve `/.well-known/openid-configuration` at the site root (one collection only; the metadata `issuer` still points to the collection issuer path) |
| `registration` | dynamic client registration: `enabled`, `allowedRedirectHosts`, `allowLoopback`, `rateLimit` (registrations per hour) |
| `popup` | popup SSO: `enabled`, `origins` |

**Using it from an app:**

1. Register the app as a client with its exact callback URL.
2. Send the browser to `/authorize` with `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, and for public clients `code_challenge` + `code_challenge_method=S256` (PKCE). Add `nonce` for OpenID.
3. Exchange the returned `code` at `/token` with `grant_type=authorization_code`, the same `redirect_uri`, and the PKCE `code_verifier`. Confidential clients authenticate with HTTP Basic or `client_secret` in the form.
4. Scopes: `openid` adds an RS256 ID token, and `email` and `profile` add claims.

The access token is a regular PocketBase auth token for the user. It can call your PocketBase API with the user's permissions, as well as `GET`/`POST /userinfo`. The collection's `AuthRule` is evaluated on hosted sign-in (rolling back OAuth2 provider record creation or linking if it fails) and rechecked at `/token` exchange. JWKS and ID token `kid` values are derived from RFC 7638 SHA-256 key thumbprints.

**Dynamic client registration:** `POST <issuer>/register` with JSON `{redirect_uris, client_name?, token_endpoint_auth_method?}`, where `token_endpoint_auth_method` is `none`, `client_secret_basic`, or `client_secret_post`. The response returns the client ID and, for confidential clients, the secret, which is only shown once. Dynamic clients must use PKCE, must sign in fresh every time, and can't use logout redirects. Superusers can see and revoke them in the `_oauth2ServerClients` collection.

**Logout:** `<issuer>/logout?client_id=...&post_logout_redirect_uri=...` redirects back only for clients configured by a superuser, and only to one of their redirect URIs.

Rate limit tags: `oauth2ServerAuthorize` (with `auth`) and `oauth2ServerToken`.

More detail: [docs/oauth2-server.md](oauth2-server.md).

## Hosted sign-in page

`/authorize` serves a sign-in page that offers every method enabled on the collection: password, email code (OTP), passkey, and the configured OAuth2 providers. For those providers, register `<Application URL>/api/oauth2-redirect` as the callback with the provider.

- **MFA:** when the collection requires MFA, the page asks for a second, different method before it returns a code.
- **Remembered account:** with `sessionDuration` set, the page offers the last signed-in account on the next visit. Users can switch accounts or sign out. `prompt=login` forces a fresh sign-in. `prompt=none` returns a code straight away for a remembered account, or `login_required` instead of showing the page.
- **Rate limits:** a sign-in attempt on the page is limited exactly like the matching endpoint (`auth-with-password`, `auth-with-otp`, `auth-with-passkey`) and shares its counter, so the page can't be used to get around your limits.
- **Behind a TLS proxy:** set the Application URL to the public https address, or configure **User IP proxy headers** (Trusted Proxy) and forward `Host` + `X-Forwarded-Proto: https`. Otherwise the issuer and page URLs use http, and forms submitted from https pages are rejected. The form only accepts posts from its own origin.

## Popup SSO for your own frontend

Your own frontend can use the hosted page as a popup, through the JS SDK's normal OAuth2 call and the virtual `sso` provider:

```js
const pb = new PocketBase("https://pb.example.com");
const authData = await pb.collection("users").authWithOAuth2({ provider: "sso" });
```

1. In the collection's OAuth2 server options, enable **Popup sign-in**.
2. List your frontend origins in `popup.origins`. The Application URL origin, and the loopback server during local development, are always allowed.
3. `auth-methods` then lists `sso` as a provider for allowed origins.

The SDK gets the code over its realtime connection and redeems it with PKCE, so the popup callback and the realtime connection must reach the same server process. The sign-in counts once against `authWithOAuth2`, when the code is redeemed. The popup always asks the user to sign in or choose an account.

## New system collections and migrations

- `_passkeys`: registered passkeys, deleted along with their user or collection.
- `_passkeySessions`: short-lived WebAuthn registration/login challenge sessions and indexed login replay tracking.
- `_oauth2ServerClients`: dynamically registered OAuth2 clients.
- `_oauth2Codes`: single-use authorization codes.

The migrations run automatically on startup.
