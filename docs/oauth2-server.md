# OAuth2 and OpenID Connect server

Enable **OAuth2 server** in the options of an auth collection to let external apps sign in its existing users. Set the application's public URL and register each app's exact callback URL. Public clients use PKCE S256. Confidential clients authenticate with HTTP Basic or a form-encoded client secret, and can also use PKCE.

The issuer is `<Application URL>/api/collections/<collection>/oauth2-server`. Fetch the configuration from `<issuer>/.well-known/openid-configuration`, or use standard discovery with the issuer path appended to `/.well-known/openid-configuration` or `/.well-known/oauth-authorization-server`. When `issuerURL` is not pinned, discovery responses are served with `Cache-Control: no-store` and `Vary: Host, X-Forwarded-Proto`. Root discovery is optional and can be enabled for one auth collection.

Use `response_type=code` and exchange the code at `/token` with `grant_type=authorization_code`, the exact `redirect_uri` and the PKCE verifier when applicable. Request `openid` for an RS256-signed ID token (with an RFC 7638 SHA-256 thumbprint `kid`) and use `/jwks` to verify it. Request `email` and `profile` for their available claims. The collection's `AuthRule` is evaluated on hosted sign-in (rolling back provider record creation/linking on failure) and rechecked at `/token`. The access token is a regular PocketBase auth token with the user's collection permissions. It can also call `GET` or `POST /userinfo`.

## Dynamic client registration

Enable **Dynamic client registration** to expose `POST <issuer>/register`. Send JSON with `redirect_uris` and optionally `client_name` and `token_endpoint_auth_method` (`none`, `client_secret_basic`, or `client_secret_post`). The response contains the client ID and, for confidential clients, the secret. Save the secret when it is issued. Dynamic clients require PKCE S256. Configure allowed redirect hosts, whether loopback redirect hosts are allowed alongside an allowlist, and the hourly registration limit in the dashboard. The `_oauth2ServerClients` system collection shows registered clients and lets a superuser revoke them.

## Hosted sign-in

Send the browser to the issuer's `/authorize` endpoint with the client ID, exact redirect URI, requested scopes, state, and PKCE challenge when needed. Users can sign in with the collection's enabled password, passkey, email code, or OAuth2 provider. For OAuth2 providers, register the PocketBase server's `/api/oauth2-redirect` endpoint with the provider. Behind a TLS-terminating proxy, set **Application URL** to the public HTTPS address, or configure **User IP proxy headers** (Trusted Proxy) so forwarded `X-Forwarded-Proto: https` headers are honored.

When the collection requires MFA, the page prompts for a different enabled method for the same account before returning a code. Set the remembered sign-in duration in the collection options to offer the last signed-in account on later visits. Users can switch accounts, sign out, or visit `<issuer>/logout` to clear the remembered account. Dynamic clients require a fresh sign-in each time and cannot use a remembered account.

## Sign in with a popup

Enable **Popup sign-in** and list the allowed frontend origins in the auth collection's OAuth2 server options. Set **Application URL** to the public URL of the PocketBase server, including its HTTPS scheme when it runs behind a proxy. The Application URL origin is allowed by default.

```js
import PocketBase from "pocketbase";

const pb = new PocketBase("https://pb.example.com");
document.querySelector("#sign-in").addEventListener("click", async () => {
    const authData = await pb.collection("users").authWithOAuth2({ provider: "sso" });
    console.log(authData.record.id);
});
```

The SDK receives the authorization code over its realtime connection and saves the resulting token in its auth store. The popup callback and realtime connection must reach the same server process. The origin that started the sign-in must also redeem the code using PKCE. The SDK popup always asks the user to sign in or choose an account.
