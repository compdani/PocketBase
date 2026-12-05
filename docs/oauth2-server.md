# OAuth2 and OpenID Connect server

Enable **OAuth2 server** in the options of an auth collection to let external apps sign in its existing users. Set the application's public URL and register each app's exact callback URL. Public clients use PKCE S256. Confidential clients authenticate with HTTP Basic or a form-encoded client secret, and can also use PKCE.

The issuer is `<Application URL>/api/collections/<collection>/oauth2-server`. Fetch the configuration from `<issuer>/.well-known/openid-configuration`, or use standard discovery with the issuer path appended to `/.well-known/openid-configuration` or `/.well-known/oauth-authorization-server`. Root discovery is optional and can be enabled for one auth collection.

Use `response_type=code` and exchange the code at `/token` with `grant_type=authorization_code`, the exact `redirect_uri` and the PKCE verifier when applicable. Request `openid` for an RS256-signed ID token and use `/jwks` to verify it. Request `email` and `profile` for their available claims. The access token is a regular PocketBase auth token with the user's collection permissions. It can also call `/userinfo`.

## Dynamic client registration

Enable **Dynamic client registration** to expose `POST <issuer>/register`. Send JSON with `redirect_uris` and optionally `client_name` and `token_endpoint_auth_method` (`none`, `client_secret_basic`, or `client_secret_post`). The response contains the client ID and, for confidential clients, the secret. Save the secret when it is issued. Dynamic clients require PKCE S256. Configure allowed redirect hosts and the hourly registration limit in the dashboard. The `_oauth2ServerClients` system collection shows registered clients and lets a superuser revoke them.
