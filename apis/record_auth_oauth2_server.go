package apis

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"github.com/golang-jwt/jwt/v5"
)

// OAuth2 server endpoints of an auth collection.
//
// The collection acts as an authorization server for the authorization
// code grant (with optional PKCE S256). The issued access_token is the
// regular collection auth token, so it is accepted by every app instance
// that shares the same database. When the "openid" scope is requested,
// an RS256 id_token signed with a separate collection key is also returned.

const (
	oauth2ServerIdTokenDuration = time.Hour
	oauth2ServerMaxParamLength  = 1000
)

var oauth2ServerPKCERegex = regexp.MustCompile(`^[A-Za-z0-9\-\._~]{43,128}$`)

func bindRecordAuthOAuth2ServerApi(sub *router.RouterGroup[*core.RequestEvent]) {
	sub.GET("/oauth2-server/jwks", oauth2ServerJWKS)
	sub.POST("/oauth2-server/register", oauth2ServerRegister).Bind(BodyLimit(16384), SkipSuccessActivityLog())
	sub.GET("/oauth2-server/authorize", oauth2ServerAuthorizePage).Bind(
		collectionPathRateLimit("", "oauth2ServerAuthorize"),
		SkipSuccessActivityLog(),
	)
	// rate limited by the handler (see checkOAuth2HostedRateLimit)
	sub.POST("/oauth2-server/authorize", oauth2ServerAuthorizeSubmit).Bind(
		BodyLimit(256<<10),
		SkipSuccessActivityLog(),
	).Unbind(DefaultRateLimitMiddlewareId)
	sub.GET("/oauth2-server/logout", oauth2ServerLogout).Bind(SkipSuccessActivityLog())
	sub.POST("/oauth2-server/logout", oauth2ServerLogout).Bind(SkipSuccessActivityLog())
	sub.POST("/oauth2-server/token", oauth2ServerToken).Bind(
		collectionPathRateLimit("", "oauth2ServerToken"),
		SkipSuccessActivityLog(),
	).Unbind(DefaultRejectUnknownTokenMiddlewareId)
	sub.GET("/oauth2-server/userinfo", oauth2ServerUserInfo).Bind(
		RequireSameCollectionContextAuth(""),
	)
	sub.POST("/oauth2-server/userinfo", oauth2ServerUserInfo).Bind(
		RequireSameCollectionContextAuth(""),
	)
	sub.GET("/oauth2-server/.well-known/openid-configuration", oauth2ServerDiscovery)
}

func findOAuth2ServerCollection(e *core.RequestEvent) (*core.Collection, error) {
	collection, err := findAuthCollection(e)
	if err != nil {
		return nil, err
	}

	if !collection.OAuth2Server.Enabled || collection.Name == core.CollectionNameSuperusers {
		return nil, e.NotFoundError("The collection is not configured as an OAuth2 server.", nil)
	}

	return collection, nil
}

// -------------------------------------------------------------------
// Authorization endpoint
// -------------------------------------------------------------------

type oauth2ServerAuthorizeParams struct {
	ResponseType        string `form:"response_type"`
	ClientId            string `form:"client_id"`
	RedirectURI         string `form:"redirect_uri"`
	State               string `form:"state"`
	Scope               string `form:"scope"`
	Nonce               string `form:"nonce"`
	CodeChallenge       string `form:"code_challenge"`
	CodeChallengeMethod string `form:"code_challenge_method"`
	Prompt              string `form:"prompt"`
	PopupOrigin         string `form:"popup_origin"`
}

func oauth2ServerParamsFromQuery(q url.Values) oauth2ServerAuthorizeParams {
	return oauth2ServerAuthorizeParams{
		ResponseType:        q.Get("response_type"),
		ClientId:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		State:               q.Get("state"),
		Scope:               q.Get("scope"),
		Nonce:               q.Get("nonce"),
		CodeChallenge:       q.Get("code_challenge"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
		Prompt:              q.Get("prompt"),
		PopupOrigin:         q.Get("popup_origin"),
	}
}

// oauth2ServerAuthorizeError is returned for an invalid authorization request.
//
// When redirect is false the client or redirect uri can't be trusted
// and the error must be shown to the user instead of redirecting.
type oauth2ServerAuthorizeError struct {
	code        string
	description string
	redirect    bool
}

func (err *oauth2ServerAuthorizeError) Error() string {
	return err.code + ": " + err.description
}

func (p *oauth2ServerAuthorizeParams) validate(e *core.RequestEvent, collection *core.Collection) (core.OAuth2ServerClient, *oauth2ServerAuthorizeError) {
	var client core.OAuth2ServerClient

	if p.isPopup() {
		// popup sign-in: no registered client; it returns to this server own OAuth2 redirect
		// handler (which hands the code to the frontend over realtime) for the listed frontend origin
		if !collection.OAuth2Server.Popup.Enabled {
			return client, &oauth2ServerAuthorizeError{code: "invalid_client", description: "The popup sign-in is not enabled for this account type."}
		}

		if !isOAuth2ServerPopupRedirectURL(e, p.RedirectURI) {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "The redirect_uri is not valid for the popup sign-in."}
		}

		if !isOAuth2ServerPopupOrigin(e, collection, p.PopupOrigin) {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "The frontend origin is not allowed to use popup sign-in."}
		}

		client = oauth2ServerPopupClient(p.PopupOrigin)

		// a silent sign-in would hand the token of the remembered user to the frontend
		// without asking, so the popup always shows the account chooser or the form
		if hasOAuth2ServerPrompt(p.Prompt, "none") {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "prompt=none is not supported by the popup sign-in.", redirect: true}
		}
	} else {
		var ok bool
		client, ok = findOAuth2ServerClient(e.App, collection, p.ClientId)
		if !ok {
			return client, &oauth2ServerAuthorizeError{code: "invalid_client", description: "Unknown or missing client_id."}
		}

		if !client.HasRedirectURI(p.RedirectURI) {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "The redirect_uri is not registered for this client."}
		}
	}

	if client.SelfRegistered && hasOAuth2ServerPrompt(p.Prompt, "none") {
		return client, &oauth2ServerAuthorizeError{code: "interaction_required", description: "Unverified apps require interaction.", redirect: true}
	}
	if p.ResponseType != "code" {
		return client, &oauth2ServerAuthorizeError{code: "unsupported_response_type", description: "Only response_type=code is supported.", redirect: true}
	}

	for _, scope := range strings.Fields(p.Scope) {
		if scope != "openid" && scope != "email" && scope != "profile" {
			return client, &oauth2ServerAuthorizeError{code: "invalid_scope", description: "Unsupported scope.", redirect: true}
		}
	}

	if len(p.State) > oauth2ServerMaxParamLength || len(p.Scope) > oauth2ServerMaxParamLength || len(p.Nonce) > oauth2ServerMaxParamLength {
		return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "Too long state, scope or nonce parameter.", redirect: true}
	}

	for _, prompt := range strings.Fields(p.Prompt) {
		if prompt != "none" && prompt != "login" && prompt != "consent" && prompt != "select_account" {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "Unsupported prompt value.", redirect: true}
		}
		if prompt == "none" && len(strings.Fields(p.Prompt)) > 1 {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "prompt=none can't be combined with other values.", redirect: true}
		}
	}

	// Public and dynamically registered clients require PKCE.
	if p.CodeChallenge != "" || p.CodeChallengeMethod != "" || p.isPopup() || client.Public || client.SelfRegistered {
		if p.CodeChallengeMethod != "S256" {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "Only code_challenge_method=S256 is supported.", redirect: true}
		}
		if decoded, err := base64.RawURLEncoding.Strict().DecodeString(p.CodeChallenge); err != nil || len(decoded) != sha256.Size {
			return client, &oauth2ServerAuthorizeError{code: "invalid_request", description: "Invalid code_challenge.", redirect: true}
		}
	}

	return client, nil
}

func oauth2ServerRedirectURL(redirectURI string, params map[string]string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}

	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()

	return u.String()
}

func oauth2ServerAuthorizePage(e *core.RequestEvent) error {
	collection, err := findOAuth2ServerCollection(e)
	if err != nil {
		return err
	}
	e.Response.Header().Set("Cache-Control", "no-store")
	params := oauth2ServerParamsFromQuery(e.Request.URL.Query())
	client, authErr := params.validate(e, collection)
	if authErr != nil {
		return oauth2ServerAuthorizeFailure(e, collection, params, authErr)
	}
	if !client.SelfRegistered && !params.isPopup() && e.Auth != nil && e.Auth.Collection().Id == collection.Id &&
		!hasOAuth2ServerPrompt(params.Prompt, "login", "consent", "select_account") {
		if err := checkOAuth2ServerAuthRule(e, collection, e.Auth); err != nil {
			return err
		}
		return redirectOAuth2ServerCode(e, collection, client, params, e.Auth, time.Time{}) // the sign-in time of the token isn't known
	}
	return oauth2ServerHostedPage(e, collection, client, params)
}

func checkOAuth2ServerAuthRule(e *core.RequestEvent, collection *core.Collection, record *core.Record) error {
	info, err := e.RequestInfo()
	if err != nil {
		return err
	}
	if ok, err := e.App.CanAccessRecord(record, info, collection.AuthRule); !ok {
		return firstApiError(err, e.ForbiddenError("This account is not allowed to sign in.", err))
	}
	return nil
}

func oauth2ServerAuthorizeFailure(e *core.RequestEvent, collection *core.Collection, params oauth2ServerAuthorizeParams, authErr *oauth2ServerAuthorizeError) error {
	result := map[string]string{"error": authErr.code, "error_description": authErr.description}
	if authErr.redirect {
		result["state"] = params.State
		result["iss"] = oauth2ServerIssuer(e, collection)
		return e.Redirect(http.StatusSeeOther, oauth2ServerRedirectURL(params.RedirectURI, result))
	}
	return renderOAuth2ServerPage(e, http.StatusBadRequest, oauth2ServerPageData{
		AppName: e.App.Settings().Meta.AppName, ErrorTitle: "Invalid authorization request", Error: authErr.description,
	})
}

type oauth2ServerTokenForm struct {
	GrantType    string `form:"grant_type"`
	Code         string `form:"code"`
	RedirectURI  string `form:"redirect_uri"`
	ClientId     string `form:"client_id"`
	ClientSecret string `form:"client_secret"`
	CodeVerifier string `form:"code_verifier"`
}

func oauth2ServerTokenError(e *core.RequestEvent, status int, code string, description string) error {
	return e.JSON(status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}

func oauth2ServerToken(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")
	e.Response.Header().Set("Pragma", "no-cache")

	collection, err := findOAuth2ServerCollection(e)
	if err != nil {
		return err
	}

	form := &oauth2ServerTokenForm{}
	if err := e.BindBody(form); err != nil {
		return oauth2ServerTokenError(e, http.StatusBadRequest, "invalid_request", "Failed to read the request body.")
	}

	// client authentication (client_secret_basic or client_secret_post)
	// ---
	basicId, basicSecret, hasBasic := e.Request.BasicAuth()
	if !hasBasic && e.Request.Header.Get("Authorization") != "" {
		return oauth2ServerTokenError(e, http.StatusUnauthorized, "invalid_client", "Client authentication failed.")
	}
	if hasBasic {
		// RFC 6749 section 2.3.1: the credentials are form-urlencoded
		if v, err := url.QueryUnescape(basicId); err == nil {
			basicId = v
		}
		if v, err := url.QueryUnescape(basicSecret); err == nil {
			basicSecret = v
		}

		if form.ClientSecret != "" || (form.ClientId != "" && form.ClientId != basicId) {
			return oauth2ServerTokenError(e, http.StatusBadRequest, "invalid_request", "Use only one client authentication method.")
		}

		form.ClientId = basicId
		form.ClientSecret = basicSecret
	}

	info, infoErr := e.RequestInfo()
	if infoErr != nil {
		return oauth2ServerTokenError(e, 400, "invalid_request", "Invalid body.")
	}
	_, secretProvided := info.Body["client_secret"]
	client, ok := findOAuth2ServerClient(e.App, collection, form.ClientId)
	wrongMethod := (client.TokenAuthMethod == "client_secret_basic" && (!hasBasic || secretProvided)) ||
		(client.TokenAuthMethod == "client_secret_post" && hasBasic)
	if !ok || wrongMethod || (client.Public && (hasBasic || form.ClientSecret != "" || secretProvided)) || (!client.Public && !client.ValidateSecret(form.ClientSecret)) {
		if hasBasic {
			e.Response.Header().Set("WWW-Authenticate", `Basic realm="oauth2"`)
		}
		return oauth2ServerTokenError(e, http.StatusUnauthorized, "invalid_client", "Client authentication failed.")
	}

	if form.GrantType != "authorization_code" {
		return oauth2ServerTokenError(e, http.StatusBadRequest, "unsupported_grant_type", "Only grant_type=authorization_code is supported.")
	}

	if form.Code == "" {
		return oauth2ServerTokenError(e, http.StatusBadRequest, "invalid_request", "Missing code.")
	}

	// lookup and consume the code (single use)
	// ---
	invalidGrant := func() error {
		return oauth2ServerTokenError(e, http.StatusBadRequest, "invalid_grant", "Invalid, expired or already used authorization code.")
	}

	code, err := e.App.FindOAuth2CodeByCode(form.Code)
	if err != nil {
		return invalidGrant()
	}

	// a code that belongs to another client (or collection) must not be burned by this request
	if code.CollectionRef() != collection.Id || code.ClientId() != client.Id {
		return invalidGrant()
	}

	consumed, err := e.App.ConsumeOAuth2Code(code)
	if err != nil {
		return e.InternalServerError("Failed to consume the authorization code.", err)
	}
	if !consumed {
		return invalidGrant()
	}

	if code.HasExpired(collection.OAuth2Server.CodeDurationTime()) ||
		subtle.ConstantTimeCompare([]byte(code.RedirectURI()), []byte(form.RedirectURI)) != 1 {
		return invalidGrant()
	}

	// PKCE
	// ---
	if (client.Public || client.SelfRegistered) && code.CodeChallenge() == "" {
		return invalidGrant()
	}
	if code.CodeChallenge() != "" {
		if !oauth2ServerPKCERegex.MatchString(form.CodeVerifier) {
			return invalidGrant()
		}

		hash := sha256.Sum256([]byte(form.CodeVerifier))
		challenge := base64.RawURLEncoding.EncodeToString(hash[:])
		if subtle.ConstantTimeCompare([]byte(challenge), []byte(code.CodeChallenge())) != 1 {
			return invalidGrant()
		}
	} else if form.CodeVerifier != "" {
		// prevent PKCE downgrade
		return invalidGrant()
	}

	record, err := e.App.FindRecordById(collection, code.RecordRef())
	if err != nil {
		return invalidGrant()
	}

	if err := checkOAuth2ServerAuthRule(e, collection, record); err != nil {
		return invalidGrant()
	}

	accessToken, err := record.NewAuthToken()
	if err != nil {
		return e.InternalServerError("Failed to create auth token.", err)
	}

	result := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   collection.AuthToken.Duration,
	}

	if code.Scope() != "" {
		result["scope"] = code.Scope()
	}

	if hasOAuth2ServerScope(code.Scope(), "openid") {
		idToken, err := newOAuth2ServerIdToken(e, collection, client, record, code)
		if err != nil {
			return e.InternalServerError("Failed to create id_token.", err)
		}
		result["id_token"] = idToken
	}

	return e.JSON(http.StatusOK, result)
}

func hasOAuth2ServerScope(scope string, name string) bool {
	return slices.Contains(strings.Fields(scope), name)
}

// oauth2ServerProfileClaims returns the standard claims for the
// requested scopes that the record has fields for.
func oauth2ServerProfileClaims(record *core.Record, scope string) map[string]any {
	claims := map[string]any{}

	if hasOAuth2ServerScope(scope, "email") && record.Email() != "" {
		claims["email"] = record.Email()
		claims["email_verified"] = record.Verified()
	}

	if hasOAuth2ServerScope(scope, "profile") {
		fields := record.Collection().Fields
		if fields.GetByName("name") != nil {
			claims["name"] = record.GetString("name")
		}
		if fields.GetByName("username") != nil {
			claims["preferred_username"] = record.GetString("username")
		}
	}

	return claims
}

func newOAuth2ServerIdToken(e *core.RequestEvent, collection *core.Collection, client core.OAuth2ServerClient, record *core.Record, code *core.OAuth2Code) (string, error) {
	// the issuer of the authorization response (the code could be exchanged
	// with another collection identifier in the url)
	issuer := code.Issuer()
	if issuer == "" {
		issuer = oauth2ServerIssuer(e, collection)
	}

	claims := jwt.MapClaims{
		"iss": issuer,
		"sub": record.Id,
		"aud": client.Id,
		"iat": time.Now().Unix(),
	}

	// omitted when the sign-in time isn't known (eg. a silent authorization with an auth token)
	if authTime := code.AuthTime(); authTime > 0 {
		claims["auth_time"] = authTime
	}

	if code.Nonce() != "" {
		claims["nonce"] = code.Nonce()
	}

	for k, v := range oauth2ServerProfileClaims(record, code.Scope()) {
		claims[k] = v
	}

	raw, err := base64.StdEncoding.DecodeString(collection.OAuth2Server.SigningKey)
	if err != nil {
		return "", err
	}
	key, err := x509.ParsePKCS1PrivateKey(raw)
	if err != nil {
		return "", err
	}
	claims["exp"] = time.Now().Add(oauth2ServerIdTokenDuration).Unix()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	token.Header["kid"] = oauth2ServerKeyID(&key.PublicKey)
	return token.SignedString(key)
}

// -------------------------------------------------------------------
// UserInfo and discovery
// -------------------------------------------------------------------

func oauth2ServerUserInfo(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")
	if _, err := findOAuth2ServerCollection(e); err != nil {
		return err
	}

	record := e.Auth.Clone()
	record.IgnoreEmailVisibility(true)

	if err := EnrichRecord(e, record); err != nil {
		return e.InternalServerError("Failed to load the auth record.", err)
	}

	result := oauth2ServerProfileClaims(record, "email profile")
	result["sub"] = record.Id
	result["record"] = record

	return e.JSON(http.StatusOK, result)
}

func oauth2ServerIssuer(e *core.RequestEvent, collection *core.Collection) string {
	// without an explicit issuer, the public url of the server
	// (the same base as the other generated urls, see oauth2ServerBaseURL)
	// (the normalized origin, eg. without a default port, so that equivalent
	// public addresses get the same issuer)
	base := collection.OAuth2Server.IssuerBase()
	if base == "" {
		base = normalizedOrigin(oauth2ServerBaseURL(e))
	}

	return base + oauth2ServerCollectionAPIURL(e, collection) + "/oauth2-server"
}

func oauth2ServerDiscovery(e *core.RequestEvent) error {
	collection, err := findOAuth2ServerCollection(e)
	if err != nil {
		return err
	}

	if collection.OAuth2Server.IssuerBase() == "" {
		e.Response.Header().Set("Cache-Control", "no-store")
		e.Response.Header().Add("Vary", "Host")
		e.Response.Header().Add("Vary", "X-Forwarded-Proto")
	}

	issuer := oauth2ServerIssuer(e, collection)

	md := map[string]any{
		"issuer":                                         issuer,
		"jwks_uri":                                       issuer + "/jwks",
		"authorization_endpoint":                         issuer + "/authorize",
		"token_endpoint":                                 issuer + "/token",
		"userinfo_endpoint":                              issuer + "/userinfo",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"RS256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{"openid", "email", "profile"},
		"claims_supported":                               []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name", "preferred_username"},
		"authorization_response_iss_parameter_supported": true,
		"end_session_endpoint":                           issuer + "/logout",
		"prompt_values_supported":                        []string{"none", "login", "consent", "select_account"},
	}
	if collection.OAuth2Server.Registration.Enabled {
		md["registration_endpoint"] = issuer + "/register"
	}
	return e.JSON(http.StatusOK, md)
}

// oauth2ServerKeyID computes the RFC 7638 SHA-256 JWK thumbprint for an RSA public key.
func oauth2ServerKeyID(pub *rsa.PublicKey) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	canonical, _ := json.Marshal(struct {
		E   string `json:"e"`
		Kty string `json:"kty"`
		N   string `json:"n"`
	}{E: e, Kty: "RSA", N: n})
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func oauth2ServerJWKS(e *core.RequestEvent) error {
	col, err := findOAuth2ServerCollection(e)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(col.OAuth2Server.SigningKey)
	if err != nil {
		return e.InternalServerError("Failed to load the signing key.", err)
	}
	key, err := x509.ParsePKCS1PrivateKey(raw)
	if err != nil {
		return e.InternalServerError("Failed to load the signing key.", err)
	}
	return e.JSON(http.StatusOK, map[string]any{"keys": []any{map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": oauth2ServerKeyID(&key.PublicKey),
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
}

// issueOAuth2ServerCode creates an authorization code for the record that
// authenticated at authTime (reported as the id_token auth_time; zero if unknown).
func issueOAuth2ServerCode(e *core.RequestEvent, collection *core.Collection, client core.OAuth2ServerClient, params oauth2ServerAuthorizeParams, record *core.Record, authTime time.Time) (string, error) {
	rawCode := security.RandomString(48)

	code := core.NewOAuth2Code(e.App)
	code.SetCollectionRef(collection.Id)
	code.SetRecordRef(record.Id)
	code.SetClientId(client.Id)
	code.SetCode(rawCode)
	code.SetRedirectURI(params.RedirectURI)
	code.SetScope(params.Scope)
	if params.isPopup() {
		code.SetNonce(params.PopupOrigin)
	} else {
		code.SetNonce(params.Nonce)
	}
	code.SetCodeChallenge(params.CodeChallenge)
	code.SetCodeChallengeMethod(params.CodeChallengeMethod)
	code.SetAuthTime(authTime)
	issuer := oauth2ServerIssuer(e, collection)
	code.SetIssuer(issuer)
	if err := e.App.Save(code); err != nil {
		return "", err
	}

	return oauth2ServerRedirectURL(params.RedirectURI, map[string]string{
		"code":  rawCode,
		"state": params.State,
		"iss":   issuer,
	}), nil
}

func hasOAuth2ServerPrompt(prompt string, values ...string) bool {
	for _, p := range strings.Fields(prompt) {
		for _, v := range values {
			if p == v {
				return true
			}
		}
	}
	return false
}
