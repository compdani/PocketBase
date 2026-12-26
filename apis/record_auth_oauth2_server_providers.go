package apis

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/apis/internal/systemui"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/auth"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"golang.org/x/oauth2"
)

// OAuth2 providers sign-in of the hosted OAuth2 server page.
//
// The page lists the enabled OAuth2 providers of the collection. Choosing
// one sends the browser to the provider, which returns to the regular
// "/api/oauth2-redirect" url (the same that is registered for the SDK
// flow), where the sign-in is completed and the page flow continues.
//
// The pending sign-in is kept in the single use sessions store and its id
// is the OAuth2 state (with a prefix to tell it apart from the realtime
// client ids of the SDK flow).

const (
	oauth2ServerProviderStatePrefix = "pbh_"
	oauth2ServerProviderSessionKind = core.PasskeySessionKindOAuth2Provider
	oauth2ServerProviderCookieName  = "pb_oauth2_provider_" // + the pending session id
	oauth2ServerProviderCookiePath  = "/api/oauth2-redirect"
)

type oauth2ServerPageProvider = systemui.OAuth2HostedProvider

// oauth2ServerProviderSession is the pending provider sign-in of the hosted page.
type oauth2ServerProviderSession struct {
	Params       oauth2ServerAuthorizeParams `json:"params"`
	Provider     string                      `json:"provider"`
	CodeVerifier string                      `json:"codeVerifier"`
	RedirectURL  string                      `json:"redirectURL"`

	// Nonce binds the sign-in to the browser that started it (see the cookie).
	Nonce    string `json:"nonce"`
	MFAId    string `json:"mfaId,omitempty"`
	MFAToken string `json:"mfaToken,omitempty"`

	// CollectionPath is the collection identifier (name or id) the client used,
	// so that the callback keeps the same issuer and session cookie path.
	CollectionPath string `json:"collectionPath,omitempty"`

	// PublicBaseURL is the public url of the server when the sign-in started, so
	// that the callback keeps the same scheme (issuer, Secure cookies).
	PublicBaseURL string `json:"publicBaseURL,omitempty"`
}

// oauth2ServerBaseURL returns the public base url of the current request.
//
// Behind a TLS terminating proxy the request looks like plain http, so the public
// scheme comes from the application URL (when it has the same host) or from the
// proxy "X-Forwarded-Proto: https" header. The header can only upgrade the scheme
// (a client spoofing it only changes the urls returned to itself).
//
// The result depends only on the deployment (not on the browser), so that the
// issuer and the generated urls are the same for every request.
func oauth2ServerBaseURL(e *core.RequestEvent) string {
	// the public url of a flow started by another request (the provider callback)
	if base, _ := e.Get(oauth2ServerPublicBaseURLKey).(string); base != "" {
		return base
	}

	// a TLS request is always https (whatever the application url says)
	if e.IsTLS() {
		return "https://" + e.Request.Host
	}

	// the application url knows the public scheme when running behind a proxy
	// (the request host is kept as sent, eg. for exact provider callback urls)
	if u, err := url.Parse(e.App.Settings().Meta.AppURL); err == nil && u.Host != "" &&
		sameHost(u.Host, e.Request.Host, u.Scheme) &&
		(u.Scheme == "https" || !isForwardedHTTPS(e)) {
		return u.Scheme + "://" + e.Request.Host
	}

	if isForwardedHTTPS(e) {
		return "https://" + e.Request.Host
	}

	return "http://" + e.Request.Host
}

// isForwardedHTTPS reports whether a configured trusted proxy forwarded the request from https.
func isForwardedHTTPS(e *core.RequestEvent) bool {
	if len(e.App.Settings().TrustedProxy.Headers) == 0 {
		return false
	}
	proto, _, _ := strings.Cut(e.Request.Header.Get("X-Forwarded-Proto"), ",")
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// oauth2ServerPageProviders returns the OAuth2 providers that the hosted page can sign in with.
func oauth2ServerPageProviders(e *core.RequestEvent, collection *core.Collection) []oauth2ServerPageProvider {
	if !collection.OAuth2.Enabled {
		return nil
	}

	result := make([]oauth2ServerPageProvider, 0, len(collection.OAuth2.Providers))

	for _, config := range collection.OAuth2.Providers {
		provider, err := config.InitProvider()
		if err != nil {
			e.App.Logger().Debug(
				"Failed to setup OAuth2 provider",
				slog.String("name", config.Name),
				slog.String("error", err.Error()),
			)
			continue
		}

		if isOAuth2ServerOwnProvider(e, collection, provider) {
			continue
		}

		name := provider.DisplayName()
		if name == "" {
			name = config.Name
		}

		result = append(result, oauth2ServerPageProvider{Name: config.Name, DisplayName: name})
	}

	return result
}

// isOAuth2ServerOwnProvider reports whether the provider is this same sign-in page
// (eg. the "oidc" provider that other app instances sharing the database sign in with),
// because it would only lead back to the page.
func isOAuth2ServerOwnProvider(e *core.RequestEvent, collection *core.Collection, provider auth.Provider) bool {
	u, err := url.Parse(provider.AuthURL())
	if err != nil || (u.Path != "/api/collections/"+url.PathEscape(collection.Name)+"/oauth2-server/authorize" &&
		u.Path != "/api/collections/"+url.PathEscape(collection.Id)+"/oauth2-server/authorize") {
		return false
	}

	if strings.EqualFold(u.Host, e.Request.Host) {
		return true
	}

	appURL, err := url.Parse(e.App.Settings().Meta.AppURL)

	return err == nil && appURL.Host != "" && strings.EqualFold(u.Host, appURL.Host)
}

// oauth2ServerProviderCookie returns the browser binding cookie of a pending sign-in
// (one per pending sign-in, so that concurrent sign-ins don't invalidate each other).
func oauth2ServerProviderCookie(e *core.RequestEvent, sessionId string, value string, maxAge int) *http.Cookie {
	cookie := &http.Cookie{
		Name:     oauth2ServerProviderCookieName + sessionId,
		Value:    value,
		Path:     oauth2ServerProviderCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   oauth2ServerSecureCookie(e),
		SameSite: http.SameSiteLaxMode,
	}

	// some providers return with a cross-site POST (eg. Apple), which doesn't send Lax cookies
	if cookie.Secure {
		cookie.SameSite = http.SameSiteNoneMode
	}

	return cookie
}

// oauth2ServerProviderStart sends the browser to the chosen OAuth2 provider.
//
// The authorize params must be already validated.
func oauth2ServerProviderStart(
	e *core.RequestEvent,
	collection *core.Collection,
	client core.OAuth2ServerClient,
	params oauth2ServerAuthorizeParams,
	providerName, mfaId, mfaToken string,
) error {
	unavailable := func() error {
		return renderOAuth2ServerLoginPage(e, http.StatusBadRequest, collection, client, params, "", "This sign-in option is not available.")
	}

	config, ok := collection.OAuth2.GetProviderConfig(providerName)
	if !collection.OAuth2.Enabled || !ok {
		return unavailable()
	}

	provider, err := config.InitProvider()
	if err != nil || isOAuth2ServerOwnProvider(e, collection, provider) {
		return unavailable()
	}

	pending := oauth2ServerProviderSession{
		Params:      params,
		Provider:    config.Name,
		RedirectURL: oauth2ServerBaseURL(e) + "/api/oauth2-redirect",
		Nonce:       security.RandomString(40),
		MFAId:       mfaId,
		MFAToken:    mfaToken,

		CollectionPath: e.Request.PathValue("collection"),
		PublicBaseURL:  oauth2ServerBaseURL(e),
	}

	provider.SetRedirectURL(pending.RedirectURL)

	urlOpts := []oauth2.AuthCodeOption{}

	// custom providers url options (see the auth-methods endpoint)
	if config.Name == auth.NameApple {
		urlOpts = append(urlOpts, oauth2.SetAuthURLParam("response_mode", "form_post"))
	}

	if provider.PKCE() {
		pending.CodeVerifier = security.RandomString(43)
		urlOpts = append(urlOpts,
			oauth2.SetAuthURLParam("code_challenge", security.S256Challenge(pending.CodeVerifier)),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		)
	}

	raw, err := json.Marshal(pending)
	if err != nil {
		return e.InternalServerError("Failed to start the sign-in.", err)
	}

	session := core.NewPasskeySession(e.App)
	session.SetCollectionRef(collection.Id)
	session.SetKind(oauth2ServerProviderSessionKind)
	session.SetData(raw)
	if err := e.App.Save(session); err != nil {
		return e.InternalServerError("Failed to start the sign-in.", err)
	}

	e.SetCookie(oauth2ServerProviderCookie(e, session.Id, pending.Nonce, int(core.OAuth2ProviderSessionDuration.Seconds())))

	return e.Redirect(http.StatusSeeOther, provider.BuildAuthURL(oauth2ServerProviderStatePrefix+session.Id, urlOpts...))
}

// oauth2ServerProviderCallback completes the provider sign-in started from the hosted page.
//
// It is called by the "/api/oauth2-redirect" handler.
func oauth2ServerProviderCallback(e *core.RequestEvent, sessionId string, data OAuth2RedirectData) error {
	invalid := func(reason string) error {
		e.App.Logger().Debug("Invalid hosted page OAuth2 redirect", "reason", reason, "sessionId", sessionId)

		return renderOAuth2ServerPage(e, http.StatusBadRequest, oauth2ServerPageData{
			AppName:    e.App.Settings().Meta.AppName,
			ErrorTitle: "The sign-in has expired",
			Error:      "Close this window and try again.",
		})
	}

	// load and consume the pending sign-in (single use)
	// ---
	session, err := e.App.FindPasskeySessionById(sessionId)
	if err != nil {
		return invalid("missing session")
	}

	if session.HasExpired() || session.Kind() != oauth2ServerProviderSessionKind {
		return invalid("expired or invalid session")
	}

	pending := oauth2ServerProviderSession{}
	if err := json.Unmarshal(session.Data(), &pending); err != nil {
		return invalid("invalid session data")
	}

	// the redirect must come from the browser that started the sign-in
	// (checked before consuming, so that another browser can't burn the pending sign-in)
	cookie, err := e.Request.Cookie(oauth2ServerProviderCookieName + session.Id)
	if err != nil || pending.Nonce == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(pending.Nonce)) != 1 {
		return invalid("missing or invalid browser cookie")
	}
	e.SetCookie(oauth2ServerProviderCookie(e, session.Id, "", -1))

	// single use
	consumed, err := e.App.ConsumePasskeySession(session)
	if err != nil {
		return e.InternalServerError("Failed to complete the sign-in.", err)
	}
	if !consumed {
		return invalid("already used session")
	}

	collection, err := e.App.FindCachedCollectionByNameOrId(session.CollectionRef())
	if err != nil || !collection.IsAuth() || !collection.OAuth2Server.Enabled || !collection.OAuth2.Enabled {
		return invalid("missing or not configured collection")
	}

	if pending.PublicBaseURL != "" {
		e.Set(oauth2ServerPublicBaseURLKey, pending.PublicBaseURL)
	}

	if pending.CollectionPath == collection.Id {
		e.Set(oauth2ServerCollectionPathKey, collection.Id)
	}

	client, authErr := pending.Params.validate(e, collection)
	if authErr != nil {
		return oauth2ServerAuthorizeFailure(e, collection, pending.Params, authErr)
	}

	providerLabel := pending.Provider
	if config, ok := collection.OAuth2.GetProviderConfig(pending.Provider); ok {
		if provider, err := config.InitProvider(); err == nil && provider.DisplayName() != "" {
			providerLabel = provider.DisplayName()
		}
	}

	loginFailed := func(message string) error {
		return renderOAuth2ServerLoginPage(e, http.StatusBadRequest, collection, client, pending.Params, "", message)
	}

	mfa, err := loadOAuth2HostedMFA(e, collection, pending.Params, pending.MFAId, pending.MFAToken)
	if err != nil {
		return loginFailed("The verification step has expired. Sign in again.")
	}

	hosted := &oauth2HostedAuth{collection, client, pending.Params, mfa}
	fail := func(message string) error {
		if mfa != nil {
			return hosted.renderMFA(e, http.StatusBadRequest, mfa.Id, pending.MFAToken, mfa.Method(), message)
		}
		return loginFailed(message)
	}

	if data.Error != "" || data.Code == "" {
		return fail("The sign-in with " + providerLabel + " was canceled or failed.")
	}

	// temporary store the Apple user's name so that it can be assigned to a new record
	if data.AppleUser != "" {
		if err := parseAndStoreAppleRedirectName(e.App, oauth2RedirectAppleNameStoreKeyPrefix+data.Code, data.AppleUser); err != nil {
			e.App.Logger().Debug("Failed to parse and load Apple Redirect name data", "error", err)
		}
	}

	// exchange the code and sign in (or sign up) the related record
	// ---
	e.Set(core.RequestEventKeyInfoContext, core.RequestInfoContextOAuth2)

	form := &recordOAuth2LoginForm{
		collection:   collection,
		Provider:     pending.Provider,
		Code:         data.Code,
		CodeVerifier: pending.CodeVerifier,
		RedirectURL:  pending.RedirectURL,
	}

	if err := form.validate(); err != nil {
		return fail("This sign-in option is not available.")
	}

	e.Auth = nil
	e.Set(oauth2HostedAuthKey, hosted)
	if err := oauth2Authenticate(e, collection, form); err != nil {
		if e.Written() {
			return err
		}
		return fail("The sign-in with " + providerLabel + " failed.")
	}
	return nil
}
