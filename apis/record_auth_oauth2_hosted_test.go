package apis_test

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/auth"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
	"golang.org/x/oauth2"
)

const hostedTestOrigin = "https://id.example.com"

const hostedTestProvider = "hostedtest"

func init() {
	auth.Providers[hostedTestProvider] = func() auth.Provider {
		p := &oauth2MockProvider{
			AuthUser: &auth.AuthUser{Id: "hosted-ext-id", Email: "test@example.com"},
			Token:    &oauth2.Token{AccessToken: "test-access-token"},
		}
		p.SetDisplayName("Test Provider")
		p.SetAuthURL("https://provider.example.com/auth")
		p.SetPKCE(true)
		return p
	}
}

func hostedTestServer(t *testing.T, mfa bool) *oidcTestServer {
	t.Helper()
	s := newOIDCTestServer(t)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.MFA.Enabled = mfa
	collection.MFA.Rule = ""
	collection.OTP.Enabled = true
	collection.OAuth2Server.SessionDuration = 3600
	collection.OAuth2Server.Popup = core.OAuth2ServerPopupConfig{Enabled: true, Origins: []string{"https://frontend.example.com"}}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().Meta.AppURL = hostedTestOrigin
	return s
}

func hostedTestForm() url.Values {
	return url.Values{
		"client_id": {"web"}, "response_type": {"code"}, "redirect_uri": {oauth2TestRedirect},
		"state": {"hosted-state"}, "scope": {"openid email"}, "identity": {"test@example.com"}, "password": {"1234567890"},
	}
}

func (s *oidcTestServer) hosted(method, path, body string, headers map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, hostedTestOrigin+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if method == http.MethodPost {
		// browsers always send the Origin header with posts
		req.Header.Set("Origin", hostedTestOrigin)
	}
	for key, value := range headers {
		if value == "" {
			req.Header.Del(key)
			continue
		}
		req.Header.Set(key, value)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func hostedTestField(t *testing.T, res *httptest.ResponseRecorder, field string) string {
	t.Helper()
	pattern := regexp.MustCompile(`name="` + regexp.QuoteMeta(field) + `" value="([^"]+)"`)
	match := pattern.FindStringSubmatch(res.Body.String())
	if len(match) != 2 {
		t.Fatalf("Missing %s in sign-in page: %d %s", field, res.Code, res.Body)
	}
	return html.UnescapeString(match[1])
}

func assertHostedStatus(t *testing.T, res *httptest.ResponseRecorder, status int, content string) {
	t.Helper()
	if res.Code != status || !strings.Contains(res.Body.String(), content) {
		t.Fatalf("Expected %d with %q, got %d: %s", status, content, res.Code, res.Body)
	}
}

func TestHostedAuthorizationCookie(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	login := oauth2TestPath + "/authorize"
	page := s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, nil)
	assertHostedStatus(t, page, http.StatusOK, "Sign in with password")
	if !strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src 'nonce-") || page.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("Expected a nonce-based CSP and no-store for hosted HTML")
	}

	form = hostedTestForm()
	form.Set("password", "incorrect")
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, nil), http.StatusBadRequest, "Failed to authenticate.")
	form.Set("password", "1234567890")

	res := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
	if params := oauth2TestLocation(t, res, http.StatusSeeOther); params.Get("code") == "" || params.Get("state") != "hosted-state" {
		t.Fatalf("Unexpected authorization response: %v", params)
	}
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != oauth2TestPath {
		t.Fatalf("Unexpected remembered session cookie: %v", cookies)
	}
	cookie := cookies[0]
	form.Del("identity")
	form.Del("password")
	page = s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, cookie)
	assertHostedStatus(t, page, http.StatusOK, "Continue as ")
	form.Set("action", "continue")
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), map[string]string{"Origin": "https://other.example.com"}, cookie), http.StatusForbidden, "")
	oauth2TestLocation(t, s.hosted(http.MethodPost, login, form.Encode(), map[string]string{"Origin": hostedTestOrigin}, cookie), http.StatusSeeOther)

	form.Set("prompt", "login")
	assertHostedStatus(t, s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, cookie), http.StatusOK, "Sign in with password")
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, cookie), http.StatusBadRequest, "Sign in to continue")
	form.Set("prompt", "none")
	oauth2TestLocation(t, s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, cookie), http.StatusSeeOther)
	// a cross-site (or unknown) GET only asks to confirm
	res = s.hosted(http.MethodGet, oauth2TestPath+"/logout", "", nil, cookie)
	assertHostedStatus(t, res, http.StatusOK, "Sign out?")
	if cleared := res.Result().Cookies(); len(cleared) != 0 {
		t.Fatalf("Expected a cross-site logout to keep the session: %v", cleared)
	}
	res = s.hosted(http.MethodGet, oauth2TestPath+"/logout", "", map[string]string{"Sec-Fetch-Site": "cross-site"}, cookie)
	assertHostedStatus(t, res, http.StatusOK, "Sign out?")
	if cleared := res.Result().Cookies(); len(cleared) != 0 {
		t.Fatalf("Expected a cross-site logout to keep the session: %v", cleared)
	}
	res = s.hosted(http.MethodGet, oauth2TestPath+"/logout", "", map[string]string{"Sec-Fetch-Site": "same-origin"}, cookie)
	assertHostedStatus(t, res, http.StatusOK, "signed out")
	cleared := res.Result().Cookies()
	if len(cleared) != 2 {
		t.Fatalf("Expected logout to clear the session for the name and id paths: %v", cleared)
	}
	paths := map[string]bool{}
	for _, c := range cleared {
		if c.MaxAge >= 0 {
			t.Fatalf("Expected logout to clear the session: %v", cleared)
		}
		paths[c.Path] = true
	}
	if !paths[oauth2TestPath] || len(paths) != 2 {
		t.Fatalf("Unexpected cleared cookie paths: %v", cleared)
	}
}

func TestHostedAuthorizationMFA(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, true)
	login := oauth2TestPath + "/authorize"
	form := hostedTestForm()
	first := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
	assertHostedStatus(t, first, http.StatusUnauthorized, "Additional verification")
	if first.Header().Get("Location") != "" || len(first.Result().Cookies()) != 0 {
		t.Fatal("The first factor issued a redirect or session cookie")
	}
	form.Set("mfaId", hostedTestField(t, first, "mfaId"))
	form.Set("mfaToken", hostedTestField(t, first, "mfaToken"))
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, nil), http.StatusBadRequest, "different authentication method")
	form.Set("state", "tampered")
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, nil), http.StatusBadRequest, "verification step has expired")
	form.Set("state", "hosted-state")

	var otpPassword string
	s.app.OnRecordRequestOTPRequest("users").BindFunc(func(e *core.RecordCreateOTPRequestEvent) error {
		otpPassword = e.Password
		return e.Next()
	})
	result := oauth2TestBody(t, s.request(http.MethodPost, "/api/collections/users/request-otp", `{"email":"test@example.com"}`, "application/json", ""), http.StatusOK)
	form.Set("action", "otp")
	form.Set("otpId", result["otpId"].(string))
	form.Set("password", otpPassword)
	res := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
	params := oauth2TestLocation(t, res, http.StatusSeeOther)
	if params.Get("code") == "" || len(res.Result().Cookies()) != 1 {
		t.Fatal("MFA completion did not issue a code and remembered session")
	}
	oauth2TestBody(t, s.exchange("web", params.Get("code"), url.Values{
		"client_secret": {oauth2TestSecret}, "code_verifier": nil,
	}, ""), http.StatusOK)
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, nil), http.StatusBadRequest, "verification step has expired")
	form.Del("identity")
	form.Del("password")
	form.Del("mfaId")
	form.Del("mfaToken")
	form.Del("otpId")
	form.Del("action")
	page := s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, res.Result().Cookies()[0])
	assertHostedStatus(t, page, http.StatusOK, "Continue as ")
}

func TestHostedOAuth2Provider(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, true)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	// A provider resets the password of an unverified record to prevent
	// pre-hijacking. Use an already verified account for provider plus password.
	s.user.SetVerified(true)
	if err := s.app.Save(s.user); err != nil {
		t.Fatal(err)
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	login := oauth2TestPath + "/authorize"

	page := s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, nil)
	assertHostedStatus(t, page, http.StatusOK, "Continue with Test Provider")

	form.Set("provider", hostedTestProvider)
	start := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
	assertHostedStatus(t, start, http.StatusSeeOther, "")
	provider, err := url.Parse(start.Header().Get("Location"))
	if err != nil || provider.Host != "provider.example.com" || provider.Query().Get("state") == "" {
		t.Fatalf("Bad provider authorization URL: %v", provider)
	}
	callback := "/api/oauth2-redirect?" + url.Values{"state": {provider.Query().Get("state")}, "code": {"mock-code"}}.Encode()
	assertHostedStatus(t, s.hosted(http.MethodGet, callback, "", nil, nil), http.StatusBadRequest, "sign-in has expired")
	cookies := start.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("Missing provider browser binding cookie")
	}
	first := s.hosted(http.MethodGet, callback, "", nil, cookies[0])
	assertHostedStatus(t, first, http.StatusUnauthorized, "Additional verification")
	assertHostedStatus(t, s.hosted(http.MethodGet, callback, "", nil, cookies[0]), http.StatusBadRequest, "sign-in has expired")
	form.Del("provider")
	form.Set("identity", "test@example.com")
	form.Set("password", "1234567890")
	form.Set("mfaId", hostedTestField(t, first, "mfaId"))
	form.Set("mfaToken", hostedTestField(t, first, "mfaToken"))
	if params := oauth2TestLocation(t, s.hosted(http.MethodPost, login, form.Encode(), nil, nil), http.StatusSeeOther); params.Get("code") == "" {
		t.Fatal("Expected a code after provider and password verification")
	}
}

func TestHostedPopupSSO(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, true)
	const frontend = "https://frontend.example.com"
	const methods = "/api/collections/users/auth-methods"
	const redirect = hostedTestOrigin + "/api/oauth2-redirect"
	for _, origin := range []string{"", "https://other.example.com"} {
		res := s.hosted(http.MethodGet, methods, "", map[string]string{"Origin": origin}, nil)
		if strings.Contains(res.Body.String(), `"name":"sso"`) {
			t.Fatalf("SSO provider leaked to %q", origin)
		}
	}
	res := s.hosted(http.MethodGet, methods, "", map[string]string{"Origin": frontend, "Authorization": "stale-token"}, nil)
	result := oauth2TestBody(t, res, http.StatusOK)
	var provider map[string]any
	for _, p := range result["oauth2"].(map[string]any)["providers"].([]any) {
		info := p.(map[string]any)
		if info["name"] == "sso" {
			provider = info
		}
	}
	if provider == nil {
		t.Fatal("Missing SSO provider")
	}

	client := subscriptions.NewDefaultClient()
	s.app.SubscriptionsBroker().Register(client)
	subscribe := s.request(http.MethodPost, "/api/realtime", `{"clientId":"`+client.Id()+`","subscriptions":["@oauth2"]}`, "application/json", "stale-token")
	assertHostedStatus(t, subscribe, http.StatusNoContent, "")

	authURL, err := url.Parse(provider["authURL"].(string) + url.QueryEscape(redirect))
	if err != nil {
		t.Fatal(err)
	}
	form := authURL.Query()
	form.Set("state", client.Id())
	form.Set("identity", "test@example.com")
	form.Set("password", "1234567890")
	form.Set("redirect_uri", "https://other.example.com/api/oauth2-redirect")
	assertHostedStatus(t, s.hosted(http.MethodPost, authURL.Path, form.Encode(), nil, nil), http.StatusBadRequest, "redirect_uri is not valid")
	form.Set("redirect_uri", redirect)
	first := s.hosted(http.MethodPost, authURL.Path, form.Encode(), nil, nil)
	assertHostedStatus(t, first, http.StatusUnauthorized, "Additional verification")
	form.Set("mfaId", hostedTestField(t, first, "mfaId"))
	form.Set("mfaToken", hostedTestField(t, first, "mfaToken"))

	var otpPassword string
	s.app.OnRecordRequestOTPRequest("users").BindFunc(func(e *core.RecordCreateOTPRequestEvent) error {
		otpPassword = e.Password
		return e.Next()
	})
	otp := oauth2TestBody(t, s.request(http.MethodPost, "/api/collections/users/request-otp", `{"email":"test@example.com"}`, "application/json", ""), http.StatusOK)
	form.Set("action", "otp")
	form.Set("otpId", otp["otpId"].(string))
	form.Set("password", otpPassword)
	finish := s.hosted(http.MethodPost, authURL.Path, form.Encode(), nil, nil)
	assertHostedStatus(t, finish, http.StatusSeeOther, "")
	location, err := url.Parse(finish.Header().Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != redirect || location.Query().Get("state") != client.Id() {
		t.Fatalf("Unexpected popup callback URL: %v", location)
	}

	callbackDone := make(chan *httptest.ResponseRecorder, 1)
	messages := client.Channel()
	go func() {
		callbackDone <- s.hosted(http.MethodGet, location.RequestURI(), "", nil, nil)
	}()
	var data apis.OAuth2RedirectData
	select {
	case msg := <-messages:
		if err := json.Unmarshal(msg.Data, &data); err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("OAuth2 callback did not send a realtime message")
	}
	assertHostedStatus(t, <-callbackDone, http.StatusOK, "")
	if data.State != client.Id() || data.Code != location.Query().Get("code") || data.Error != "" {
		t.Fatalf("Unexpected realtime OAuth2 response: %v", data)
	}

	exchange := url.Values{
		"provider": {"sso"}, "code": {data.Code}, "codeVerifier": {provider["codeVerifier"].(string)}, "redirectURL": {redirect},
	}
	exchangePath := "/api/collections/users/auth-with-oauth2"
	headers := map[string]string{"Origin": frontend, "Authorization": "stale-token"}
	badOrigin := map[string]string{"Origin": "https://other.example.com"}
	assertHostedStatus(t, s.hosted(http.MethodPost, exchangePath, exchange.Encode(), badOrigin, nil), http.StatusBadRequest, "sign-in code")
	exchange.Set("codeVerifier", oauth2TestVerifier)
	assertHostedStatus(t, s.hosted(http.MethodPost, exchangePath, exchange.Encode(), headers, nil), http.StatusBadRequest, "sign-in code")
	exchange.Set("codeVerifier", provider["codeVerifier"].(string))
	token := oauth2TestBody(t, s.hosted(http.MethodPost, exchangePath, exchange.Encode(), headers, nil), http.StatusOK)
	record, err := s.app.FindAuthRecordByToken(token["token"].(string), core.TokenTypeAuth)
	if err != nil || record.Id != s.user.Id {
		t.Fatalf("Popup did not issue a valid auth token for the account: %v", err)
	}
	assertHostedStatus(t, s.hosted(http.MethodPost, exchangePath, exchange.Encode(), headers, nil), http.StatusBadRequest, "sign-in code")
}

func TestHostedDynamicClientAuthorization(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	form := hostedTestForm()
	login := oauth2TestPath + "/authorize"
	trusted := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
	oauth2TestLocation(t, trusted, http.StatusSeeOther)
	cookie := trusted.Result().Cookies()[0]

	client := oauth2TestBody(t, s.request(http.MethodPost, oauth2TestPath+"/register",
		`{"client_name":"External App","redirect_uris":["https://client.example.com/callback"]}`, "application/json", ""), http.StatusCreated)
	clientId := client["client_id"].(string)
	form.Set("client_id", clientId)
	form.Set("code_challenge_method", "S256")
	form.Set("code_challenge", security.S256Challenge(oauth2TestVerifier))
	form.Set("prompt", "none")
	if data := oauth2TestLocation(t, s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, cookie), http.StatusSeeOther); data.Get("error") != "interaction_required" {
		t.Fatalf("Unexpected silent authorization result for a dynamic client: %v", data)
	}
	form.Del("prompt")
	form.Del("identity")
	form.Del("password")
	page := s.hosted(http.MethodGet, login+"?"+form.Encode(), "", nil, cookie)
	assertHostedStatus(t, page, http.StatusOK, "This app registered itself.")
	if strings.Contains(page.Body.String(), "Continue as ") {
		t.Fatal("Dynamic client received the remembered account chooser")
	}
	form.Set("action", "continue")
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, cookie), http.StatusBadRequest, "Sign in to continue")

	form.Del("action")
	form.Set("identity", "test@example.com")
	form.Set("password", "1234567890")
	data := oauth2TestLocation(t, s.hosted(http.MethodPost, login, form.Encode(), nil, cookie), http.StatusSeeOther)
	oauth2TestBody(t, s.exchange(clientId, data.Get("code"), nil, ""), http.StatusOK)

	registration, err := s.app.FindFirstRecordByData("_oauth2ServerClients", "clientId", clientId)
	if err != nil {
		t.Fatal(err)
	}
	registration.Set("revoked", true)
	if err := s.app.Save(registration); err != nil {
		t.Fatal(err)
	}
	assertHostedStatus(t, s.hosted(http.MethodPost, login, form.Encode(), nil, cookie), http.StatusBadRequest, "Unknown or missing client_id")
}

func TestHostedPasskeyAuthorization(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, true)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.Passkey.Enabled = true
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	authenticator := newSoftAuthenticator(t)
	authenticator.origin, authenticator.rpId = hostedTestOrigin, "id.example.com"
	p := &passkeyTestServer{t: t, app: s.app, handler: s.handler}
	status, registration := p.jsonRequest(http.MethodPost, "/api/collections/users/request-passkey-registration", nil, s.token)
	if status != http.StatusOK {
		t.Fatalf("Could not start passkey enrollment: %d %v", status, registration)
	}
	status, data := p.jsonRequest(http.MethodPost, "/api/collections/users/confirm-passkey-registration", map[string]any{
		"sessionId": registration["sessionId"], "credential": authenticator.create(registration["options"].(map[string]any)),
	}, s.token)
	if status != http.StatusOK {
		t.Fatalf("Could not enroll passkey: %d %v", status, data)
	}

	login := oauth2TestPath + "/authorize"
	form := hostedTestForm()
	first := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
	assertHostedStatus(t, first, http.StatusUnauthorized, "Sign in with a passkey")
	form.Del("identity")
	form.Del("password")
	form.Set("mfaId", hostedTestField(t, first, "mfaId"))
	form.Set("mfaToken", hostedTestField(t, first, "mfaToken"))
	assert := oauth2TestBody(t, s.request(http.MethodPost, "/api/collections/users/request-passkey", "{}", "application/json", ""), http.StatusOK)
	credential, err := json.Marshal(authenticator.get(assert["options"].(map[string]any)))
	if err != nil {
		t.Fatal(err)
	}
	form.Set("passkey_session", assert["sessionId"].(string))
	form.Set("passkey_credential", string(credential))
	if code := oauth2TestLocation(t, s.hosted(http.MethodPost, login, form.Encode(), nil, nil), http.StatusSeeOther).Get("code"); code == "" {
		t.Fatal("No code after password and passkey authentication")
	}
}

func TestHostedOAuth2ProviderAuthRuleAndMFACancel(t *testing.T) {
	t.Parallel()

	t.Run("existing unverified record passes verified=true AuthRule", func(t *testing.T) {
		s := hostedTestServer(t, false)
		col, err := s.app.FindCollectionByNameOrId("users")
		if err != nil {
			t.Fatal(err)
		}
		col.AuthRule = types.Pointer("verified = true")
		col.OAuth2.Enabled = true
		col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
		if err := s.app.Save(col); err != nil {
			t.Fatal(err)
		}
		s.user.SetVerified(false)
		if err := s.app.Save(s.user); err != nil {
			t.Fatal(err)
		}

		login := oauth2TestPath + "/authorize"
		form := hostedTestForm()
		form.Del("identity")
		form.Del("password")
		form.Set("provider", hostedTestProvider)

		start := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
		providerURL, err := url.Parse(start.Header().Get("Location"))
		if err != nil || start.Code != http.StatusSeeOther {
			t.Fatalf("Failed to start provider flow: %d %v", start.Code, err)
		}
		callback := "/api/oauth2-redirect?" + url.Values{"state": {providerURL.Query().Get("state")}, "code": {"mock-code"}}.Encode()
		res := s.hosted(http.MethodGet, callback, "", nil, start.Result().Cookies()[0])
		if params := oauth2TestLocation(t, res, http.StatusSeeOther); params.Get("code") == "" {
			t.Fatalf("Expected authorization code after OAuth2 verified existing record, got %v", params)
		}

		reloaded, err := s.app.FindRecordById(col, s.user.Id)
		if err != nil || !reloaded.Verified() {
			t.Fatalf("Expected record to be verified after provider sign-in, err=%v", err)
		}
	})

	t.Run("failing AuthRule rolls back ExternalAuth link", func(t *testing.T) {
		s := hostedTestServer(t, false)
		col, err := s.app.FindCollectionByNameOrId("users")
		if err != nil {
			t.Fatal(err)
		}
		col.AuthRule = types.Pointer("name = 'allowed-only'")
		col.OAuth2.Enabled = true
		col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
		if err := s.app.Save(col); err != nil {
			t.Fatal(err)
		}

		login := oauth2TestPath + "/authorize"
		form := hostedTestForm()
		form.Del("identity")
		form.Del("password")
		form.Set("provider", hostedTestProvider)

		start := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
		providerURL, _ := url.Parse(start.Header().Get("Location"))
		callback := "/api/oauth2-redirect?" + url.Values{"state": {providerURL.Query().Get("state")}, "code": {"mock-code"}}.Encode()
		res := s.hosted(http.MethodGet, callback, "", nil, start.Result().Cookies()[0])
		assertHostedStatus(t, res, http.StatusBadRequest, "failed")

		extAuths, err := s.app.FindAllExternalAuthsByRecord(s.user)
		if err != nil {
			t.Fatal(err)
		}
		for _, ea := range extAuths {
			if ea.Provider() == hostedTestProvider {
				t.Fatal("Expected ExternalAuth link to be rolled back when AuthRule fails")
			}
		}
	})

	t.Run("canceling provider during MFA step 2 preserves MFA state", func(t *testing.T) {
		s := hostedTestServer(t, true)
		col, err := s.app.FindCollectionByNameOrId("users")
		if err != nil {
			t.Fatal(err)
		}
		col.OAuth2.Enabled = true
		col.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
		if err := s.app.Save(col); err != nil {
			t.Fatal(err)
		}

		login := oauth2TestPath + "/authorize"
		form := hostedTestForm()
		first := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
		assertHostedStatus(t, first, http.StatusUnauthorized, "Additional verification")
		mfaId := hostedTestField(t, first, "mfaId")
		mfaToken := hostedTestField(t, first, "mfaToken")

		form.Del("identity")
		form.Del("password")
		form.Set("provider", hostedTestProvider)
		form.Set("mfaId", mfaId)
		form.Set("mfaToken", mfaToken)

		start := s.hosted(http.MethodPost, login, form.Encode(), nil, nil)
		providerURL, _ := url.Parse(start.Header().Get("Location"))
		callback := "/api/oauth2-redirect?" + url.Values{"state": {providerURL.Query().Get("state")}, "error": {"access_denied"}}.Encode()
		res := s.hosted(http.MethodGet, callback, "", nil, start.Result().Cookies()[0])
		assertHostedStatus(t, res, http.StatusBadRequest, "Additional verification")
		if got := hostedTestField(t, res, "mfaId"); got != mfaId {
			t.Fatalf("Expected MFA page to preserve mfaId %q, got %q", mfaId, got)
		}
	})
}
