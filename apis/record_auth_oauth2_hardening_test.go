package apis_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"github.com/golang-jwt/jwt/v5"
)

// hostedPlainRequest sends a request that reached the server as plain http
// (eg. behind a TLS terminating proxy).
func (s *oidcTestServer) hostedPlainRequest(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://id.example.com"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func TestHostedSubmitBehindTLSProxy(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	// the application url doesn't name the public host
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}

	login := oauth2TestPath + "/authorize"
	form := hostedTestForm()

	proxy := map[string]string{"Origin": "https://id.example.com", "X-Forwarded-Proto": "https"}
	res := s.hostedPlainRequest(http.MethodPost, login, form.Encode(), proxy)
	if params := oauth2TestLocation(t, res, http.StatusSeeOther); params.Get("code") == "" {
		t.Fatalf("Expected an authorization code, got %v", params)
	}
	if cookies := res.Result().Cookies(); len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("Expected a Secure session cookie, got %v", cookies)
	}

	// a proxy that doesn't forward the scheme isn't supported (fails closed)
	res = s.hostedPlainRequest(http.MethodPost, login, form.Encode(), map[string]string{"Origin": "https://id.example.com"})
	if res.Code != http.StatusForbidden {
		t.Fatalf("Expected the post without the forwarded scheme to be rejected, got %d", res.Code)
	}

	res = s.hostedPlainRequest(http.MethodPost, login, form.Encode(), map[string]string{"Origin": "https://other.example.com", "X-Forwarded-Proto": "https"})
	if res.Code != http.StatusForbidden {
		t.Fatalf("Expected a cross-site post to be rejected, got %d", res.Code)
	}
}

func TestPopupOriginBehindTLSProxy(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.Popup.Origins = []string{"https://id.example.com"}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	res := s.hostedPlainRequest(http.MethodGet, "/api/collections/users/auth-methods", "", map[string]string{
		"Sec-Fetch-Site":    "same-origin",
		"X-Forwarded-Proto": "https",
	})
	data := oauth2TestBody(t, res, http.StatusOK)

	authURL := ""
	providers, _ := data["oauth2"].(map[string]any)["providers"].([]any)
	for _, p := range providers {
		if p := p.(map[string]any); p["name"] == "sso" {
			authURL, _ = p["authURL"].(string)
		}
	}
	if !strings.HasPrefix(authURL, "https://id.example.com/api/collections/users/oauth2-server/authorize?") {
		t.Fatalf("Expected an https sso auth url, got %q (%v)", authURL, data)
	}
	if !strings.Contains(authURL, "popup_origin="+url.QueryEscape("https://id.example.com")) {
		t.Fatalf("Expected the sso code to be bound to the https origin, got %q", authURL)
	}
}

func TestOAuth2ServerBaseURLScheme(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().Meta.AppURL = ""
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}

	scenarios := []struct{ target, proto, issuer string }{
		{"http://id.example.com", "", "http://id.example.com"},
		{"http://id.example.com", "https", "https://id.example.com"},
		{"http://id.example.com", "https, http", "https://id.example.com"},
		{"http://192.168.1.20:8090", "", "http://192.168.1.20:8090"},
		{"http://localhost:8090", "", "http://localhost:8090"},
		{"https://id.example.com", "http", "https://id.example.com"},
	}
	for _, sc := range scenarios {
		req := httptest.NewRequest(http.MethodGet, sc.target+oauth2TestPath+"/.well-known/openid-configuration", nil)
		if sc.proto != "" {
			req.Header.Set("X-Forwarded-Proto", sc.proto)
		}
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)
		data := oauth2TestBody(t, rec, http.StatusOK)
		if data["issuer"] != sc.issuer+oauth2TestPath {
			t.Fatalf("%s (%q): expected issuer %s, got %v", sc.target, sc.proto, sc.issuer+oauth2TestPath, data["issuer"])
		}
	}
}

func TestHostedSignInOverPlainHTTPOnLAN(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"

	req := httptest.NewRequest(http.MethodPost, "http://192.168.1.20:8090"+oauth2TestPath+"/authorize", strings.NewReader(hostedTestForm().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://192.168.1.20:8090")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	if params := oauth2TestLocation(t, rec, http.StatusSeeOther); params.Get("code") == "" {
		t.Fatalf("Expected an authorization code, got %v", params)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Secure {
		t.Fatalf("Expected a non-Secure session cookie over plain http, got %v", cookies)
	}
}

func TestHostedSubmitAppliesMethodRateLimit(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "users:authWithPassword", MaxRequests: 1, Duration: 60},
	}

	login := oauth2TestPath + "/authorize"
	form := hostedTestForm()
	form.Set("password", "incorrect")

	if res := s.hosted(http.MethodPost, login, form.Encode(), nil, nil); res.Code != http.StatusBadRequest {
		t.Fatalf("Expected the first guess to be checked, got %d", res.Code)
	}
	if res := s.hosted(http.MethodPost, login, form.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the authWithPassword rule to apply to the hosted form, got %d", res.Code)
	}

	// the hosted form and the endpoint share the counter
	direct := s.request(http.MethodPost, "/api/collections/users/auth-with-password",
		`{"identity":"test@example.com","password":"incorrect"}`, "application/json", "")
	if direct.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the endpoint to share the hosted form counter, got %d", direct.Code)
	}
}

func TestHostedSubmitSharesEndpointRateLimit(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "users:authWithPassword", MaxRequests: 1, Duration: 60},
	}

	direct := s.request(http.MethodPost, "/api/collections/users/auth-with-password",
		`{"identity":"test@example.com","password":"incorrect"}`, "application/json", "")
	if direct.Code != http.StatusBadRequest {
		t.Fatalf("Expected the first guess to be checked, got %d", direct.Code)
	}

	form := hostedTestForm()
	form.Set("password", "incorrect")
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the hosted form to share the endpoint counter, got %d", res.Code)
	}
}

func TestOAuth2ServerCollectionIdPaths(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	idPath := "/api/collections/" + collection.Id + "/oauth2-server"
	for _, path := range []string{idPath + "/.well-known/openid-configuration", "/.well-known/openid-configuration" + idPath} {
		data := oauth2TestBody(t, s.request(http.MethodGet, path, "", "", ""), http.StatusOK)
		if data["issuer"] != "https://id.example.com"+idPath {
			t.Fatalf("Expected the issuer to match the discovery url, got %v", data["issuer"])
		}
	}

	// a code issued under the id path keeps its issuer when exchanged under the name path
	h := sha256.Sum256([]byte(oauth2TestVerifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {"web"}, "redirect_uri": {oauth2TestRedirect},
		"state": {"state123"}, "scope": {"openid"}, "nonce": {"nonce123"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "code_challenge_method": {"S256"},
	}
	values := oauth2TestLocation(t, s.request(http.MethodGet, idPath+"/authorize?"+q.Encode(), "", "", s.token), http.StatusSeeOther)
	if values.Get("iss") != "https://id.example.com"+idPath {
		t.Fatalf("Unexpected authorization response issuer %q", values.Get("iss"))
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("web:" + oauth2TestSecret))
	tokens := oauth2TestBody(t, s.exchange("web", values.Get("code"), nil, "Basic "+encoded), http.StatusOK)
	claims, err := security.ParseUnverifiedJWT(tokens["id_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != values.Get("iss") {
		t.Fatalf("Expected the id_token issuer %q, got %v", values.Get("iss"), claims["iss"])
	}

	// the root discovery keeps the collection name
	data := oauth2TestBody(t, s.request(http.MethodGet, "/.well-known/openid-configuration", "", "", ""), http.StatusOK)
	if data["issuer"] != oauth2TestIssuer {
		t.Fatalf("Unexpected root discovery issuer %v", data["issuer"])
	}
}

func TestOAuth2ServerJWKSExponent(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)

	// a key with a non-default public exponent
	key := testRSAKeyWithExponent(t, 3)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.SigningKey = base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(key))
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	data := oauth2TestBody(t, s.request(http.MethodGet, oauth2TestPath+"/jwks", "", "", ""), http.StatusOK)
	keys, _ := data["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("Expected one key, got %v", data)
	}
	raw, err := base64.RawURLEncoding.DecodeString(keys[0].(map[string]any)["e"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if e := new(big.Int).SetBytes(raw).Int64(); e != 3 {
		t.Fatalf("Expected the key exponent 3, got %d", e)
	}
}

func testRSAKeyWithExponent(t *testing.T, e int) *rsa.PrivateKey {
	t.Helper()
	exponent := big.NewInt(int64(e))
	one := big.NewInt(1)
	for {
		p, err := rand.Prime(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		q, err := rand.Prime(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(exponent, phi)
		if d == nil || p.Cmp(q) == 0 {
			continue
		}
		key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: e}, D: d, Primes: []*big.Int{p, q}}
		key.Precompute()
		if key.N.BitLen() < 2048 {
			continue
		}
		return key
	}
}

func TestOIDCAuthTime(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	encoded := base64.StdEncoding.EncodeToString([]byte("web:" + oauth2TestSecret))

	idTokenClaims := func(code string, pkce bool) jwt.MapClaims {
		t.Helper()
		var overrides url.Values
		if !pkce {
			overrides = url.Values{"code_verifier": nil}
		}
		tokens := oauth2TestBody(t, s.exchange("web", code, overrides, "Basic "+encoded), http.StatusOK)
		claims, err := security.ParseUnverifiedJWT(tokens["id_token"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return claims
	}

	// silent authorization with an auth token: the sign-in time isn't known
	if claims := idTokenClaims(s.code("web"), true); claims["auth_time"] != nil {
		t.Fatalf("Expected no auth_time for a silent authorization, got %v", claims["auth_time"])
	}

	// fresh sign-in on the hosted page
	before := time.Now().Unix()
	res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", hostedTestForm().Encode(), nil, nil)
	params := oauth2TestLocation(t, res, http.StatusSeeOther)
	claims := idTokenClaims(params.Get("code"), false)
	if authTime, _ := claims["auth_time"].(float64); int64(authTime) < before-1 || int64(authTime) > time.Now().Unix()+1 {
		t.Fatalf("Expected a fresh auth_time, got %v", claims["auth_time"])
	}
	signedInAt := int64(claims["auth_time"].(float64))

	// remembered sign-in keeps the original time
	cookies := res.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Expected the remembered session cookie, got %v", cookies)
	}
	time.Sleep(1100 * time.Millisecond)
	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("prompt", "none")
	params = oauth2TestLocation(t, s.hosted(http.MethodGet, oauth2TestPath+"/authorize?"+form.Encode(), "", nil, cookies[0]), http.StatusSeeOther)
	claims = idTokenClaims(params.Get("code"), false)
	if authTime, _ := claims["auth_time"].(float64); int64(authTime) != signedInAt {
		t.Fatalf("Expected the remembered auth_time %d, got %v", signedInAt, claims["auth_time"])
	}
}

func TestPasskeyConfigRequiresRPIDWithOrigins(t *testing.T) {
	t.Parallel()

	config := core.PasskeyConfig{Enabled: true, Origins: []string{"https://example.com"}}
	if err := config.Validate(); err == nil {
		t.Fatal("Expected custom origins without a relying party id to fail")
	}

	config.RPID = "example.com"
	if err := config.Validate(); err != nil {
		t.Fatalf("Expected a valid config, got %v", err)
	}
}

func TestHostedSessionCookieSecureOverTLS(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	// a leftover plain http application url for the same host
	s.app.Settings().Meta.AppURL = "http://id.example.com"

	res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", hostedTestForm().Encode(), map[string]string{"Origin": hostedTestOrigin}, nil)
	oauth2TestLocation(t, res, http.StatusSeeOther)
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("Expected a Secure session cookie over TLS, got %v", cookies)
	}
}

func TestHostedSessionCookieSecureWithDefaultPortAppURL(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "https://id.example.com:443"

	res := s.hostedPlainRequest(http.MethodPost, oauth2TestPath+"/authorize", hostedTestForm().Encode(), map[string]string{"Origin": "https://id.example.com"})
	oauth2TestLocation(t, res, http.StatusSeeOther)
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("Expected a Secure session cookie, got %v", cookies)
	}
}

func TestHostedSessionCookieSecureWithIPv6AppURL(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "https://[2001:db8:0:0:0:0:0:1]:443"

	req := httptest.NewRequest(http.MethodPost, "http://[2001:db8::1]"+oauth2TestPath+"/authorize", strings.NewReader(hostedTestForm().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://[2001:db8::1]")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	oauth2TestLocation(t, rec, http.StatusSeeOther)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("Expected a Secure session cookie, got %v", cookies)
	}
}

func TestHostedProviderCallbackKeepsRequestHost(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "https://id.example.com:443"
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "test", ClientSecret: "test"}}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("provider", hostedTestProvider)

	req := httptest.NewRequest(http.MethodPost, "http://id.example.com:443"+oauth2TestPath+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://id.example.com")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("Expected a redirect to the provider, got %d: %s", rec.Code, rec.Body)
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := location.Query().Get("redirect_uri"); got != "https://id.example.com:443/api/oauth2-redirect" {
		t.Fatalf("Expected the callback to keep the request host, got %q", got)
	}
}

func TestHostedSubmitOriginChecks(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	login := oauth2TestPath + "/authorize"

	scenarios := []struct {
		name   string
		target string
		proto  string
		origin string
		ok     bool
	}{
		{"tls request with its own origin", "https://id.example.com", "", "https://id.example.com", true},
		{"tls request with the http origin of the same host", "https://id.example.com", "", "http://id.example.com", false},
		{"plain request with its own origin", "http://id.example.com", "", "http://id.example.com", true},
		{"plain request with the https origin (no forwarded scheme)", "http://id.example.com", "", "https://id.example.com", false},
		{"proxied request with the https origin", "http://id.example.com", "https", "https://id.example.com", true},
		{"proxied request with the http origin", "http://id.example.com", "https", "http://id.example.com", false},
		{"proxied request with the https origin of another port", "http://id.example.com", "https", "https://id.example.com:8443", false},
		{"proxied request with another host", "http://id.example.com", "https", "https://other.example.com", false},
		{"ipv4 request with the ipv4-mapped ipv6 origin", "http://1.2.3.4", "https", "https://[::ffff:1.2.3.4]", false},
		{"proxied ipv4 request with its https origin", "http://1.2.3.4", "https", "https://1.2.3.4", true},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, sc.target+login, strings.NewReader(hostedTestForm().Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", sc.origin)
			if sc.proto != "" {
				req.Header.Set("X-Forwarded-Proto", sc.proto)
			}
			rec := httptest.NewRecorder()
			s.handler.ServeHTTP(rec, req)

			if sc.ok && rec.Code != http.StatusSeeOther {
				t.Fatalf("Expected the post to be accepted, got %d: %s", rec.Code, rec.Body)
			}
			if !sc.ok && rec.Code != http.StatusForbidden {
				t.Fatalf("Expected the post to be rejected, got %d", rec.Code)
			}
		})
	}
}

func TestHostedSessionCookieSecureBehindProxyOnAnotherHost(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	// a plain http application url of another host
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}

	// a TLS terminating proxy for another public host, forwarding the scheme
	req := httptest.NewRequest(http.MethodPost, "http://login.example.com"+oauth2TestPath+"/authorize", strings.NewReader(hostedTestForm().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://login.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	oauth2TestLocation(t, rec, http.StatusSeeOther)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("Expected a Secure session cookie, got %v", cookies)
	}
}

func TestOAuth2ServerIssuerFollowsPublicURL(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	// the default application url of another host
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}

	req := httptest.NewRequest(http.MethodGet, "http://id.example.com"+oauth2TestPath+"/.well-known/openid-configuration", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	data := oauth2TestBody(t, rec, http.StatusOK)
	if data["issuer"] != "https://id.example.com"+oauth2TestPath {
		t.Fatalf("Expected the public issuer, got %v", data["issuer"])
	}
}

func TestPopupLoopbackOriginBehindProxy(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.Popup.Origins = nil
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost/api/collections/users/auth-methods", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	data := oauth2TestBody(t, rec, http.StatusOK)

	found := false
	providers, _ := data["oauth2"].(map[string]any)["providers"].([]any)
	for _, p := range providers {
		if p := p.(map[string]any); p["name"] == "sso" {
			found = strings.HasPrefix(p["authURL"].(string), "https://localhost/")
		}
	}
	if !found {
		t.Fatalf("Expected the https loopback sso provider, got %v", data)
	}
}

func TestHostedProviderCallbackBehindProxy(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "test", ClientSecret: "test"}}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("provider", hostedTestProvider)

	req := httptest.NewRequest(http.MethodPost, "http://login.example.com"+oauth2TestPath+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://login.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("Expected a redirect to the provider, got %d: %s", rec.Code, rec.Body)
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := location.Query().Get("redirect_uri"); got != "https://login.example.com/api/oauth2-redirect" {
		t.Fatalf("Expected the https callback, got %q", got)
	}
	for _, c := range rec.Result().Cookies() {
		if !c.Secure {
			t.Fatalf("Expected Secure cookies, got %v", c)
		}
	}
}

func TestHostedLogoutClearsBothCollectionPaths(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	// sign in through the name path
	res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", hostedTestForm().Encode(), map[string]string{"Origin": hostedTestOrigin}, nil)
	oauth2TestLocation(t, res, http.StatusSeeOther)

	// sign out through the id path
	idPath := "/api/collections/" + collection.Id + "/oauth2-server"
	logout := s.hosted(http.MethodGet, idPath+"/logout", "", map[string]string{"Sec-Fetch-Site": "same-origin"}, nil)
	paths := map[string]bool{}
	for _, c := range logout.Result().Cookies() {
		if c.MaxAge < 0 {
			paths[c.Path] = true
		}
	}
	if !paths[oauth2TestPath] || !paths[idPath] {
		t.Fatalf("Expected the name and id path cookies to be cleared, got %v", logout.Result().Cookies())
	}
}

func TestOAuth2ServerSchemeDoesNotDependOnOrigin(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().Meta.AppURL = ""

	// the issuer is the same with or without a browser origin
	for _, origin := range []string{"", "https://id.example.com"} {
		req := httptest.NewRequest(http.MethodGet, "http://id.example.com"+oauth2TestPath+"/.well-known/openid-configuration", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)
		data := oauth2TestBody(t, rec, http.StatusOK)
		if data["issuer"] != "http://id.example.com"+oauth2TestPath {
			t.Fatalf("Expected the same issuer for origin %q, got %v", origin, data["issuer"])
		}
	}
}

func TestHostedSubmitRequiresOrigin(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	login := oauth2TestPath + "/authorize"

	for _, site := range []string{"", "same-origin"} {
		res := s.hosted(http.MethodPost, login, hostedTestForm().Encode(), map[string]string{"Origin": "", "Sec-Fetch-Site": site}, nil)
		if res.Code != http.StatusForbidden {
			t.Fatalf("Expected a post without Origin (Sec-Fetch-Site %q) to be rejected, got %d", site, res.Code)
		}
		if cookies := res.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("Expected no cookies, got %v", cookies)
		}
	}
}

func TestPopupRedirectURLMustMatchPublicOrigin(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.Popup.Origins = nil
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}

	// an https (proxied) loopback server
	req := httptest.NewRequest(http.MethodGet, "http://localhost/api/collections/users/auth-methods", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	data := oauth2TestBody(t, rec, http.StatusOK)

	authURL := ""
	providers, _ := data["oauth2"].(map[string]any)["providers"].([]any)
	for _, p := range providers {
		if p := p.(map[string]any); p["name"] == "sso" {
			authURL, _ = p["authURL"].(string)
		}
	}
	if authURL == "" {
		t.Fatalf("Expected the sso provider, got %v", data)
	}

	for redirect, ok := range map[string]bool{
		"https://localhost/api/oauth2-redirect":         true,
		"https://localhost:443/api/oauth2-redirect":     true,
		"http://localhost/api/oauth2-redirect":          false,
		"https://other.example.com/api/oauth2-redirect": false,
	} {
		req := httptest.NewRequest(http.MethodGet, strings.Replace(authURL, "https://localhost", "http://localhost", 1)+url.QueryEscape(redirect), nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)

		rejected := strings.Contains(rec.Body.String(), "redirect_uri is not valid")
		if ok == rejected {
			t.Fatalf("%s: expected accepted=%v, got %d %s", redirect, ok, rec.Code, rec.Body)
		}
	}
}

func TestOAuth2ServerIssuerWithoutDefaultPort(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().Meta.AppURL = ""
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}

	for _, host := range []string{"id.example.com", "id.example.com:443"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+oauth2TestPath+"/.well-known/openid-configuration", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)
		data := oauth2TestBody(t, rec, http.StatusOK)
		if data["issuer"] != "https://id.example.com"+oauth2TestPath {
			t.Fatalf("%s: expected the issuer without the default port, got %v", host, data["issuer"])
		}
	}
}

func TestHostedProviderCallbackKeepsPublicScheme(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = []string{"X-Forwarded-For"}
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
	collection.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.user.SetVerified(true)
	if err := s.app.Save(s.user); err != nil {
		t.Fatal(err)
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("provider", hostedTestProvider)

	// the proxy forwards the scheme for the sign-in start...
	req := httptest.NewRequest(http.MethodPost, "http://login.example.com"+oauth2TestPath+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://login.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	start := httptest.NewRecorder()
	s.handler.ServeHTTP(start, req)
	if start.Code != http.StatusSeeOther {
		t.Fatalf("Expected a redirect to the provider, got %d: %s", start.Code, start.Body)
	}
	provider, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	binding := start.Result().Cookies()
	if len(binding) == 0 {
		t.Fatal("Missing provider browser binding cookie")
	}

	// ...but not for the callback
	callback := "http://login.example.com/api/oauth2-redirect?" + url.Values{"state": {provider.Query().Get("state")}, "code": {"mock-code"}}.Encode()
	req = httptest.NewRequest(http.MethodGet, callback, nil)
	req.AddCookie(binding[0])
	res := httptest.NewRecorder()
	s.handler.ServeHTTP(res, req)

	params := oauth2TestLocation(t, res, http.StatusSeeOther)
	if params.Get("iss") != "https://login.example.com"+oauth2TestPath {
		t.Fatalf("Expected the https issuer of the sign-in start, got %v", params)
	}
	sessions := 0
	for _, c := range res.Result().Cookies() {
		if c.MaxAge < 0 {
			continue
		}
		sessions++
		if !c.Secure {
			t.Fatalf("Expected Secure cookies, got %v", c)
		}
	}
	if sessions == 0 {
		t.Fatalf("Expected the remembered session cookie, got %v", res.Result().Cookies())
	}
}

func TestHostedProviderCallbackOverHTTPSAfterHTTPStart(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().Meta.AppURL = ""
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
	collection.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.user.SetVerified(true)
	if err := s.app.Save(s.user); err != nil {
		t.Fatal(err)
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("provider", hostedTestProvider)

	// the sign-in starts over plain http...
	req := httptest.NewRequest(http.MethodPost, "http://login.example.com"+oauth2TestPath+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://login.example.com")
	start := httptest.NewRecorder()
	s.handler.ServeHTTP(start, req)
	if start.Code != http.StatusSeeOther {
		t.Fatalf("Expected a redirect to the provider, got %d: %s", start.Code, start.Body)
	}
	provider, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	binding := start.Result().Cookies()
	if len(binding) == 0 {
		t.Fatal("Missing provider browser binding cookie")
	}

	// ...and the callback arrives over https (eg. https enabled in the meantime)
	callback := "https://login.example.com/api/oauth2-redirect?" + url.Values{"state": {provider.Query().Get("state")}, "code": {"mock-code"}}.Encode()
	req = httptest.NewRequest(http.MethodGet, callback, nil)
	req.AddCookie(binding[0])
	res := httptest.NewRecorder()
	s.handler.ServeHTTP(res, req)

	oauth2TestLocation(t, res, http.StatusSeeOther)
	sessions := 0
	for _, c := range res.Result().Cookies() {
		if c.MaxAge < 0 {
			continue
		}
		sessions++
		if !c.Secure {
			t.Fatalf("Expected a Secure cookie over https, got %v", c)
		}
	}
	if sessions == 0 {
		t.Fatalf("Expected the remembered session cookie, got %v", res.Result().Cookies())
	}
}

func TestHostedSubmitAppliesEndpointPathRateLimit(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "POST /api/collections/users/auth-with-password", MaxRequests: 1, Duration: 60},
	}

	direct := s.request(http.MethodPost, "/api/collections/users/auth-with-password",
		`{"identity":"test@example.com","password":"incorrect"}`, "application/json", "")
	if direct.Code != http.StatusBadRequest {
		t.Fatalf("Expected the first guess to be checked, got %d", direct.Code)
	}

	form := hostedTestForm()
	form.Set("password", "incorrect")
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the endpoint path rule to apply to the hosted form, got %d", res.Code)
	}
}

func TestLogoutRedirectOnlyForConfiguredClients(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)

	// a self-registered client with an attacker controlled redirect
	reg := oauth2TestBody(t, s.request(http.MethodPost, oauth2TestPath+"/register",
		`{"redirect_uris":["https://client.example.com/evil"],"token_endpoint_auth_method":"none"}`, "application/json", ""), http.StatusCreated)
	clientId, _ := reg["client_id"].(string)
	if clientId == "" {
		t.Fatalf("Expected a registered client, got %v", reg)
	}

	q := url.Values{"client_id": {clientId}, "post_logout_redirect_uri": {"https://client.example.com/evil"}}
	req := httptest.NewRequest(http.MethodGet, "https://id.example.com"+oauth2TestPath+"/logout?"+q.Encode(), nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Fatalf("Expected no redirect for a self-registered client, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// a configured client still redirects
	q = url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {oauth2TestRedirect}}
	req = httptest.NewRequest(http.MethodGet, "https://id.example.com"+oauth2TestPath+"/logout?"+q.Encode(), nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), oauth2TestRedirect) {
		t.Fatalf("Expected the configured client redirect, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestHostedSubmitRateLimitPrefersExactIdPathRule(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "POST /api/collections/users/", MaxRequests: 100, Duration: 60},
		{Label: "POST /api/collections/" + collection.Id + "/auth-with-password", MaxRequests: 1, Duration: 60},
	}

	direct := s.request(http.MethodPost, "/api/collections/"+collection.Id+"/auth-with-password",
		`{"identity":"test@example.com","password":"incorrect"}`, "application/json", "")
	if direct.Code != http.StatusBadRequest {
		t.Fatalf("Expected the first guess to be checked, got %d", direct.Code)
	}

	form := hostedTestForm()
	form.Set("password", "incorrect")
	idPath := "/api/collections/" + collection.Id + "/oauth2-server/authorize"
	if res := s.hosted(http.MethodPost, idPath, form.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the exact id path rule to apply to the hosted form, got %d", res.Code)
	}
}

func TestHostedProviderStartDoesNotUseOAuth2Limit(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "users:authWithOAuth2", MaxRequests: 1, Duration: 60},
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("provider", hostedTestProvider)
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusSeeOther {
		t.Fatalf("Expected a redirect to the provider, got %d", res.Code)
	}

	// the single allowance is still available for the code redemption
	redeem := s.request(http.MethodPost, "/api/collections/users/auth-with-oauth2",
		`{"provider":"sso","code":"invalid","codeVerifier":"`+oauth2TestVerifier+`","redirectURL":"https://id.example.com/api/oauth2-redirect"}`, "application/json", "")
	if redeem.Code == http.StatusTooManyRequests {
		t.Fatal("Expected the provider start not to use the authWithOAuth2 allowance")
	}

	// the redemption itself is still counted
	redeem = s.request(http.MethodPost, "/api/collections/users/auth-with-oauth2",
		`{"provider":"sso","code":"invalid","codeVerifier":"`+oauth2TestVerifier+`","redirectURL":"https://id.example.com/api/oauth2-redirect"}`, "application/json", "")
	if redeem.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the second redemption to be limited, got %d", redeem.Code)
	}
}

func TestHostedSubmitSharesEndpointGenericRules(t *testing.T) {
	t.Parallel()

	for _, label := range []string{"*:auth", "POST /api/collections/users/auth-with-password/", "/api/"} {
		t.Run(label, func(t *testing.T) {
			s := hostedTestServer(t, false)
			s.app.Settings().RateLimits.Enabled = true
			s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
				{Label: label, MaxRequests: 1, Duration: 60},
			}

			direct := s.request(http.MethodPost, "/api/collections/users/auth-with-password",
				`{"identity":"test@example.com","password":"incorrect"}`, "application/json", "")
			if direct.Code != http.StatusBadRequest {
				t.Fatalf("Expected the first guess to be checked, got %d", direct.Code)
			}

			form := hostedTestForm()
			form.Set("password", "incorrect")
			if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
				t.Fatalf("Expected the hosted form to share the endpoint counter, got %d", res.Code)
			}
		})
	}
}

func TestHostedSubmitUsesOnlyTheEndpointRule(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "users:authWithPassword", MaxRequests: 10, Duration: 60},
		{Label: "/api/", MaxRequests: 1, Duration: 60},
	}

	// like the endpoint, the hosted form is limited only by the authWithPassword rule
	form := hostedTestForm()
	form.Set("password", "incorrect")
	for i := 0; i < 3; i++ {
		if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusBadRequest {
			t.Fatalf("Expected attempt %d to be checked, got %d", i+1, res.Code)
		}
	}
	direct := s.request(http.MethodPost, "/api/collections/users/auth-with-password",
		`{"identity":"test@example.com","password":"incorrect"}`, "application/json", "")
	if direct.Code != http.StatusBadRequest {
		t.Fatalf("Expected the shared counter to have allowances left, got %d", direct.Code)
	}
}

func TestHostedProviderStartUsesGenericAuthLimit(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	collection.OAuth2.Enabled = true
	collection.OAuth2.Providers = []core.OAuth2ProviderConfig{{Name: hostedTestProvider, ClientId: "abc", ClientSecret: "123"}}
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "*:auth", MaxRequests: 1, Duration: 60},
	}

	form := hostedTestForm()
	form.Del("identity")
	form.Del("password")
	form.Set("provider", hostedTestProvider)
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusSeeOther {
		t.Fatalf("Expected a redirect to the provider, got %d", res.Code)
	}
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected the *:auth rule to limit provider starts, got %d", res.Code)
	}
}

func TestOAuth2ServerForwardedProtoRequiresTrustedProxy(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	col, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.OAuth2Server.IssuerURL = ""
	if err := s.app.Save(col); err != nil {
		t.Fatal(err)
	}
	s.app.Settings().Meta.AppURL = "http://localhost:8090"
	s.app.Settings().TrustedProxy.Headers = nil

	// Without TrustedProxy headers configured, X-Forwarded-Proto must be ignored.
	req := httptest.NewRequest(http.MethodGet, "http://id.example.com"+oauth2TestPath+"/.well-known/openid-configuration", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	data := oauth2TestBody(t, rec, http.StatusOK)
	if data["issuer"] != "http://id.example.com"+oauth2TestPath {
		t.Fatalf("Expected http issuer when TrustedProxy is disabled, got %v", data["issuer"])
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Expected Cache-Control: no-store on dynamic discovery, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestHostedSubmitRateLimitsInvalidRequests(t *testing.T) {
	t.Parallel()

	s := hostedTestServer(t, false)
	s.app.Settings().RateLimits.Enabled = true
	s.app.Settings().RateLimits.Rules = []core.RateLimitRule{
		{Label: "users:oauth2ServerAuthorize", MaxRequests: 1, Duration: 60},
		{Label: "users:authWithPassword", MaxRequests: 1, Duration: 60},
	}

	// Cross-origin POSTs must be rate-limited.
	form := hostedTestForm()
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), map[string]string{"Origin": "https://evil.example.com"}, nil); res.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 for first cross-origin post, got %d", res.Code)
	}
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", form.Encode(), map[string]string{"Origin": "https://evil.example.com"}, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 for repeated cross-origin post, got %d", res.Code)
	}

	// Invalid-client password POSTs must also be rate-limited before client lookup.
	badClient := hostedTestForm()
	badClient.Set("client_id", "dcr_nonexistent")
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", badClient.Encode(), nil, nil); res.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for first unknown client post, got %d", res.Code)
	}
	if res := s.hosted(http.MethodPost, oauth2TestPath+"/authorize", badClient.Encode(), nil, nil); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 for repeated unknown client post, got %d", res.Code)
	}
}
