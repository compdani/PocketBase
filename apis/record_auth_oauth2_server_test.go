package apis_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tests"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
	"github.com/golang-jwt/jwt/v5"
)

const (
	oauth2TestPath     = "/api/collections/users/oauth2-server"
	oauth2TestIssuer   = "https://id.example.com" + oauth2TestPath
	oauth2TestRedirect = "https://client.example.com/callback"
	oauth2TestVerifier = "test-pkce-verifier-used-for-the-authorization-code-flow"
	oauth2TestSecret   = "test-client-secret-long-enough-for-validation"
)

type oidcTestServer struct {
	t       *testing.T
	app     *tests.TestApp
	handler http.Handler
	token   string
	user    *core.Record
}

func newOIDCTestServer(t *testing.T) *oidcTestServer {
	t.Helper()
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Cleanup)
	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.OAuth2Server = core.OAuth2ServerConfig{
		Enabled: true, CodeDuration: 60, IssuerURL: "https://id.example.com", RootDiscovery: true,
		Registration: core.OAuth2ServerRegistrationConfig{Enabled: true, AllowedRedirectHosts: []string{"client.example.com"}, RateLimit: 10},
		Clients: []core.OAuth2ServerClient{
			{Id: "web", Secret: oauth2TestSecret, RedirectURIs: []string{oauth2TestRedirect}},
			{Id: "public", Public: true, RedirectURIs: []string{oauth2TestRedirect}},
		},
	}
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}
	user, err := app.FindAuthRecordByEmail(col.Id, "test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	token, err := user.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	return &oidcTestServer{t: t, app: app, handler: handler, token: token, user: user}
}

func (s *oidcTestServer) request(method, target, body, contentType, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func (s *oidcTestServer) authorize(clientId string, overrides url.Values) *httptest.ResponseRecorder {
	h := sha256.Sum256([]byte(oauth2TestVerifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientId}, "redirect_uri": {oauth2TestRedirect},
		"state": {"state123"}, "scope": {"openid email profile"}, "nonce": {"nonce123"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "code_challenge_method": {"S256"},
	}
	for k, v := range overrides {
		q[k] = v
	}
	return s.request(http.MethodGet, oauth2TestPath+"/authorize?"+q.Encode(), "", "", s.token)
}

func (s *oidcTestServer) code(clientId string) string {
	s.t.Helper()
	res := s.authorize(clientId, nil)
	values := oauth2TestLocation(s.t, res, http.StatusSeeOther)
	if values.Get("code") == "" || values.Get("state") != "state123" || values.Get("iss") != oauth2TestIssuer {
		s.t.Fatalf("Missing OAuth2 authorization response values: %v", values)
	}
	return values.Get("code")
}

func (s *oidcTestServer) exchange(clientId, code string, overrides url.Values, auth string) *httptest.ResponseRecorder {
	form := url.Values{
		"client_id": {clientId}, "grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {oauth2TestRedirect}, "code_verifier": {oauth2TestVerifier},
	}
	for k, v := range overrides {
		form[k] = v
	}
	return s.request(http.MethodPost, oauth2TestPath+"/token", form.Encode(), "application/x-www-form-urlencoded", auth)
}

func oauth2TestBody(t *testing.T, res *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	body := res.Body.String()
	if res.Code != status {
		t.Fatalf("Expected status %d, got %d: %s", status, res.Code, body)
	}
	var values map[string]any
	if err := json.Unmarshal([]byte(body), &values); err != nil {
		t.Fatal(err)
	}
	return values
}

func oauth2TestLocation(t *testing.T, res *httptest.ResponseRecorder, status int) url.Values {
	t.Helper()
	if res.Code != status {
		t.Fatalf("Expected status %d, got %d: %s", status, res.Code, res.Body)
	}
	u, err := url.Parse(res.Header().Get("Location"))
	if err != nil || u.Scheme+"://"+u.Host+u.Path != oauth2TestRedirect {
		t.Fatalf("Unexpected redirect %q (%v)", res.Header().Get("Location"), err)
	}
	return u.Query()
}

func TestOIDCAuthorizationCode(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	for _, path := range []string{
		oauth2TestPath + "/.well-known/openid-configuration",
		"/.well-known/openid-configuration" + oauth2TestPath,
		"/.well-known/oauth-authorization-server" + oauth2TestPath,
		"/.well-known/openid-configuration",
	} {
		data := oauth2TestBody(t, s.request(http.MethodGet, path, "", "", ""), http.StatusOK)
		if data["issuer"] != oauth2TestIssuer || data["registration_endpoint"] != oauth2TestIssuer+"/register" {
			t.Fatalf("Unexpected discovery response: %v", data)
		}
	}
	code := s.code("web")
	encoded := base64.StdEncoding.EncodeToString([]byte("web:" + oauth2TestSecret))
	res := s.exchange("web", code, nil, "Basic "+encoded)
	tokens := oauth2TestBody(t, res, http.StatusOK)
	if res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("Expected token response to prohibit caching")
	}

	keyData := oauth2TestBody(t, s.request(http.MethodGet, oauth2TestPath+"/jwks", "", "", ""), http.StatusOK)
	jwk := keyData["keys"].([]any)[0].(map[string]any)
	modulus, err := base64.RawURLEncoding.DecodeString(jwk["n"].(string))
	if err != nil {
		t.Fatal(err)
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}
	parsed, err := jwt.Parse(tokens["id_token"].(string), func(token *jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(oauth2TestIssuer), jwt.WithAudience("web"), jwt.WithSubject(s.user.Id))
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if claims["nonce"] != "nonce123" || claims["email"] != s.user.Email() {
		t.Fatalf("Unexpected ID token claims: %v", claims)
	}
	access := "Bearer " + tokens["access_token"].(string)
	data := oauth2TestBody(t, s.request(http.MethodGet, oauth2TestPath+"/userinfo", "", "", access), http.StatusOK)
	if data["sub"] != s.user.Id || data["email"] != s.user.Email() {
		t.Fatalf("Unexpected UserInfo response: %v", data)
	}
	oauth2TestBody(t, s.request(http.MethodGet, oauth2TestPath+"/userinfo", "", "", "Bearer invalid"), http.StatusUnauthorized)
	oauth2TestBody(t, s.exchange("web", code, nil, "Basic "+encoded), http.StatusBadRequest)
}

func TestOIDCAuthorizationRejections(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	res := s.authorize("web", url.Values{"redirect_uri": {oauth2TestRedirect + "?unregistered=true"}})
	if res.Code != http.StatusBadRequest || res.Header().Get("Location") != "" {
		t.Fatalf("Expected invalid redirect URI to be rejected without a redirect: %d, %q", res.Code, res.Header().Get("Location"))
	}

	params := oauth2TestLocation(t, s.authorize("public", url.Values{"code_challenge": nil, "code_challenge_method": nil}), http.StatusSeeOther)
	if params.Get("error") != "invalid_request" {
		t.Fatalf("Expected public client to require PKCE: %v", params)
	}

	for _, tc := range []struct {
		name   string
		fields url.Values
	}{
		{"wrong verifier", url.Values{"code_verifier": {oauth2TestVerifier + "wrong"}}},
		{"missing verifier", url.Values{"code_verifier": nil}},
		{"wrong redirect", url.Values{"redirect_uri": {oauth2TestRedirect + "?different=1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := s.code("public")
			data := oauth2TestBody(t, s.exchange("public", code, tc.fields, ""), http.StatusBadRequest)
			if data["error"] != "invalid_grant" {
				t.Fatalf("Expected invalid_grant, got %v", data)
			}
		})
	}

	code := s.code("public")
	// A grant for another client can't be redeemed or consumed.
	oauth2TestBody(t, s.exchange("web", code, url.Values{"client_secret": {oauth2TestSecret}}, ""), http.StatusBadRequest)
	oauth2TestBody(t, s.exchange("public", code, url.Values{"client_secret": {""}}, ""), http.StatusUnauthorized)
	oauth2TestBody(t, s.exchange("public", code, nil, ""), http.StatusOK)

	code = s.code("public")
	pending, err := s.app.FindOAuth2CodeByCode(code)
	if err != nil {
		t.Fatal(err)
	}
	pending.SetRaw("created", types.NowDateTime().Add(-2*s.user.Collection().OAuth2Server.CodeDurationTime()))
	if err := s.app.Save(pending); err != nil {
		t.Fatal(err)
	}
	oauth2TestBody(t, s.exchange("public", code, nil, ""), http.StatusBadRequest)
}

func TestOIDCClientCredentials(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	collection, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	client, _ := collection.OAuth2Server.GetClient("web")
	if client.Secret == oauth2TestSecret || !client.ValidateSecret(oauth2TestSecret) {
		t.Fatal("Expected a valid stored client secret hash")
	}
	schema, err := json.Marshal(collection)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(schema), client.Secret) || strings.Contains(string(schema), collection.OAuth2Server.SigningKey) {
		t.Fatal("Collection serialization exposed OAuth2 credentials")
	}
	collection.OAuth2Server.Clients[0].Secret = ""
	if err := s.app.Save(collection); err != nil {
		t.Fatal(err)
	}
	code := s.code("web")
	data := oauth2TestBody(t, s.exchange("web", code, url.Values{"client_secret": {"incorrect"}}, ""), http.StatusUnauthorized)
	if data["error"] != "invalid_client" {
		t.Fatalf("Expected invalid_client, got %v", data)
	}
	oauth2TestBody(t, s.exchange("web", code, url.Values{"client_secret": {oauth2TestSecret}}, ""), http.StatusOK)
}

func TestOIDCDynamicRegistration(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	request := func(body string) *httptest.ResponseRecorder {
		return s.request(http.MethodPost, oauth2TestPath+"/register", body, "application/json", "")
	}
	for _, body := range []string{
		`{"redirect_uris":["https://client.example.com.evil.com/callback"]}`,
		`{"redirect_uris":["http://client.example.com/callback"]}`,
		`{"redirect_uris":["https://client.example.com/callback#"]}`,
		`{"redirect_uris":["https://client.example.com/callback"],"token_endpoint_auth_method":"unsupported"}`,
	} {
		oauth2TestBody(t, request(body), http.StatusBadRequest)
	}
	const redirect = `{"redirect_uris":["https://client.example.com/callback"]`
	public := oauth2TestBody(t, request(redirect+"}"), http.StatusCreated)
	if public["token_endpoint_auth_method"] != "none" || public["client_secret"] != nil {
		t.Fatalf("Unexpected public registration result: %v", public)
	}
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		res := request(redirect + `,"token_endpoint_auth_method":"` + method + `"}`)
		registered := oauth2TestBody(t, res, http.StatusCreated)
		if res.Header().Get("Cache-Control") != "no-store" || registered["token_endpoint_auth_method"] != method {
			t.Fatalf("Unexpected confidential registration: %v", registered)
		}
		id := registered["client_id"].(string)
		secret := registered["client_secret"].(string)
		stored, err := s.app.FindFirstRecordByData("_oauth2ServerClients", "clientId", id)
		if err != nil {
			t.Fatal(err)
		}
		if hash := stored.GetString("secretHash"); hash == "" || hash == secret {
			t.Fatal("Expected only a secret hash in registration storage")
		}

		// Seed a grant so the token endpoint can be tested independently from a browser sign-in.
		h := sha256.Sum256([]byte(oauth2TestVerifier))
		code := core.NewOAuth2Code(s.app)
		code.SetCode("dynamic-code-" + method)
		code.SetCollectionRef(s.user.Collection().Id)
		code.SetRecordRef(s.user.Id)
		code.SetClientId(id)
		code.SetRedirectURI(oauth2TestRedirect)
		code.SetCodeChallenge(base64.RawURLEncoding.EncodeToString(h[:]))
		code.SetCodeChallengeMethod("S256")
		if err := s.app.Save(code); err != nil {
			t.Fatal(err)
		}
		basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
		post := url.Values{"client_secret": {secret}}
		if method == "client_secret_basic" {
			oauth2TestBody(t, s.exchange(id, "dynamic-code-"+method, post, ""), http.StatusUnauthorized)
			oauth2TestBody(t, s.exchange(id, "dynamic-code-"+method, nil, basic), http.StatusOK)
		} else {
			oauth2TestBody(t, s.exchange(id, "dynamic-code-"+method, nil, basic), http.StatusUnauthorized)
			oauth2TestBody(t, s.exchange(id, "dynamic-code-"+method, post, ""), http.StatusOK)
		}
	}
	for i := 0; i < 3; i++ {
		oauth2TestBody(t, request(redirect+"}"), http.StatusCreated)
	}
	if res := request(redirect + "}"); res.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected registration throttling, got %d", res.Code)
	}
}

func TestOIDCDynamicRegistrationAllowLoopbackToggle(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	request := func(body string) *httptest.ResponseRecorder {
		return s.request(http.MethodPost, oauth2TestPath+"/register", body, "application/json", "")
	}

	// Default AllowLoopback=false: loopback is rejected when AllowedRedirectHosts is configured.
	for _, uri := range []string{"http://localhost:3000/cb", "http://127.0.0.1:8080/cb", "https://localhost/cb"} {
		res := request(`{"redirect_uris":["` + uri + `"]}`)
		if res.Code != http.StatusBadRequest {
			t.Fatalf("Expected %s to be rejected when AllowLoopback is false, got %d: %s", uri, res.Code, res.Body)
		}
	}

	// Enable AllowLoopback on the collection.
	col, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.OAuth2Server.Registration.AllowLoopback = true
	if err := s.app.Save(col); err != nil {
		t.Fatal(err)
	}

	for _, uri := range []string{"http://localhost:3000/cb", "http://127.0.0.1:8080/cb", "https://[::1]:8443/cb"} {
		oauth2TestBody(t, request(`{"redirect_uris":["`+uri+`"]}`), http.StatusCreated)
	}
	// Non-allowlisted external hosts and plain HTTP external hosts are still rejected.
	for _, uri := range []string{"https://other.example.com/cb", "http://client.example.com/cb"} {
		if res := request(`{"redirect_uris":["` + uri + `"]}`); res.Code != http.StatusBadRequest {
			t.Fatalf("Expected %s to remain rejected, got %d", uri, res.Code)
		}
	}
}

func TestOIDCRootDiscoveryValidation(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	users, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.OAuth2Server.RootDiscovery = true
	if err := s.app.Save(users); err != nil {
		t.Fatal(err)
	}

	other := core.NewAuthCollection("members")
	other.OAuth2Server = core.OAuth2ServerConfig{
		Enabled:       true,
		CodeDuration:  120,
		RootDiscovery: true,
		Popup:         core.OAuth2ServerPopupConfig{Enabled: true},
	}
	err = s.app.Save(other)
	if err == nil {
		t.Fatal("Expected validation error when enabling rootDiscovery on a second collection")
	}
	verrs, ok := err.(validation.Errors)
	if !ok {
		t.Fatalf("Expected validation.Errors, got %T: %v", err, err)
	}
	oauth2Errs, _ := verrs["oauth2Server"].(validation.Errors)
	if oauth2Errs == nil || oauth2Errs["rootDiscovery"] == nil {
		t.Fatalf("Expected field validation error on oauth2Server.rootDiscovery, got %v", verrs)
	}
}

func TestOIDCTokenRechecksAuthRuleAndPostUserInfo(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)
	col, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.AuthRule = types.Pointer("verified = true")
	if err := s.app.Save(col); err != nil {
		t.Fatal(err)
	}

	s.user.SetVerified(true)
	if err := s.app.Save(s.user); err != nil {
		t.Fatal(err)
	}
	s.user, err = s.app.FindRecordById(col, s.user.Id)
	if err != nil {
		t.Fatal(err)
	}
	s.token, err = s.user.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	// Issue a valid code, exchange it, and test POST /userinfo.
	okCode := s.code("web")
	tokens := oauth2TestBody(t, s.exchange("web", okCode, url.Values{"client_secret": {oauth2TestSecret}}, ""), http.StatusOK)
	postInfo := oauth2TestBody(t, s.request(http.MethodPost, oauth2TestPath+"/userinfo", "", "application/x-www-form-urlencoded", "Bearer "+tokens["access_token"].(string)), http.StatusOK)
	if postInfo["sub"] != s.user.Id {
		t.Fatalf("Expected POST /userinfo sub %q, got %v", s.user.Id, postInfo["sub"])
	}

	// Issue another code, then mark the user unverified without rotating tokenKey.
	blockedCode := s.code("web")
	s.user.SetVerified(false)
	if err := s.app.Save(s.user); err != nil {
		t.Fatal(err)
	}
	denied := oauth2TestBody(t, s.exchange("web", blockedCode, url.Values{"client_secret": {oauth2TestSecret}}, ""), http.StatusBadRequest)
	if denied["error"] != "invalid_grant" {
		t.Fatalf("Expected invalid_grant when AuthRule fails at token exchange, got %v", denied)
	}
}

func TestOIDCJWKSThumbprintAndKeyRotation(t *testing.T) {
	t.Parallel()

	s := newOIDCTestServer(t)

	jwks1 := oauth2TestBody(t, s.request(http.MethodGet, oauth2TestPath+"/jwks", "", "", ""), http.StatusOK)
	kid1 := jwks1["keys"].([]any)[0].(map[string]any)["kid"].(string)
	if kid1 == "" || kid1 == "oauth2-server" {
		t.Fatalf("Expected dynamic thumbprint kid, got %q", kid1)
	}

	tokens1 := oauth2TestBody(t, s.exchange("web", s.code("web"), url.Values{"client_secret": {oauth2TestSecret}}, ""), http.StatusOK)
	parsed1, _, err := jwt.NewParser().ParseUnverified(tokens1["id_token"].(string), jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	if parsed1.Header["kid"] != kid1 {
		t.Fatalf("Expected id_token kid %q, got %v", kid1, parsed1.Header["kid"])
	}

	// Rotate the signing key and verify kid updates on both JWKS and new ID tokens.
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	col, err := s.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	col.OAuth2Server.SigningKey = base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(newKey))
	if err := s.app.Save(col); err != nil {
		t.Fatal(err)
	}

	jwks2 := oauth2TestBody(t, s.request(http.MethodGet, oauth2TestPath+"/jwks", "", "", ""), http.StatusOK)
	kid2 := jwks2["keys"].([]any)[0].(map[string]any)["kid"].(string)
	if kid2 == "" || kid2 == kid1 {
		t.Fatalf("Expected rotated kid different from %q, got %q", kid1, kid2)
	}
	tokens2 := oauth2TestBody(t, s.exchange("web", s.code("web"), url.Values{"client_secret": {oauth2TestSecret}}, ""), http.StatusOK)
	parsed2, _, err := jwt.NewParser().ParseUnverified(tokens2["id_token"].(string), jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	if parsed2.Header["kid"] != kid2 {
		t.Fatalf("Expected rotated id_token kid %q, got %v", kid2, parsed2.Header["kid"])
	}
}
