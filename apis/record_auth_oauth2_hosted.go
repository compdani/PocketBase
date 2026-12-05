package apis

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/apis/internal/systemui"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/security"
	"github.com/golang-jwt/jwt/v5"
)

const oauth2HostedAuthKey = "__pbOAuth2HostedAuth__"

type oauth2HostedAuth struct {
	collection *core.Collection
	client     core.OAuth2ServerClient
	params     oauth2ServerAuthorizeParams
	mfa        *core.MFA
}

type oauth2ServerAuthorizeForm struct {
	oauth2ServerAuthorizeParams
	Action            string `form:"action"`
	Identity          string `form:"identity"`
	Provider          string `form:"provider"`
	PasskeySession    string `form:"passkey_session"`
	PasskeyCredential string `form:"passkey_credential"`
	MFAId             string `form:"mfaId"`
	MFAToken          string `form:"mfaToken"`
}

func oauth2ServerHostedPage(e *core.RequestEvent, collection *core.Collection, client core.OAuth2ServerClient, params oauth2ServerAuthorizeParams) error {
	if !client.SelfRegistered && !hasOAuth2ServerPrompt(params.Prompt, "login") {
		if record := readOAuth2ServerSession(e, collection); record != nil {
			if hasOAuth2ServerPrompt(params.Prompt, "none") {
				return redirectOAuth2ServerCode(e, collection, client, params, record)
			}
			return renderOAuth2ServerAccountChooser(e, collection, client, params, record)
		}
	}

	if hasOAuth2ServerPrompt(params.Prompt, "none") {
		return oauth2ServerAuthorizeFailure(e, collection, params, &oauth2ServerAuthorizeError{
			code: "login_required", description: "The user is not signed in.", redirect: true,
		})
	}

	return renderOAuth2ServerLoginPage(e, http.StatusOK, collection, client, params, "", "")
}

func redirectOAuth2ServerCode(e *core.RequestEvent, collection *core.Collection, client core.OAuth2ServerClient, params oauth2ServerAuthorizeParams, record *core.Record) error {
	target, err := issueOAuth2ServerCode(e, collection, client, params, record)
	if err != nil {
		return e.InternalServerError("Failed to create authorization code.", err)
	}
	e.Response.Header().Set("Cache-Control", "no-store")
	e.Response.Header().Set("Referrer-Policy", "no-referrer")
	return e.Redirect(http.StatusSeeOther, target)
}

// isOAuth2ServerSameSitePost checks the browser's Origin or Fetch Metadata
// headers when they are available.
func isOAuth2ServerSameSitePost(e *core.RequestEvent) bool {
	if site := e.Request.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := e.Request.Header.Get("Origin"); origin != "" {
		return origin == normalizedOrigin(oauth2ServerBaseURL(e))
	}
	return true
}

func oauth2ServerAuthorizeSubmit(e *core.RequestEvent) error {
	collection, err := findOAuth2ServerCollection(e)
	if err != nil {
		return err
	}
	if !isOAuth2ServerSameSitePost(e) {
		return e.ForbiddenError("The sign-in form must be submitted from this site.", nil)
	}

	form := &oauth2ServerAuthorizeForm{}
	if err := e.BindBody(form); err != nil {
		return e.BadRequestError("Failed to read the sign-in form.", err)
	}
	params := form.oauth2ServerAuthorizeParams
	client, authErr := params.validate(e, collection)
	if authErr != nil {
		return oauth2ServerAuthorizeFailure(e, collection, params, authErr)
	}
	if hasOAuth2ServerPrompt(params.Prompt, "none") {
		return e.BadRequestError("Silent authorization cannot submit a sign-in form.", nil)
	}

	switch form.Action {
	case "continue":
		if !client.SelfRegistered && !hasOAuth2ServerPrompt(params.Prompt, "login") {
			if record := readOAuth2ServerSession(e, collection); record != nil {
				return redirectOAuth2ServerCode(e, collection, client, params, record)
			}
		}
		return renderOAuth2ServerLoginPage(e, http.StatusBadRequest, collection, client, params, "", "Sign in to continue to this app.")
	case "signout":
		clearOAuth2ServerSession(e, collection)
		return renderOAuth2ServerLoginPage(e, http.StatusOK, collection, client, params, "", "")
	}

	mfa, err := loadOAuth2HostedMFA(e, collection, params, form.MFAId, form.MFAToken)
	if err != nil {
		return renderOAuth2ServerLoginPage(e, http.StatusBadRequest, collection, client, params, "", "The verification step has expired. Sign in again.")
	}
	hosted := &oauth2HostedAuth{collection: collection, client: client, params: params, mfa: mfa}
	e.Set(oauth2HostedAuthKey, hosted)
	e.Auth = nil

	switch {
	case form.Provider != "":
		return oauth2ServerProviderStart(e, collection, client, params, form.Provider, form.MFAId, form.MFAToken)
	case form.PasskeySession != "":
		err = oauth2ServerAuthenticatePasskey(e, collection, form)
	case form.Action == "otp":
		err = recordAuthWithOTP(e)
	default:
		err = recordAuthWithPassword(e)
	}
	if err == nil || e.Written() {
		return err
	}

	var apiErr *router.ApiError
	if !errors.As(err, &apiErr) || apiErr.Status >= http.StatusInternalServerError {
		return err
	}
	if mfa != nil {
		return hosted.renderMFA(e, apiErr.Status, mfa.Id, form.MFAToken, mfa.Method(), apiErr.Message)
	}
	return renderOAuth2ServerLoginPage(e, apiErr.Status, collection, client, params, form.Identity, apiErr.Message)
}

func oauth2ServerAuthenticatePasskey(e *core.RequestEvent, collection *core.Collection, form *oauth2ServerAuthorizeForm) error {
	if !collection.Passkey.Enabled {
		return e.ForbiddenError("Passkey sign-in is disabled.", nil)
	}
	e.Set(core.RequestEventKeyInfoContext, core.RequestInfoContextPasskey)
	record, err := verifyPasskeyLogin(e, collection, &passkeyCredentialForm{
		SessionId: form.PasskeySession, Credential: json.RawMessage(form.PasskeyCredential),
	})
	if err != nil {
		if errors.Is(err, errPasskeyFailed) {
			return e.BadRequestError("Passkey verification failed.", err)
		}
		return err
	}
	return RecordAuthResponse(e, record, core.MFAMethodPasskey, nil)
}

// next uses the normal record auth result without exposing its token to the
// client. The authorization code is issued only after MFA completes.
func (h *oauth2HostedAuth) next(e *core.RequestEvent, record *core.Record, method, mfaId string) error {
	if record.Collection().Id != h.collection.Id {
		return e.ForbiddenError("The sign-in must use the requested collection.", nil)
	}
	if mfaId != "" {
		token, err := security.NewJWT(jwt.MapClaims{
			"mfaId": mfaId, "flow": h.params.fingerprint(),
		}, oauth2ServerSessionKey(record), h.collection.MFA.DurationTime())
		if err != nil {
			return err
		}
		return h.renderMFA(e, http.StatusUnauthorized, mfaId, token, method, "")
	}

	target, err := issueOAuth2ServerCode(e, h.collection, h.client, h.params, record)
	if err != nil {
		return e.InternalServerError("Failed to create authorization code.", err)
	}
	setOAuth2ServerSession(e, h.collection, record, h.mfa != nil)
	e.Response.Header().Set("Cache-Control", "no-store")
	e.Response.Header().Set("Referrer-Policy", "no-referrer")
	return e.Redirect(http.StatusSeeOther, target)
}

func (p oauth2ServerAuthorizeParams) fingerprint() string {
	raw, _ := json.Marshal(p)
	hash := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func loadOAuth2HostedMFA(e *core.RequestEvent, collection *core.Collection, params oauth2ServerAuthorizeParams, id, token string) (*core.MFA, error) {
	if id == "" && token == "" {
		return nil, nil
	}
	invalid := e.BadRequestError("Invalid or expired verification step.", nil)
	mfa, err := e.App.FindMFAById(id)
	if err != nil || !collection.MFA.Enabled || mfa.CollectionRef() != collection.Id || mfa.HasExpired(collection.MFA.DurationTime()) {
		return nil, invalid
	}
	record, err := e.App.FindRecordById(collection, mfa.RecordRef())
	if err != nil {
		return nil, invalid
	}
	claims, err := security.ParseJWT(token, oauth2ServerSessionKey(record))
	if err != nil || claims["mfaId"] != id || claims["flow"] != params.fingerprint() {
		return nil, invalid
	}
	return mfa, nil
}

func oauth2ServerCollectionAPIURL(collection *core.Collection) string {
	return "/api/collections/" + url.PathEscape(collection.Name)
}

type oauth2ServerPageData = systemui.OAuth2HostedData

func oauth2ServerPageParams(e *core.RequestEvent, collection *core.Collection, client core.OAuth2ServerClient, params oauth2ServerAuthorizeParams) oauth2ServerPageData {
	base := oauth2ServerCollectionAPIURL(collection)
	formAction := base + "/oauth2-server/authorize"
	clientName := client.Name
	if clientName == "" {
		clientName = client.Id
	}
	q := url.Values{
		"response_type": {params.ResponseType}, "client_id": {params.ClientId}, "redirect_uri": {params.RedirectURI},
		"state": {params.State}, "scope": {params.Scope}, "nonce": {params.Nonce}, "code_challenge": {params.CodeChallenge},
		"code_challenge_method": {params.CodeChallengeMethod}, "popup_origin": {params.PopupOrigin}, "prompt": {params.Prompt},
	}
	fields := map[string]string{}
	for key, values := range q {
		fields[key] = values[0]
	}
	q.Set("prompt", "login")
	redirect, _ := url.Parse(params.RedirectURI)
	return oauth2ServerPageData{
		AppName: e.App.Settings().Meta.AppName, ClientName: clientName, FormAction: formAction, Fields: fields,
		RedirectHost: redirect.Host, Unverified: client.SelfRegistered, PasswordEnabled: collection.PasswordAuth.Enabled,
		PasskeyURL: base + "/request-passkey", PasskeyEnabled: collection.Passkey.Enabled,
		OTPURL: base + "/request-otp", OTPEnabled: collection.OTP.Enabled,
		IdentityLabel:   strings.Join(collection.PasswordAuth.IdentityFields, " or "),
		Providers:       oauth2ServerPageProviders(e, collection),
		OtherAccountURL: template.URL(formAction + "?" + q.Encode()),
		CancelURL: template.URL(oauth2ServerRedirectURL(params.RedirectURI, map[string]string{
			"error": "access_denied", "state": params.State, "iss": oauth2ServerIssuer(e, collection),
		})),
	}
}

func renderOAuth2ServerLoginPage(e *core.RequestEvent, status int, collection *core.Collection, client core.OAuth2ServerClient, params oauth2ServerAuthorizeParams, identity, message string) error {
	data := oauth2ServerPageParams(e, collection, client, params)
	data.Error, data.Identity = message, identity
	return renderOAuth2ServerPage(e, status, data)
}

func renderOAuth2ServerAccountChooser(e *core.RequestEvent, collection *core.Collection, client core.OAuth2ServerClient, params oauth2ServerAuthorizeParams, record *core.Record) error {
	data := oauth2ServerPageParams(e, collection, client, params)
	data.Account = record.GetString("name")
	if data.Account == "" {
		data.Account = record.Email()
	}
	if data.Account == "" {
		data.Account = record.Id
	}
	return renderOAuth2ServerPage(e, http.StatusOK, data)
}

func (h *oauth2HostedAuth) renderMFA(e *core.RequestEvent, status int, id, token, firstMethod, message string) error {
	data := oauth2ServerPageParams(e, h.collection, h.client, h.params)
	data.Fields["mfaId"], data.Fields["mfaToken"] = id, token
	data.MFA, data.Error = true, message
	data.PasswordEnabled = data.PasswordEnabled && firstMethod != core.MFAMethodPassword
	data.PasskeyEnabled = data.PasskeyEnabled && firstMethod != core.MFAMethodPasskey
	data.OTPEnabled = data.OTPEnabled && firstMethod != core.MFAMethodOTP
	if firstMethod == core.MFAMethodOAuth2 {
		data.Providers = nil
	}
	return renderOAuth2ServerPage(e, status, data)
}

func renderOAuth2ServerPage(e *core.RequestEvent, status int, data oauth2ServerPageData) error {
	data.ScriptNonce = security.RandomString(24)
	html, err := systemui.RenderOAuth2Hosted(data)
	if err != nil {
		return e.InternalServerError("Failed to render the sign-in page.", err)
	}
	header := e.Response.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "same-origin")
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+data.ScriptNonce+"'; connect-src 'self'; style-src 'nonce-"+data.ScriptNonce+"'; frame-ancestors 'none'; base-uri 'none'")
	return e.HTML(status, html)
}
