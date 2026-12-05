package systemui

import "html/template"

type OAuth2HostedProvider struct {
	Name        string
	DisplayName string
}

type OAuth2HostedData struct {
	AppName         string
	ClientName      string
	RedirectHost    string
	Unverified      bool
	Account         string
	MFA             bool
	Error           string
	ErrorTitle      string
	Identity        string
	IdentityLabel   string
	PasswordEnabled bool
	PasskeyEnabled  bool
	OTPEnabled      bool
	PasskeyURL      string
	OTPURL          string
	CancelURL       template.URL
	OtherAccountURL template.URL
	FormAction      string
	Fields          map[string]string
	Providers       []OAuth2HostedProvider
	ScriptNonce     string

	// ConfirmLabel renders (with ErrorTitle) a confirmation form that posts
	// Fields to FormAction.
	ConfirmLabel string
}

func RenderOAuth2Hosted(data OAuth2HostedData) (string, error) {
	return templates.LoadFS(templatesEmbed, "templates/oauth2Hosted.html").Render(data)
}
