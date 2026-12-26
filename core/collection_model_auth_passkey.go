package core

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"ganigeorgiev.com/pocketbase/ozzo-validation/v4/is"
	"golang.org/x/net/publicsuffix"
)

// PasskeyConfig defines the options for the usernameless passkey
// (WebAuthn discoverable credential) authentication.
//
// The user is not asked for an email or username - the authenticator
// returns the stored user handle and the record is resolved from it.
type PasskeyConfig struct {
	Enabled bool `form:"enabled" json:"enabled"`

	// RPID is the WebAuthn relying party id (a registrable domain, eg. "example.com").
	//
	// Passkeys are bound to it, so changing it invalidates all existing passkeys.
	// Leave empty to use the hostname of the application URL setting.
	RPID string `form:"rpId" json:"rpId"`

	// RPName is the relying party name shown by some authenticators.
	// Leave empty to use the application name setting.
	RPName string `form:"rpName" json:"rpName"`

	// Origins lists the allowed origins of the WebAuthn ceremonies
	// (eg. "https://app.example.com"). Leave empty to use the
	// origin of the application URL setting.
	Origins []string `form:"origins" json:"origins"`
}

// Validate makes PasskeyConfig validatable by implementing [validation.Validatable] interface.
func (c PasskeyConfig) Validate() error {
	if !c.Enabled {
		return nil
	}

	return validation.ValidateStruct(&c,
		validation.Field(&c.RPID,
			// custom origins can be checked against the relying party only when it is set
			// (the application URL fallback could later reject them at runtime)
			validation.When(len(c.Origins) > 0, validation.Required),
			validation.When(c.RPID != "localhost" && net.ParseIP(c.RPID) == nil, is.Domain)),
		validation.Field(&c.RPName, validation.Length(0, 255)),
		validation.Field(&c.Origins, validation.Each(validation.By(c.checkOrigin))),
	)
}

// Resolve fills in the relying party settings using the application's URL and name.
func (c PasskeyConfig) Resolve(appURL, appName string) (PasskeyConfig, error) {
	u, err := url.Parse(appURL)
	if err == nil && u.Host != "" {
		if c.RPID == "" {
			c.RPID = u.Hostname()
		}
		if len(c.Origins) == 0 {
			host := strings.ToLower(u.Host)
			if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
				host = strings.TrimSuffix(host, ":"+port)
			}
			c.Origins = []string{u.Scheme + "://" + host}
		}
	}
	if c.RPName == "" {
		c.RPName = appName
	}
	if c.RPName == "" {
		c.RPName = c.RPID
	}
	if len(c.Origins) == 0 || c.RPID == "" {
		return c, validation.NewError("validation_missing_relying_party", "Set the passkey relying party ID and origins or configure the Application URL.")
	}

	return c, c.Validate()
}

func (c PasskeyConfig) checkOrigin(value any) error {
	raw, _ := value.(string)

	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		strings.HasSuffix(u.Host, ":") || raw != u.Scheme+"://"+u.Host {
		return validation.NewError("validation_invalid_origin", "Must be an origin like https://app.example.com (no path or default port).")
	}

	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			(u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
			return validation.NewError("validation_invalid_origin", "Must be an origin like https://app.example.com (no path or default port).")
		}
	}

	host := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return validation.NewError("validation_insecure_origin", "Plain http is allowed only for localhost.")
	}

	if c.RPID != "" {
		rpId := strings.ToLower(c.RPID)
		if host == rpId && (rpId == "localhost" || net.ParseIP(rpId) != nil) {
			return nil
		}
		if _, err := publicsuffix.EffectiveTLDPlusOne(rpId); err != nil ||
			(host != rpId && !strings.HasSuffix(host, "."+rpId)) {
			return validation.NewError("validation_invalid_origin_rp", "The origin must be on the relying party domain or a subdomain.")
		}
	}

	return nil
}
