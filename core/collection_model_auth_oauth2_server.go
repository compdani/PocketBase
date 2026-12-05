package core

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	validation "ganigeorgiev.com/pocketbase/ozzo-validation/v4"
	"golang.org/x/crypto/bcrypt"
)

// DefaultOAuth2ServerCodeDuration is the authorization code lifetime used
// when [OAuth2ServerConfig.CodeDuration] is not set (eg. older collections).
const DefaultOAuth2ServerCodeDuration int64 = 120

var oauth2ServerClientIdRegex = regexp.MustCompile(`^[\w\-\.]+$`)

// OAuth2ServerConfidentialClientPrefix keeps confidential registrations out of
// the namespace reserved for dynamically registered public clients.
const OAuth2ServerConfidentialClientPrefix = "dcr-confidential_"

// OAuth2ServerRegistrationConfig controls client self-registration.
type OAuth2ServerRegistrationConfig struct {
	Enabled              bool     `form:"enabled" json:"enabled"`
	AllowedRedirectHosts []string `form:"allowedRedirectHosts" json:"allowedRedirectHosts"`
	RateLimit            int      `form:"rateLimit" json:"rateLimit"`
}

// OAuth2ServerConfig defines the options for using an auth collection
// as an OAuth2 authorization server (authorization code grant).
//
// The issued access token is the regular collection auth token, so it is
// accepted by any app instance that shares the same database.

type OAuth2ServerConfig struct {
	SigningKey string `json:"signingKey,omitempty" form:"-"`

	Registration  OAuth2ServerRegistrationConfig `form:"registration" json:"registration"`
	RootDiscovery bool                           `form:"rootDiscovery" json:"rootDiscovery"`

	// IssuerURL is the public base URL of the issuer. Empty uses the Application URL.
	IssuerURL string `form:"issuerURL" json:"issuerURL"`

	Enabled bool `form:"enabled" json:"enabled"`

	// CodeDuration specifies how long an issued authorization code is valid (in seconds).
	CodeDuration int64 `form:"codeDuration" json:"codeDuration"`

	// Clients lists the applications allowed to request authorization.
	Clients []OAuth2ServerClient `form:"clients" json:"clients"`
}

// Validate makes OAuth2ServerConfig validatable by implementing [validation.Validatable] interface.
func (c OAuth2ServerConfig) Validate() error {
	if !c.Enabled {
		return nil // no need to validate
	}

	return validation.ValidateStruct(&c,
		validation.Field(&c.IssuerURL, validation.By(checkOAuth2ServerIssuerURL)),
		validation.Field(&c.Registration),
		validation.Field(&c.SigningKey, validation.By(checkOAuth2ServerSigningKey)),
		validation.Field(&c.CodeDuration, validation.Required, validation.Min(10), validation.Max(600)),
		validation.Field(&c.Clients, validation.When(!c.Registration.Enabled, validation.Required), validation.By(checkOAuth2ServerClients)),
	)
}

// CodeDurationTime returns the authorization code lifetime as [time.Duration].
func (c OAuth2ServerConfig) CodeDurationTime() time.Duration {
	if c.CodeDuration <= 0 {
		return time.Duration(DefaultOAuth2ServerCodeDuration) * time.Second
	}
	return time.Duration(c.CodeDuration) * time.Second
}

// GetClient returns the client with the specified id (if any).
func (c OAuth2ServerConfig) GetClient(id string) (OAuth2ServerClient, bool) {
	if id == "" {
		return OAuth2ServerClient{}, false
	}

	for _, client := range c.Clients {
		if client.Id == id {
			return client, true
		}
	}

	return OAuth2ServerClient{}, false
}

func checkOAuth2ServerClients(value any) error {
	clients, _ := value.([]OAuth2ServerClient)

	existing := map[string]struct{}{}
	for i, client := range clients {
		if _, ok := existing[client.Id]; ok {
			return validation.Errors{
				strconv.Itoa(i): validation.Errors{
					"id": validation.NewError("validation_oauth2_server_client_exists", "Client id {{.id}} is used more than once.").
						SetParams(map[string]any{"id": client.Id}),
				},
			}
		}
		existing[client.Id] = struct{}{}
	}

	return nil
}

// OAuth2ServerClient defines a single client application of the collection OAuth2 server.
type OAuth2ServerClient struct {
	// Public clients authenticate with PKCE instead of a shared secret.
	Public          bool   `form:"public" json:"public"`
	SelfRegistered  bool   `json:"-"`
	TokenAuthMethod string `json:"-"`

	// Id is the public client identifier (the "client_id" parameter).
	Id string `form:"id" json:"id"`

	// Name is a human readable name shown on the hosted login page.
	Name string `form:"name" json:"name"`

	// Secret is the client secret used to authenticate the client at the token endpoint
	// as a salted bcrypt hash. ID tokens use a separate RS256 key.
	Secret string `form:"secret" json:"secret,omitempty"`

	// RedirectURIs lists the exact redirect URIs allowed for the client.
	RedirectURIs []string `form:"redirectURIs" json:"redirectURIs"`
}

// Validate makes OAuth2ServerClient validatable by implementing [validation.Validatable] interface.
func (c OAuth2ServerClient) Validate() error {
	return validation.ValidateStruct(&c,
		validation.Field(&c.Id, validation.Required, validation.Length(3, 100), validation.Match(oauth2ServerClientIdRegex), validation.By(func(v any) error {
			if strings.HasPrefix(c.Id, "dcr_") || strings.HasPrefix(c.Id, OAuth2ServerConfidentialClientPrefix) {
				return validation.NewError("reserved_client_id", "This client ID prefix is reserved for dynamic registration.")
			}
			return nil
		})),
		validation.Field(&c.Name, validation.Length(0, 255)),
		validation.Field(&c.Secret, validation.When(c.Public, validation.Empty).Else(validation.Required, validation.Length(30, 255))),
		validation.Field(&c.RedirectURIs, validation.Required, validation.Each(validation.By(checkOAuth2ServerRedirectURI))),
	)
}

// HasRedirectURI reports whether uri exactly matches one of the client redirect URIs.
func (c OAuth2ServerClient) HasRedirectURI(uri string) bool {
	return uri != "" && slices.Contains(c.RedirectURIs, uri)
}

// ValidateSecret checks the provided secret in constant time.
func (c OAuth2ServerClient) ValidateSecret(secret string) bool {
	if c.Public || c.Secret == "" || secret == "" {
		return false
	}
	sum := sha256.Sum256([]byte(secret))
	return bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(c.Secret, "$pb$")), []byte(base64.RawStdEncoding.EncodeToString(sum[:]))) == nil
}

// HashOAuth2ServerClientSecret hashes a secret for storage and ValidateSecret.
func HashOAuth2ServerClientSecret(secret string) (string, error) {
	sum := sha256.Sum256([]byte(secret))
	hash, err := bcrypt.GenerateFromPassword([]byte(base64.RawStdEncoding.EncodeToString(sum[:])), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return "$pb$" + string(hash), nil
}

func checkOAuth2ServerRedirectURI(value any) error {
	raw, _ := value.(string)
	if raw == "" {
		return validation.ErrRequired
	}

	if len(raw) > 2048 {
		return validation.NewError("validation_redirect_uri_too_long", "Must be at most 2048 characters.")
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "" && u.Path == "") {
		return validation.NewError("validation_invalid_redirect_uri", "Must be an absolute URI.")
	}

	if strings.Contains(raw, "#") || u.User != nil {
		return validation.NewError("validation_invalid_redirect_uri", "Must not contain userinfo or a fragment.")
	}

	if (u.Scheme == "http" || u.Scheme == "https") && u.Host == "" {
		return validation.NewError("validation_invalid_redirect_uri", "Must include a host.")
	}

	if u.Scheme != "https" && u.Scheme != "http" && (!strings.Contains(u.Scheme, ".") || u.Opaque != "" || !strings.HasPrefix(u.Path, "/")) {
		return validation.NewError("validation_invalid_redirect_uri", "Use HTTP(S) or a reverse-domain app scheme.")
	}

	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return validation.NewError("validation_insecure_redirect_uri", "Plain http is allowed only for localhost; use https.")
	}

	return nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// RedactedOAuth2ServerClients returns a copy of the clients without their secrets.
func RedactedOAuth2ServerClients(clients []OAuth2ServerClient) []OAuth2ServerClient {
	if clients == nil {
		return []OAuth2ServerClient{}
	}

	result := make([]OAuth2ServerClient, len(clients))
	for i, client := range clients {
		client.RedirectURIs = slices.Clone(client.RedirectURIs)
		client.Secret = ""
		result[i] = client
	}

	return result
}

// RestoreSecrets fills every client with an empty secret with the secret
// of the original client that has the same id.
//
// It is used after binding a request body because the serialized
// collection never exposes the client secrets.
func (c *OAuth2ServerConfig) RestoreSecrets(original []OAuth2ServerClient) {
	for i := range c.Clients {
		if c.Clients[i].Public {
			continue
		}
		if c.Clients[i].Secret != "" {
			continue
		}

		if existing, ok := (OAuth2ServerConfig{Clients: original}).GetClient(c.Clients[i].Id); ok {
			c.Clients[i].Secret = existing.Secret
		}
	}
}

// PrepareSecrets hashes newly supplied secrets and provisions a dedicated ID-token key.
func (c *OAuth2ServerConfig) PrepareSecrets() error {
	for i := range c.Clients {
		client := &c.Clients[i]
		if client.Public {
			client.Secret = ""
			continue
		}
		if client.Secret != "" && !isOAuth2ServerSecretHash(client.Secret) {
			hash, err := HashOAuth2ServerClientSecret(client.Secret)
			if err != nil {
				return err
			}
			client.Secret = hash
		}
	}
	if c.Enabled && c.SigningKey == "" {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		c.SigningKey = base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(key))
	}
	return nil
}

func (c OAuth2ServerRegistrationConfig) Validate() error {
	return validation.ValidateStruct(&c,
		validation.Field(&c.RateLimit, validation.Min(0), validation.Max(10000)),
		validation.Field(&c.AllowedRedirectHosts, validation.Length(0, 100), validation.Each(validation.By(func(value any) error {
			host, _ := value.(string)
			if host == "" || strings.ContainsAny(host, "/:@?#* ") {
				return validation.NewError("validation_invalid_host", "Enter a hostname without a scheme, port or wildcard.")
			}
			return nil
		}))),
	)
}

func isOAuth2ServerSecretHash(secret string) bool {
	if !strings.HasPrefix(secret, "$pb$") {
		return false
	}
	_, err := bcrypt.Cost([]byte(strings.TrimPrefix(secret, "$pb$")))
	return err == nil
}

// IssuerBase returns the normalized IssuerURL (no trailing slash), or "".
func (c OAuth2ServerConfig) IssuerBase() string {
	return strings.TrimRight(strings.TrimSpace(c.IssuerURL), "/")
}

func checkOAuth2ServerSigningKey(value any) error {
	raw, _ := value.(string)
	if raw == "" {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err == nil {
		key, err := x509.ParsePKCS1PrivateKey(decoded)
		if err == nil && key.N.BitLen() >= 2048 {
			return nil
		}
	}
	return validation.NewError("validation_invalid_signing_key", "Invalid RSA signing key.")
}

func checkOAuth2ServerIssuerURL(value any) error {
	v, _ := value.(string)
	if strings.TrimSpace(v) == "" {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.ForceQuery || strings.Contains(v, "#") || u.User != nil {
		return validation.NewError("validation_invalid_issuer_url", "Must be an absolute http(s) URL without query or fragment.")
	}
	return nil
}
