// Package identity verifies a live customer session at the one endpoint
// trusted for this workspace. It never sends a token to a fallback issuer.
package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type Binding struct {
	Kind       string         `json:"kind"`
	Revision   string         `json:"revision"`
	Endpoint   string         `json:"endpoint"`
	Issuer     string         `json:"issuer"`
	Audience   string         `json:"audience"`
	Enterprise string         `json:"enterprise"`
	Client     string         `json:"client"`
	Credential string         `json:"credential"`
	TrustPEM   string         `json:"trustPEM,omitempty"`
	Grants     []domain.Grant `json:"grants"`
}
type Provider struct {
	binding Binding
	client  *http.Client
}

func New(b Binding) (*Provider, error) {
	u, err := url.Parse(b.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!domain.ValidID(b.Revision) || !domain.ValidID(b.Enterprise) || !domain.ValidID(b.Audience) ||
		len(b.Credential) < 32 || strings.ContainsAny(b.Credential, " \r\t\n") || len(b.Grants) == 0 {
		return nil, domain.Invalid
	}
	switch b.Kind {
	case "oauth":
		issuer, err := url.Parse(b.Issuer)
		if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" ||
			!domain.ValidID(b.Client) || strings.Contains(b.Client, ":") {
			return nil, domain.Invalid
		}
	case "tenancy":
		if !domain.ValidID(b.Issuer) || u.Path != "/v1/introspect" || b.Client != "" {
			return nil, domain.Invalid
		}
	default:
		return nil, domain.Invalid
	}
	subjects := map[string]bool{}
	for _, g := range b.Grants {
		if !g.Valid() || subjects[g.Subject] {
			return nil, domain.Invalid
		}
		subjects[g.Subject] = true
	}
	security := &tls.Config{MinVersion: tls.VersionTLS12}
	if b.TrustPEM != "" {
		security.RootCAs = x509.NewCertPool()
		if !security.RootCAs.AppendCertsFromPEM([]byte(b.TrustPEM)) {
			return nil, domain.Invalid
		}
	}
	return &Provider{b, &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: security, MaxConnsPerHost: 8, IdleConnTimeout: time.Minute}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (p *Provider) Close() { p.client.CloseIdleConnections() }

func (p *Provider) Authorize(ctx context.Context, token string, action domain.Permission) (domain.Principal, error) {
	none := domain.Principal{}
	if len(token) < 16 || len(token) > 4096 || strings.ContainsAny(token, " \r\n\t") {
		return none, domain.Denied
	}
	b := p.binding
	data, _ := json.Marshal(map[string]string{"token": token})
	if b.Kind == "oauth" {
		data = []byte(url.Values{"token": {token}, "token_type_hint": {"access_token"}}.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, "POST", b.Endpoint, bytes.NewReader(data))
	if err != nil {
		return none, domain.Denied
	}
	if b.Kind == "oauth" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(b.Client, b.Credential)
	} else {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+b.Credential)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return none, domain.Denied
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return none, domain.Denied
	}
	principal := domain.Principal{Issuer: b.Issuer, Enterprise: b.Enterprise, Binding: b.Revision}
	if b.Kind == "oauth" {
		// RFC 7662 permits extension fields. Look up security claims by exact name
		// and reject duplicate keys before interpreting them.
		var claims map[string]json.RawMessage
		if contractjson.DecodeObject(res.Body, 16384, &claims) != nil {
			return none, domain.Denied
		}
		var active bool
		var issuer, audience, enterprise string
		var expiry int64
		if json.Unmarshal(claims["active"], &active) != nil || !active ||
			json.Unmarshal(claims["iss"], &issuer) != nil || issuer != b.Issuer ||
			json.Unmarshal(claims["aud"], &audience) != nil || audience != b.Audience ||
			json.Unmarshal(claims["enterprise"], &enterprise) != nil || enterprise != b.Enterprise ||
			json.Unmarshal(claims["sub"], &principal.Subject) != nil ||
			json.Unmarshal(claims["exp"], &expiry) != nil || expiry <= time.Now().Unix() {
			return none, domain.Denied
		}
		if nbf, ok := claims["nbf"]; ok {
			var start int64
			if json.Unmarshal(nbf, &start) != nil || time.Now().Unix() < start {
				return none, domain.Denied
			}
		}
	} else {
		var session struct {
			Instance   string    `json:"instance"`
			Audience   string    `json:"audience"`
			Enterprise string    `json:"enterprise"`
			Subject    string    `json:"subject"`
			Version    int64     `json:"version"`
			Expires    time.Time `json:"expiresAt"`
		}
		if contractjson.DecodeObject(res.Body, 4096, &session) != nil ||
			session.Instance != b.Issuer || session.Enterprise != b.Enterprise || session.Audience != b.Audience ||
			session.Version < 1 || !session.Expires.After(time.Now()) {
			return none, domain.Denied
		}
		principal.Subject, principal.Version = session.Subject, session.Version
	}
	for _, g := range b.Grants {
		if g.Permits(principal, action) {
			return principal, nil
		}
	}
	return none, domain.Denied
}

// Rotating a client secret does not grant a different issuer or a new role.
// The remaining fields, including trust anchors and grants, are pinned.
func (b Binding) ID() string {
	b.Credential = ""
	body, _ := json.Marshal(b)
	id := sha256.Sum256(body)
	return hex.EncodeToString(id[:])
}
