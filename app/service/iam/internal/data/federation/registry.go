// Package federation terminates provider protocols. No network destination,
// return target, key, user claim or protocol is selected from an assertion.
package federation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/crewjam/saml"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
	"golang.org/x/oauth2"
)

var denied = errors.New("federation not available")
var realmPath = regexp.MustCompile("^/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
var clientPattern = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,126}$")

type registration struct {
	AccountID          iamv1.AccountID `json:"accountId"`
	ProviderID         string          `json:"providerId"`
	DisplayName        string          `json:"displayName"`
	Protocol           string          `json:"protocol"`
	Issuer             string          `json:"issuer"`
	ClientID           string          `json:"clientId"`
	ClientSecret       string          `json:"clientSecret,omitempty"`
	TLSRoot            string          `json:"tlsRoot,omitempty"`
	IDPCertificate     string          `json:"idpCertificate,omitempty"`
	SigningCertificate string          `json:"signingCertificate,omitempty"`
	SigningKey         string          `json:"signingKey,omitempty"`
}

type provider struct {
	source              identityaccess.FederationSource
	callback, signedOut string
	oauth               oauth2.Config
	client              *http.Client
	verifier            *oidc.IDTokenVerifier
	saml                *saml.ServiceProvider
}

type key struct {
	account iamv1.AccountID
	id      string
}

// In-flight handshakes belong to this IAM process. A restart, a duplicate
// callback or a full attempt table fails closed, never issuing a fallback token.
type Registry struct {
	sources   []identityaccess.FederationSource
	providers map[key]*provider
	mu        sync.Mutex
	attempts  map[string]attempt
}

type attempt struct {
	provider                   *provider
	expires                    time.Time
	cookie                     [32]byte
	version                    uint64
	nonce, verifier, requestID string
	logout                     bool
}

func New(origin string, raw []byte) (*Registry, error) {
	r := &Registry{providers: map[key]*provider{}, attempts: map[string]attempt{}}
	if raw == nil || bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
		return r, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || origin != "https://"+u.Host {
		return nil, denied
	}
	var configs []registration
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&configs) != nil || decoder.Decode(new(any)) != io.EOF || len(configs) == 0 || len(configs) > 128 {
		return nil, denied
	}
	clients := map[string]bool{}
	for _, cfg := range configs {
		id := key{cfg.AccountID, cfg.ProviderID}
		issuer, err := url.Parse(cfg.Issuer)
		if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || !realmPath.MatchString(issuer.Path) || strings.HasSuffix(issuer.Path, "/.") || strings.HasSuffix(issuer.Path, "/..") ||
			cfg.Issuer != "https://"+issuer.Host+issuer.Path || !authority.ValidFederationSource(cfg.AccountID, cfg.ProviderID) || r.providers[id] != nil ||
			!clientPattern.MatchString(cfg.ClientID) || strings.TrimSpace(cfg.DisplayName) == "" || utf8.RuneCountInString(cfg.DisplayName) > 128 {
			return nil, denied
		}
		client := cfg.Issuer + "\x00" + cfg.ClientID
		if clients[client] {
			return nil, denied
		}
		clients[client] = true
		prefix := origin + "/api/iam/v1/auth/federation/" + string(cfg.AccountID) + "/" + cfg.ProviderID
		fingerprint := sha256.Sum256([]byte(prefix + "\x00" + cfg.Protocol + "\x00" + client))
		p := &provider{source: identityaccess.FederationSource{Federation: iamv1.Federation{ProviderID: cfg.ProviderID, Protocol: cfg.Protocol}, AccountID: cfg.AccountID, DisplayName: cfg.DisplayName, Issuer: cfg.Issuer, Trust: hex.EncodeToString(fingerprint[:])}, callback: prefix + "/callback", signedOut: prefix + "/signed-out"}
		switch cfg.Protocol {
		case "OIDC":
			err = p.configureOIDC(cfg)
		case "SAML":
			err = p.configureSAML(cfg)
		default:
			return nil, denied
		}
		if err != nil {
			return nil, denied
		}
		r.providers[id] = p
		r.sources = append(r.sources, p.source)
	}
	return r, nil
}

func (r *Registry) Sources() []identityaccess.FederationSource {
	return append([]identityaccess.FederationSource(nil), r.sources...)
}

func randomID() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (r *Registry) redirect(a attempt, login *identityaccess.FederationLogin) (string, string, error) {
	state, cookie := randomID(), randomID()
	a.cookie = sha256.Sum256([]byte(cookie))
	a.expires = time.Now().Add(5 * time.Minute)
	a.logout = login != nil
	var target string
	if a.provider.saml != nil {
		var err error
		target, err = a.samlRedirect(state, login)
		if err != nil {
			return "", "", denied
		}
	} else {
		target = a.oidcRedirect(state)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, v := range r.attempts {
		if !time.Now().Before(v.expires) {
			delete(r.attempts, k)
		}
	}
	if len(r.attempts) >= 4096 {
		return "", "", denied
	}
	r.attempts[state] = a
	return target, cookie, nil
}

func (r *Registry) Start(req iamv1.StartFederationRequest, version uint64) (string, string, error) {
	p := r.providers[key{req.AccountID, req.ProviderID}]
	if p == nil || version == 0 {
		return "", "", denied
	}
	return r.redirect(attempt{provider: p, version: version}, nil)
}

func (r *Registry) Logout(login identityaccess.FederationLogin) (string, string, error) {
	p := r.providers[key{login.AccountID, login.ProviderID}]
	if p == nil || login.Trust != p.source.Trust {
		return "", "", denied
	}
	return r.redirect(attempt{provider: p}, &login)
}

func (r *Registry) take(p *provider, logout bool, state, cookie string) (attempt, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.attempts[state]
	digest := sha256.Sum256([]byte(cookie))
	if !ok || a.provider != p || a.logout != logout || subtle.ConstantTimeCompare(a.cookie[:], digest[:]) != 1 {
		return attempt{}, false
	}
	delete(r.attempts, state)
	return a, time.Now().Before(a.expires)
}

func (r *Registry) Callback(ctx context.Context, req *http.Request, account iamv1.AccountID, id, cookie string, logout bool) (identityaccess.FederationProof, error) {
	var proof identityaccess.FederationProof
	p := r.providers[key{account, id}]
	if p == nil || cookie == "" || len(req.URL.RawQuery) > 32768 {
		return proof, denied
	}
	field := "state"
	if p.saml != nil {
		field = "RelayState"
	}
	if req.Method == http.MethodPost {
		if p.saml == nil || req.URL.RawQuery != "" || !strings.HasPrefix(req.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			return proof, denied
		}
	} else if req.Method != http.MethodGet || req.ContentLength != 0 || (p.saml != nil && !logout) {
		return proof, denied
	}
	if req.ParseForm() != nil || len(req.Form) > 12 {
		return proof, denied
	}
	for _, values := range req.Form {
		if len(values) != 1 {
			return proof, denied
		}
	}
	a, ok := r.take(p, logout, req.Form.Get(field), cookie)
	if !ok {
		return proof, denied
	}
	if req.Form.Has("error") {
		return proof, denied
	}
	var subject, index string
	var err error
	if p.saml != nil {
		subject, index, err = a.samlResponse(req)
	} else if !logout {
		subject, err = a.oidcResponse(ctx, req.Form)
	}
	if err != nil || (!logout && !authority.ValidExternalSubject(subject)) {
		return proof, denied
	}
	proof.FederationLogin = identityaccess.FederationLogin{Federation: p.source.Federation, AccountID: account, Trust: p.source.Trust, Subject: subject, SessionIndex: index}
	proof.Version = a.version
	return proof, nil
}
