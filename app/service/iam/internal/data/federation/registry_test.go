package federation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/go-jose/go-jose/v4"
	dsig "github.com/russellhaering/goxmldsig"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"golang.org/x/oauth2"
)

const origin = "https://console.example"

func registrationFor(protocol string) registration {
	return registration{AccountID: "account-a", ProviderID: "enterprise", Protocol: protocol, DisplayName: "Enterprise", Issuer: "https://idp.example/realms/a", ClientID: "client"}
}

func registered(t *testing.T, c registration) *Registry {
	t.Helper()
	data, err := json.Marshal([]registration{c})
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(origin, data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRegistrationIsInstallationOwned(t *testing.T) {
	empty, err := New("http://localhost:8080", []byte("[]\n"))
	if err != nil || len(empty.Sources()) != 0 {
		t.Fatal("an unconfigured installation must keep local login", err)
	}

	c := registrationFor("OIDC")
	c.ClientSecret = randomID()
	raw, _ := json.Marshal([]registration{c})
	if _, err := New("http://console.example", raw); err == nil {
		t.Fatal("unprotected callback")
	}
	r := registered(t, c)
	src := r.Sources()[0]
	if src.AccountID != c.AccountID {
		t.Fatal("missing source")
	}
	for _, change := range []func(*registration){
		func(v *registration) { v.Issuer = "https://idp.example/realms/a?endpoint=https://other" },
		func(v *registration) { v.Issuer = "https://name@idp.example/realms/a" },
		func(v *registration) { v.ProviderID = "start" },
		func(v *registration) { v.ClientSecret = "" },
		func(v *registration) { v.AccountID = "../foreign" },
		func(v *registration) { v.Protocol = "other" },
	} {
		bad := c
		change(&bad)
		raw, _ := json.Marshal([]registration{bad})
		if _, err := New(origin, raw); err == nil {
			t.Fatal("untrusted registration")
		}
	}
	duplicate := c
	duplicate.AccountID = "account-b"
	raw, _ = json.Marshal([]registration{c, duplicate})
	if _, err := New(origin, raw); err == nil {
		t.Fatal("client shared across accounts")
	}
	c.ClientSecret = randomID()
	if registered(t, c).Sources()[0].Trust != src.Trust {
		t.Fatal("credential rotation changed identity")
	}
	c.ClientID = "different"
	if registered(t, c).Sources()[0].Trust == src.Trust {
		t.Fatal("changed audience inherited consent")
	}
}

func TestAttemptBindsBrowserProviderPurposeAndTime(t *testing.T) {
	c := registrationFor("OIDC")
	c.ClientSecret = randomID()
	r := registered(t, c)
	p := r.providers[key{c.AccountID, c.ProviderID}]
	target, cookie, err := r.Start(iamv1.StartFederationRequest{AccountID: c.AccountID, ProviderID: c.ProviderID}, 2)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	state := u.Query().Get("state")
	if state == "" || cookie == state || strings.Contains(target, cookie) {
		t.Fatal("browser proof exposed")
	}
	if _, ok := r.take(p, true, state, cookie); ok {
		t.Fatal("login accepted for logout")
	}
	if _, ok := r.take(&provider{}, false, state, cookie); ok {
		t.Fatal("source mix-up")
	}
	if _, ok := r.take(p, false, state, "another browser"); ok {
		t.Fatal("browser mix-up")
	}
	var wg sync.WaitGroup
	var winners atomic.Int32
	for range 12 {
		wg.Go(func() {
			if _, ok := r.take(p, false, state, cookie); ok {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("challenge was not single use")
	}
	r.attempts[state] = attempt{provider: p, expires: time.Now().Add(-time.Second), cookie: sha256.Sum256([]byte(cookie))}
	if _, ok := r.take(p, false, state, cookie); ok {
		t.Fatal("expired state")
	}
}

func TestOIDCProofAndKeyRotation(t *testing.T) {
	for _, scenario := range []string{"valid", "nonce", "issuer", "audience", "authorized_party", "expired", "untrusted_key", "wrong_callback_issuer"} {
		t.Run(scenario, func(t *testing.T) {
			key1, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			key2, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			c := registrationFor("OIDC")
			c.ClientSecret = randomID()
			var token, nonce, challenge, issuer atomic.Value
			var generation atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch req.URL.Path {
				case "/realms/a/protocol/openid-connect/certs":
					k, id := key1, "first"
					if generation.Load() == 2 && scenario != "untrusted_key" {
						k, id = key2, "second"
					}
					_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: id, Algorithm: "RS256", Use: "sig"}}})
				case "/realms/a/protocol/openid-connect/token":
					client, secret, ok := req.BasicAuth()
					if !ok || client != c.ClientID || secret != c.ClientSecret || req.FormValue("code") != "code" ||
						oauth2.S256ChallengeFromVerifier(req.FormValue("code_verifier")) != challenge.Load() ||
						req.FormValue("redirect_uri") != origin+"/api/iam/v1/auth/federation/account-a/enterprise/callback" {
						http.Error(w, "unexpected exchange", 400)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "test", "token_type": "Bearer", "id_token": token.Load()})
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			c.TLSRoot = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			c.Issuer = server.URL + "/realms/a"
			r := registered(t, c)
			for j := 1; j <= 2; j++ {
				generation.Store(int32(j))
				destination, cookie, err := r.Start(iamv1.StartFederationRequest{AccountID: c.AccountID, ProviderID: c.ProviderID}, 9)
				if err != nil {
					t.Fatal(err)
				}
				u, _ := url.Parse(destination)
				nonce.Store(u.Query().Get("nonce"))
				challenge.Store(u.Query().Get("code_challenge"))
				if nonce.Load() == "" || challenge.Load() == "" || u.Query().Get("code_challenge_method") != "S256" {
					t.Fatal("incomplete challenge")
				}
				now := time.Now()
				claims := map[string]any{"iss": c.Issuer, "sub": "opaque", "aud": c.ClientID, "azp": c.ClientID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": nonce.Load()}
				k, id := key1, "first"
				issuer.Store(c.Issuer)
				if j == 2 {
					k, id = key2, "second"
					switch scenario {
					case "nonce":
						claims["nonce"] = "wrong"
					case "issuer":
						claims["iss"] = "other"
					case "audience":
						claims["aud"] = "other"
					case "authorized_party":
						claims["azp"] = "other"
					case "expired":
						claims["exp"] = now.Add(-time.Minute).Unix()
					case "wrong_callback_issuer":
						issuer.Store("other")
					}
				}
				signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", id))
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(claims)
				obj, err := signer.Sign(raw)
				if err != nil {
					t.Fatal(err)
				}
				jwt, err := obj.CompactSerialize()
				if err != nil {
					t.Fatal(err)
				}
				token.Store(jwt)
				values := url.Values{"state": {u.Query().Get("state")}, "code": {"code"}, "iss": {issuer.Load().(string)}}
				callback := func() error {
					req := httptest.NewRequest("GET", u.Query().Get("redirect_uri")+"?"+values.Encode(), nil)
					proof, err := r.Callback(context.Background(), req, c.AccountID, c.ProviderID, cookie, false)
					if err == nil && (proof.Subject != "opaque" || proof.Version != 9 || proof.Trust != r.sources[0].Trust) {
						t.Fatal("identity changed")
					}
					return err
				}
				if (callback() == nil) != (j == 1 || scenario == "valid") {
					t.Fatal("unexpected proof decision")
				}
				if callback() == nil {
					t.Fatal("replayed code")
				}
			}
		})
	}
}

func TestSAMLRequiresCorrelatedSignedPersistentSubject(t *testing.T) {
	c := registrationFor("SAML")
	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(41), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &signingKey.PublicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c.SigningCertificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	c.SigningKey = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(signingKey)}))
	c.IDPCertificate = base64.StdEncoding.EncodeToString(der)
	r := registered(t, c)
	p := r.providers[key{c.AccountID, c.ProviderID}]
	metadata, _ := url.Parse(c.Issuer)
	idp := &saml.IdentityProvider{Key: signingKey, Certificate: cert, MetadataURL: *metadata, SignatureMethod: dsig.RSASHA256SignatureMethod}
	for _, scenario := range []string{"valid", "wrong_issuer", "wrong_audience", "wrong_destination", "wrong_recipient", "wrong_request", "expired", "transient", "tampered"} {
		t.Run(scenario, func(t *testing.T) {
			dest, cookie, err := r.Start(iamv1.StartFederationRequest{AccountID: c.AccountID, ProviderID: c.ProviderID}, 7)
			if err != nil {
				t.Fatal(err)
			}
			urlIn, _ := url.Parse(dest)
			state := urlIn.Query().Get("RelayState")
			a := r.attempts[state]
			if a.requestID == "" || urlIn.Query().Get("Signature") == "" {
				t.Fatal("missing signed authentication request")
			}
			data := &saml.SubjectConfirmationData{Recipient: p.callback, InResponseTo: a.requestID, NotOnOrAfter: now.Add(time.Minute)}
			assertion := &saml.Assertion{ID: "id-test", Version: "2.0", IssueInstant: now, Issuer: saml.Issuer{Value: c.Issuer},
				Subject: &saml.Subject{NameID: &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "opaque-user"},
					SubjectConfirmations: []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer", SubjectConfirmationData: data}}},
				Conditions:      &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(time.Minute), AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: c.ClientID}}}},
				AuthnStatements: []saml.AuthnStatement{{AuthnInstant: now, SessionIndex: "session-1", AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}}}}}
			target := p.callback
			switch scenario {
			case "wrong_issuer":
				assertion.Issuer.Value = "https://other.example"
			case "wrong_audience":
				assertion.Conditions.AudienceRestrictions[0].Audience.Value = "foreign"
			case "wrong_destination":
				target = "https://other.example"
			case "wrong_recipient":
				data.Recipient = "https://other.example"
			case "wrong_request":
				data.InResponseTo = "id-another"
			case "expired":
				data.NotOnOrAfter = now.Add(-2 * time.Minute)
			case "transient":
				assertion.Subject.NameID.Format = string(saml.TransientNameIDFormat)
			}
			response := &saml.IdpAuthnRequest{IDP: idp, ACSEndpoint: &saml.IndexedEndpoint{Location: target}, Request: saml.AuthnRequest{ID: a.requestID}, Now: now, AssertionEl: assertion.Element()}
			if err := response.MakeResponse(); err != nil {
				t.Fatal(err)
			}
			doc := etree.NewDocument()
			doc.SetRoot(response.ResponseEl)
			xml, err := doc.WriteToBytes()
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "tampered" {
				xml = bytes.ReplaceAll(xml, []byte("opaque-user"), []byte("attacker"))
			}
			form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(xml)}, "RelayState": {state}}
			callback := func() error {
				req := httptest.NewRequest("POST", p.callback, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				proof, err := r.Callback(context.Background(), req, c.AccountID, c.ProviderID, cookie, false)
				if err == nil && (proof.Subject != "opaque-user" || proof.SessionIndex != "session-1") {
					t.Fatal("wrong identity")
				}
				return err
			}
			if (callback() == nil) != (scenario == "valid") {
				t.Fatal("unexpected signed response decision")
			}
			if callback() == nil {
				t.Fatal("replayed assertion")
			}
		})
	}
}
