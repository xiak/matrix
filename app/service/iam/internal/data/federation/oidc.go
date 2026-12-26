package federation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const oidcPath = "/protocol/openid-connect/"

func (p *provider) configureOIDC(c registration) error {
	if len(c.ClientSecret) < 16 || len(c.ClientSecret) > 512 || c.SigningCertificate != "" || c.SigningKey != "" || c.IDPCertificate != "" {
		return denied
	}
	var roots *x509.CertPool
	if c.TLSRoot != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(c.TLSRoot)) {
			return denied
		}
	}
	p.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, MaxResponseHeaderBytes: 32768, IdleConnTimeout: 60 * time.Second}, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := c.Issuer + oidcPath
	p.oauth = oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: p.callback, Scopes: []string{oidc.ScopeOpenID},
		Endpoint: oauth2.Endpoint{AuthURL: base + "auth", TokenURL: base + "token", AuthStyle: oauth2.AuthStyleInHeader}}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), p.client), base+"certs")
	p.verifier = oidc.NewVerifier(c.Issuer, keys, &oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256}})
	return nil
}

func (a *attempt) oidcRedirect(state string) string {
	p := a.provider
	if a.logout {
		return p.source.Issuer + oidcPath + "logout?" + url.Values{"client_id": {p.oauth.ClientID}, "post_logout_redirect_uri": {p.signedOut}, "state": {state}}.Encode()
	}
	a.nonce = randomID()
	a.verifier = oauth2.GenerateVerifier()
	return p.oauth.AuthCodeURL(state, oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier))
}

func (a *attempt) oidcResponse(ctx context.Context, form url.Values) (string, error) {
	p := a.provider
	code := form.Get("code")
	if code == "" || len(code) > 4096 || form.Get("iss") != p.source.Issuer {
		return "", denied
	}
	tok, err := p.oauth.Exchange(oidc.ClientContext(ctx, p.client), code, oauth2.VerifierOption(a.verifier))
	if err != nil {
		return "", denied
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || len(raw) > 65536 {
		return "", denied
	}
	id, err := p.verifier.Verify(oidc.ClientContext(ctx, p.client), raw)
	if err != nil || id.Nonce != a.nonce || len(id.Audience) != 1 || id.IssuedAt.Before(a.expires.Add(-6*time.Minute)) || id.IssuedAt.After(time.Now().Add(time.Minute)) {
		return "", denied
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
	}
	if id.Claims(&claims) != nil || claims.AuthorizedParty != p.oauth.ClientID {
		return "", denied
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(tok.AccessToken) != nil {
		return "", denied
	}
	return id.Subject, nil
}
