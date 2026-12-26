package federation

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/url"
	"time"

	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

func (p *provider) configureSAML(c registration) error {
	if c.ClientSecret != "" || c.TLSRoot != "" {
		return denied
	}
	pair, err := tls.X509KeyPair([]byte(c.SigningCertificate), []byte(c.SigningKey))
	if err != nil {
		return denied
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return denied
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return denied
	}
	der, err := base64.StdEncoding.DecodeString(c.IDPCertificate)
	if err != nil {
		return denied
	}
	idp, err := x509.ParseCertificate(der)
	if err != nil || time.Now().Before(idp.NotBefore) || !time.Now().Before(idp.NotAfter) {
		return denied
	}
	if k, ok := idp.PublicKey.(*rsa.PublicKey); !ok || k.N.BitLen() < 2048 {
		return denied
	}
	acs, err := url.Parse(p.callback)
	if err != nil {
		return denied
	}
	slo, err := url.Parse(p.signedOut)
	if err != nil {
		return denied
	}
	endpoint := saml.Endpoint{Binding: saml.HTTPRedirectBinding, Location: c.Issuer + "/protocol/saml"}
	p.saml = &saml.ServiceProvider{EntityID: c.ClientID, AcsURL: *acs, SloURL: *slo, Key: key, Certificate: cert,
		KeyOnlySigns: true, SignatureMethod: dsig.RSASHA256SignatureMethod, AuthnNameIDFormat: saml.PersistentNameIDFormat,
		IDPMetadata: &saml.EntityDescriptor{EntityID: c.Issuer, IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{SingleLogoutServices: []saml.Endpoint{endpoint}}, SingleSignOnServices: []saml.Endpoint{endpoint}}}},
		IDPCertificate: &c.IDPCertificate, MaxIssueDelay: 5 * time.Minute, MaxClockSkew: time.Minute, LimitRelayStateLength: true, RejectUnknownConditions: true, RejectCBCEncryption: true}
	return nil
}

func (a *attempt) samlRedirect(state string, login *identityaccess.FederationLogin) (string, error) {
	sp := a.provider.saml
	if !time.Now().Before(sp.Certificate.NotAfter) {
		return "", denied
	}
	if login != nil {
		req, err := sp.MakeLogoutRequest(sp.GetSLOBindingLocation(saml.HTTPRedirectBinding), login.Subject, saml.WithSessionIndex(login.SessionIndex))
		if err != nil {
			return "", denied
		}
		a.requestID = req.ID
		u, err := sp.RedirectLogoutRequestURL(req, state)
		if err != nil {
			return "", denied
		}
		return u.String(), nil
	}
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", denied
	}
	a.requestID = req.ID
	u, err := req.Redirect(state, sp)
	if err != nil {
		return "", denied
	}
	return u.String(), nil
}

func (a *attempt) samlResponse(r *http.Request) (string, string, error) {
	sp := a.provider.saml
	if r.Form.Get("SAMLResponse") == "" || r.Form.Has("SAMLart") || r.Form.Has("SAMLRequest") {
		return "", "", denied
	}
	if a.logout {
		_, err := sp.ParseLogoutResponse(r, []string{a.requestID})
		return "", "", err
	}
	xml, err := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLResponse"))
	if err != nil || len(xml) > 256*1024 {
		return "", "", denied
	}
	defer clear(xml)
	// Never use an untrusted forwarded host for Recipient or Destination.
	assertion, err := sp.ParseXMLResponse(xml, []string{a.requestID}, sp.AcsURL)
	if err != nil || assertion == nil || assertion.Issuer.Value != a.provider.source.Issuer ||
		assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Format != string(saml.PersistentNameIDFormat) ||
		len(assertion.Subject.SubjectConfirmations) != 1 || len(assertion.AuthnStatements) != 1 || assertion.Conditions == nil ||
		len(assertion.Conditions.AudienceRestrictions) != 1 {
		return "", "", denied
	}
	audiences := assertion.Conditions.AudienceRestrictions[0].AllAudiences()
	if len(audiences) != 1 || audiences[0].Value != sp.EntityID {
		return "", "", denied
	}
	sc := assertion.Subject.SubjectConfirmations[0]
	data := sc.SubjectConfirmationData
	if sc.Method != "urn:oasis:names:tc:SAML:2.0:cm:bearer" || data == nil || data.InResponseTo != a.requestID || data.Recipient != sp.AcsURL.String() || !time.Now().Before(data.NotOnOrAfter) {
		return "", "", denied
	}
	auth := assertion.AuthnStatements[0]
	if auth.SessionIndex == "" || auth.SessionNotOnOrAfter != nil && !time.Now().Before(*auth.SessionNotOnOrAfter) {
		return "", "", denied
	}
	return assertion.Subject.NameID.Value, auth.SessionIndex, nil
}
