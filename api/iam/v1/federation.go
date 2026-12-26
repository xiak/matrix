package iamv1

import "regexp"

var providerIDPattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func ValidProviderID(id string) bool {
	return providerIDPattern.MatchString(id) && id != "start" && id != "logout"
}

// Federation identifies how a session was authenticated. External subjects,
// IdP session indices and upstream tokens are not browser session attributes.
type Federation struct {
	ProviderID string `json:"providerId"`
	Protocol   string `json:"protocol"`
}

type FederationBinding struct {
	Subject string      `json:"subject"`
	UserID  PrincipalID `json:"userId"`
}

type FederationProvider struct {
	ProviderID  string              `json:"providerId"`
	Protocol    string              `json:"protocol"`
	DisplayName string              `json:"displayName"`
	Issuer      string              `json:"issuer"`
	Enabled     bool                `json:"enabled"`
	Version     uint64              `json:"version"`
	Bindings    []FederationBinding `json:"bindings"`
}

type FederationSettings struct {
	Providers []FederationProvider `json:"providers"`
}

type SetFederationRequest struct {
	RequestID       string              `json:"requestId"`
	ExpectedVersion uint64              `json:"expectedVersion"`
	Enabled         bool                `json:"enabled"`
	Bindings        []FederationBinding `json:"bindings"`
}

type StartFederationRequest struct {
	AccountID  AccountID `json:"accountId"`
	ProviderID string    `json:"providerId"`
}

type FederationRedirect struct {
	RedirectURL string `json:"redirectUrl"`
}
