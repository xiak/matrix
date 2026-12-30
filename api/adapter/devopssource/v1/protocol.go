// Package devopssourcev1 declares reviewed source protocols. A connection
// selects one version. It cannot declare or extend its own permissions.
package devopssourcev1

import (
	"regexp"
	"slices"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

const (
	GiteaAdapterID devopsv1.ResourceID = "source-adapter-gitea-v1"
	GiteaEvent                         = "X-Gitea-Event"
	GiteaDelivery                      = "X-Gitea-Delivery"
	GiteaSignature                     = "X-Gitea-Signature"
	GiteaRelayPath                     = "/gitea"
)

// These are independent admission decisions. In particular, an inbound
// webhook or a read-only source does not authorize a check write.
type protocol struct {
	relayPath          string
	required           []string // Canonical MIME names for this webhook only.
	managedRepository  *regexp.Regexp
	numericCheckStatus bool
}

type sourceProtocols map[devopsv1.ResourceID]protocol

var protocols = sourceProtocols{
	devopsv1.GitLabAdapterID: {numericCheckStatus: true},
	GiteaAdapterID: {
		relayPath:          GiteaRelayPath,
		required:           []string{GiteaEvent, GiteaDelivery, GiteaSignature},
		managedRepository:  regexp.MustCompile(`^[1-9][0-9]{0,17}$`),
		numericCheckStatus: true,
	},
}

// ManagedRepository checks the provider's stable repository ID without
// parsing it as a machine integer or assuming anything about other sources.
func ManagedRepository(adapter, repository devopsv1.ResourceID) bool {
	return protocols.managed(adapter, repository)
}

func (p sourceProtocols) managed(adapter, repository devopsv1.ResourceID) bool {
	rule := p[adapter].managedRepository
	return rule != nil && rule.MatchString(string(repository))
}

// CheckReporterIDs returns a fresh, deterministic list for worker assembly
// and storage. Other status formats require a separate receipt contract.
func CheckReporterIDs() []devopsv1.ResourceID {
	return protocols.checkReporters()
}

func (p sourceProtocols) checkReporters() []devopsv1.ResourceID {
	var ids []devopsv1.ResourceID
	for id, rule := range p {
		if rule.numericCheckStatus {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}
