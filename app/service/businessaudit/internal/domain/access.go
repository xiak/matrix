package domain

import "slices"

type Permission string

const (
	LinkIdentity    Permission = "bind"
	InspectEvidence Permission = "read"
	RequestExport   Permission = "export"
	ApproveExport   Permission = "approve"
)

type Grant struct {
	Subject     string       `json:"subject"`
	Permissions []Permission `json:"permissions"`
}

// Subject names alone do not identify a member. A provider transition or a
// revocation invalidates cursors, outstanding jobs and download capabilities.
type Principal struct {
	Issuer     string `json:"issuer"`
	Enterprise string `json:"enterprise"`
	Subject    string `json:"subject"`
	Binding    string `json:"binding"`
	Version    int64  `json:"version"`
}

func (g Grant) Valid() bool {
	if !ValidID(g.Subject) || len(g.Permissions) == 0 {
		return false
	}
	for _, p := range g.Permissions {
		if p != LinkIdentity && p != InspectEvidence && p != RequestExport && p != ApproveExport {
			return false
		}
	}
	return true
}
func (g Grant) Permits(p Principal, action Permission) bool {
	return g.Subject == p.Subject && slices.Contains(g.Permissions, action)
}
