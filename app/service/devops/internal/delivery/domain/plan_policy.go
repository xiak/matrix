package domain

import (
	"encoding/json"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var ErrInvalidPlanPolicy = errors.New("invalid release plan limits")
var ErrPlanPolicyMissing = errors.New("release plan limits not found")
var ErrPlanPolicyConflict = errors.New("release plan limits changed")

// The project may narrow the release plan bounds. Neither setting affects
// who can approve, whether the graph requires a plan, or the evidence gates.
type PlanLimits struct {
	MaxRequirements  int `json:"maxRequirements"`
	MaxWindowMinutes int `json:"maxWindowMinutes"`
}

const MaximumPlanMinutes = 24 * 60

func PlatformPlanLimits() PlanLimits {
	return PlanLimits{MaxRequirements: MaximumPlannedRequirements, MaxWindowMinutes: MaximumPlanMinutes}
}

func (l PlanLimits) Valid() bool {
	return l.MaxRequirements > 0 && l.MaxRequirements <= MaximumPlannedRequirements &&
		l.MaxWindowMinutes > 0 && l.MaxWindowMinutes <= MaximumPlanMinutes
}

func (l PlanLimits) Allows(count int, opens, closes time.Time) bool {
	return l.Valid() && count > 0 && count <= l.MaxRequirements && l.allowsWindow(opens, closes)
}

func (l PlanLimits) allowsWindow(opens, closes time.Time) bool {
	return opens.Before(closes) && closes.Sub(opens) <= time.Duration(l.MaxWindowMinutes)*time.Minute
}

// PlanPolicy is the non-sensitive input to a planned batch. Its checksum is
// bound to the project even when two projects choose identical limits.
type PlanPolicy struct {
	Version uint64     `json:"version"`
	Digest  string     `json:"digest"`
	Limits  PlanLimits `json:"limits"`
}

func NewPlanPolicy(tenant devops.TenantID, project devops.ResourceID, version uint64, limits PlanLimits) PlanPolicy {
	raw, _ := json.Marshal(struct {
		Schema  string
		Tenant  devops.TenantID
		Project devops.ResourceID
		Version uint64
		Limits  PlanLimits
	}{"release-plan-limits/v1", tenant, project, version, limits})
	return PlanPolicy{Version: version, Limits: limits, Digest: ContentDigest(raw)}
}

func (p PlanPolicy) ValidFor(tenant devops.TenantID, project devops.ResourceID) bool {
	return p.Version <= devops.MaximumContractInteger && p.Limits.Valid() && (p.Version > 0 || p.Limits == PlatformPlanLimits()) &&
		p == NewPlanPolicy(tenant, project, p.Version, p.Limits)
}

type PlanPolicyCommand struct {
	Action         string      `json:"action"`
	Expected       *uint64     `json:"expectedVersion"`
	ExpectedDigest string      `json:"expectedDigest"`
	Limits         *PlanLimits `json:"limits,omitempty"`
	Restore        *uint64     `json:"restoreVersion,omitempty"`
	Reason         string      `json:"reason"`
}

func (c PlanPolicyCommand) Validate() error {
	if c.Expected == nil || *c.Expected >= devops.MaximumContractInteger ||
		devops.ValidateDigest("expectedDigest", c.ExpectedDigest) != nil || !validProjectText(c.Reason, 240, false) {
		return ErrInvalidPlanPolicy
	}
	switch c.Action {
	case "ACTIVATE":
		if c.Limits != nil && c.Limits.Valid() && c.Restore == nil {
			return nil
		}
	case "RESTORE":
		if c.Limits == nil && c.Restore != nil && *c.Restore < *c.Expected {
			return nil
		}
	}
	return ErrInvalidPlanPolicy
}

func (p PlanPolicy) Revise(tenant devops.TenantID, project devops.ResourceID, c PlanPolicyCommand, prior *PlanPolicy) (PlanPolicy, error) {
	if c.Validate() != nil || !p.ValidFor(tenant, project) {
		return PlanPolicy{}, ErrInvalidPlanPolicy
	}
	if *c.Expected != p.Version || c.ExpectedDigest != p.Digest {
		return PlanPolicy{}, ErrPlanPolicyConflict
	}
	var limits PlanLimits
	if c.Restore != nil {
		if prior == nil || prior.Version != *c.Restore || !prior.ValidFor(tenant, project) {
			return PlanPolicy{}, ErrPlanPolicyConflict
		}
		limits = prior.Limits
	} else {
		limits = *c.Limits
	}
	if limits == p.Limits {
		return PlanPolicy{}, ErrPlanPolicyConflict
	}
	return NewPlanPolicy(tenant, project, p.Version+1, limits), nil
}
