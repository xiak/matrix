package mainline

import (
	"context"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type DutyRecord struct {
	Decision                 domain.DutyDecision
	Basis                    domain.DutyBasis
	KeyDigest, RequestDigest string
	Decisions                []string
	Evidence                 map[string]string
}

type DutyView struct {
	domain.DutyKey
	domain.DutyBasis
	Version       uint64               `json:"version"`
	ObservedAt    time.Time            `json:"observedAt"`
	ActiveStatus  string               `json:"activeStatus"`
	PendingStatus string               `json:"pendingStatus"`
	Decision      *domain.DutyDecision `json:"decision,omitempty"`
	Actors        []port.ProjectActor  `json:"actors,omitempty"`
}

func DutyPermission(action string) iam.Action {
	switch action {
	case "REQUEST", "ACCEPT", "WITHDRAW":
		return iam.ActionDevOpsIntegrationDuty
	case "ASSIGN", "CANCEL", "END":
		return iam.ActionDevOpsIntegrationAssign
	}
	return ""
}

func dutyBasis(ctx context.Context, tx Transaction, k domain.DutyKey) (domain.DutyBasis, error) {
	rec, err := tx.PlanPolicy(ctx, k.Project, nil, "")
	if err != nil {
		return domain.DutyBasis{}, err
	}
	policy := rec.Revision
	if policy.Scope != k.Scope || policy.Project != k.Project || !policy.ValidFor(k.Scope.TenantID, k.Project) {
		return domain.DutyBasis{}, domain.ErrPublicationDenied
	}
	limit := policy.Limits.MaxRequirements
	heads, err := tx.Requirements(ctx, "", RequirementFilter{Release: k.Release}, limit+1)
	if err != nil {
		return domain.DutyBasis{}, err
	}
	return k.Basis(heads, limit)
}

// Historical views report the recorded membership and the clock at the
// decision. Live views include changes since the last duty action.
func (l Ledger) ReleaseDuty(ctx context.Context, credential string, k domain.DutyKey, a port.Authorization, version uint64, authorize ProjectAuthorization) (DutyView, error) {
	var out DutyView
	if !k.Valid() || version > devops.MaximumContractInteger {
		return out, domain.ErrInvalidRequirement
	}
	if k.Scope.TenantID != a.TenantID {
		return out, domain.ErrPublicationDenied
	}
	if _, err := requirementAccess(a, k.Project, authorize); err != nil {
		return out, err
	}
	var rec DutyRecord
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		var err error
		rec, err = tx.DutyRecord(ctx, k, version, "")
		if err != nil {
			return err
		}
		d := rec.Decision
		if version != 0 && d.Version == 0 {
			return domain.ErrRequirementMissing
		}
		if d.DutyKey != k || version != 0 && version != d.Version {
			return domain.ErrPublicationDenied
		}
		out = DutyView{DutyKey: k, Version: d.Version}
		if d.Version != 0 {
			out.Decision = &rec.Decision
		}
		if version != 0 {
			out.ObservedAt, out.DutyBasis = d.RecordedAt, rec.Basis
		} else {
			out.ObservedAt = now.UTC()
			out.DutyBasis, err = dutyBasis(ctx, tx, k)
			if err != nil {
				return err
			}
		}
		out.ActiveStatus, out.PendingStatus = d.Status(out.ObservedAt, out.DutyBasis)
		return nil
	})
	if err != nil {
		return DutyView{}, err
	}
	if d := out.Decision; d != nil {
		ids := []string{d.Actor}
		for _, term := range []*domain.DutyTerm{d.Active, d.Pending} {
			if term != nil {
				ids = append(ids, term.User, term.AssignedBy)
			}
		}
		out.Actors = a.ProjectActorNames(ctx, l.Actors, credential, rec.Evidence, ids...)
	}
	return out, nil
}

func (l Ledger) DecideDuty(ctx context.Context, project devops.ResourceID, a port.Authorization, c domain.DutyCommand, key string, authorize ProjectAuthorization) (domain.DutyDecision, error) {
	var out domain.DutyDecision
	k := domain.DutyKey{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Release: c.Release, Channel: c.Channel}
	if !k.Valid() || !c.Valid() || key == "" {
		return out, domain.ErrInvalidRequirement
	}
	if l.SalesClosed && c.NeedsBasis() {
		return out, domain.ErrPublicationDenied
	}
	read, err := requirementAccess(a, project, authorize)
	if err != nil {
		return out, err
	}
	act, err := authorize.require(a, DutyPermission(c.Action), iam.ResourceDevOpsProject, project)
	if err != nil {
		return out, err
	}
	decisions := []string{a.DecisionID, read.DecisionID, act.DecisionID}
	if err := distinctDecisions(decisions); err != nil {
		return out, err
	}
	raw, _ := json.Marshal(c)
	hash, request := domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		rec, err := tx.DutyRecord(ctx, k, 0, hash)
		if err != nil {
			return err
		}
		if rec.Decision.DutyKey != k {
			return domain.ErrPublicationDenied
		}
		if rec.KeyDigest != "" {
			if rec.KeyDigest != hash || rec.RequestDigest != request || rec.Decision.Actor != a.Subject.ID {
				return domain.ErrRequirementConflict
			}
			out = rec.Decision
			return nil
		}
		b, err := dutyBasis(ctx, tx, k)
		if err != nil {
			return err
		}
		out, err = rec.Decision.Apply(a.Subject, c, b, now)
		if err != nil {
			return err
		}
		return tx.SaveDutyRecord(ctx, DutyRecord{Decision: out, Basis: b, Decisions: decisions, KeyDigest: hash, RequestDigest: request})
	})
	if err != nil {
		return domain.DutyDecision{}, err
	}
	return out, nil
}
