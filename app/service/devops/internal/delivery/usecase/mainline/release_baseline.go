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

type BaselineRecord struct {
	Baseline                 domain.SourceBaseline
	KeyDigest, RequestDigest string
	Decisions                []string
}

func (l Ledger) ReleaseBaseline(ctx context.Context, k domain.DutyKey, a port.Authorization, version uint64, authorize ProjectAuthorization) (domain.SourceBaseline, error) {
	var zero domain.SourceBaseline
	if !k.Valid() || version > devops.MaximumContractInteger {
		return zero, domain.ErrInvalidRequirement
	}
	if k.Scope.TenantID != a.TenantID {
		return zero, domain.ErrPublicationDenied
	}
	access, err := requirementAccess(a, k.Project, authorize)
	if err != nil {
		return zero, err
	}
	var rec BaselineRecord
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var e error
		rec, e = tx.BaselineRecord(ctx, k, version, "")
		return e
	})
	if err != nil {
		return zero, err
	}
	b := rec.Baseline
	if b.DutyKey != k {
		return zero, domain.ErrPublicationDenied
	}
	if version != 0 && b.Version == 0 {
		return zero, domain.ErrRequirementMissing
	}
	if version != 0 && version != b.Version {
		return zero, domain.ErrPublicationDenied
	}
	if b.Version == 0 {
		return domain.SourceBaseline{DutyKey: k}, nil
	}
	if err := authorizeBaseline(b, a, access, authorize); err != nil {
		return zero, err
	}
	return b, nil
}

// Both history and an equal replay are scoped by the stored sources. Do
// not look up the current requirement to decide which grants to inspect.
func authorizeBaseline(b domain.SourceBaseline, a, access port.Authorization, authorize ProjectAuthorization) error {
	if !b.Valid() {
		return domain.ErrPublicationDenied
	}
	inputs := make([]domain.IntegrationInput, len(b.Report.Items))
	for n, item := range b.Report.Items {
		inputs[n].Change = item.RequirementChange
		inputs[n].Binding = item.Binding
		inputs[n].Probe.Binding.SourceConnectionID = b.Connections[n]
	}
	var ids integrationDecisions
	return ids.check(a, access, b.Project, authorize, inputs, nil, false)
}

func (l Ledger) SealRelease(ctx context.Context, project devops.ResourceID, a port.Authorization, authorize ProjectAuthorization, c domain.SealCommand, key string) (domain.SourceBaseline, error) {
	if !c.Valid() || key == "" {
		return domain.SourceBaseline{}, domain.ErrInvalidRequirement
	}
	if l.SalesClosed {
		return domain.SourceBaseline{}, domain.ErrPublicationDenied
	}
	raw, _ := json.Marshal(c)
	q := releaseRequest{seal: &c, reconcile: c.ReportDigest, key: domain.ContentDigest([]byte(key)), request: domain.ContentDigest(raw)}
	out, err := l.assessRelease(ctx, project, c.Release, a, authorize, q)
	return out.baseline, err
}

func (ids *integrationDecisions) sealRights(a port.Authorization, project devops.ResourceID, authorize ProjectAuthorization) error {
	for _, action := range []iam.Action{iam.ActionDevOpsIntegrationDuty, iam.ActionDevOpsIntegrationSeal} {
		v, err := authorize.require(a, action, iam.ResourceDevOpsProject, project)
		if err != nil {
			return err
		}
		*ids = append(*ids, v.DecisionID)
	}
	return distinctDecisions(*ids)
}

func (q releaseRequest) sealContext(ctx context.Context, tx Transaction, s domain.IntegrationSet, actor devops.SubjectRef) (BaselineRecord, domain.DutyDecision, error) {
	k := domain.DutyKey{Scope: s.Scope, Project: s.Project, Release: s.Release, Channel: q.seal.Channel}
	rec, err := tx.BaselineRecord(ctx, k, 0, q.key)
	var d domain.DutyDecision
	if err != nil {
		return rec, d, err
	}
	prior := rec.Baseline
	if prior.DutyKey != k || prior.Version != 0 && !prior.Valid() {
		return rec, d, domain.ErrPublicationDenied
	}
	if rec.KeyDigest != "" {
		if rec.KeyDigest != q.key || rec.RequestDigest != q.request || prior.Actor != actor.ID || prior.Version != *q.seal.Expected+1 {
			return rec, d, ErrStale
		}
		return rec, d, nil
	}
	duty, err := tx.DutyRecord(ctx, k, 0, "")
	if err != nil {
		return rec, d, err
	}
	return rec, duty.Decision, nil
}

func (q releaseRequest) sealReviewed(ctx context.Context, tx Transaction, s domain.IntegrationSet, actor devops.SubjectRef, r domain.ReleaseIntegration, ids []string) (domain.SourceBaseline, error) {
	rec, d, err := q.sealContext(ctx, tx, s, actor)
	if err != nil {
		return domain.SourceBaseline{}, err
	}
	// A concurrent equal write can be read on retry with its original ACL.
	if rec.KeyDigest != "" {
		return domain.SourceBaseline{}, ErrStale
	}
	b, err := s.Seal(*q.seal, rec.Baseline, d, actor, r)
	if err != nil {
		return domain.SourceBaseline{}, err
	}
	return b, tx.SaveBaseline(ctx, BaselineRecord{Baseline: b, KeyDigest: q.key, RequestDigest: q.request, Decisions: ids})
}
