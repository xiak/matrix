package mainline

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Implementations only reach installation-owned read routes. A missing
// adapter or failed lookup is not a positive assessment.
type IntegrationReader interface {
	ObserveMerge(context.Context, domain.MergeProbe) (domain.MergeObservation, error)
}

// The recorded observations and IAM decisions stay in the ledger. The
// client receives only its immutable business receipt or the live report.
type IntegrationRecord struct {
	Decision                 domain.IntegrationDecision
	Evidence                 []domain.IntegrationItem
	Decisions                []string
	KeyDigest, RequestDigest string
}

func IntegrationPermission(action string) iam.Action {
	switch action {
	case "SUBMIT", "CANCEL":
		return iam.ActionDevOpsRequirementEdit
	case "APPROVE", "RETURN":
		return iam.ActionDevOpsRequirementReview
	}
	return ""
}

func (l Ledger) Integration(ctx context.Context, project devops.ResourceID, id string, version uint64, a port.Authorization, authorize ProjectAuthorization) (domain.IntegrationReview, error) {
	view, _, err := l.integration(ctx, project, id, version, a, authorize, nil, "")
	return view, err
}

func (l Ledger) DecideIntegration(ctx context.Context, project devops.ResourceID, id string, a port.Authorization, authorize ProjectAuthorization, c domain.IntegrationCommand, key string) (domain.IntegrationDecision, error) {
	if !c.Valid() || key == "" {
		return domain.IntegrationDecision{}, domain.ErrInvalidRequirement
	}
	if l.SalesClosed {
		return domain.IntegrationDecision{}, domain.ErrPublicationDenied
	}
	_, receipt, err := l.integration(ctx, project, id, c.RequirementVersion, a, authorize, &c, key)
	return receipt, err
}

func (l Ledger) integration(ctx context.Context, project devops.ResourceID, id string, version uint64, a port.Authorization, authorize ProjectAuthorization, c *domain.IntegrationCommand, key string) (domain.IntegrationReview, domain.IntegrationDecision, error) {
	var none domain.IntegrationReview
	var empty domain.IntegrationDecision
	if !domain.ValidRequirementID(id) || version == 0 || version > devops.MaximumContractInteger {
		return none, empty, domain.ErrInvalidRequirement
	}
	access, err := requirementAccess(a, project, authorize)
	if err != nil {
		return none, empty, err
	}
	var hash, request string
	if c != nil {
		raw, e := json.Marshal(c)
		if e != nil {
			return none, empty, e
		}
		hash, request = domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
	}
	var r domain.Requirement
	var at time.Time
	var prior IntegrationRecord
	snapshot := func(tx Transaction, now time.Time) ([]domain.IntegrationInput, error) {
		rec, e := tx.Requirement(ctx, id, 0, "")
		if e != nil {
			return nil, e
		}
		v := rec.Item
		if v.Scope.TenantID != a.TenantID || v.Project != project || v.ID != id {
			return nil, domain.ErrPublicationDenied
		}
		if v.Version == 0 {
			return nil, domain.ErrRequirementMissing
		}
		if v.Version != version || len(v.Changes) < 1 || len(v.Changes) > 8 || c != nil && v.State != "REVIEWED" {
			return nil, domain.ErrRequirementConflict
		}
		current, e := tx.IntegrationRecord(ctx, v, hash)
		if e != nil {
			return nil, e
		}
		if r.Version != 0 && (r.State != v.State || r.Owner != v.Owner || r.Release != v.Release || !slices.Equal(r.Changes, v.Changes) ||
			current.Decision != prior.Decision || current.KeyDigest != prior.KeyDigest || current.RequestDigest != prior.RequestDigest) {
			return nil, ErrStale
		}
		r, at, prior = v, now, current
		return tx.IntegrationInputs(ctx, r.Changes)
	}
	var inputs []domain.IntegrationInput
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		var e error
		inputs, e = snapshot(tx, now)
		return e
	})
	if err != nil {
		return none, empty, err
	}
	// Authorize the whole selection before making even one provider call.
	// Shared connections cost one decision per distinct action and resource.
	type permission struct {
		action iam.Action
		kind   iam.ResourceKind
		id     devops.ResourceID
	}
	decisions := map[string]bool{a.DecisionID: true, access.DecisionID: true}
	ids := []string{a.DecisionID, access.DecisionID}
	unique := func(d port.Authorization, err error) error {
		if err != nil {
			return err
		}
		if decisions[d.DecisionID] {
			return port.ErrAuthorizationUnavailable
		}
		decisions[d.DecisionID] = true
		ids = append(ids, d.DecisionID)
		return nil
	}
	if a.DecisionID == access.DecisionID {
		return none, empty, port.ErrAuthorizationUnavailable
	}
	check := func() error {
		if c != nil {
			if e := unique(authorize.require(a, IntegrationPermission(c.Action), iam.ResourceDevOpsProject, project)); e != nil {
				return e
			}
		}
		seen := make(map[permission]bool)
		for _, v := range inputs {
			for _, p := range []permission{
				{iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, v.Change.Pipeline},
				{iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, v.Change.Run},
				{iam.ActionDevOpsRepositoryBindingRead, iam.ResourceRepositoryBinding, v.Binding},
				{iam.ActionDevOpsSourceConnectionRead, iam.ResourceSourceConnection, v.Probe.Binding.SourceConnectionID},
			} {
				if seen[p] {
					continue
				}
				if err := unique(authorize.require(a, p.action, p.kind, p.id)); err != nil {
					return err
				}
				seen[p] = true
			}
		}
		return nil
	}
	if err = check(); err != nil {
		return none, empty, err
	}
	if prior.KeyDigest != "" {
		if c == nil || prior.KeyDigest != hash || prior.RequestDigest != request {
			return none, empty, ErrStale
		}
		return none, prior.Decision, nil
	}
	observe := c == nil || c.Action == "SUBMIT" || c.Action == "APPROVE"
	items := make([]domain.IntegrationItem, len(inputs))
	// At most eight reads, no database connection held across an external
	// call. Every worker owns one slot, including on timeout.
	window, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	queried := false
	for n, v := range inputs {
		item := v.Item()
		if !observe || item.Status != "" || l.IntegrationReader == nil {
			items[n] = v.Assess(domain.MergeObservation{})
			continue
		}
		queried = true
		wg.Go(func() {
			current, e := l.IntegrationReader.ObserveMerge(window, v.Probe)
			if e != nil || window.Err() != nil {
				current = domain.MergeObservation{}
			}
			items[n] = v.Assess(current)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return none, empty, ctx.Err()
	}
	if queried {
		// A permission loss, a replacement requirement or a new webhook while
		// observing cannot be hidden by an older favorable provider response.
		if err = unique(authorize.require(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)); err != nil {
			return none, empty, err
		}
		if err = unique(requirementAccess(a, project, authorize)); err != nil {
			return none, empty, err
		}
		if err = check(); err != nil {
			return none, empty, err
		}
	}
	var view domain.IntegrationReview
	var receipt domain.IntegrationDecision
	finish := func(tx Transaction, now time.Time) error {
		if tx != nil {
			current, e := snapshot(tx, now)
			if e != nil {
				return e
			}
			if !slices.Equal(inputs, current) {
				return ErrStale
			}
		}
		var e error
		view, e = r.Integration(items, at)
		if e != nil {
			return e
		}
		var last *domain.IntegrationDecision
		if prior.Decision.Version != 0 {
			last = &prior.Decision
		}
		if e = view.Resume(r, inputs, last); e != nil {
			return e
		}
		if c == nil {
			return nil
		}
		receipt, e = view.Decide(r, a.Subject, *c)
		if e != nil {
			return e
		}
		rec := IntegrationRecord{Decision: receipt, Decisions: ids, KeyDigest: hash, RequestDigest: request}
		if observe {
			rec.Evidence = items
		}
		return tx.SaveIntegrationRecord(ctx, rec)
	}
	if queried || c != nil {
		err = l.Store.WithinMainline(ctx, a, finish)
	} else {
		err = finish(nil, at)
	}
	if err != nil {
		return none, empty, err
	}
	return view, receipt, nil
}
