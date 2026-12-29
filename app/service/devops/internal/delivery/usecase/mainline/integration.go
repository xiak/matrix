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
	Provenance               *domain.ExecutionProvenance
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
		if !current.Provenance.Matches(current.Decision, v.Changes) {
			return nil, domain.ErrRequirementConflict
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
	var ids integrationDecisions
	if err = ids.check(a, access, project, authorize, inputs, c, false); err != nil {
		return none, empty, err
	}
	if prior.KeyDigest != "" {
		if c == nil || prior.KeyDigest != hash || prior.RequestDigest != request {
			return none, empty, ErrStale
		}
		return none, prior.Decision, nil
	}
	observe := c == nil || c.Action == "SUBMIT" || c.Action == "APPROVE"
	items, _, queried := l.observeIntegration(ctx, inputs, observe, false)
	if ctx.Err() != nil {
		return none, empty, ctx.Err()
	}
	if queried {
		if err = ids.check(a, access, project, authorize, inputs, c, false); err != nil {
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
		view.Provenance = prior.Provenance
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
			view.Workflow = view.AdmissionWorkflow(r.State)
			return nil
		}
		// Read only the selected, individually authorized runs in this
		// transaction. The client cannot submit a result or select a checker.
		if c.Action == "SUBMIT" {
			if view.Admission == nil || !view.Admission.CanSubmit || *c.Expected != prior.Decision.Version || c.Basis != view.Admission.Basis {
				return domain.ErrRequirementConflict
			}
			facts := make([]domain.ExecutionOrigin, len(r.Changes))
			for i, link := range r.Changes {
				facts[i], e = tx.ExecutionOrigin(ctx, link)
				if e != nil {
					return e
				}
			}
			view.Provenance, e = domain.IssueProvenance(r.Changes, *c.Expected+1, c.Basis, view.ObservedAt, facts)
			if e != nil {
				return e
			}
		}
		receipt, e = view.Decide(r, a.Subject, *c)
		if e != nil {
			return e
		}
		rec := IntegrationRecord{Decision: receipt, Provenance: view.Provenance, Decisions: ids, KeyDigest: hash, RequestDigest: request}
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

// Remember all IAM decisions across both passes. A provider read can take
// seconds, so recheck the whole set against the original account and scope.
type integrationDecisions []string

func (decisions *integrationDecisions) check(a, access port.Authorization, project devops.ResourceID, authorize ProjectAuthorization, inputs []domain.IntegrationInput, c *domain.IntegrationCommand, joint bool) error {
	// Authorize the whole selection before making even one provider call.
	// Shared connections cost one decision per distinct action and resource.
	type permission struct {
		action iam.Action
		kind   iam.ResourceKind
		id     devops.ResourceID
	}
	ids := *decisions
	unique := func(d port.Authorization, err error) error {
		if err != nil {
			return err
		}
		if slices.Contains(ids, d.DecisionID) {
			return port.ErrAuthorizationUnavailable
		}
		ids = append(ids, d.DecisionID)
		return nil
	}
	if len(ids) == 0 {
		if e := unique(a, nil); e != nil {
			return e
		}
		if e := unique(access, nil); e != nil {
			return e
		}
	} else {
		if e := unique(authorize.require(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)); e != nil {
			return e
		}
		if e := unique(requirementAccess(a, project, authorize)); e != nil {
			return e
		}
	}
	if c != nil {
		if e := unique(authorize.require(a, IntegrationPermission(c.Action), iam.ResourceDevOpsProject, project)); e != nil {
			return e
		}
	}
	if joint {
		if e := unique(authorize.require(a, iam.ActionDevOpsIntegrationTest, iam.ResourceDevOpsProject, project)); e != nil {
			return e
		}
		for _, v := range inputs {
			if e := unique(authorize.require(a, iam.ActionDevOpsRunReplay, iam.ResourcePipelineRun, v.Change.Run)); e != nil {
				return e
			}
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
	*decisions = ids
	return nil
}

func (l Ledger) observeIntegration(ctx context.Context, inputs []domain.IntegrationInput, observe, reconcile bool) ([]domain.IntegrationItem, []domain.MergeObservation, bool) {
	items := make([]domain.IntegrationItem, len(inputs))
	observations := make([]domain.MergeObservation, len(inputs))
	// At most eight reads, no database connection held across an external
	// call. Every worker owns one slot, including on timeout.
	window, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	queried := false
	for n, v := range inputs {
		item := v.Item()
		probe := v.Probe
		if reconcile && item.Status == "MERGED" && v.Current && v.Ready && !v.Diverged && item.Trial != nil && item.Trial.Status == "PREPARED" {
			probe.VerifyCommit = item.Commit
		}
		if !observe || (item.Status != "" && probe.VerifyCommit == "") || l.IntegrationReader == nil {
			items[n] = v.Assess(domain.MergeObservation{})
			continue
		}
		queried = true
		wg.Go(func() {
			current, e := l.IntegrationReader.ObserveMerge(window, probe)
			if e != nil || window.Err() != nil {
				current = domain.MergeObservation{}
			}
			observations[n] = current
			items[n] = v.Assess(current)
		})
	}
	wg.Wait()
	return items, observations, queried
}
