package mainline

import (
	"context"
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

func (l Ledger) Integration(ctx context.Context, project devops.ResourceID, id string, version uint64, a port.Authorization, authorize ProjectAuthorization) (domain.IntegrationReview, error) {
	var none domain.IntegrationReview
	if !domain.ValidRequirementID(id) || version == 0 || version > devops.MaximumContractInteger {
		return none, domain.ErrInvalidRequirement
	}
	access, err := requirementAccess(a, project, authorize)
	if err != nil {
		return none, err
	}
	var r domain.Requirement
	var at time.Time
	snapshot := func() ([]domain.IntegrationInput, error) {
		var inputs []domain.IntegrationInput
		err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
			rec, e := tx.Requirement(ctx, id, 0, "")
			if e != nil {
				return e
			}
			v := rec.Item
			if v.Scope.TenantID != a.TenantID || v.Project != project || v.ID != id {
				return domain.ErrPublicationDenied
			}
			if v.Version == 0 {
				return domain.ErrRequirementMissing
			}
			if v.Version != version || len(v.Changes) < 1 || len(v.Changes) > 8 {
				return domain.ErrRequirementConflict
			}
			if r.Version != 0 && (r.State != v.State || !slices.Equal(r.Changes, v.Changes)) {
				return ErrStale
			}
			r, at = v, now
			inputs, e = tx.IntegrationInputs(ctx, r.Changes)
			return e
		})
		return inputs, err
	}
	inputs, err := snapshot()
	if err != nil {
		return none, err
	}
	// Authorize the whole selection before making even one provider call.
	// Shared connections cost one decision per distinct action and resource.
	type permission struct {
		action iam.Action
		kind   iam.ResourceKind
		id     devops.ResourceID
	}
	decisions := map[string]bool{a.DecisionID: true, access.DecisionID: true}
	unique := func(d port.Authorization, err error) error {
		if err != nil {
			return err
		}
		if decisions[d.DecisionID] {
			return port.ErrAuthorizationUnavailable
		}
		decisions[d.DecisionID] = true
		return nil
	}
	if a.DecisionID == access.DecisionID {
		return none, port.ErrAuthorizationUnavailable
	}
	check := func() error {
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
		return none, err
	}
	items := make([]domain.IntegrationItem, len(inputs))
	// At most eight reads, no database connection held across an external
	// call. Every worker owns one slot, including on timeout.
	window, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	queried := false
	for n, v := range inputs {
		item := v.Item()
		if item.Status != "" || l.IntegrationReader == nil {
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
		return none, ctx.Err()
	}
	if queried {
		// A permission loss, a replacement requirement or a new webhook while
		// observing cannot be hidden by an older favorable provider response.
		if err = unique(authorize.require(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)); err != nil {
			return none, err
		}
		if err = unique(requirementAccess(a, project, authorize)); err != nil {
			return none, err
		}
		if err = check(); err != nil {
			return none, err
		}
		current, e := snapshot()
		if e != nil {
			return none, e
		}
		if !slices.Equal(inputs, current) {
			return none, ErrStale
		}
	}
	return r.Integration(items, at)
}
