package mainline

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Use one bounded project snapshot. The directory omits an entire template
// if any referenced pipeline is hidden, including its name and version.
func (l Ledger) ReleaseTemplates(ctx context.Context, project devops.ResourceID, a port.Authorization, id devops.ResourceID, version uint64, authorize ProjectAuthorization) ([]domain.ReleaseTemplate, error) {
	if authorize == nil || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return nil, domain.ErrPublicationDenied
	}
	if id == "" && version != 0 || id != "" && (!domain.ValidTemplateID(id) || version == 0 || version > devops.MaximumContractInteger) {
		return nil, domain.ErrInvalidFlow
	}
	var rows []domain.ReleaseTemplate
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		rows, err = tx.ReleaseTemplates(ctx, id, version)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > domain.MaximumReleaseTemplates {
		return nil, ErrStale
	}
	grants := make(map[devops.ResourceID]bool)
	visible := make([]domain.ReleaseTemplate, 0, len(rows))
	for _, r := range rows {
		if !r.ValidFor(a.TenantID, project) || id != "" && (r.ID != id || r.Version != version) {
			return nil, domain.ErrPublicationDenied
		}
		allowed := true
		for _, p := range r.Graph.Pipelines() {
			ok, checked := grants[p]
			if !checked {
				_, ok, err = authorize.inspect(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, p)
				if err != nil {
					return nil, err
				}
				grants[p] = ok
			}
			if !ok {
				allowed = false
				break
			}
		}
		if allowed {
			visible = append(visible, r)
		}
	}
	if id != "" && len(visible) != 1 {
		return nil, domain.ErrPublicationDenied
	}
	return visible, nil
}

// Saving never changes the active release. The immutable predecessor and
// proposed graph both require current read grants, including on a retry.
func (l Ledger) SaveTemplate(ctx context.Context, project devops.ResourceID, a port.Authorization, cmd domain.SaveTemplate, key string, authorize ProjectAuthorization) (domain.ReleaseTemplate, error) {
	var zero, out domain.ReleaseTemplate
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || l.SalesClosed ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return zero, domain.ErrPublicationDenied
	}
	if key == "" || !cmd.Valid() {
		return zero, domain.ErrInvalidFlow
	}
	edit, allowed, err := authorize.inspect(a, iam.ActionDevOpsReleaseEdit, iam.ResourceDevOpsProject, project)
	if err != nil {
		return zero, err
	}
	if !allowed || edit.DecisionID == a.DecisionID {
		return zero, domain.ErrPublicationDenied
	}
	decisions := []string{a.DecisionID, edit.DecisionID}
	ids := cmd.Graph.Pipelines()
	if cmd.ID != "" {
		var old []domain.ReleaseTemplate
		err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
			var err error
			old, err = tx.ReleaseTemplates(ctx, cmd.ID, *cmd.Expected)
			return err
		})
		if err != nil {
			return zero, err
		}
		if len(old) != 1 || !old[0].ValidFor(a.TenantID, project) || old[0].ID != cmd.ID || old[0].Version != *cmd.Expected {
			return zero, domain.ErrPublicationDenied
		}
		ids = append(ids, old[0].Graph.Pipelines()...)
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}
	for _, id := range ids {
		read, allowed, err := authorize.inspect(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if err != nil {
			return zero, err
		}
		if !allowed {
			return zero, domain.ErrPublicationDenied
		}
		decisions = append(decisions, read.DecisionID)
	}
	body, _ := json.Marshal(cmd)
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		next, err := cmd.Revision(a.TenantID, project, now)
		if err != nil {
			return err
		}
		keyDigest, request := domain.ContentDigest([]byte(key)), domain.ContentDigest(body)
		prior, err := tx.PriorTemplate(ctx, keyDigest, request)
		if err != nil {
			return err
		}
		if prior != nil {
			out = *prior
			return nil
		}
		tasks, err := resolveTeamTasks(ctx, tx, next.Graph.PlanTasks())
		if err != nil {
			return err
		}
		if err = next.Graph.ValidateTasks(a.TenantID, project, tasks, true); err != nil {
			return err
		}
		out, err = tx.RecordTemplate(ctx, next, keyDigest, request, decisions)
		return err
	})
	if err != nil {
		return zero, err
	}
	// A replay carries the first write's timestamp. Bind its receipt to the
	// exact graph just authorized, including edges, placement and plan policy.
	want, err := cmd.Revision(a.TenantID, project, out.SavedAt)
	if err != nil || !out.ValidFor(a.TenantID, project) || out.Digest != want.Digest {
		return zero, ErrStale
	}
	return out, nil
}
