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

func (l Ledger) TeamTasks(ctx context.Context, project devops.ResourceID, a port.Authorization, id string, revision uint64) ([]domain.TeamTask, error) {
	if a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return nil, domain.ErrPublicationDenied
	}
	if id == "" && revision != 0 || id != "" && (!domain.ValidTeamTaskID(id) || revision == 0 || revision > devops.MaximumContractInteger) {
		return nil, domain.ErrInvalidTeamTask
	}
	var out []domain.TeamTask
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		rows, err := tx.TeamTasks(ctx, id, revision)
		if err != nil {
			return err
		}
		if len(rows) > domain.MaximumTeamTasks || id != "" && len(rows) != 1 {
			return domain.ErrPublicationDenied
		}
		out = make([]domain.TeamTask, 0, len(rows))
		for _, t := range rows {
			if !t.ValidFor(a.TenantID, project) || id != "" && (t.ID != id || t.Revision != revision) || len(out) > 0 && out[len(out)-1].ID >= t.ID {
				return domain.ErrPublicationDenied
			}
			out = append(out, t)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (l Ledger) DecideTeamTask(ctx context.Context, project devops.ResourceID, a port.Authorization, c domain.TeamTaskCommand, key string, authorize ProjectAuthorization) (domain.TeamTask, error) {
	var out, zero domain.TeamTask
	if a.Subject.Kind != devops.SubjectUser || authorize == nil || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil || l.SalesClosed && c.Action != "REVOKE" {
		return zero, domain.ErrPublicationDenied
	}
	if !c.Valid() || key == "" {
		return zero, domain.ErrInvalidTeamTask
	}
	action := iam.ActionDevOpsTeamTaskReview
	switch c.Action {
	case "SUBMIT":
		action = iam.ActionDevOpsTeamTaskSubmit
	case "REVOKE":
		action = iam.ActionDevOpsTeamTaskRevoke
	}
	grant, err := authorize.require(a, action, iam.ResourceDevOpsProject, project)
	if err != nil {
		return zero, err
	}
	raw, _ := json.Marshal(c)
	request, hash := domain.ContentDigest(raw), domain.ContentDigest([]byte(key))
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		prior, err := tx.PriorTeamTask(ctx, hash, request)
		if err != nil {
			return err
		}
		if prior != nil {
			if !prior.ValidFor(a.TenantID, project) || prior.Actor != a.Subject.ID || prior.Action != c.Action || prior.Revision != *c.Expected+1 ||
				prior.Reason != c.Reason || c.ID != "" && c.ID != prior.ID || c.ID == "" && c.Name != prior.Name {
				return ErrStale
			}
			out = *prior
			return nil
		}
		var head domain.TeamTask
		if c.ID != "" {
			rows, err := tx.TeamTasks(ctx, c.ID, 0)
			if err != nil {
				return err
			}
			if len(rows) != 1 || !rows[0].ValidFor(a.TenantID, project) || rows[0].ID != c.ID {
				return domain.ErrPublicationDenied
			}
			head = rows[0]
		}
		out, err = head.Apply(a.TenantID, project, a.Subject, c, now)
		if err != nil {
			return err
		}
		return tx.AppendTeamTask(ctx, out, hash, request, grant.DecisionID)
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

// Fetch current project heads once, then preserve the caller's selected
// order. No catalog response is a grant to use an older, inactive version.
func resolveTeamTasks(ctx context.Context, tx Transaction, refs []domain.TeamTaskRef) ([]domain.TeamTask, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	rows, err := tx.TeamTasks(ctx, "", 0)
	if err != nil {
		return nil, err
	}
	if len(rows) > domain.MaximumTeamTasks {
		return nil, ErrStale
	}
	byID := make(map[string]domain.TeamTask, len(rows))
	for _, row := range rows {
		if _, dup := byID[row.ID]; dup {
			return nil, ErrStale
		}
		byID[row.ID] = row
	}
	selected := make([]domain.TeamTask, 0, len(refs))
	for _, ref := range refs {
		t, ok := byID[ref.ID]
		if !ok {
			return nil, domain.ErrTeamTaskConflict
		}
		selected = append(selected, t)
	}
	return selected, nil
}
