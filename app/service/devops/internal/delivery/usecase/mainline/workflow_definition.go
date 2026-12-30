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

// A listing reads only the heads. Reading a historical graph always checks
// the grants for that revision, even when the latest graph is visible.
func (l Ledger) WorkflowDefinitions(ctx context.Context, project devops.ResourceID, a port.Authorization, id string, revision uint64, authorize ProjectAuthorization) ([]domain.WorkflowDefinition, error) {
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return nil, domain.ErrPublicationDenied
	}
	if id == "" && revision != 0 || id != "" && (!domain.ValidWorkflowID(id) || revision == 0 || revision > devops.MaximumContractInteger) {
		return nil, domain.ErrInvalidFlow
	}
	var rows []domain.WorkflowDefinition
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		rows, err = tx.WorkflowDefinitions(ctx, id, revision)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > domain.MaximumWorkflowDefinitions || id != "" && len(rows) != 1 {
		return nil, domain.ErrPublicationDenied
	}
	visible := make([]domain.WorkflowDefinition, 0, len(rows))
	grants := map[devops.ResourceID]bool{}
	for i, d := range rows {
		if !d.ValidFor(a.TenantID, project) || id != "" && (d.ID != id || d.Revision != revision) || i > 0 && rows[i-1].ID >= d.ID {
			return nil, domain.ErrPublicationDenied
		}
		allowed := true
		for _, p := range d.Graph.Pipelines() {
			ok, known := grants[p]
			if !known {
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
			visible = append(visible, d)
		}
	}
	if id != "" && len(visible) == 0 {
		return nil, domain.ErrPublicationDenied
	}
	return visible, nil
}

func (l Ledger) ReviseWorkflow(ctx context.Context, project devops.ResourceID, a port.Authorization, c domain.WorkflowCommand, key string, authorize ProjectAuthorization) (domain.WorkflowDefinition, error) {
	var zero, previous, out domain.WorkflowDefinition
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || l.SalesClosed ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return zero, domain.ErrPublicationDenied
	}
	if !c.Valid() || key == "" {
		return zero, domain.ErrInvalidFlow
	}
	action := iam.ActionDevOpsReleaseEdit
	if c.Action == "ACTIVATE" {
		action = iam.ActionDevOpsReleaseActivate
	}
	grant, err := authorize.require(a, action, iam.ResourceDevOpsProject, project)
	if err != nil {
		return zero, err
	}
	decisions := []string{a.DecisionID, grant.DecisionID}
	// Read the immutable predecessor, not the head. Its successor may already
	// be this user's committed request with a lost response.
	if c.ID != "" {
		err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
			rows, err := tx.WorkflowDefinitions(ctx, c.ID, *c.Expected)
			if err != nil {
				return err
			}
			if len(rows) != 1 || !rows[0].ValidFor(a.TenantID, project) || rows[0].ID != c.ID || rows[0].Revision != *c.Expected {
				return domain.ErrPublicationDenied
			}
			previous = rows[0]
			return nil
		})
		if err != nil {
			return zero, err
		}
	}
	ids := previous.Graph.Pipelines()
	if c.Graph != nil {
		ids = append(ids, c.Graph.Pipelines()...)
		slices.Sort(ids)
	}
	for _, id := range slices.Compact(ids) {
		read, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if err != nil {
			return zero, err
		}
		decisions = append(decisions, read.DecisionID)
	}
	if err := distinctDecisions(decisions); err != nil {
		return zero, err
	}
	raw, _ := json.Marshal(c)
	hash, request := domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		prior, err := tx.PriorWorkflow(ctx, hash, request)
		if err != nil {
			return err
		}
		if prior != nil {
			now = prior.RecordedAt
		}
		next, err := previous.Apply(a.TenantID, project, a.Subject, c, now)
		if err != nil {
			return err
		}
		if prior != nil {
			if !prior.ValidFor(a.TenantID, project) || prior.ID != next.ID || prior.Revision != next.Revision || prior.Action != next.Action || prior.Digest != next.Digest || prior.Actor != next.Actor {
				return ErrStale
			}
		} else if err = tx.AppendWorkflow(ctx, next, hash, request, decisions); err != nil {
			return err
		}
		out = next
		return nil
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

type WorkflowNodeCatalog struct {
	Scope   devops.ResourceScope      `json:"scope"`
	Project devops.ResourceID         `json:"projectId"`
	Items   []domain.WorkflowNodeType `json:"items"`
}

func WorkflowNodeTypes(project devops.DevOpsProject, a port.Authorization) (WorkflowNodeCatalog, error) {
	if err := authorizeTaskRead(project, a); err != nil {
		return WorkflowNodeCatalog{}, err
	}
	return WorkflowNodeCatalog{Scope: project.Metadata.Scope, Project: project.Metadata.ID, Items: domain.WorkflowNodeTypes()}, nil
}
