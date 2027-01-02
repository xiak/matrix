package runadmission

import (
	"context"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type PlanEntry struct {
	Version    uint64
	Actor, Key string
	Command    domain.DevelopmentCommand
}
type PlanReceipt struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Actor   string               `json:"actorId"`
	Version uint64               `json:"version"`
}

func (s *Development) eligible(r domain.DevelopmentRoute) []string {
	ids := []string{r.Owner}
	if r.CanPlan {
		for _, other := range s.routes {
			if other.Owner == r.Owner {
				continue
			}
			candidate := other.Execution()
			candidate.Owner = r.Owner
			if candidate == r.Execution() {
				ids = append(ids, other.Owner)
			}
		}
	}
	return ids
}

func readPlan(ctx context.Context, t developmentTransaction, r domain.DevelopmentRoute) (domain.DevelopmentPlan, []PlanEntry, error) {
	plan := domain.NewDevelopmentPlan()
	entries, err := t.PlanEntries(ctx, r)
	if err != nil {
		return plan, nil, err
	}
	for _, e := range entries {
		if e.Version != plan.Version+1 || plan.Apply(e.Command, e.Key) != nil {
			return domain.DevelopmentPlan{}, nil, domain.ErrFlowConflict
		}
	}
	return plan, entries, nil
}

func (s *Development) Plan(ctx context.Context, p devops.ResourceID, a port.Authorization, cmd domain.DevelopmentCommand, key string, auth TaskAuthorization) (PlanReceipt, error) {
	var receipt PlanReceipt
	if !cmd.Planning() || !cmd.Valid() || key == "" {
		return receipt, domain.ErrDevelopment
	}
	x, err := s.access(ctx, p, a, auth, true)
	if err != nil {
		return receipt, err
	}
	r := x.route
	if !r.CanPlan {
		return receipt, port.ErrPermissionDenied
	}
	digest := domain.ContentDigest([]byte(key))
	requested, _ := json.Marshal(cmd)
	err = s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, _ time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if err := x.verify(ctx, t, false); err != nil {
			return err
		}
		plan, entries, err := readPlan(ctx, t, r)
		if err != nil {
			return err
		}
		receipt = PlanReceipt{Scope: x.binding.Metadata.Scope, Project: p, Actor: r.Owner}
		for _, e := range entries {
			if e.Actor != r.Owner || e.Key != digest {
				continue
			}
			prior, _ := json.Marshal(e.Command)
			if string(prior) != string(requested) {
				return domain.ErrFlowConflict
			}
			receipt.Version = e.Version
			return nil
		}
		if cmd.Requirement != "" {
			latest, e := t.DevelopmentRequirement(ctx, r, cmd.Requirement)
			if e != nil {
				return e
			}
			if latest.Version != cmd.RequirementVersion {
				return domain.ErrFlowConflict
			}
		}
		if err := plan.Apply(cmd, digest); err != nil {
			return err
		}
		receipt.Version = plan.Version
		return t.AppendPlan(ctx, r, PlanEntry{plan.Version, r.Owner, digest, cmd}, x.decision)
	})
	if err != nil {
		return PlanReceipt{}, err
	}
	return receipt, nil
}

// Only a finished check for the admitted SHA can consume an external merge.
// Revalidate authority and the exact workflow after the remote read.
func (s *Development) reconcileMerge(ctx context.Context, d domain.DevelopmentTask, c devops.SourceConnection) error {
	review, err := s.git.Review(ctx, c, d)
	if err != nil {
		return err
	}
	m, err := review.ConfirmedMerge(d)
	if err != nil || m == nil {
		return err
	}
	return s.admission.workflowTx(ctx, d.Tenant, func(tx WorkflowTransaction, _ time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if _, err := s.mergeSource(ctx, t, d); err != nil {
			return err
		}
		rows, err := t.DevelopmentRecords(ctx, d.DevelopmentRoute, d.ID)
		if err != nil {
			return err
		}
		if len(rows) != 5 || rows[4].Task != d {
			return domain.ErrFlowConflict
		}
		if prior := rows[4].Merge; prior != nil {
			if *prior != *m {
				return domain.ErrFlowConflict
			}
			return nil
		}
		return t.AppendTaskMerge(ctx, d, *m)
	})
}

func (s *Development) mergeSource(ctx context.Context, t WorkflowTransaction, d domain.DevelopmentTask) (devops.SourceConnection, error) {
	var zero devops.SourceConnection
	if s.admission.config.SalesClosed {
		return zero, ErrPreconditionFailed
	}
	c, b, err := loadGitLab(ctx, t, d.Trigger().Scope, d.Project, d.Source, d.Repository)
	if err != nil {
		return zero, err
	}
	def, found, err := t.ActiveWorkflow(ctx, d.Project, d.Workflow)
	if err != nil {
		return zero, err
	}
	if !found || def.Digest != d.Digest || c.Spec.GitLabAccess != "" || !d.Matches(d.DevelopmentRoute, b, c) {
		return zero, domain.ErrFlowConflict
	}
	i, found, err := t.LoadWorkflow(ctx, d.Project, d.InstanceID())
	if err != nil {
		return zero, err
	}
	if !found || i.State != "SUCCEEDED" || i.Start.Trigger != d.Trigger() || i.Start.Workflow != d.Workflow || i.Start.Digest != d.Digest {
		return zero, domain.ErrFlowConflict
	}
	return c, nil
}
