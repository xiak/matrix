package runadmission

import (
	"context"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// A subscription pins one ticket, entry status and definition. If present,
// the branch is resolved independently. Issue text cannot choose a repo,
// credentials, destination status, workflow, revision or pipeline.
func (u *Usecase) PollJiraWorkflow(ctx context.Context, jira port.Jira, reader MergeRequestReader, w WorkflowSubscription) ([]domain.WorkflowInstance, error) {
	if u == nil || ctx == nil || jira == nil || !w.Valid() || w.IssueKey == "" || w.Source != "" && (reader == nil || !devops.RepositoryMatchesSource(devops.GitLabAdapterID, devops.RepositoryBindingSpec{ExternalRepositoryID: w.Repository})) {
		return nil, ErrInvalidArgument
	}
	p := port.JiraPrincipal{Tenant: w.Tenant, Project: w.Project}
	var updates []domain.WorkflowInstance
	old, err := u.expireTransition(ctx, w)
	if err != nil {
		return nil, err
	}
	if old.Start.ID != "" {
		updates = append(updates, old)
	}
	obs, err := u.observeTicket(ctx, jira, p, reader, w)
	changed, driveErr := u.driveWorkflow(ctx, w, obs, err)
	// Only the successful transaction that appended the claim may send it.
	// Never perform network I/O in a transaction that PostgreSQL may retry.
	for _, i := range changed {
		last := i.Events[len(i.Events)-1]
		if last.Kind == domain.WorkflowClaimed {
			outcome, err := jira.Transition(ctx, p, i.Start.Trigger.Ticket, last.Move)
			terminal := domain.WorkflowEvent{Node: last.Node, Kind: domain.WorkflowUnconfirmed}
			if err == nil && outcome.Valid() {
				terminal.Kind = domain.WorkflowTransitioned
				terminal.Receipt = outcome.Revision
			}
			finished, err := u.closeTransition(ctx, w, i.Start.ID, last, terminal)
			if err != nil {
				return append(updates, i), err
			}
			i = finished
		}
		updates = append(updates, i)
	}
	return updates, driveErr
}

func (u *Usecase) observeTicket(ctx context.Context, jira port.Jira, p port.JiraPrincipal, reader MergeRequestReader, w WorkflowSubscription) (*workflowObservation, error) {
	if u.config.SalesClosed {
		return nil, ErrPreconditionFailed
	}
	j, moves, err := jira.Issue(ctx, p, w.IssueKey, true)
	if err != nil {
		return nil, err
	}
	if !j.Valid() || j.Revision.ID != w.IssueID || j.Revision.Key != w.IssueKey {
		return nil, ErrPreconditionFailed
	}
	o := &workflowObservation{fact: domain.WorkflowTrigger{Scope: devops.ResourceScope{TenantID: w.Tenant}, Project: w.Project}}
	if w.Source != "" {
		o, err = u.observeBranch(ctx, reader, w)
		if err != nil || o == nil || o.fact.Change.Number == 0 {
			return o, err
		}
	}
	o.fact.Ticket = j.Revision
	o.snapshot, o.moves = j, moves
	return o, nil
}

func dispatchTransition(ctx context.Context, t WorkflowTransaction, i *domain.WorkflowInstance, at time.Time, o workflowObservation) error {
	ready := i.Ready()
	if len(ready) != 1 || ready[0].Kind != "JIRA_TRANSITION" || o.snapshot.Revision != i.Start.Trigger.Ticket {
		return ErrPreconditionFailed
	}
	n := ready[0]
	move, err := o.snapshot.Resolve(o.moves, n.TargetStatus)
	if err != nil {
		return recordNode(ctx, t, i, domain.WorkflowEvent{Node: n.ID, Kind: domain.WorkflowBlocked, Reason: "JIRA_MOVE_UNAVAILABLE", At: at})
	}
	return recordNode(ctx, t, i, domain.WorkflowEvent{Node: n.ID, Kind: domain.WorkflowClaimed, Move: move, At: at})
}

func (u *Usecase) closeTransition(ctx context.Context, w WorkflowSubscription, id string, claim, result domain.WorkflowEvent) (domain.WorkflowInstance, error) {
	var i domain.WorkflowInstance
	err := u.workflowTx(ctx, w.Tenant, func(t WorkflowTransaction, at time.Time) error {
		var found bool
		var err error
		i, found, err = t.LoadWorkflow(ctx, w.Project, id)
		if err != nil || !found {
			return missing(err)
		}
		if !w.matches(i.Start.Trigger) || i.Start.Workflow != w.Workflow || i.Start.Digest != w.Digest || len(i.Events) == 0 || i.Events[len(i.Events)-1] != claim {
			return ErrReplayConflict
		}
		result.At = at
		return recordNode(ctx, t, &i, result)
	})
	return i, err
}

// After a crash, a status observed at Jira is insufficient to attribute a
// write to this workflow. Expire the claim to an explicit review state.
func (u *Usecase) expireTransition(ctx context.Context, w WorkflowSubscription) (domain.WorkflowInstance, error) {
	var i domain.WorkflowInstance
	err := u.workflowTx(ctx, w.Tenant, func(t WorkflowTransaction, at time.Time) error {
		i = domain.WorkflowInstance{}
		id, err := t.ExpiredTransition(ctx, w)
		if err != nil || id == "" {
			return err
		}
		var found bool
		i, found, err = t.LoadWorkflow(ctx, w.Project, id)
		if err != nil || !found {
			return missing(err)
		}
		if !w.matches(i.Start.Trigger) || i.Start.Workflow != w.Workflow || i.Start.Digest != w.Digest || len(i.Events) == 0 {
			return ErrReplayConflict
		}
		claim := i.Events[len(i.Events)-1]
		if claim.Kind != domain.WorkflowClaimed || at.Sub(claim.At) < 2*time.Minute {
			return ErrReplayConflict
		}
		return recordNode(ctx, t, &i, domain.WorkflowEvent{Node: claim.Node, Kind: domain.WorkflowUnconfirmed, At: at})
	})
	return i, err
}
