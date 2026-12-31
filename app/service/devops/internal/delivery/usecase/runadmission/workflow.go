package runadmission

import (
	"context"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// Provisioned by the operator, independently from permission to edit/activate
// definitions. Never accept a callback URL, token, IID, SHA or graph here.
type WorkflowSubscription struct {
	IssueKey, IssueID, StatusID string
	Tenant                      devops.TenantID
	Project, Source, Repository devops.ResourceID
	Branch, Workflow, Digest    string
}

func (w WorkflowSubscription) Valid() bool {
	jira := w.IssueKey != "" || w.IssueID != "" || w.StatusID != ""
	if jira && (!domain.ValidJiraKey(w.IssueKey) || !domain.ValidJiraID(w.IssueID) || !domain.ValidJiraID(w.StatusID)) {
		return false
	}
	source := jira && w.Source == "" && w.Repository == "" && w.Branch == "" || devops.ValidateID("source", string(w.Source)) == nil && devops.ValidateID("repository", string(w.Repository)) == nil && devops.ValidateTrustedDefaultBranch(w.Branch) == nil
	return source && devops.ValidateResourceScope(devops.ResourceScope{TenantID: w.Tenant}) == nil &&
		devops.ValidateID("project", string(w.Project)) == nil &&
		domain.ValidWorkflowID(w.Workflow) && devops.ValidateDigest("workflowDigest", w.Digest) == nil
}

// These two journals and admission share one serializable commit. The workflow
// has no access to runner leases, execution logs or status-reporting secrets.
type WorkflowTransaction interface {
	Transaction
	ActiveWorkflow(context.Context, devops.ResourceID, string) (domain.WorkflowDefinition, bool, error)
	LoadWorkflow(context.Context, devops.ResourceID, string) (domain.WorkflowInstance, bool, error)
	InsertWorkflowStart(context.Context, domain.WorkflowStart) error
	AppendNodeEvent(context.Context, string, domain.WorkflowEvent) error
	ExpiredTransition(context.Context, WorkflowSubscription) (string, error)
	NextWorkflowResult(context.Context, WorkflowSubscription) (string, domain.WorkflowEvent, error)
}

func (u *Usecase) workflowTx(ctx context.Context, tenant devops.TenantID, fn func(WorkflowTransaction, time.Time) error) error {
	var last error
	for range u.config.MaxTransactionAttempts {
		last = u.repository.WithinAdmissionTransaction(ctx, tenant, func(ctx context.Context, tx Transaction) error {
			t, ok := tx.(WorkflowTransaction)
			if !ok {
				return ErrPreconditionFailed
			}
			at, err := t.TransactionTime(ctx)
			if err != nil {
				return err
			}
			return fn(t, at)
		})
		if !errors.Is(last, ErrRetryableTransaction) || ctx.Err() != nil {
			break
		}
	}
	return last
}

// WorkflowInstance replays the immutable definition and ordered events. It
// needs neither an active source connection nor an available Git provider.
func (u *Usecase) WorkflowInstance(ctx context.Context, tenant devops.TenantID, project devops.ResourceID, id string) (domain.WorkflowInstance, error) {
	var i domain.WorkflowInstance
	if u == nil || ctx == nil || devops.ValidateID("tenant", string(tenant)) != nil || devops.ValidateID("project", string(project)) != nil ||
		!domain.ValidWorkflowInstanceID(id) {
		return i, ErrInvalidArgument
	}
	err := u.workflowTx(ctx, tenant, func(t WorkflowTransaction, _ time.Time) error {
		var found bool
		var err error
		i, found, err = t.LoadWorkflow(ctx, project, id)
		if err != nil || !found {
			return missing(err)
		}
		return nil
	})
	if err != nil {
		return domain.WorkflowInstance{}, err
	}
	return i, nil
}

type workflowObservation struct {
	sourceDigest string
	snapshot     domain.JiraIssue
	moves        []domain.JiraMove
	fact         domain.WorkflowTrigger
	version      uint64
}

func (w WorkflowSubscription) matches(c domain.WorkflowTrigger) bool {
	return c.Scope.TenantID == w.Tenant && c.Project == w.Project && c.Source == w.Source && c.Repository == w.Repository && c.Branch == w.Branch &&
		c.Ticket.ID == w.IssueID && c.Ticket.Key == w.IssueKey && c.Ticket.StatusID == w.StatusID
}

// acceptObservation is the event boundary. Re-observation after a crash or an
// activation change cannot give an already consumed event a second instance.
func (u *Usecase) acceptObservation(ctx context.Context, w WorkflowSubscription, o workflowObservation) (domain.WorkflowInstance, bool, error) {
	var i domain.WorkflowInstance
	var fresh bool
	c := o.fact
	id := c.InstanceID(w.Workflow)
	err := u.workflowTx(ctx, w.Tenant, func(t WorkflowTransaction, at time.Time) error {
		fresh = false
		var found bool
		var err error
		i, found, err = t.LoadWorkflow(ctx, w.Project, id)
		if err != nil {
			return err
		}
		if found {
			if i.Start.Workflow != w.Workflow || i.Start.Trigger != c && w.IssueKey == "" {
				return ErrReplayConflict
			}
			return nil
		}
		d, found, err := t.ActiveWorkflow(ctx, w.Project, w.Workflow)
		if err != nil || !found || d.Digest != w.Digest {
			return missing(err)
		}
		var acts []devops.PipelineActivation
		if w.Source != "" {
			acts, err = t.LoadMatchingActiveRevisions(ctx, c.Binding, c.BindingDigest)
			if err != nil {
				return err
			}
		}
		start := domain.WorkflowStart{ID: id, Workflow: w.Workflow, Digest: d.Digest, Revision: d.Revision, Trigger: c, At: at, Targets: map[devops.ResourceID]devops.PipelineRevisionReference{}}
		for _, key := range d.Graph.Pipelines() {
			for _, a := range acts {
				if a.Pipeline.Metadata.ID == key && a.Pipeline.ActiveRevision != nil {
					start.Targets[key] = *a.Pipeline.ActiveRevision
				}
			}
		}
		i, err = domain.RestoreWorkflow(d, start, nil)
		if err != nil {
			return err
		}
		if err := t.InsertWorkflowStart(ctx, start); err != nil {
			return err
		}
		if err := u.dispatch(ctx, t, w, o, &i, at, acts); err != nil {
			return err
		}
		fresh = true
		return nil
	})
	return i, fresh, err
}

func recordNode(ctx context.Context, t WorkflowTransaction, i *domain.WorkflowInstance, e domain.WorkflowEvent) error {
	e.Sequence = len(i.Events) + 1
	if err := i.Apply(e); err != nil {
		return err
	}
	return t.AppendNodeEvent(ctx, i.Start.ID, e)
}

// The pipeline supplies its own durable terminal event. Ignore a worker's
// idea of success, and never consume a retry, another instance or a sibling.
func (u *Usecase) consumeResult(ctx context.Context, w WorkflowSubscription, o *workflowObservation) (domain.WorkflowInstance, bool, error) {
	var i domain.WorkflowInstance
	var applied bool
	err := u.workflowTx(ctx, w.Tenant, func(t WorkflowTransaction, at time.Time) error {
		applied = false
		id, request, err := t.NextWorkflowResult(ctx, w)
		if err != nil || id == "" {
			return err
		}
		var ok bool
		i, ok, err = t.LoadWorkflow(ctx, w.Project, id)
		if err != nil || !ok {
			return missing(err)
		}
		c := i.Start.Trigger
		if i.Start.Workflow != w.Workflow || i.Start.Digest != w.Digest || !w.matches(c) {
			return ErrReplayConflict
		}
		a, ok, err := t.LoadAdmission(ctx, request.Event)
		if err != nil || !ok {
			return missing(err)
		}
		if len(a.Runs) != 1 || ValidateAdmission(a) != nil {
			return ErrReplayConflict
		}
		r := a.Runs[0]
		if r.ID != request.Run || r.InputDigest != request.Input || r.Status.CompletedAt == nil || r.Status.CompletedAt.After(at) {
			return ErrReplayConflict
		}
		request.Kind, request.Outcome, request.At = domain.WorkflowCompleted, r.Status.State, at
		if err := recordNode(ctx, t, &i, request); err != nil {
			return err
		}
		if len(i.Ready()) > 0 {
			// Do not consume a wake-up that requires more work on a transient outage.
			d, found, err := t.ActiveWorkflow(ctx, w.Project, w.Workflow)
			if err != nil {
				return err
			}
			var reason string
			switch {
			case u.config.SalesClosed:
				reason = "SALES_CLOSED"
			case !found || d.Digest != i.Start.Digest:
				reason = "WORKFLOW_CHANGED"
			case o == nil:
				return ErrPreconditionFailed
			case o.fact != c:
				reason = "CHANGE_SUPERSEDED"
			}
			if reason != "" {
				for _, n := range i.Ready() {
					if err := recordNode(ctx, t, &i, domain.WorkflowEvent{Node: n.ID, Kind: domain.WorkflowBlocked, Reason: reason, At: at}); err != nil {
						return err
					}
				}
			} else {
				acts, err := t.LoadMatchingActiveRevisions(ctx, c.Binding, c.BindingDigest)
				if err != nil {
					return err
				}
				if err := u.dispatch(ctx, t, w, *o, &i, at, acts); err != nil {
					return err
				}
			}
		}
		applied = true
		return nil
	})
	return i, applied, err
}

func (u *Usecase) dispatch(ctx context.Context, t WorkflowTransaction, w WorkflowSubscription, o workflowObservation, i *domain.WorkflowInstance, at time.Time, acts []devops.PipelineActivation) error {
	c := o.fact
	if u.config.SalesClosed || !w.matches(c) || i.Start.Digest != w.Digest {
		return ErrPreconditionFailed
	}
	for _, n := range i.Ready() {
		if n.Kind == "JIRA_SYNC" {
			if err := recordNode(ctx, t, i, domain.WorkflowEvent{Node: n.ID, Kind: domain.WorkflowSynced, At: at, Snapshot: o.snapshot}); err != nil {
				return err
			}
		}
	}
	if len(i.Ready()) == 0 {
		return nil
	}
	if w.Source == "" {
		return dispatchTransition(ctx, t, i, at, o)
	}
	connection, ok, err := t.LoadSourceConnection(ctx, w.Source)
	if err != nil || !ok {
		return missing(err)
	}
	b, ok, err := t.LoadRepositoryBindingForSource(ctx, w.Source, w.Repository)
	if err != nil || !ok {
		return missing(err)
	}
	if b.Metadata.ID != c.Binding || b.ContentDigest != c.BindingDigest || b.ProjectID != c.Project {
		return ErrPreconditionFailed
	}
	for _, n := range i.Ready() {
		if n.Kind == "JIRA_TRANSITION" {
			return dispatchTransition(ctx, t, i, at, o)
		}
		var target *devops.PipelineActivation
		for k, a := range acts {
			if a.Pipeline.Metadata.ID == n.Pipeline && a.Pipeline.ActiveRevision != nil && *a.Pipeline.ActiveRevision == i.Start.Targets[n.Pipeline] {
				target = &acts[k]
				break
			}
		}
		if target == nil {
			if err := recordNode(ctx, t, i, domain.WorkflowEvent{Node: n.ID, Kind: domain.WorkflowBlocked, Reason: "REVISION_CHANGED", At: at}); err != nil {
				return err
			}
			continue
		}
		change := i.Invocation(n.ID, o.version)
		event, err := domain.NewSourceEvent(change, connection, b, at)
		if err != nil {
			return mapDomainError(err)
		}
		run, err := domain.NewPipelineRun(event, target.Pipeline, target.Revision)
		if err != nil {
			return mapDomainError(err)
		}
		called := domain.WorkflowEvent{Node: n.ID, Kind: domain.WorkflowInvoked, At: at, Event: event.ID, Run: run.ID, Input: run.InputDigest}
		if err := recordNode(ctx, t, i, called); err != nil {
			return err
		}
		cmd := Command{RequestID: change.DeliveryID, CorrelationID: change.DeliveryID, Change: change}
		if err := commitAdmission(ctx, t, Admission{Event: event, Runs: []devops.PipelineRun{run}}, cmd); err != nil {
			return err
		}
	}
	return nil
}

func (u *Usecase) driveWorkflow(ctx context.Context, w WorkflowSubscription, obs *workflowObservation, observeErr error) ([]domain.WorkflowInstance, error) {
	var updates []domain.WorkflowInstance
	for range MaximumQueuedRuns {
		i, changed, err := u.consumeResult(ctx, w, obs)
		if err != nil {
			return updates, err
		}
		if !changed {
			break
		}
		updates = append(updates, i)
	}
	if observeErr != nil || obs == nil || !w.matches(obs.fact) {
		return updates, observeErr
	}
	i, changed, err := u.acceptObservation(ctx, w, *obs)
	if err != nil {
		return updates, err
	}
	if changed {
		updates = append(updates, i)
	}
	return updates, nil
}
