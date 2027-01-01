package mainline

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// ProjectWorkspace reports only project-scoped decisions for the current user.
// Object grants and command-specific constraints are always checked on use.
type ProjectWorkspace struct {
	Scope     devops.ResourceScope `json:"scope"`
	ProjectID devops.ResourceID    `json:"projectId"`
	ViewerID  string               `json:"viewerId"`
	Actions   []iam.Action         `json:"actions"`
}

func (authorize ProjectAuthorization) Workspace(a port.Authorization, id devops.ResourceID) (ProjectWorkspace, error) {
	if authorize == nil || a.List || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id) != nil {
		return ProjectWorkspace{}, port.ErrPermissionDenied
	}
	page := ProjectWorkspace{Scope: devops.ResourceScope{TenantID: a.TenantID}, ProjectID: id, ViewerID: a.Subject.ID, Actions: []iam.Action{}}
	for _, action := range []iam.Action{
		iam.ActionDevOpsRequirementRead,
		iam.ActionDevOpsRequirementEdit,
		iam.ActionDevOpsRequirementReview,
		iam.ActionDevOpsRequirementAccept,
		iam.ActionDevOpsIntegrationTest,
		iam.ActionDevOpsReleaseEdit,
		iam.ActionDevOpsReleaseActivate,
		iam.ActionDevOpsReleaseStart,
		iam.ActionDevOpsReleaseReview,
		iam.ActionDevOpsReleaseExecute,
		iam.ActionDevOpsReleaseRollback,
		iam.ActionDevOpsDistributionRead,
		iam.ActionDevOpsRiskRead,
		iam.ActionDevOpsRiskHandle,
		iam.ActionDevOpsRiskReview,
	} {
		_, ok, err := authorize.inspect(a, action, iam.ResourceDevOpsProject, id)
		if err != nil {
			return ProjectWorkspace{}, err
		}
		if ok {
			page.Actions = append(page.Actions, action)
		}
	}
	return page, nil
}

// Workbench is one consistent read. It never grants permission to publish,
// replay, deploy or roll back. Machine clients keep the smaller Timeline.
type Workbench struct {
	Timeline
	Flows []ChangeFlow `json:"flows"`
}

type ChangeFlow struct {
	RunID       devops.ResourceID       `json:"runId"`
	Number      uint64                  `json:"changeNumber"`
	Head        string                  `json:"headCommit"`
	Revision    string                  `json:"revisionDigest"`
	CheckState  devops.PipelineRunState `json:"checkState"`
	StartedAt   time.Time               `json:"startedAt"`
	UpdatedAt   time.Time               `json:"updatedAt"`
	CompletedAt *time.Time              `json:"completedAt,omitempty"`
	ReplayOf    devops.ResourceID       `json:"replayOfRunId,omitempty"`
	Reason      string                  `json:"reason,omitempty"`
	Stages      [6]FlowStage            `json:"stages"`
	History     []FlowStep              `json:"history"`
}

type FlowStage struct {
	Key   string `json:"key"`
	State string `json:"state"`
}

type FlowStep struct {
	Version    uint64               `json:"version"`
	Phase      domain.DeliveryPhase `json:"phase"`
	Attempt    uint64               `json:"attempt"`
	ObservedAt time.Time            `json:"observedAt"`
	Handoff    *domain.Handoff      `json:"handoff,omitempty"`
}

// A run may outlive either of the independent 24-row windows. Retrieve the
// original and its receipts by immutable run ID, never by MR number or rank.
type RunEvidence struct {
	Run      devops.PipelineRun
	Records  []RecordedTransition
	Artifact *domain.ArtifactVersion
}

type RecordedTransition struct {
	Delivery domain.Delivery         `json:"delivery"`
	Receipt  domain.SignedTransition `json:"receipt"`
}

// Three build attempts with up to three transitions each, one deployment
// and one compensating rollback with two transitions each.
const MaxFlowSteps = 3*3 + 2 + 2

var errEvidence = errors.New("inconsistent delivery evidence")

func (l Ledger) Workbench(ctx context.Context, a port.Authorization, id devops.ResourceID) (Workbench, error) {
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id) != nil {
		return Workbench{}, domain.ErrPublicationDenied
	}
	var state Timeline
	var evidence []RunEvidence
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		var err error
		state, err = timelineWithGate(ctx, tx, now)
		if err != nil {
			return err
		}
		if state.PipelineID != id || len(state.Checks) > 24 || len(state.Deliveries) > 24 {
			return errEvidence
		}
		if len(state.Checks)+len(state.Deliveries) == 0 {
			return nil
		}
		checks := make([]devops.ResourceID, len(state.Checks))
		for i, c := range state.Checks {
			checks[i] = c.RunID
		}
		deliveries := make([]devops.ResourceID, len(state.Deliveries))
		for i, d := range state.Deliveries {
			deliveries[i] = d.Candidate.RunID
		}
		evidence, err = tx.FlowEvidence(ctx, checks, deliveries)
		return err
	})
	if err != nil {
		return Workbench{}, err
	}
	// Verification can be CPU intensive. Release the serializable snapshot
	// before replaying the signed transitions without any external calls.
	return state.project(ctx, a.TenantID, evidence)
}

func (t Timeline) project(ctx context.Context, tenant devops.TenantID, evidence []RunEvidence) (Workbench, error) {
	checks := make(map[devops.ResourceID]Check, len(t.Checks))
	for _, c := range t.Checks {
		checks[c.RunID] = c
	}
	deliveries := make(map[devops.ResourceID]domain.Delivery, len(t.Deliveries))
	for _, d := range t.Deliveries {
		deliveries[d.Candidate.RunID] = d
	}
	if len(checks) != len(t.Checks) || len(deliveries) != len(t.Deliveries) {
		return Workbench{}, errEvidence
	}
	out := Workbench{Timeline: t, Flows: make([]ChangeFlow, 0, len(evidence))}
	for _, e := range evidence {
		if err := ctx.Err(); err != nil {
			return Workbench{}, err
		}
		r := e.Run
		c, checked := checks[r.ID]
		d, merged := deliveries[r.ID]
		if (!checked && !merged) || r.Scope.TenantID != tenant || r.ProjectID != t.ProjectID || r.PipelineID != t.PipelineID || devops.ValidatePipelineRun(r) != nil {
			return Workbench{}, errEvidence
		}
		if checked && (c.Head != r.Input.Change.HeadCommit || c.Number != r.Input.Change.Number || c.Phase != r.Status.State || !c.UpdatedAt.Equal(r.UpdatedAt)) {
			return Workbench{}, errEvidence
		}
		delete(checks, r.ID)
		delete(deliveries, r.ID)
		f := checkFlow(r)
		if merged {
			if err := t.projectDelivery(&f, d, e); err != nil {
				return Workbench{}, err
			}
		} else if len(e.Records) > 0 || e.Artifact != nil {
			return Workbench{}, errEvidence
		} else if f.CheckState == devops.PipelineRunSucceeded {
			switch {
			case f.ReplayOf != "":
				f.Reason = "REPLAY_ONLY"
			case f.Revision != t.Revision:
				f.Reason = "REVISION_CHANGED"
			case t.Enrollment == nil:
				f.Reason = "NOT_ENROLLED"
			default:
				f.Reason = "AWAITING_MERGE"
				f.Stages[mergeStage].State = "WAITING"
			}
		}
		out.Flows = append(out.Flows, f)
	}
	if len(checks)+len(deliveries) != 0 {
		return Workbench{}, errEvidence
	}
	slices.SortFunc(out.Flows, func(a, b ChangeFlow) int {
		if diff := b.UpdatedAt.Compare(a.UpdatedAt); diff != 0 {
			return diff
		}
		return cmp.Compare(a.RunID, b.RunID)
	})
	return out, nil
}

const (
	checkStage = iota
	mergeStage
	buildStage
	publishStage
	deployStage
	rollbackStage
)

func checkFlow(r devops.PipelineRun) ChangeFlow {
	f := ChangeFlow{RunID: r.ID, Number: r.Input.Change.Number, Head: r.Input.Change.HeadCommit, Revision: r.Input.PipelineRevisionDigest, CheckState: r.Status.State,
		StartedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, CompletedAt: r.Status.CompletedAt, History: []FlowStep{},
		Stages: [6]FlowStage{{"CHECK", "RUNNING"}, {"MERGE", "BLOCKED"}, {"BUILD", "BLOCKED"}, {"PUBLISH", "BLOCKED"}, {"DEPLOY", "BLOCKED"}, {"ROLLBACK", "SKIPPED"}}}
	if r.Replay != nil {
		f.ReplayOf = r.Replay.SourceRunID
	}
	switch r.Status.State {
	case devops.PipelineRunQueued:
		f.Stages[checkStage].State = "WAITING"
	case devops.PipelineRunSucceeded:
		f.Stages[checkStage].State = "SUCCEEDED"
	case devops.PipelineRunFailed:
		f.Stages[checkStage].State = "FAILED"
		f.Reason = "CHECK_FAILED"
	case devops.PipelineRunCancelled:
		f.Stages[checkStage].State = "CANCELLED"
		f.Reason = "CHECK_CANCELLED"
	case devops.PipelineRunManualIntervention:
		f.Stages[checkStage].State = "BLOCKED"
		f.Reason = "MANUAL_INTERVENTION"
	}
	return f
}

func (t Timeline) projectDelivery(f *ChangeFlow, d domain.Delivery, e RunEvidence) error {
	r, c, g := e.Run, d.Candidate, t.Enrollment
	if g == nil || g.Validate() != nil || g.Destination.PipelineID != r.PipelineID || g.Destination.ProjectID != r.ProjectID || g.Destination.Scope != r.Scope ||
		g.Destination.RevisionDigest != t.Revision || c.Revision != t.Revision || c.Revision != f.Revision || r.Replay != nil || r.Status.CompletedAt == nil || r.Status.CancellationRequestedAt != nil ||
		c.Number != f.Number || c.Input != r.InputDigest || c.Binding != r.Input.RepositoryBindingDigest ||
		domain.SelectMerge(r, c.Commit, []string{c.Base, c.Head}) != nil || c.PushID == "" || c.MergeID == "" || c.PushID == c.MergeID ||
		len(e.Records) > MaxFlowSteps || uint64(len(e.Records)) != d.Version {
		return errEvidence
	}
	// The first receipt must follow the original successful check. The merge
	// and push themselves have already been matched by the candidate query.
	prev := domain.Delivery{Candidate: c, Phase: domain.Pending, ObservedAt: *r.Status.CompletedAt}
	if d.Version == 0 {
		if d.ObservedAt.Before(prev.ObservedAt) {
			return errEvidence
		}
		prev.ObservedAt = d.ObservedAt
	}
	f.Stages[mergeStage].State = "SUCCEEDED"
	f.Stages[buildStage].State = "WAITING"
	if g.Target == (domain.DeliveryTarget{}) {
		f.Stages[deployStage].State = "SKIPPED"
	}
	var task string
	var hostingIntent string
	var published domain.PublicationRequest
	for _, record := range e.Records {
		change := record.Receipt.Change
		// A second valid signature cannot move a result to another
		// hosting operation, including from a service to a human session.
		switch change.Phase {
		case domain.Deploying, domain.RollingBack:
			hostingIntent = change.HostingIntent
		case domain.Deployed, domain.DeployFailed, domain.RolledBack, domain.RollbackFailed:
			if change.HostingIntent != hostingIntent {
				return errEvidence
			}
		}
		if change.Phase == domain.Building {
			task = change.Task
		} else if task != change.Task {
			return errEvidence
		}
		if change.Phase == domain.Built {
			published = domain.PublicationRequest{Candidate: d.Candidate, Built: record.Receipt}
			published.Challenge.Assignment.Enrollment = *g
		}
		if change.Phase == domain.Published && task != "" {
			if !published.MatchesResult(change) {
				return errEvidence
			}
			task = "" // hosting uses a separate authority after confirmed publication
		}
		if record.Receipt.Verify(*g) != nil {
			return errEvidence
		}
		next, err := prev.Advance(*g, record.Receipt.Change, record.Delivery.ObservedAt)
		if err != nil || !reflect.DeepEqual(next, record.Delivery) {
			return errEvidence
		}
		step := FlowStep{Version: next.Version, Phase: next.Phase, Attempt: next.Attempt, ObservedAt: next.ObservedAt}
		// A rollback replaces the current handoff. Preserve the distinct operation
		// and revision of the original deployment in its own verified receipt.
		if h := next.Handoff; h != (domain.Handoff{}) {
			step.Handoff = &h
		}
		f.History = append(f.History, step)
		f.transition(next.Phase)
		prev = next
	}
	if !reflect.DeepEqual(prev, d) || !reflect.DeepEqual(d.Artifact, e.Artifact) {
		return errEvidence
	}
	f.UpdatedAt = d.ObservedAt
	if t.Rollback != nil && t.Rollback.Matches(*g, d) {
		f.Stages[rollbackStage].State = "WAITING"
		f.Reason = "ROLLBACK_REQUESTED"
	}
	// A lost executor cannot invalidate an already accepted operation.
	if x := t.Executor; x != nil && (d.Phase == domain.Pending || (d.Phase == domain.Published && g.Target != (domain.DeliveryTarget{}))) && !x.Ready {
		if d.Phase == domain.Pending {
			f.Stages[buildStage].State = "BLOCKED"
		} else {
			f.Stages[deployStage].State = "BLOCKED"
		}
		switch {
		case x.Command.Paused:
			f.Reason = "EXECUTOR_PAUSED"
		case !x.Online:
			f.Reason = "EXECUTOR_OFFLINE"
		default:
			f.Reason = "EXECUTOR_NOT_READY"
		}
	}
	if t.DeploymentHeld && d.Phase == domain.Published && len(t.Deliveries) > 0 && t.Deliveries[0].Candidate.RunID == d.Candidate.RunID {
		f.Stages[deployStage].State = "BLOCKED"
		f.Reason = "JOINT_RELEASE_PENDING"
	}
	return nil
}

// Keep the original deployment outcome when a later rollback succeeds.
// Retrying publication starts a new build attempt, preserving failed history.
func (f *ChangeFlow) transition(p domain.DeliveryPhase) {
	f.Reason = ""
	switch p {
	case domain.Building:
		f.Stages[buildStage].State = "RUNNING"
		f.Stages[publishStage].State = "BLOCKED"
	case domain.Built:
		f.Stages[buildStage].State = "SUCCEEDED"
		f.Stages[publishStage].State = "BLOCKED"
		f.Reason = "PUBLICATION_AUTHORIZATION_REQUIRED"
	case domain.BuildFailed:
		f.Stages[buildStage].State = "FAILED"
		f.Reason = string(p)
	case domain.Superseded:
		f.Stages[buildStage].State = "CANCELLED"
		f.Reason = string(p)
	case domain.Publishing:
		f.Stages[buildStage].State = "SUCCEEDED"
		f.Stages[publishStage].State = "RUNNING"
	case domain.PublishFailed:
		f.Stages[publishStage].State = "FAILED"
		f.Reason = string(p)
	case domain.Published:
		f.Stages[publishStage].State = "SUCCEEDED"
		if f.Stages[deployStage].State != "SKIPPED" {
			f.Stages[deployStage].State = "WAITING"
		}
	case domain.Deploying:
		f.Stages[deployStage].State = "RUNNING"
	case domain.Deployed:
		f.Stages[deployStage].State = "SUCCEEDED"
	case domain.DeployFailed:
		f.Stages[deployStage].State = "FAILED"
		f.Reason = string(p)
	case domain.RollingBack:
		f.Stages[rollbackStage].State = "RUNNING"
	case domain.RolledBack:
		f.Stages[rollbackStage].State = "SUCCEEDED"
	case domain.RollbackFailed:
		f.Stages[rollbackStage].State = "FAILED"
		f.Reason = string(p)
	}
}
