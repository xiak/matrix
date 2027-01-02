package mainline

import (
	"context"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type Check struct {
	RunID     devops.ResourceID       `json:"runId"`
	Number    uint64                  `json:"changeNumber"`
	Head      string                  `json:"headCommit"`
	Phase     devops.PipelineRunState `json:"state"`
	UpdatedAt time.Time               `json:"updatedAt"`
}

type Timeline struct {
	DeploymentHeld bool                     `json:"deploymentHeld,omitempty"`
	Rollback       *domain.RollbackRequest  `json:"rollbackRequest,omitempty"`
	Executor       *ExecutorStatus          `json:"executor,omitempty"`
	PipelineID     devops.ResourceID        `json:"pipelineId"`
	ProjectID      devops.ResourceID        `json:"projectId"`
	Revision       string                   `json:"revisionDigest"`
	Enrollment     *domain.Enrollment       `json:"enrollment,omitempty"`
	Checks         []Check                  `json:"checks"`
	Deliveries     []domain.Delivery        `json:"deliveries"`
	Artifacts      []domain.ArtifactVersion `json:"artifacts"`
}

type Transaction interface {
	JointCheck(ctx context.Context, report domain.ReleaseIntegration, plan *domain.JointPlan, keyDigest string, decisions []string) (*domain.JointCheck, error)
	BaselineRecord(context.Context, domain.DutyKey, uint64, string) (BaselineRecord, error)
	SaveBaseline(context.Context, BaselineRecord) error
	OpenRiskOrigins(context.Context, domain.CheckWindow, int) ([]RiskOrigin, error)
	UnsettledDeliveries(context.Context, time.Time, int) ([]CheckKey, error)
	RiskRecords(context.Context, []string) (map[string][]RiskRecord, error)
	RiskSubscriptions(context.Context) (RiskSubscriptionRecord, error)
	AppendRiskSubscriptions(context.Context, RiskSubscriptionRecord) error
	RiskReceipts(context.Context, []string) (map[string]bool, error)
	ReadRiskReminder(context.Context, string, time.Time) error
	AppendRiskRecord(context.Context, string, RiskRecord) error
	DutyRecord(context.Context, domain.DutyKey, uint64, string) (DutyRecord, error)
	SaveDutyRecord(context.Context, DutyRecord) error
	IntegrationMembers(context.Context, string, int) ([]domain.Requirement, []domain.IntegrationDecision, error)
	IntegrationInputs(context.Context, []domain.RequirementChange) ([]domain.IntegrationInput, error)
	ExecutionOrigin(context.Context, domain.RequirementChange) (domain.ExecutionOrigin, error)
	WorkflowVerification(context.Context, domain.Requirement, uint64, uint64, string) (VerificationRecord, error)
	StartWorkflowVerification(context.Context, VerificationStart) (domain.WorkflowReceipt, error)
	IntegrationRecord(context.Context, domain.Requirement, string) (IntegrationRecord, error)
	SaveIntegrationRecord(context.Context, IntegrationRecord) error
	Requirement(context.Context, string, uint64, string) (RequirementRecord, error)
	AssessRequirementTasks(context.Context, devops.ResourceID, []domain.Requirement) error
	PlanPolicy(context.Context, devops.ResourceID, *uint64, string) (PlanPolicyRecord, error)
	SavePlanPolicy(context.Context, PlanPolicyRecord) error
	ReleaseSchedules(context.Context, string, int) ([]domain.ReleaseSchedule, error)
	ScheduledMembers(context.Context, string, int) ([]RequirementRecord, error)
	LastPlannedBatch(context.Context, string) (BatchRecord, error)
	ReleaseRequirements(context.Context, devops.ResourceID, string) ([]domain.Requirement, error)
	Requirements(context.Context, string, RequirementFilter, int) ([]domain.RequirementSummary, error)
	SoftwareRelease(context.Context, devops.ResourceID, string, string) (SoftwareReleaseRecord, error)
	SoftwareReleases(context.Context, devops.ResourceID, string, int) ([]domain.SoftwareReleaseSummary, error)
	SaveSoftwareRelease(context.Context, SoftwareReleaseRecord) error
	SaveRequirement(context.Context, RequirementRecord) error
	ChangeRows(context.Context, ChangeFilter, devops.ResourceID, ProjectChange, int) ([]ProjectChange, error)
	PublicationIndex(context.Context, string, PublicationKey, int) ([]PublicationKey, error)
	CheckIndex(context.Context, CheckSelection, CheckKey, int) ([]CheckKey, error)
	CheckHistory(context.Context, []devops.ResourceID) ([]CheckRecord, error)
	CheckEvidence(context.Context, []devops.ResourceID) ([]CheckRecord, error)
	CheckWindows(context.Context, devops.ResourceID, devops.ResourceID) (devops.PipelineRun, devops.PipelineRevision, []domain.CheckTaskWindow, error)
	ChangeSnapshot(context.Context, devops.ResourceID) (Timeline, error)
	HistoricalEnrollment(context.Context, devops.PipelineRun, domain.Candidate) (domain.Enrollment, error)
	ReleaseActorDecisions(context.Context, ReleaseView) (map[string]string, error)
	TeamTasks(ctx context.Context, id string, revision uint64) ([]domain.TeamTask, error)
	PriorTeamTask(ctx context.Context, keyDigest, requestDigest string) (*domain.TeamTask, error)
	AppendTeamTask(ctx context.Context, task domain.TeamTask, keyDigest, requestDigest, decision string) error
	InvocationTargets(context.Context) ([]InvocationTarget, error)
	WorkflowInstances(context.Context, WorkflowSelection) ([]domain.WorkflowInstance, error)
	InvokingWorkflow(context.Context, devops.ResourceID) (RecordedInvocation, error)
	RecentInvocations(context.Context, InvocationTarget) ([]RecordedInvocation, error)
	WorkflowDefinitions(context.Context, string, uint64) ([]domain.WorkflowDefinition, error)
	PriorWorkflow(ctx context.Context, keyDigest, requestDigest string) (*domain.WorkflowDefinition, error)
	AppendWorkflow(ctx context.Context, d domain.WorkflowDefinition, keyDigest, requestDigest string, decisions []string) error
	ReleaseTemplates(context.Context, devops.ResourceID, uint64) ([]domain.ReleaseTemplate, error)
	PriorTemplate(ctx context.Context, keyDigest, requestDigest string) (*domain.ReleaseTemplate, error)
	RecordTemplate(ctx context.Context, revision domain.ReleaseTemplate, keyDigest, requestDigest string, decisions []string) (domain.ReleaseTemplate, error)
	ReleaseFlow(context.Context, devops.ResourceID, string) (domain.ReleaseFlow, string, error)
	ReleaseSource(context.Context, devops.ResourceID, port.Authorization, devops.ResourceID) (ReleaseSource, error)
	EnforceRelease(context.Context, devops.ResourceID, uint64, string, []string) error
	SaveRelease(context.Context, domain.ReleaseFlow, string, string, string, []string) error
	Resources(context.Context, devops.ResourceID, int) ([]devops.WorkspaceResource, error)
	WorkCandidates(context.Context, devops.ResourceID, int) ([]WorkCandidate, error)
	RollbackAuthority(context.Context, devops.ResourceID) (devops.ResourceID, bool, error)
	RequestRollback(context.Context, domain.RollbackRequest, string) error
	Advertise(context.Context, domain.CapacityObservation) error
	Catalog(context.Context) (Catalog, error)
	SavePool(context.Context, domain.PoolPolicy, *HeartbeatProof) error
	Register(context.Context, domain.ExecutorProfile) error
	ExecutorStore
	Snapshot(context.Context) (Timeline, error)
	FlowEvidence(context.Context, []devops.ResourceID, []devops.ResourceID) ([]RunEvidence, error)
	Activate(context.Context, domain.Enrollment) error
	Append(context.Context, domain.Delivery, domain.SignedTransition) error
}

type Repository interface {
	WithinMainline(context.Context, port.Authorization, func(Transaction, time.Time) error) error
}

type Ledger struct {
	Jira              port.Jira
	Previews          *VerificationPreviews
	IntegrationReader IntegrationReader
	Installation      string
	Effects           HostingEffectStore
	Writer            HostingWriter
	Signer            HostingSigner
	Hosting           HostingObserver
	HostingStore      HostingObservationStore
	Publications      RoutePublicationStore
	Publisher         RoutePublisher
	BuildRoutes       RouteBuildStore
	Builder           RouteBuilder
	Readiness         RouteReadinessStore
	Attestations      RouteReadinessGateway
	RouteReader       RouteObservationReader
	Verifications     VerificationStore
	Windows           VerificationScheduler
	Renewals          HeartbeatStore
	Heartbeats        HeartbeatGateway
	NodeReports       NodeReports
	Delegations       port.WorkloadDelegations
	PoolReader        PoolObservationReader
	Actors            port.ProjectActors
	Reviews           port.ProjectReviews
	Store             Repository
	SalesClosed       bool
}

var ErrStale = errors.New("mainline state changed")

// One IAM decision is bound to one pipeline, including the tenant and
// immutable revision. No provider or registry request runs inside this tx.
func (l Ledger) Read(ctx context.Context, a port.Authorization, id devops.ResourceID) (Timeline, error) {
	var out Timeline
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id) != nil {
		return out, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		var err error
		out, err = timelineWithGate(ctx, tx, now)
		return err
	})
	return out, err
}

func (l Ledger) Activate(ctx context.Context, a port.Authorization, id devops.ResourceID, e domain.Enrollment) error {
	if l.SalesClosed || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil ||
		e.Validate() != nil || e.Destination.Scope.TenantID != a.TenantID || e.Destination.PipelineID != id {
		return domain.ErrPublicationDenied
	}
	return l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		snapshot, err := tx.Snapshot(ctx)
		if err != nil {
			return err
		}
		if e.Destination.ProjectID != snapshot.ProjectID || e.Destination.RevisionDigest != snapshot.Revision {
			return ErrStale
		}
		if existing := snapshot.Enrollment; existing != nil {
			if *existing != e {
				return ErrStale
			}
			return nil
		}
		return tx.Activate(ctx, e)
	})
}

func (l Ledger) Report(ctx context.Context, a port.Authorization, id devops.ResourceID, signed domain.SignedTransition) (domain.Delivery, error) {
	var out domain.Delivery
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil ||
		signed.Change.HostingIntent != "" || signed.Change.Task != "" || signed.Change.BuildScope != "" || signed.Change.Build != nil || signed.Change.Phase == domain.Built ||
		(l.SalesClosed && (signed.Change.Phase == domain.Building || signed.Change.Phase == domain.Deploying)) {
		return out, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		state, err := tx.Snapshot(ctx)
		if err != nil {
			return err
		}
		if state.Enrollment == nil || signed.Verify(*state.Enrollment) != nil {
			return domain.ErrPublicationDenied
		}
		for _, d := range state.Deliveries {
			c := signed.Change
			if d.Candidate.RunID != c.RunID || d.Candidate.Commit != c.Commit || d.Candidate.Revision != state.Revision {
				continue
			}
			// A human-session receipt cannot adopt a service lease, or continue
			// a delegated build through the legacy all-in-one publisher.
			if d.Phase == domain.Built || d.Phase == domain.Publishing && d.LeaseUntil.IsZero() {
				return domain.ErrPublicationDenied
			}
			if d.Phase == domain.Deploying || d.Phase == domain.RollingBack || d.Phase == domain.Building || d.Phase == domain.BuildFailed {
				rows, err := tx.FlowEvidence(ctx, nil, []devops.ResourceID{c.RunID})
				if err != nil {
					return err
				}
				if len(rows) != 1 || rows[0].Run.ID != c.RunID || len(rows[0].Records) == 0 {
					return ErrStale
				}
				last := rows[0].Records[len(rows[0].Records)-1]
				if last.Receipt.Verify(*state.Enrollment) != nil || last.Delivery.Version != d.Version || last.Receipt.Change.Task != "" || last.Receipt.Change.HostingIntent != "" {
					return domain.ErrPublicationDenied
				}
			}
			// A lost acknowledgement can only replay the same transition and result.
			if d.Version == c.Expected+1 && d.Phase == c.Phase && d.Handoff == c.Handoff && ((c.Handoff != (domain.Handoff{}) && c.Artifact == nil) || (d.Artifact == nil && c.Artifact == nil) || (d.Artifact != nil && c.Artifact != nil && *d.Artifact == *c.Artifact)) {
				// The timeline deliberately omits inventories. A replay must still
				// match the original signed statement, including an absent SBOM.
				if c.Phase == domain.Published {
					rows, err := tx.FlowEvidence(ctx, nil, []devops.ResourceID{c.RunID})
					if err != nil {
						return err
					}
					if len(rows) != 1 || rows[0].Run.ID != c.RunID || len(rows[0].Records) == 0 {
						return ErrStale
					}
					recorded := rows[0].Records[len(rows[0].Records)-1].Receipt
					if recorded.Signature != signed.Signature || recorded.Verify(*state.Enrollment) != nil {
						return ErrStale
					}
				} else if c.Inventory != nil {
					return ErrStale
				}
				out = d
				return nil
			}
			if state.Executor != nil && !state.Executor.Ready && (c.Phase == domain.Building || c.Phase == domain.Deploying) {
				return ErrStale
			}
			if c.Phase == domain.RollingBack {
				if state.Executor == nil {
					// An older direct signer cannot skip project rollback consent by
					// reporting a transition on a pipeline without a registered executor.
					flow, _, err := tx.ReleaseFlow(ctx, state.ProjectID, "")
					if err != nil {
						return err
					}
					if flow.Enforced {
						return ErrStale
					}
				} else if state.Rollback == nil || !state.Rollback.Matches(*state.Enrollment, d) {
					return ErrStale
				}
			}
			if c.Phase == domain.Deploying {
				flow, _, err := currentRelease(ctx, tx, a.TenantID, state.ProjectID, "")
				if err != nil {
					return err
				}
				if flow.Controls(id) && (state.Deliveries[0].Candidate.RunID != c.RunID || !flow.AllowsDeployment(*state.Enrollment, d, c.Handoff, now)) {
					return ErrStale
				}
			}
			next, err := d.Advance(*state.Enrollment, c, now)
			if err != nil {
				return ErrStale
			}
			if err := tx.Append(ctx, next, signed); err != nil {
				return err
			}
			out = next
			return nil
		}
		return ErrStale
	})
	return out, err
}

// Resource candidates are tenant scoped. Evaluate instance permissions after
// leaving the transaction. Never use a hidden identifier as a public cursor.
func (l Ledger) Workspace(ctx context.Context, a port.Authorization, after devops.ResourceID, allowed func(devops.ResourceID) (bool, error)) (devops.WorkspacePage, error) {
	page := devops.WorkspacePage{Scope: devops.ResourceScope{TenantID: a.TenantID}, Items: []devops.WorkspaceResource{}}
	if !a.List || port.ValidateAuthorization(a) != nil || a.Resource.ID != "collection" ||
		(a.Action != iam.ActionDevOpsProjectRead && a.Action != iam.ActionDevOpsPipelineRead && a.Action != iam.ActionDevOpsSourceConnectionRead) ||
		(after != "" && devops.ValidateID("after", string(after)) != nil) || allowed == nil {
		return page, domain.ErrPublicationDenied
	}
	const size = 24
	for {
		var rows []devops.WorkspaceResource
		err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
			var err error
			rows, err = tx.Resources(ctx, after, size+1)
			return err
		})
		if err != nil {
			return devops.WorkspacePage{}, err
		}
		for i, row := range rows {
			if i == size {
				break
			}
			if row.ID <= after || devops.ValidateID("id", string(row.ID)) != nil || row.Name == "" {
				return devops.WorkspacePage{}, domain.ErrPublicationDenied
			}
			after = row.ID
			yes, err := allowed(row.ID)
			if err != nil {
				return devops.WorkspacePage{}, err
			}
			if yes {
				page.Items = append(page.Items, row)
			}
		}
		if len(rows) <= size {
			return page, nil
		}
		if len(page.Items) > 0 {
			page.NextAfter = page.Items[len(page.Items)-1].ID
			return page, nil
		}
	}
}
