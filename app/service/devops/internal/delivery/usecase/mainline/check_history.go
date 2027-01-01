package mainline

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type HistoryReceipt struct {
	EventID                 string
	ReceivedAt, ProcessedAt *time.Time
	Conflict                bool
}

// DeliveryEvidence pairs the immutable ledger with the independently
// consumed stages. A missing projection may arrive after a later version.
type DeliveryEvidence struct {
	Enrollment                      domain.Enrollment
	MergeReceivedAt, PushReceivedAt time.Time
	Records                         []RecordedTransition
	Artifact                        *domain.ArtifactVersion
	Stages                          []StageReceipt
}

type StageReceipt struct {
	SourceDigest string
	ReceivedAt   time.Time
	ProcessedAt  *time.Time
	Conflict     bool
}

type HistoryItem struct {
	ProjectID   devops.ResourceID      `json:"projectId"`
	EventID     string                 `json:"eventId"`
	Version     uint64                 `json:"version"`
	ReceivedAt  time.Time              `json:"receivedAt"`
	ProcessedAt time.Time              `json:"processedAt"`
	Check       domain.CheckSample     `json:"check"`
	Delivery    *domain.DeliverySample `json:"delivery,omitempty"`
}

func (i HistoryItem) riskEvidence() domain.RiskEvidence {
	return domain.RiskEvidence{ProjectID: i.ProjectID, Check: i.Check, CheckProcessedAt: i.ProcessedAt, Delivery: i.Delivery}
}

type HistoryPosition struct {
	StartedAt time.Time         `json:"startedAt"`
	RunID     devops.ResourceID `json:"runId"`
}

type HistoryProgress struct {
	Expected          int              `json:"expected"`
	Indexed           int              `json:"indexed"`
	Conflicts         int              `json:"conflicts"`
	DeliveryExpected  int              `json:"deliveryExpected"`
	DeliveryIndexed   int              `json:"deliveryIndexed"`
	DeliveryConflicts int              `json:"deliveryConflicts"`
	Through           *HistoryPosition `json:"through,omitempty"`
	LastProcessedAt   *time.Time       `json:"lastProcessedAt,omitempty"`
}

type CheckHistory struct {
	Scope           devops.ResourceScope       `json:"scope"`
	Projects        []devops.ResourceID        `json:"projectIds"`
	Window          domain.CheckWindow         `json:"window"`
	ObservedAt      time.Time                  `json:"observedAt"`
	Status          string                     `json:"status"`
	Progress        *HistoryProgress           `json:"progress,omitempty"`
	Items           []HistoryItem              `json:"items"`
	Summary         *domain.CheckSummary       `json:"summary,omitempty"`
	Risks           *domain.DeliveryRiskReview `json:"risks,omitempty"`
	Trend           *domain.DeliveryTrend      `json:"trend,omitempty"`
	DeliverySummary *domain.DeliverySummary    `json:"deliverySummary,omitempty"`
	Digest          string                     `json:"evidenceDigest,omitempty"`
}

func ValidHistoryProjects(projects []devops.ResourceID) bool {
	if len(projects) < 1 || len(projects) > 8 {
		return false
	}
	for i, p := range projects {
		if devops.ValidateID("projectId", string(p)) != nil || slices.Contains(projects[:i], p) {
			return false
		}
	}
	return true
}

// Repeat all positive grants outside the snapshot, including those that
// contributed to a limit or a gap. Hidden runs create no public positions.
func (l Ledger) CheckHistory(ctx context.Context, a, collection port.Authorization, projects []devops.ResourceID, w domain.CheckWindow, authorize ProjectAuthorization) (CheckHistory, error) {
	var zero CheckHistory
	if !a.List || a.Subject.Kind != devops.SubjectUser || a.Action != iam.ActionDevOpsProjectRead ||
		a.Resource != (iam.ResourceReference{Kind: iam.ResourceDevOpsProject, ID: "collection"}) || port.ValidateAuthorization(a) != nil ||
		!w.Valid() || w.PipelineID != "" || authorize == nil || !ValidHistoryProjects(projects) {
		return zero, domain.ErrPublicationDenied
	}
	projects = slices.Clone(projects)
	slices.Sort(projects)
	type grant struct {
		action iam.Action
		kind   iam.ResourceKind
		id     devops.ResourceID
	}
	var granted []grant
	permit := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		p, err := authorize(action, kind, id)
		if err == nil {
			if !sameReader(a, p) || port.ValidateAuthorizationForRequest(p, action, kind, id) != nil {
				return port.Authorization{}, port.ErrAuthorizationUnavailable
			}
			granted = append(granted, grant{action, kind, id})
		}
		return p, err
	}
	for _, id := range projects {
		p, err := permit(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id)
		if err != nil {
			return zero, err
		}
		if !canListChanges(id, p, collection) {
			return zero, domain.ErrPublicationDenied
		}
	}
	records, at, err := l.visibleChecks(ctx, a, CheckSelection{Window: w, TerminalProjects: projects}, permit)
	limit := errors.Is(err, errTooManyChecks)
	if err != nil && !limit {
		return zero, err
	}
	report := CheckHistory{Scope: devops.ResourceScope{TenantID: a.TenantID}, Projects: projects, Window: w, ObservedAt: at.UTC(), Status: "LIMIT", Items: []HistoryItem{}}
	if !limit {
		if err := report.reconcile(records); err != nil {
			return zero, err
		}
	}
	// Recheck after the potentially expensive replay of every signed stage.
	for _, g := range granted {
		current, e := authorize(g.action, g.kind, g.id)
		if e != nil {
			return zero, e
		}
		if !sameReader(a, current) || port.ValidateAuthorizationForRequest(current, g.action, g.kind, g.id) != nil {
			return zero, port.ErrAuthorizationUnavailable
		}
	}
	return report, nil
}

// Reuse the workbench's verification of the historical enrollment, signatures,
// contiguous state transitions and artifact. No current pipeline configuration
// or live scheduling hints participate in history.
func (p *HistoryProgress) reconcileDelivery(row CheckRecord, at time.Time) (*domain.DeliverySample, bool) {
	e := row.Delivery
	if e == nil {
		return nil, false
	}
	n := len(e.Records)
	p.DeliveryExpected += n
	run := row.Run
	if n == 0 || len(e.Stages) != n || n > MaxFlowSteps || run.Status.CompletedAt == nil {
		p.DeliveryConflicts += n
		return nil, true
	}
	last := e.Records[n-1].Delivery
	source := Timeline{Revision: run.Input.PipelineRevisionDigest, Enrollment: &e.Enrollment}
	flow := checkFlow(run)
	badChain := run.Status.State != devops.PipelineRunSucceeded || run.Replay != nil ||
		e.MergeReceivedAt.Before(*run.Status.CompletedAt) || e.PushReceivedAt.Before(*run.Status.CompletedAt) ||
		e.Records[0].Delivery.ObservedAt.Before(e.MergeReceivedAt) || e.Records[0].Delivery.ObservedAt.Before(e.PushReceivedAt) ||
		source.projectDelivery(&flow, last, RunEvidence{Run: run, Records: e.Records, Artifact: e.Artifact}) != nil
	d := &domain.DeliverySample{CheckCompletedAt: *run.Status.CompletedAt, MergeCommit: last.Candidate.Commit, MergeReceivedAt: e.MergeReceivedAt.UTC(), PushReceivedAt: e.PushReceivedAt.UTC()}
	if e.Artifact != nil {
		d.ArtifactID = e.Artifact.ID
	}
	conflict := badChain
	for i, s := range e.Stages {
		if s.ProcessedAt == nil {
			continue
		}
		step := e.Records[i].Delivery
		if badChain || s.Conflict || devops.ValidateDigest("sourceDigest", s.SourceDigest) != nil ||
			step.ObservedAt.After(s.ReceivedAt) || s.ProcessedAt.Before(s.ReceivedAt) || s.ProcessedAt.After(at) {
			p.DeliveryConflicts++
			conflict = true
			continue
		}
		p.DeliveryIndexed++
		d.Steps = append(d.Steps, domain.DeliveryStep{Version: step.Version, Phase: step.Phase, Attempt: step.Attempt,
			ObservedAt: step.ObservedAt.UTC(), ReceivedAt: s.ReceivedAt.UTC(), ProcessedAt: s.ProcessedAt.UTC(), SourceDigest: s.SourceDigest})
	}
	if len(d.Steps) != n {
		return nil, conflict
	}
	return d, false
}

func (r *CheckHistory) reconcile(records []CheckRecord) error {
	p := &HistoryProgress{Expected: len(records)}
	r.Progress = p
	contiguous := true
	deliveries := make([]*domain.DeliverySample, len(records))
	// Rows arrive newest first. Walk forward from the oldest admission
	// and never advance through a late or inconsistent receipt.
	for i := len(records) - 1; i >= 0; i-- {
		row := records[i]
		h := row.Receipt
		if row.Run.Status.CompletedAt == nil {
			return errEvidence
		}
		d, conflict := p.reconcileDelivery(row, r.ObservedAt)
		if conflict || h != nil && (h.Conflict || h.ReceivedAt == nil || h.ProcessedAt == nil || !h.ReceivedAt.Equal(*row.Run.Status.CompletedAt) || h.ProcessedAt.Before(*h.ReceivedAt) || h.ProcessedAt.After(r.ObservedAt)) {
			p.Conflicts++
			contiguous = false
			continue
		}
		if h == nil || row.Delivery != nil && d == nil {
			contiguous = false
			continue
		}
		deliveries[i] = d
		p.Indexed++
		latest := h.ProcessedAt.UTC()
		if d != nil {
			for _, step := range d.Steps {
				if step.ProcessedAt.After(latest) {
					latest = step.ProcessedAt
				}
			}
		}
		if p.LastProcessedAt == nil || p.LastProcessedAt.Before(latest) {
			p.LastProcessedAt = &latest
		}
		if contiguous {
			p.Through = &HistoryPosition{StartedAt: row.Run.CreatedAt, RunID: row.Run.ID}
		}
	}
	if p.Expected != p.Indexed {
		r.Status = "GAP"
		return nil
	}
	samples := make([]domain.CheckSample, len(records))
	// The receipt clock is operational, not part of the evidence identity.
	facts := make([]any, len(records))
	var tracked []domain.DeliverySample
	evidence := make([]domain.RiskEvidence, len(records))
	for i, row := range records {
		sample, err := domain.SampleCheck(row.Run, row.Tasks)
		if err != nil {
			return err
		}
		h := row.Receipt
		samples[i] = sample
		item := HistoryItem{ProjectID: row.Run.ProjectID, EventID: h.EventID, Version: row.Run.Status.ResourceVersion, ReceivedAt: h.ReceivedAt.UTC(), ProcessedAt: h.ProcessedAt.UTC(), Check: sample, Delivery: deliveries[i]}
		r.Items = append(r.Items, item)
		evidence[i] = item.riskEvidence()
		fact := []any{item.ProjectID, item.EventID, item.Version, item.Check}
		if d := item.Delivery; d != nil {
			tracked = append(tracked, *d)
			fact = append(fact, d.MergeCommit, d.MergeReceivedAt, d.PushReceivedAt, d.ArtifactID)
			for _, step := range d.Steps {
				fact = append(fact, step.Version, step.SourceDigest, step.ReceivedAt)
			}
		}
		facts[i] = fact
	}
	totals, err := domain.SummarizeSamples(r.Window, r.ObservedAt, samples)
	if err != nil {
		return err
	}
	delivery, err := domain.SummarizeDeliveries(tracked)
	if err != nil {
		return err
	}
	trend, err := domain.SummarizeTrend(samples, deliveries)
	if err != nil {
		return err
	}
	risks, err := domain.ReviewDeliveryRisks(evidence, r.ObservedAt)
	if err != nil {
		return err
	}
	r.Risks = &risks
	r.Trend = &trend
	r.DeliverySummary = &delivery
	raw, err := json.Marshal([]any{"matrix.check-history.v2", r.Scope, r.Projects, r.Window, facts})
	if err != nil {
		return err
	}
	r.Summary = &totals
	r.Digest = domain.ContentDigest(raw)
	r.Status = "READY"
	return nil
}
