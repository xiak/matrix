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

type HistoryItem struct {
	ProjectID   devops.ResourceID  `json:"projectId"`
	EventID     string             `json:"eventId"`
	Version     uint64             `json:"version"`
	ReceivedAt  time.Time          `json:"receivedAt"`
	ProcessedAt time.Time          `json:"processedAt"`
	Check       domain.CheckSample `json:"check"`
}

type HistoryPosition struct {
	StartedAt time.Time         `json:"startedAt"`
	RunID     devops.ResourceID `json:"runId"`
}

type HistoryProgress struct {
	Expected        int              `json:"expected"`
	Indexed         int              `json:"indexed"`
	Conflicts       int              `json:"conflicts"`
	Through         *HistoryPosition `json:"through,omitempty"`
	LastProcessedAt *time.Time       `json:"lastProcessedAt,omitempty"`
}

type CheckHistory struct {
	Scope      devops.ResourceScope `json:"scope"`
	Projects   []devops.ResourceID  `json:"projectIds"`
	Window     domain.CheckWindow   `json:"window"`
	ObservedAt time.Time            `json:"observedAt"`
	Status     string               `json:"status"`
	Progress   *HistoryProgress     `json:"progress,omitempty"`
	Items      []HistoryItem        `json:"items"`
	Summary    *domain.CheckSummary `json:"summary,omitempty"`
	Digest     string               `json:"evidenceDigest,omitempty"`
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
	for _, g := range granted {
		current, e := authorize(g.action, g.kind, g.id)
		if e != nil {
			return zero, e
		}
		if !sameReader(a, current) || port.ValidateAuthorizationForRequest(current, g.action, g.kind, g.id) != nil {
			return zero, port.ErrAuthorizationUnavailable
		}
	}
	report := CheckHistory{Scope: devops.ResourceScope{TenantID: a.TenantID}, Projects: projects, Window: w, ObservedAt: at.UTC(), Status: "LIMIT", Items: []HistoryItem{}}
	if limit {
		return report, nil
	}
	if err := report.reconcile(records); err != nil {
		return zero, err
	}
	return report, nil
}

func (r *CheckHistory) reconcile(records []CheckRecord) error {
	p := &HistoryProgress{Expected: len(records)}
	r.Progress = p
	contiguous := true
	// Rows arrive newest first. Walk forward from the oldest admission
	// and never advance through a late or inconsistent receipt.
	for i := len(records) - 1; i >= 0; i-- {
		row := records[i]
		h := row.Receipt
		if row.Run.Status.CompletedAt == nil {
			return errEvidence
		}
		if h == nil {
			contiguous = false
			continue
		}
		if h.Conflict || h.ReceivedAt == nil || h.ProcessedAt == nil || !h.ReceivedAt.Equal(*row.Run.Status.CompletedAt) || h.ProcessedAt.Before(*h.ReceivedAt) || h.ProcessedAt.After(r.ObservedAt) {
			p.Conflicts++
			contiguous = false
			continue
		}
		p.Indexed++
		if p.LastProcessedAt == nil || p.LastProcessedAt.Before(*h.ProcessedAt) {
			t := h.ProcessedAt.UTC()
			p.LastProcessedAt = &t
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
	for i, row := range records {
		sample, err := domain.SampleCheck(row.Run, row.Tasks)
		if err != nil {
			return err
		}
		h := row.Receipt
		samples[i] = sample
		item := HistoryItem{ProjectID: row.Run.ProjectID, EventID: h.EventID, Version: row.Run.Status.ResourceVersion, ReceivedAt: h.ReceivedAt.UTC(), ProcessedAt: h.ProcessedAt.UTC(), Check: sample}
		r.Items = append(r.Items, item)
		facts[i] = []any{item.ProjectID, item.EventID, item.Version, item.Check}
	}
	totals, err := domain.SummarizeSamples(r.Window, r.ObservedAt, samples)
	if err != nil {
		return err
	}
	raw, err := json.Marshal([]any{"matrix.check-history.v1", r.Scope, r.Projects, r.Window, facts})
	if err != nil {
		return err
	}
	r.Summary = &totals
	r.Digest = domain.ContentDigest(raw)
	r.Status = "READY"
	return nil
}
