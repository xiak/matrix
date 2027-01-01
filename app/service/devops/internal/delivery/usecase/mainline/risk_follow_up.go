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

type RiskRecord struct {
	Event                    domain.RiskEvent
	KeyDigest, RequestDigest string
	Decisions                []string
}

type RiskSelection struct {
	Project     devops.ResourceID  `json:"projectId"`
	Window      domain.CheckWindow `json:"window"`
	Digest      string             `json:"evidenceDigest"`
	Kind        string             `json:"kind"`
	RunID       devops.ResourceID  `json:"runId"`
	StepVersion uint64             `json:"stepVersion"`
}

func (s RiskSelection) Valid() bool {
	if !s.Window.Valid() || s.Window.PipelineID != "" || devops.ValidateID("projectId", string(s.Project)) != nil ||
		devops.ValidateDigest("evidenceDigest", s.Digest) != nil || devops.ValidatePipelineRunID("runId", s.RunID) != nil {
		return false
	}
	switch s.Kind {
	case "STALLED", "DELIVERY_FAILURE":
		return s.StepVersion > 0 && s.StepVersion <= MaxFlowSteps
	case "SLOW_DELIVERY", "CHECK_FAILURES":
		return s.StepVersion == 0
	}
	return false
}

type RiskView struct {
	Viewer     string               `json:"viewerId"`
	Scope      devops.ResourceScope `json:"scope"`
	Project    devops.ResourceID    `json:"projectId"`
	Digest     string               `json:"evidenceDigest"`
	Risk       domain.DeliveryRisk  `json:"risk"`
	ObservedAt time.Time            `json:"observedAt"`
	domain.RiskFollowUp
	Actions []string `json:"actions"`
	Applied uint64   `json:"appliedVersion,omitempty"`
}

func RiskPermission(action string) iam.Action {
	switch action {
	case "CLAIM", "REPORT", "RELEASE":
		return iam.ActionDevOpsRiskHandle
	case "VERIFY", "RETURN", "REASSIGN":
		return iam.ActionDevOpsRiskReview
	}
	return ""
}

// Follow-up is shared by the project. A filtered subset is fine for personal
// metrics, but not for adjudicating a recovery on behalf of others. Rebuild
// the exact complete window in the same transaction as the append.
func (s RiskSelection) resolve(ctx context.Context, tx Transaction, prev CheckHistory, at time.Time) (domain.DeliveryRisk, error) {
	var zero domain.DeliveryRisk
	keys, err := tx.CheckIndex(ctx, CheckSelection{Window: s.Window, TerminalProjects: []devops.ResourceID{s.Project}}, CheckKey{}, domain.MaxCheckSamples+1)
	if err != nil {
		return zero, err
	}
	if len(keys) != len(prev.Items) || len(keys) == 0 {
		return zero, ErrStale
	}
	ids := make([]devops.ResourceID, len(keys))
	for i, k := range keys {
		if k.ProjectID != s.Project || k.RunID != prev.Items[i].Check.RunID || k.PipelineID != prev.Items[i].Check.PipelineID {
			return zero, ErrStale
		}
		ids[i] = k.RunID
	}
	rows, err := tx.CheckHistory(ctx, ids)
	if err != nil {
		return zero, err
	}
	if len(rows) != len(keys) {
		return zero, ErrStale
	}
	fresh := CheckHistory{Scope: prev.Scope, Projects: prev.Projects, Window: s.Window, ObservedAt: at.UTC()}
	if err := fresh.reconcile(rows); err != nil {
		return zero, err
	}
	if fresh.Digest != s.Digest || fresh.Risks == nil || fresh.Risks.PolicyVersion != 1 {
		return zero, ErrStale
	}
	for _, r := range fresh.Risks.Items {
		if r.Kind == s.Kind && r.RunIDs[0] == s.RunID && r.StepVersion == s.StepVersion {
			return r, nil
		}
	}
	return zero, ErrStale
}

func (l Ledger) FollowRisk(ctx context.Context, a, pipelines port.Authorization, s RiskSelection, cmd *domain.RiskCommand, key string, authorize ProjectAuthorization) (RiskView, error) {
	var empty, out RiskView
	if !s.Valid() || authorize == nil || (cmd == nil) != (key == "") || cmd != nil && !cmd.Valid() {
		return empty, domain.ErrInvalidRisk
	}
	if a.Subject.Kind != devops.SubjectUser {
		return empty, domain.ErrPublicationDenied
	}
	history, err := l.CheckHistory(ctx, a, pipelines, []devops.ResourceID{s.Project}, s.Window, authorize)
	if err != nil {
		return empty, err
	}
	grant, err := authorize.require(a, iam.ActionDevOpsRiskRead, iam.ResourceDevOpsProject, s.Project)
	if err != nil {
		return empty, err
	}
	if history.Status != "READY" || history.Digest != s.Digest {
		return empty, ErrStale
	}
	handle, h, err := authorize.inspect(a, iam.ActionDevOpsRiskHandle, iam.ResourceDevOpsProject, s.Project)
	if err != nil {
		return empty, err
	}
	review, v, err := authorize.inspect(a, iam.ActionDevOpsRiskReview, iam.ResourceDevOpsProject, s.Project)
	if err != nil {
		return empty, err
	}
	if h && !sameReader(a, handle) || v && !sameReader(a, review) {
		return empty, port.ErrAuthorizationUnavailable
	}
	var incoming RiskRecord
	if cmd != nil {
		ability, ok := handle, h
		if RiskPermission(cmd.Action) == iam.ActionDevOpsRiskReview {
			ability, ok = review, v
		}
		if !ok {
			return empty, domain.ErrPublicationDenied
		}
		incoming.Decisions = []string{grant.DecisionID, ability.DecisionID}
		if err := distinctDecisions(incoming.Decisions); err != nil {
			return empty, err
		}
		incoming.KeyDigest = domain.ContentDigest([]byte(key))
		raw, _ := json.Marshal([]any{s, cmd})
		incoming.RequestDigest = domain.ContentDigest(raw)
	}
	err = l.Store.WithinMainline(ctx, grant, func(tx Transaction, at time.Time) error {
		risk, e := s.resolve(ctx, tx, history, at)
		if e != nil {
			return e
		}
		id := risk.Episode()
		records, e := tx.RiskRecords(ctx, id)
		if e != nil {
			return e
		}
		out = RiskView{Viewer: a.Subject.ID, Scope: history.Scope, Project: s.Project, Digest: s.Digest, Risk: risk, ObservedAt: at.UTC()}
		events := make([]domain.RiskEvent, len(records))
		for i, r := range records {
			events[i] = r.Event
			if cmd != nil && r.Event.Actor == a.Subject.ID && r.KeyDigest == incoming.KeyDigest {
				if r.RequestDigest != incoming.RequestDigest {
					return domain.ErrRiskConflict
				}
				out.Applied = r.Event.Version
			}
		}
		f, e := domain.RestoreRiskFollowUp(events, risk, at)
		if e != nil {
			return e
		}
		if cmd != nil && out.Applied == 0 {
			if *cmd.Expected != uint64(len(events)) {
				return ErrStale
			}
			if !slices.Contains(f.Actions(a.Subject.ID, risk, h, v), cmd.Action) {
				return domain.ErrPublicationDenied
			}
			incoming.Event = domain.RiskEvent{Version: *cmd.Expected + 1, Actor: a.Subject.ID, Action: cmd.Action, Reason: cmd.Reason,
				RecordedAt: at.UTC(), Window: s.Window, Digest: s.Digest, Risk: risk}
			f, e = domain.RestoreRiskFollowUp(append(events, incoming.Event), risk, at)
			if e != nil {
				return e
			}
			if e = tx.AppendRiskRecord(ctx, id, incoming); e != nil {
				return e
			}
			out.Applied = incoming.Event.Version
		}
		out.RiskFollowUp = f
		out.Actions = f.Actions(a.Subject.ID, risk, h, v)
		return nil
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}
