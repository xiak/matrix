package domain

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// An episode keeps its identity as recovery evidence arrives. The initial
// latency baseline is part of the trigger. A later failure has its own key.
func (r DeliveryRisk) Episode() string {
	n := 1
	switch r.Kind {
	case "CHECK_FAILURES":
		n = 2
	case "SLOW_DELIVERY":
		n = 5
	case "STALLED", "DELIVERY_FAILURE":
		if r.StepVersion == 0 || len(r.RunIDs) != 1 {
			return ""
		}
	default:
		return ""
	}
	if len(r.RunIDs) < n || n > 1 && r.StepVersion != 0 {
		return ""
	}
	raw, _ := json.Marshal([]any{"matrix.delivery-risk.v1", r.Kind, r.RunIDs[:n], r.StepVersion})
	return ContentDigest(raw)
}

type RiskCommand struct {
	Expected *uint64 `json:"expectedVersion"`
	Action   string  `json:"action"`
	Reason   string  `json:"reason"`
}

func (c RiskCommand) Valid() bool {
	return c.Expected != nil && *c.Expected < MaxRiskEvents && validProjectText(c.Reason, 240, false) &&
		slices.Contains([]string{"CLAIM", "RELEASE", "REPORT", "RETURN", "VERIFY", "REASSIGN"}, c.Action)
}

const MaxRiskEvents = 128

var (
	ErrInvalidRisk  = errors.New("invalid risk follow-up")
	ErrRiskConflict = errors.New("inconsistent risk follow-up evidence")
)

type RiskEvent struct {
	Version    uint64       `json:"version"`
	Actor      string       `json:"actor"`
	Action     string       `json:"action"`
	Reason     string       `json:"reason"`
	RecordedAt time.Time    `json:"recordedAt"`
	Window     CheckWindow  `json:"window"`
	Digest     string       `json:"evidenceDigest"`
	Risk       DeliveryRisk `json:"risk"`
}

type RiskFollowUp struct {
	State  string      `json:"state"`
	Owner  string      `json:"owner,omitempty"`
	Events []RiskEvent `json:"events"`
}

// An operator can report work while a signal is active. A reviewer may
// return it for more work, but cannot certify their own report, dismiss
// a signal, or mark missing evidence as recovery.
func (f RiskFollowUp) Actions(actor string, r DeliveryRisk, handle, review bool) []string {
	actions := []string{}
	if len(f.Events) >= MaxRiskEvents {
		return actions
	}
	switch f.State {
	case "UNCLAIMED":
		if handle {
			actions = append(actions, "CLAIM")
		}
	case "OWNED":
		if f.Owner == actor && handle {
			actions = append(actions, "REPORT", "RELEASE")
		}
		if f.Owner != actor && review {
			actions = append(actions, "REASSIGN")
		}
	case "SUBMITTED":
		if f.Owner != actor && review {
			if r.State == riskCleared {
				actions = append(actions, "VERIFY")
			}
			actions = append(actions, "RETURN")
		}
	}
	return actions
}

// Replay validates both the chain of responsibility and visibility of all
// samples cited in past decisions. A narrower observation cannot undo a
// verified recovery or expose a note about a now-inaccessible run.
func RestoreRiskFollowUp(events []RiskEvent, current DeliveryRisk, now time.Time) (RiskFollowUp, error) {
	f := RiskFollowUp{State: "UNCLAIMED", Events: []RiskEvent{}}
	id := current.Episode()
	if id == "" || now.IsZero() {
		return RiskFollowUp{}, ErrInvalidRisk
	}
	for _, e := range events {
		if e.Version != uint64(len(f.Events)+1) || e.RecordedAt.After(now) || !e.Window.Valid() || e.Window.PipelineID != "" ||
			e.Risk.Episode() != id || devops.ValidateDigest("evidenceDigest", e.Digest) != nil ||
			!slices.Contains([]string{riskActive, riskVerifying, riskCleared}, e.Risk.State) ||
			!validProjectText(e.Reason, 240, false) || e.RecordedAt.IsZero() ||
			devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: e.Actor}) != nil ||
			!slices.Contains(f.Actions(e.Actor, e.Risk, true, true), e.Action) || !f.canObserve(e.Risk, e.RecordedAt) {
			return RiskFollowUp{}, ErrRiskConflict
		}
		switch e.Action {
		case "CLAIM":
			f.State, f.Owner = "OWNED", e.Actor
		case "RELEASE", "REASSIGN":
			f.State, f.Owner = "UNCLAIMED", ""
		case "REPORT":
			f.State = "SUBMITTED"
		case "RETURN":
			f.State = "OWNED"
		case "VERIFY":
			f.State = "VERIFIED"
		}
		f.Events = append(f.Events, e)
	}
	if !f.canObserve(current, now) {
		return RiskFollowUp{}, ErrRiskConflict
	}
	return f, nil
}

func (f RiskFollowUp) canObserve(r DeliveryRisk, at time.Time) bool {
	if len(f.Events) == 0 {
		return true
	}
	prev := f.Events[len(f.Events)-1]
	n := len(prev.Risk.RunIDs)
	return !at.Before(prev.RecordedAt) && len(r.RunIDs) >= n && slices.Equal(prev.Risk.RunIDs, r.RunIDs[:n]) &&
		(prev.Risk.State != riskCleared || r.State == riskCleared && n == len(r.RunIDs))
}

// Reminder is the next personal responsibility, independent of the read
// receipt. Reassignment is an exceptional reviewer action, not a task for
// every reviewer. A read receipt cannot silence a later return or regression.
func (f RiskFollowUp) Reminder(tenant, project, actor string, risk DeliveryRisk, handle, review bool) (string, string) {
	actions := f.Actions(actor, risk, handle, review)
	var task string
	switch {
	case slices.Contains(actions, "REPORT"):
		task = "HANDLE"
		if len(f.Events) > 0 && f.Events[len(f.Events)-1].Action == "RETURN" {
			task = "RETURNED"
		}
	case slices.Contains(actions, "VERIFY"):
		task = "VERIFY"
	case slices.Contains(actions, "RETURN"):
		task = "REVIEW"
	case risk.State != riskCleared && slices.Contains(actions, "CLAIM"):
		task = "CLAIM"
	default:
		return "", ""
	}
	// Include the ordered samples of this episode only. A new observation
	// matters even when the series returns to its earlier ACTIVE state.
	raw, _ := json.Marshal([]any{"matrix.risk-reminder.v1", tenant, project, actor, task, len(f.Events), risk})
	return task, ContentDigest(raw)
}

// A slot is identified by the revision that added it. A stale cancellation
// can never remove a later subscription to the same project.
const MaxRiskSubscriptions = 8

type RiskSubscription struct {
	Number  uint64            `json:"number"`
	Project devops.ResourceID `json:"projectId,omitempty"`
}

type RiskSubscriptions struct {
	Revision uint64             `json:"revision"`
	Items    []RiskSubscription `json:"items"`
}

type RiskSubscriptionChange struct {
	Expected    *uint64            `json:"expectedRevision"`
	Subscribe   *devops.ResourceID `json:"subscribe,omitempty"`
	Unsubscribe *uint64            `json:"unsubscribe,omitempty"`
}

func (c RiskSubscriptionChange) Valid() bool {
	if c.Expected == nil || *c.Expected >= devops.MaximumContractInteger || (c.Subscribe == nil) == (c.Unsubscribe == nil) {
		return false
	}
	if c.Subscribe != nil {
		return devops.ValidateID("projectId", string(*c.Subscribe)) == nil
	}
	return *c.Unsubscribe > 0 && *c.Unsubscribe <= *c.Expected
}

func (s RiskSubscriptions) Valid() bool {
	if s.Revision > devops.MaximumContractInteger || len(s.Items) > MaxRiskSubscriptions || s.Items == nil {
		return false
	}
	var last uint64
	seen := map[devops.ResourceID]bool{}
	for _, item := range s.Items {
		if item.Number <= last || item.Number > s.Revision || seen[item.Project] || devops.ValidateID("projectId", string(item.Project)) != nil {
			return false
		}
		last, seen[item.Project] = item.Number, true
	}
	return true
}

func (s RiskSubscriptions) Change(c RiskSubscriptionChange) (RiskSubscriptions, error) {
	if !c.Valid() {
		return RiskSubscriptions{}, ErrInvalidRisk
	}
	if !s.Valid() || *c.Expected != s.Revision {
		return RiskSubscriptions{}, ErrRiskConflict
	}
	next := RiskSubscriptions{Revision: s.Revision + 1, Items: make([]RiskSubscription, 0, len(s.Items)+1)}
	for _, item := range s.Items {
		if c.Unsubscribe != nil && *c.Unsubscribe == item.Number {
			continue
		}
		if c.Subscribe != nil && *c.Subscribe == item.Project {
			return RiskSubscriptions{}, ErrRiskConflict
		}
		next.Items = append(next.Items, item)
	}
	if c.Subscribe != nil {
		if len(s.Items) == MaxRiskSubscriptions {
			return RiskSubscriptions{}, ErrRiskConflict
		}
		next.Items = append(next.Items, RiskSubscription{Number: next.Revision, Project: *c.Subscribe})
	} else if len(next.Items) == len(s.Items) {
		return RiskSubscriptions{}, ErrRiskConflict
	}
	return next, nil
}
