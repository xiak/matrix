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
func (r DeliveryRisk) triggerSize() int {
	n := 1
	switch r.Kind {
	case "CHECK_FAILURES":
		n = 2
	case "SLOW_DELIVERY":
		n = 5
	case "STALLED", "DELIVERY_FAILURE":
		if r.StepVersion == 0 || len(r.RunIDs) != 1 {
			return 0
		}
	default:
		return 0
	}
	if len(r.RunIDs) < n || n > 1 && r.StepVersion != 0 {
		return 0
	}
	return n
}

func (r DeliveryRisk) Episode() string {
	n := r.triggerSize()
	if n == 0 {
		return ""
	}
	raw, _ := json.Marshal([]any{"matrix.delivery-risk.v1", r.Kind, r.RunIDs[:n], r.StepVersion})
	return ContentDigest(raw)
}

// FollowUpWindow keeps the original left boundary. A delivery receipt follows
// its run even when it arrives later. Consecutive checks and latency, however,
// need subsequent runs to demonstrate recovery. Never drop their baseline.
func FollowUpWindow(kind string, original, current CheckWindow) CheckWindow {
	if kind == "CHECK_FAILURES" || kind == "SLOW_DELIVERY" {
		original.Until = current.Until
		if end := original.From.Add(maxCheckSpan); original.Until.After(end) {
			original.Until = end
		}
	}
	return original
}

// Multi-run signals need an uninterrupted series through the reporting cutoff.
func (w CheckWindow) ClaimStart() time.Time { return w.Until.Add(-maxCheckSpan) }

// A single run carries all its subsequent receipts regardless of admission
// date. Reopen the smallest complete interval containing its admission.
func (w CheckWindow) EarlierDelivery(admitted time.Time) CheckWindow {
	if admitted.IsZero() || !admitted.Before(w.ClaimStart()) {
		return CheckWindow{}
	}
	from := admitted.UTC().Truncate(time.Second)
	return CheckWindow{From: from, Until: from.Add(time.Second)}
}

func (w CheckWindow) EarlierChecks() CheckWindow {
	prior := CheckWindow{From: w.ClaimStart(), Until: w.From}
	if !prior.Valid() {
		return CheckWindow{}
	}
	return prior
}

// These latest phases can still carry an open failure or a missing
// receipt. The ledger must be reconciled before issuing any reminder.
func UnsettledDeliveryPhases() []DeliveryPhase {
	return []DeliveryPhase{Building, Publishing, Deploying, RollingBack, DeployFailed, RollbackFailed}
}

// A run-specific lookup must never create a trend from an isolated sample.
func (r DeliveryRisk) OpenOnRun(run devops.ResourceID) bool {
	return r.triggerSize() == 1 && r.RunIDs[0] == run && (r.State == riskActive || r.State == riskVerifying)
}

// Later observations can resolve an old signal. A new failure after a
// recovery belongs to its own trigger, even in the same pipeline.
func (r DeliveryRisk) OpenedBefore(boundary time.Time, samples map[devops.ResourceID]RiskEvidence) bool {
	if r.State != riskActive && r.State != riskVerifying {
		return false
	}
	earlier := false
	for _, id := range r.RunIDs[:r.triggerSize()] {
		s, ok := samples[id]
		if !ok || s.Check.RunID != id || s.Check.StartedAt.IsZero() {
			return false
		}
		earlier = earlier || s.Check.StartedAt.Before(boundary)
	}
	return earlier
}

// A rolling window can turn a suffix of one incident into a new pair of
// failures. Do not offer a second initial claim for the same ordered trigger.
func (r DeliveryRisk) CoversTrigger(other DeliveryRisk) bool {
	n := other.triggerSize()
	if r.Kind != other.Kind || r.StepVersion != other.StepVersion || n == 0 {
		return false
	}
	for i := 0; i+n <= len(r.RunIDs); i++ {
		if slices.Equal(r.RunIDs[i:i+n], other.RunIDs[:n]) {
			return true
		}
	}
	return false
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

// RiskWork describes the next outstanding step, independently of who
// may perform it. The deadline belongs to the project, not to a viewer.
type RiskWork struct {
	Task    string    `json:"task"`
	Since   time.Time `json:"since"`
	DueAt   time.Time `json:"dueAt"`
	Urgency string    `json:"urgency"`
}

type RiskDuty struct {
	ID string `json:"reminderId"`
	RiskWork
}

// Start the first claim clock only when every triggering receipt is
// available. Later evidence in the same episode cannot postpone it.
func (r DeliveryRisk) firstAvailable(samples map[devops.ResourceID]RiskEvidence) (time.Time, error) {
	var start time.Time
	for _, id := range r.RunIDs[:r.triggerSize()] {
		s, ok := samples[id]
		if !ok || s.Check.RunID != id || s.CheckProcessedAt.IsZero() {
			return time.Time{}, ErrRiskConflict
		}
		if s.CheckProcessedAt.After(start) {
			start = s.CheckProcessedAt
		}
		if r.Kind == "CHECK_FAILURES" {
			continue
		}
		if s.Delivery == nil {
			return time.Time{}, ErrRiskConflict
		}
		found := false
		for _, step := range s.Delivery.Steps {
			if step.ProcessedAt.IsZero() || step.ProcessedAt.Before(step.ReceivedAt) {
				return time.Time{}, ErrRiskConflict
			}
			if step.ProcessedAt.After(start) {
				start = step.ProcessedAt
			}
			if r.Kind == "SLOW_DELIVERY" {
				if step.Phase != Deployed {
					continue
				}
			} else {
				if step.Version != r.StepVersion {
					continue
				}
				if r.Kind == "STALLED" {
					if threshold := step.ReceivedAt.Add(deliverySilence); threshold.After(start) {
						start = threshold
					}
				}
			}
			found = true
			break
		}
		if !found {
			return time.Time{}, ErrRiskConflict
		}
	}
	return start, nil
}

// Pending includes work waiting for recovery or an independent review.
// Recovery alone closes an unclaimed signal, never a submitted report.
func (f RiskFollowUp) Pending(risk DeliveryRisk, at time.Time, samples map[devops.ResourceID]RiskEvidence) (RiskWork, error) {
	var task string
	var budget time.Duration
	switch f.State {
	case "OWNED":
		task, budget = "HANDLE", 4*time.Hour
		if len(f.Events) > 0 && f.Events[len(f.Events)-1].Action == "RETURN" {
			task = "RETURNED"
		}
	case "SUBMITTED":
		task, budget = "REVIEW", time.Hour
		if risk.State == riskCleared {
			task = "VERIFY"
		}
	case "UNCLAIMED":
		if risk.State == riskCleared {
			return RiskWork{}, nil
		}
		task, budget = "CLAIM", 30*time.Minute
	case "VERIFIED":
		return RiskWork{}, nil
	default:
		return RiskWork{}, ErrRiskConflict
	}

	var start time.Time
	if len(f.Events) > 0 {
		start = f.Events[len(f.Events)-1].RecordedAt
	} else if task == "CLAIM" && risk.triggerSize() > 0 {
		var err error
		start, err = risk.firstAvailable(samples)
		if err != nil {
			return RiskWork{}, err
		}
	}
	if start.IsZero() || start.After(at) {
		return RiskWork{}, ErrRiskConflict
	}
	due := start.Add(budget)
	urgency := "NORMAL"
	if !at.Before(due) {
		urgency = "OVERDUE"
	} else if due.Sub(at) <= 10*time.Minute {
		urgency = "DUE_SOON"
	}
	return RiskWork{Task: task, Since: start.UTC(), DueAt: due.UTC(), Urgency: urgency}, nil
}

// Reminder evaluates the current duty at the server observation time.
// Reviewers can intervene in overdue ownership, but only the existing
// REASSIGN command with fresh evidence and a reason can release the owner.
func (f RiskFollowUp) Reminder(tenant, project, actor string, risk DeliveryRisk, handle, review bool, at time.Time, samples map[devops.ResourceID]RiskEvidence) (RiskDuty, error) {
	actions := f.Actions(actor, risk, handle, review)
	if len(actions) == 0 {
		return RiskDuty{}, nil
	}
	work, err := f.Pending(risk, at, samples)
	if err != nil || work.Task == "" {
		return RiskDuty{}, err
	}
	if slices.Contains(actions, "REASSIGN") {
		if work.Urgency != "OVERDUE" {
			return RiskDuty{}, nil
		}
		work.Task = "INTERVENE"
	}
	// A read receipt survives the warning period. Expiry changes it once.
	namespace := "matrix.risk-reminder.v1"
	if work.Urgency == "OVERDUE" {
		namespace = "matrix.risk-reminder.overdue.v1"
	}
	raw, _ := json.Marshal([]any{namespace, tenant, project, actor, work.Task, len(f.Events), risk})
	return RiskDuty{ID: ContentDigest(raw), RiskWork: work}, nil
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
