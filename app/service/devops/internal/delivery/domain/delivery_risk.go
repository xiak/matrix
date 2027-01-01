package domain

import (
	"cmp"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// RiskEvidence belongs to a single authorized, reconciled history snapshot.
// The caller supplies neither a mutable workflow state nor the current deployment.
type RiskEvidence struct {
	CheckProcessedAt time.Time
	ProjectID        devops.ResourceID
	Check            CheckSample
	Delivery         *DeliverySample
}

type DeliveryRiskReview struct {
	PolicyVersion int            `json:"policyVersion"`
	Items         []DeliveryRisk `json:"items"`
}

type DeliveryRisk struct {
	Kind        string              `json:"kind"`
	State       string              `json:"state"`
	RunIDs      []devops.ResourceID `json:"runIds"`
	StepVersion uint64              `json:"stepVersion,omitempty"`
}

const (
	riskActive      = "ACTIVE"
	riskVerifying   = "VERIFYING"
	riskCleared     = "CLEARED"
	deliverySilence = 30 * time.Minute
)

type riskPoint struct {
	run    devops.ResourceID
	at     time.Time
	failed bool
	span   int64
}

// ReviewDeliveryRisks is a read-time assessment within the selected admission
// window. A missing record must never be interpreted as a recovery.
func ReviewDeliveryRisks(rows []RiskEvidence, at time.Time) (DeliveryRiskReview, error) {
	if len(rows) > MaxCheckSamples || at.IsZero() {
		return DeliveryRiskReview{}, errCheckClock
	}
	out := DeliveryRiskReview{PolicyVersion: 1, Items: []DeliveryRisk{}}
	type lane struct{ project, pipeline, binding devops.ResourceID }
	type series struct{ checks, deployments []riskPoint }
	groups := map[lane]*series{}
	var order []lane
	for _, r := range rows {
		c := r.Check
		if c.CompletedAt == nil || c.CompletedAt.After(at) {
			return DeliveryRiskReview{}, errCheckClock
		}
		if c.Replay || c.State != devops.PipelineRunFailed && c.State != devops.PipelineRunSucceeded {
			continue
		}
		key := lane{r.ProjectID, c.PipelineID, c.BindingID}
		if groups[key] == nil {
			groups[key] = &series{}
			order = append(order, key)
		}
		g := groups[key]
		g.checks = append(g.checks, riskPoint{run: c.RunID, at: *c.CompletedAt, failed: c.State == devops.PipelineRunFailed})
		d := r.Delivery
		if d == nil {
			continue
		}
		if c.State != devops.PipelineRunSucceeded || len(d.Steps) == 0 || !c.CompletedAt.Equal(d.CheckCompletedAt) {
			return DeliveryRiskReview{}, errCheckClock
		}
		var failure uint64
		for i, s := range d.Steps {
			if s.ReceivedAt.After(at) || s.ReceivedAt.Before(s.ObservedAt) || s.ObservedAt.Before(*c.CompletedAt) {
				return DeliveryRiskReview{}, errCheckClock
			}
			switch s.Phase {
			case Deployed:
				span, ok := checkInterval(c.StartedAt, s.ObservedAt)
				if !ok {
					return DeliveryRiskReview{}, errCheckClock
				}
				g.deployments = append(g.deployments, riskPoint{run: c.RunID, at: s.ObservedAt, span: span})
			case DeployFailed, RollbackFailed:
				if failure == 0 {
					failure = s.Version
				}
			case Building, Publishing, Deploying, RollingBack:
				// A pause in receipt ingestion is evidence of silence, not proof
				// that the service failed. A new receipt ends only this silence.
				until, state := at, riskActive
				if i+1 < len(d.Steps) {
					until, state = d.Steps[i+1].ReceivedAt, riskCleared
				}
				if until.Sub(s.ReceivedAt) >= deliverySilence {
					out.Items = append(out.Items, DeliveryRisk{Kind: "STALLED", State: state, RunIDs: []devops.ResourceID{c.RunID}, StepVersion: s.Version})
				}
			}
		}
		if failure != 0 {
			state := riskActive
			switch d.Steps[len(d.Steps)-1].Phase {
			case RollingBack:
				state = riskVerifying
			case RolledBack:
				state = riskCleared
			}
			out.Items = append(out.Items, DeliveryRisk{Kind: "DELIVERY_FAILURE", State: state, RunIDs: []devops.ResourceID{c.RunID}, StepVersion: failure})
		}
	}
	for _, k := range order {
		out.reviewSeries(groups[k].checks, false)
		out.reviewSeries(groups[k].deployments, true)
	}
	return out, nil
}

// Two consecutive breaches open one episode. Keep its original baseline
// until two consecutive normal observations close it, even across retries.
func (r *DeliveryRiskReview) reviewSeries(points []riskPoint, latency bool) {
	slices.SortFunc(points, func(a, b riskPoint) int {
		if n := a.at.Compare(b.at); n != 0 {
			return n
		}
		return cmp.Compare(a.run, b.run)
	})
	kind, history := "CHECK_FAILURES", 0
	if latency {
		kind, history = "SLOW_DELIVERY", 3
	}
	var active *DeliveryRisk
	var baseline int64
	breached := func(p riskPoint) bool {
		if !latency {
			return p.failed
		}
		return p.span-baseline >= int64(5*time.Minute/time.Microsecond) && 2*p.span >= 3*baseline
	}
	for i := history + 1; i < len(points); i++ {
		if active == nil {
			start := i - history - 1
			if latency {
				v := [3]int64{points[start].span, points[start+1].span, points[start+2].span}
				slices.Sort(v[:])
				baseline = v[1]
			}
			if !breached(points[i-1]) || !breached(points[i]) {
				continue
			}
			r.Items = append(r.Items, DeliveryRisk{Kind: kind, State: riskActive})
			active = &r.Items[len(r.Items)-1]
			for _, p := range points[start : i+1] {
				active.RunIDs = append(active.RunIDs, p.run)
			}
			continue
		}
		active.RunIDs = append(active.RunIDs, points[i].run)
		switch {
		case breached(points[i]):
			active.State = riskActive
		case active.State == riskVerifying:
			active.State = riskCleared
			active = nil
			// The closing observation may inform the next baseline, but cannot
			// also count as its first breach. Resume with the next fresh pair.
			i++
		default:
			active.State = riskVerifying
		}
	}
}
