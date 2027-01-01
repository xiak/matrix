package domain

import (
	"encoding/json"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

const MaxCheckSamples = 64
const maxCheckSpan = 31 * 24 * time.Hour

// A check belongs to exactly one adjacent admission window, even if the
// last task completed later. Reporting never changes a run or its receipts.
type CheckWindow struct {
	From       time.Time         `json:"from"`
	Until      time.Time         `json:"until"`
	PipelineID devops.ResourceID `json:"pipelineId,omitempty"`
}

func (w CheckWindow) Valid() bool {
	return !w.From.IsZero() && w.From.Year() >= 1 && w.Until.Year() <= 9999 &&
		w.From.Location() == time.UTC && w.Until.Location() == time.UTC &&
		w.From.Nanosecond() == 0 && w.Until.Nanosecond() == 0 && w.Until.After(w.From) && w.Until.Sub(w.From) <= maxCheckSpan &&
		(w.PipelineID == "" || devops.ValidateID("pipelineId", string(w.PipelineID)) == nil)
}

type CheckSample struct {
	RunID        devops.ResourceID        `json:"runId"`
	PipelineID   devops.ResourceID        `json:"pipelineId"`
	BindingID    devops.ResourceID        `json:"repositoryBindingId"`
	Revision     string                   `json:"revisionDigest"`
	InputDigest  string                   `json:"inputDigest"`
	Number       uint64                   `json:"changeNumber"`
	Replay       bool                     `json:"replay"`
	State        devops.PipelineRunState  `json:"checkState"`
	Reason       devops.PipelineRunReason `json:"reason,omitempty"`
	StartedAt    time.Time                `json:"startedAt"`
	CompletedAt  *time.Time               `json:"completedAt,omitempty"`
	Coverage     string                   `json:"coverage"`
	ElapsedUs    *int64                   `json:"elapsedUs,omitempty"`
	FirstClaimUs *int64                   `json:"firstClaimUs,omitempty"`
	TaskUs       *int64                   `json:"taskUs,omitempty"`
	Attempts     int                      `json:"attempts"`
	Retried      int                      `json:"retriedAttempts"`
	Reclaimed    int                      `json:"reclaimedAttempts"`
}

// Count observed commands, not the largest attempt or lease number. The
// same attempt may be both a retry and a takeover.
func SampleCheck(r devops.PipelineRun, tasks []CheckTaskWindow) (CheckSample, error) {
	m, err := MeasureCheck(r, tasks)
	if err != nil {
		return CheckSample{}, err
	}
	out := CheckSample{
		RunID: m.RunID, PipelineID: m.PipelineID, BindingID: r.Input.RepositoryBindingID, Revision: r.Input.PipelineRevisionDigest,
		InputDigest: m.InputDigest, Number: r.Input.Change.Number, Replay: r.Replay != nil, State: m.CheckState, Reason: r.Status.Reason,
		StartedAt: m.StartedAt, CompletedAt: m.CompletedAt, Coverage: m.Coverage, ElapsedUs: m.ElapsedUs, FirstClaimUs: m.FirstClaimUs, TaskUs: m.TaskUs,
		Attempts: len(m.Tasks),
	}
	for _, v := range m.Tasks {
		if v.Attempt > 1 {
			out.Retried++
		}
		if v.Reclaimed {
			out.Reclaimed++
		}
	}
	return out, nil
}

type CheckPercentiles struct {
	Samples int    `json:"samples"`
	P50     *int64 `json:"p50Us,omitempty"`
	P95     *int64 `json:"p95Us,omitempty"`
	P99     *int64 `json:"p99Us,omitempty"`
}

// Nearest rank on individual runs. Missing spans never contribute a zero.
func percentiles(values []int64) CheckPercentiles {
	n := len(values)
	if n == 0 {
		return CheckPercentiles{}
	}
	slices.Sort(values)
	rank := func(p int) *int64 { return &values[(n*p-1)/100] }
	return CheckPercentiles{Samples: n, P50: rank(50), P95: rank(95), P99: rank(99)}
}

type CheckSummary struct {
	Succeeded  int              `json:"succeeded"`
	Failed     int              `json:"failed"`
	Cancelled  int              `json:"cancelled"`
	Manual     int              `json:"manual"`
	Open       int              `json:"open"`
	Replays    int              `json:"replays"`
	Complete   int              `json:"complete"`
	Partial    int              `json:"partial"`
	Missing    int              `json:"missing"`
	Attempts   int              `json:"attempts"`
	Retried    int              `json:"retriedAttempts"`
	Reclaimed  int              `json:"reclaimedAttempts"`
	Elapsed    CheckPercentiles `json:"elapsed"`
	FirstClaim CheckPercentiles `json:"firstClaim"`
	Tasks      CheckPercentiles `json:"tasks"`
}

type CheckMetrics struct {
	Scope      devops.ResourceScope `json:"scope"`
	ProjectID  devops.ResourceID    `json:"projectId"`
	Window     CheckWindow          `json:"window"`
	ObservedAt time.Time            `json:"observedAt"`
	Status     string               `json:"status"`
	Items      []CheckSample        `json:"items"`
	Summary    *CheckSummary        `json:"summary,omitempty"`
	Digest     string               `json:"evidenceDigest,omitempty"`
}

// Report identity covers the authorized facts in admission order, never
// the observation clock. Re-reading the same evidence yields the same ID.
func SummarizeChecks(scope devops.ResourceScope, project devops.ResourceID, window CheckWindow, at time.Time, rows []CheckSample) (CheckMetrics, error) {
	report := CheckMetrics{Scope: scope, ProjectID: project, Window: window, ObservedAt: at, Status: "READY", Items: rows}
	if report.Items == nil {
		report.Items = []CheckSample{}
	}
	totals, err := SummarizeSamples(window, at, rows)
	if err != nil {
		return CheckMetrics{}, err
	}
	raw, err := json.Marshal([]any{"matrix.check-metrics.v1", scope, project, window, report.Items})
	if err != nil {
		return CheckMetrics{}, err
	}
	report.Digest = ContentDigest(raw)
	report.Summary = &totals
	return report, nil
}

// SummarizeSamples computes percentiles over individual runs, even when
// their projects have very different sample counts.
func SummarizeSamples(window CheckWindow, at time.Time, rows []CheckSample) (CheckSummary, error) {
	if len(rows) > MaxCheckSamples || !window.Valid() || at.IsZero() {
		return CheckSummary{}, errCheckClock
	}
	var totals CheckSummary
	var elapsed, wait, tasks []int64
	seen := make(map[devops.ResourceID]bool, len(rows))
	for i, r := range rows {
		if seen[r.RunID] || r.StartedAt.Before(window.From) || !r.StartedAt.Before(window.Until) ||
			(window.PipelineID != "" && window.PipelineID != r.PipelineID) ||
			i > 0 && (r.StartedAt.After(rows[i-1].StartedAt) || r.StartedAt.Equal(rows[i-1].StartedAt) && r.RunID >= rows[i-1].RunID) {
			return CheckSummary{}, errCheckClock
		}
		seen[r.RunID] = true
		switch r.State {
		case devops.PipelineRunSucceeded:
			totals.Succeeded++
		case devops.PipelineRunFailed:
			totals.Failed++
		case devops.PipelineRunCancelled:
			totals.Cancelled++
		case devops.PipelineRunManualIntervention:
			totals.Manual++
		default:
			totals.Open++
		}
		switch r.Coverage {
		case "COMPLETE":
			totals.Complete++
		case "PARTIAL":
			totals.Partial++
		case "MISSING":
			totals.Missing++
		case "OPEN":
		default:
			return CheckSummary{}, errCheckClock
		}
		if r.Replay {
			totals.Replays++
		}
		totals.Attempts += r.Attempts
		totals.Retried += r.Retried
		totals.Reclaimed += r.Reclaimed
		if r.ElapsedUs != nil {
			elapsed = append(elapsed, *r.ElapsedUs)
		}
		if r.FirstClaimUs != nil {
			wait = append(wait, *r.FirstClaimUs)
		}
		if r.TaskUs != nil {
			tasks = append(tasks, *r.TaskUs)
		}
	}
	totals.Elapsed, totals.FirstClaim, totals.Tasks = percentiles(elapsed), percentiles(wait), percentiles(tasks)
	return totals, nil
}

// DeliveryIndicators use the admission cohort, even when deployment happens
// later. A replay, cancellation or manual intervention is visible evidence,
// never another pass or fail. Deployments and rollbacks have separate bases.
type DeliveryIndicators struct {
	Passed         int              `json:"passed"`
	Failed         int              `json:"failed"`
	Retried        int              `json:"retried"`
	Deployed       int              `json:"deployed"`
	DeployFailed   int              `json:"deployFailed"`
	RolledBack     int              `json:"rolledBack"`
	RollbackFailed int              `json:"rollbackFailed"`
	CheckToDeploy  CheckPercentiles `json:"checkToDeploy"`
}

type DeliveryDay struct {
	Date     string             `json:"date"`
	Outcomes DeliveryIndicators `json:"outcomes"`
}

type DeliveryTrend struct {
	Overall DeliveryIndicators `json:"overall"`
	Days    []DeliveryDay      `json:"days"`
}

// SummarizeTrend takes the same aligned, reconciled checks and signed delivery
// chains as the history read. Percentiles are computed over individual spans,
// never over daily medians. Sparse days carry no imputed observations.
func SummarizeTrend(checks []CheckSample, deliveries []*DeliverySample) (DeliveryTrend, error) {
	if len(checks) != len(deliveries) || len(checks) > MaxCheckSamples {
		return DeliveryTrend{}, errCheckClock
	}
	type bucket struct {
		values DeliveryIndicators
		spans  []int64
	}
	var total bucket
	byDay := make(map[string]*bucket)
	dates := []string{}
	for i, r := range checks {
		day := r.StartedAt.UTC().Format(time.DateOnly)
		if byDay[day] == nil {
			byDay[day] = new(bucket)
			dates = append(dates, day)
		}
		d := deliveries[i]
		if d != nil && (r.Replay || r.State != devops.PipelineRunSucceeded || r.CompletedAt == nil || !r.CompletedAt.Equal(d.CheckCompletedAt)) {
			return DeliveryTrend{}, errCheckClock
		}
		if r.Replay || r.State != devops.PipelineRunSucceeded && r.State != devops.PipelineRunFailed {
			continue
		}
		for _, b := range []*bucket{&total, byDay[day]} {
			if r.State == devops.PipelineRunSucceeded {
				b.values.Passed++
			} else {
				b.values.Failed++
			}
			if r.Retried > 0 {
				b.values.Retried++
			}
			if d == nil {
				continue
			}
			for _, step := range d.Steps {
				switch step.Phase {
				case Deployed:
					span, ok := checkInterval(r.StartedAt, step.ObservedAt)
					if !ok || step.ObservedAt.Before(d.CheckCompletedAt) {
						return DeliveryTrend{}, errCheckClock
					}
					b.values.Deployed++
					b.spans = append(b.spans, span)
				case DeployFailed:
					b.values.DeployFailed++
				case RolledBack:
					b.values.RolledBack++
				case RollbackFailed:
					b.values.RollbackFailed++
				}
			}
		}
	}
	total.values.CheckToDeploy = percentiles(total.spans)
	out := DeliveryTrend{Overall: total.values, Days: make([]DeliveryDay, 0, len(dates))}
	slices.Sort(dates)
	for _, date := range dates {
		b := byDay[date]
		b.values.CheckToDeploy = percentiles(b.spans)
		out.Days = append(out.Days, DeliveryDay{Date: date, Outcomes: b.values})
	}
	return out, nil
}

// DeliverySample is a verified history following one original check. The two
// arrival clocks measure when MATRIX had both facts, not when a person merged.
type DeliverySample struct {
	CheckCompletedAt time.Time      `json:"-"`
	MergeCommit      string         `json:"mergeCommit"`
	MergeReceivedAt  time.Time      `json:"mergeReceivedAt"`
	PushReceivedAt   time.Time      `json:"pushReceivedAt"`
	ArtifactID       string         `json:"artifactId,omitempty"`
	Steps            []DeliveryStep `json:"steps"`
}

type DeliveryStep struct {
	Version      uint64        `json:"version"`
	Phase        DeliveryPhase `json:"phase"`
	Attempt      uint64        `json:"attempt"`
	ObservedAt   time.Time     `json:"observedAt"`
	ReceivedAt   time.Time     `json:"receivedAt"`
	ProcessedAt  time.Time     `json:"processedAt"`
	SourceDigest string        `json:"sourceDigest"`
}

type DeliverySummary struct {
	Tracked        int              `json:"tracked"`
	Published      int              `json:"published"`
	Deployed       int              `json:"deployed"`
	DeployFailed   int              `json:"deployFailed"`
	RolledBack     int              `json:"rolledBack"`
	RollbackFailed int              `json:"rollbackFailed"`
	MergeWait      CheckPercentiles `json:"mergeWait"`
	TimeToPublish  CheckPercentiles `json:"timeToPublish"`
	TimeToDeploy   CheckPercentiles `json:"timeToDeploy"`
	TimeToRollback CheckPercentiles `json:"timeToRollback"`
}

// SummarizeDeliveries consumes replay-verified transitions in version order.
// Keep the deployment outcome even after rollback. Never substitute the
// query clock or the last failed attempt for a missing successful endpoint.
func SummarizeDeliveries(rows []DeliverySample) (DeliverySummary, error) {
	var summary DeliverySummary
	var wait, publish, deploy, rollback []int64
	add := func(values *[]int64, start, end time.Time) bool {
		us, ok := checkInterval(start, end)
		if !ok || start.IsZero() {
			return false
		}
		*values = append(*values, us)
		return true
	}
	for _, row := range rows {
		paired := row.MergeReceivedAt
		if row.PushReceivedAt.After(paired) {
			paired = row.PushReceivedAt
		}
		if len(row.Steps) == 0 || row.MergeReceivedAt.Before(row.CheckCompletedAt) || row.PushReceivedAt.Before(row.CheckCompletedAt) || row.Steps[0].ObservedAt.Before(paired) || !add(&wait, row.CheckCompletedAt, paired) {
			return DeliverySummary{}, errCheckClock
		}
		var published, reversing time.Time
		for _, step := range row.Steps {
			switch step.Phase {
			case Published:
				if !add(&publish, paired, step.ObservedAt) {
					return DeliverySummary{}, errCheckClock
				}
				published = step.ObservedAt
			case Deployed:
				if !add(&deploy, published, step.ObservedAt) {
					return DeliverySummary{}, errCheckClock
				}
			case DeployFailed:
				summary.DeployFailed++
			case RollingBack:
				reversing = step.ObservedAt
			case RolledBack:
				if !add(&rollback, reversing, step.ObservedAt) {
					return DeliverySummary{}, errCheckClock
				}
			case RollbackFailed:
				summary.RollbackFailed++
			}
		}
	}
	summary.Tracked, summary.Published, summary.Deployed, summary.RolledBack = len(rows), len(publish), len(deploy), len(rollback)
	summary.MergeWait, summary.TimeToPublish = percentiles(wait), percentiles(publish)
	summary.TimeToDeploy, summary.TimeToRollback = percentiles(deploy), percentiles(rollback)
	return summary, nil
}
