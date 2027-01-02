package domain

import (
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

func TestRiskResolutionRequiresASeparateReviewerAndVisibleRecovery(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	signal := DeliveryRisk{Kind: "CHECK_FAILURES", State: "ACTIVE", RunIDs: []devopsv1.ResourceID{"a", "b"}}
	event := func(v uint64, actor, action string, r DeliveryRisk) RiskEvent {
		return RiskEvent{Version: v, Actor: actor, Action: action, Reason: "Investigated failures", Risk: r,
			RecordedAt: at, Window: CheckWindow{From: at.Add(-time.Hour), Until: at}, Digest: ContentDigest([]byte("basis"))}
	}
	cleared := DeliveryRisk{Kind: signal.Kind, State: "CLEARED", RunIDs: []devopsv1.ResourceID{"a", "b", "c", "d"}}
	if signal.Episode() == "" || signal.Episode() != cleared.Episode() {
		t.Fatal("lost episode on recovery")
	}
	slow := DeliveryRisk{Kind: "SLOW_DELIVERY", State: "ACTIVE", RunIDs: []devopsv1.ResourceID{"a", "b", "c", "d", "e"}}
	before := slow.Episode()
	slow.RunIDs[0] = "prior"
	if before == "" || before == slow.Episode() {
		t.Fatal("mixed latency baselines")
	}
	original := []RiskEvent{event(1, "operator", "CLAIM", signal), event(2, "operator", "REPORT", signal)}
	f, err := RestoreRiskFollowUp(original, signal, at)
	if err != nil || f.State != "SUBMITTED" || len(f.Actions("operator", cleared, true, true)) != 0 ||
		len(f.Actions("reviewer", cleared, true, false)) != 0 || !slices.Equal(f.Actions("reviewer", signal, false, true), []string{"RETURN"}) {
		t.Fatal("review was not independent", f, err)
	}
	decisions := append(original, event(3, "reviewer", "VERIFY", cleared))
	verified, err := RestoreRiskFollowUp(decisions, cleared, at)
	if err != nil || verified.State != "VERIFIED" || len(verified.Actions("reviewer", cleared, true, true)) != 0 {
		t.Fatal("verification", err)
	}
	for _, invalid := range [][]RiskEvent{
		{original[1]}, append(original, event(3, "operator", "VERIFY", cleared)), append(original, event(3, "reviewer", "VERIFY", signal)),
		{original[0], event(2, "reviewer", "REPORT", signal)}, append(decisions, event(4, "reviewer", "RETURN", cleared)),
	} {
		if _, err := RestoreRiskFollowUp(invalid, cleared, at); !errors.Is(err, ErrRiskConflict) {
			t.Fatal("accepted invalid event", invalid, err)
		}
	}
	for _, r := range []DeliveryRisk{signal, {Kind: signal.Kind, State: "CLEARED", RunIDs: []devopsv1.ResourceID{"a", "b", "d", "e"}}} {
		if f, e := RestoreRiskFollowUp(decisions, r, at); !errors.Is(e, ErrRiskConflict) || len(f.Events) > 0 {
			t.Fatal("hidden history", f, e)
		}
	}
	zero := uint64(0)
	for _, note := range []string{"", " x", "two\nlines", "hidden\u202econtrol"} {
		if (RiskCommand{Expected: &zero, Action: "CLAIM", Reason: note}).Valid() {
			t.Fatal("invalid note", note)
		}
	}
}

func TestDeliveryRiskReviewRequiresIndependentEvidenceAndStableRecovery(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	point := func(id, project, binding string, offset int, minutes int64) RiskEvidence {
		end := at.Add(time.Duration(offset) * time.Hour)
		c := CheckSample{RunID: devopsv1.ResourceID(id), PipelineID: "ship", BindingID: devopsv1.ResourceID(binding), StartedAt: end.Add(-time.Minute), CompletedAt: &end, State: devopsv1.PipelineRunFailed}
		r := RiskEvidence{ProjectID: devopsv1.ResourceID(project), Check: c}
		if minutes > 0 {
			r.Check.State = devopsv1.PipelineRunSucceeded
			deployed := c.StartedAt.Add(time.Duration(minutes) * time.Minute)
			r.Delivery = &DeliverySample{CheckCompletedAt: end, Steps: []DeliveryStep{{Version: 1, Phase: Deployed, ObservedAt: deployed, ReceivedAt: deployed}}}
		}
		return r
	}
	review := func(rows []RiskEvidence, want string) []DeliveryRisk {
		t.Helper()
		r, err := ReviewDeliveryRisks(rows, at.Add(48*time.Hour))
		if err != nil || r.PolicyVersion != 1 || r.Items == nil || want == "" && len(r.Items) != 0 || want != "" && (len(r.Items) != 1 || r.Items[0].State != want) {
			t.Fatal(want, r, err)
		}
		return r.Items
	}
	first := point("a", "one", "repo", 1, 0)
	replay := point("replay", "one", "repo", 2, 1)
	replay.Check.Replay = true
	replay.Delivery = nil
	skipped := point("cancel", "one", "repo", 2, 0)
	skipped.Check.State = devopsv1.PipelineRunCancelled
	rows := []RiskEvidence{point("other", "two", "repo", 2, 0), point("moved", "one", "other", 2, 0), replay, skipped, first}
	review(rows, "")
	rows = append(rows, point("b", "one", "repo", 3, 0))
	if s := review(rows, "ACTIVE")[0]; s.Kind != "CHECK_FAILURES" || !slices.Equal(s.RunIDs, []devopsv1.ResourceID{"a", "b"}) {
		t.Fatal(s)
	}
	rows = append(rows, point("c", "one", "repo", 4, 1))
	review(rows, "VERIFYING")
	rows = append(rows, point("d", "one", "repo", 5, 0))
	review(rows, "ACTIVE")
	rows = append(rows, point("e", "one", "repo", 6, 1), point("f", "one", "repo", 7, 1))
	slices.Reverse(rows)
	if s := review(rows, "CLEARED")[0]; len(s.RunIDs) != 6 || s.RunIDs[5] != "f" {
		t.Fatal(s)
	}
	// A rolling report sees b+c as its first failures. Replaying from the
	// claimed window must follow a+b through recovery and keep the next
	// incident independent.
	series := []RiskEvidence{first, point("b", "one", "repo", 2, 0), point("c", "one", "repo", 3, 0),
		point("d", "one", "repo", 4, 1), point("e", "one", "repo", 5, 1)}
	claimed := review(series[:2], "ACTIVE")[0]
	rolled := review(series[1:3], "ACTIVE")[0]
	restored := review(series, "CLEARED")[0]
	if restored.Episode() != claimed.Episode() || rolled.Episode() == claimed.Episode() || !restored.CoversTrigger(rolled) {
		t.Fatal("lost original episode while recovering", claimed, rolled, restored)
	}
	independent := review([]RiskEvidence{point("f", "one", "repo", 6, 0), point("g", "one", "repo", 7, 0)}, "ACTIVE")[0]
	if restored.CoversTrigger(independent) {
		t.Fatal("suppressed a new incident")
	}
	// A change of baseline must not turn a recovery into a new breach.
	// 12 clears the 10-minute baseline, even though [5,15,5] would flag it.
	var recovered []RiskEvidence
	for i, minutes := range []int64{10, 10, 10, 15, 15, 5, 15, 5, 12, 20} {
		recovered = append(recovered, point(string(rune('a'+i)), "one", "repo", i, minutes))
	}
	review(recovered, "CLEARED")
	again, err := ReviewDeliveryRisks(append(recovered, point("k", "one", "repo", 10, 20)), at.Add(48*time.Hour))
	if err != nil || len(again.Items) != 2 || again.Items[1].State != "ACTIVE" ||
		!slices.Equal(again.Items[1].RunIDs, []devopsv1.ResourceID{"g", "h", "i", "j", "k"}) {
		t.Fatal("second alarm must require two new breaches", again, err)
	}
	for _, v := range [][2]int64{{5, 9}, {20, 29}, {10, 15}} {
		var cycle []RiskEvidence
		for i, n := range []int64{v[0] + 1, v[0] - 1, v[0], v[1], v[1]} {
			cycle = append(cycle, point(string(rune('a'+i)), "one", "repo", i, n))
		}
		if v[0] != 10 {
			review(cycle, "")
			continue
		}
		if s := review(cycle, "ACTIVE")[0]; s.Kind != "SLOW_DELIVERY" || len(s.RunIDs) != 5 {
			t.Fatal(s)
		}
		cycle = append(cycle, point("f", "one", "repo", 5, 16), point("g", "one", "repo", 6, 14))
		review(cycle, "VERIFYING")
		cycle = append(cycle, point("h", "one", "repo", 7, 14))
		review(cycle, "CLEARED")
	}
}

func TestRiskReviewSeparatesReceiptSilenceFromRollbackAndRecovery(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	steps := []DeliveryStep{}
	add := func(p DeliveryPhase, mins int) {
		ts := at.Add(time.Duration(mins) * time.Minute)
		steps = append(steps, DeliveryStep{Phase: p, Version: uint64(len(steps) + 1), ObservedAt: ts, ReceivedAt: ts})
	}
	review := func(now time.Time) []DeliveryRisk {
		r, err := ReviewDeliveryRisks([]RiskEvidence{{Check: CheckSample{RunID: "run", State: devopsv1.PipelineRunSucceeded, StartedAt: at.Add(-time.Minute), CompletedAt: &at}, Delivery: &DeliverySample{CheckCompletedAt: at, Steps: steps}}}, now)
		if err != nil {
			t.Fatal(err)
		}
		return r.Items
	}
	add(Deploying, 0)
	if len(review(at.Add(30*time.Minute-time.Microsecond))) != 0 {
		t.Fatal("early warning")
	}
	if x := review(at.Add(30 * time.Minute)); len(x) != 1 || x[0].State != "ACTIVE" || x[0].Kind != "STALLED" {
		t.Fatal(x)
	}
	add(DeployFailed, 31)
	end := at.Add(55 * time.Minute)
	if x := review(end); len(x) != 2 || x[0].State != "CLEARED" || x[1].State != "ACTIVE" || x[1].Kind != "DELIVERY_FAILURE" {
		t.Fatal(x)
	}
	add(RollingBack, 33)
	if x := review(end); len(x) != 2 || x[1].State != "VERIFYING" {
		t.Fatal(x)
	}
	add(RollbackFailed, 39)
	if x := review(end); len(x) != 2 || x[1].State != "ACTIVE" || x[1].StepVersion != 2 {
		t.Fatal(x)
	}
	steps[3].Phase = RolledBack
	if x := review(end); len(x) != 2 || x[1].State != "CLEARED" {
		t.Fatal(x)
	}
}

func TestDeliveryTrendKeepsOriginalAdmissionAndIndependentOutcomes(t *testing.T) {
	midnight := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var checks []CheckSample
	var history []*DeliverySample
	add := func(start time.Time, state devopsv1.PipelineRunState, replay bool, retries int, phases ...DeliveryPhase) {
		finish := start.Add(time.Second)
		checks = append(checks, CheckSample{StartedAt: start, CompletedAt: &finish, State: state, Replay: replay, Retried: retries})
		var chain *DeliverySample
		for _, phase := range phases {
			if chain == nil {
				chain = &DeliverySample{CheckCompletedAt: finish}
			}
			chain.Steps = append(chain.Steps, DeliveryStep{Phase: phase, ObservedAt: midnight.Add(time.Minute)})
		}
		history = append(history, chain)
	}
	add(midnight, devopsv1.PipelineRunSucceeded, false, 0, Deployed, RollingBack, RollbackFailed)
	add(midnight, devopsv1.PipelineRunFailed, false, 2)
	add(midnight, devopsv1.PipelineRunSucceeded, true, 1)
	add(midnight, devopsv1.PipelineRunCancelled, false, 1)
	add(midnight, devopsv1.PipelineRunManualIntervention, false, 0)
	add(midnight.Add(-time.Second), devopsv1.PipelineRunSucceeded, false, 0, DeployFailed, RollingBack, RolledBack)
	for i := 1; i <= 3; i++ {
		add(midnight.Add(-time.Duration(i)*time.Minute), devopsv1.PipelineRunSucceeded, false, 0, Deployed)
	}
	trend, err := SummarizeTrend(checks, history)
	o := trend.Overall
	if err != nil || len(trend.Days) != 2 || trend.Days[0].Date != "2026-12-31" || trend.Days[1].Date != "2027-01-01" ||
		o.Passed != 5 || o.Failed != 1 || o.Retried != 1 || o.Deployed != 4 || o.DeployFailed != 1 || o.RolledBack != 1 || o.RollbackFailed != 1 ||
		o.CheckToDeploy.Samples != 4 || *o.CheckToDeploy.P50 != 120000000 || *o.CheckToDeploy.P95 != 240000000 ||
		trend.Days[0].Outcomes.RolledBack != 1 || trend.Days[1].Outcomes.Failed != 1 || trend.Days[1].Outcomes.Passed != 1 {
		t.Fatal(trend, err)
	}
	empty, err := SummarizeTrend(checks[2:5], history[2:5])
	if err != nil || empty.Overall != (DeliveryIndicators{}) || len(empty.Days) != 1 || empty.Days[0].Outcomes != (DeliveryIndicators{}) {
		t.Fatal("an excluded check became a measured outcome", empty, err)
	}
	history[2] = history[0]
	if _, err = SummarizeTrend(checks, history); !errors.Is(err, errCheckClock) {
		t.Fatal("replay contributed a delivery")
	}
	history[2] = nil
	history[0].Steps[0].ObservedAt = midnight.Add(-time.Second)
	if _, err = SummarizeTrend(checks, history); !errors.Is(err, errCheckClock) {
		t.Fatal("deployment before check completion")
	}
}

func TestDeliveryIntervalsStartAtPairAndCountOnlyObservedOutcomes(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var rows []DeliverySample
	for i := 0; i < 20; i++ {
		paired := at.Add(time.Duration((i*7)%20) * time.Microsecond)
		row := DeliverySample{CheckCompletedAt: at, MergeReceivedAt: at, PushReceivedAt: paired}
		if i%2 == 1 {
			row.MergeReceivedAt, row.PushReceivedAt = row.PushReceivedAt, row.MergeReceivedAt
		}
		row.Steps = []DeliveryStep{{Phase: Building, ObservedAt: paired}}
		if i < 2 {
			row.Steps = append(row.Steps, DeliveryStep{Phase: Publishing, ObservedAt: paired}, DeliveryStep{Phase: Published, ObservedAt: paired})
		}
		if i == 1 {
			row.Steps = append(row.Steps, DeliveryStep{Phase: Deploying, ObservedAt: paired}, DeliveryStep{Phase: Deployed, ObservedAt: paired.Add(time.Second)}, DeliveryStep{Phase: RollingBack, ObservedAt: paired.Add(time.Minute)}, DeliveryStep{Phase: RollbackFailed, ObservedAt: paired.Add(2 * time.Minute)})
		}
		rows = append(rows, row)
	}
	s, err := SummarizeDeliveries(rows)
	if err != nil || s.Tracked != 20 || s.Published != 2 || s.Deployed != 1 || s.RollbackFailed != 1 || s.RolledBack != 0 ||
		s.MergeWait.Samples != 20 || *s.MergeWait.P50 != 9 || *s.MergeWait.P95 != 18 || *s.MergeWait.P99 != 19 ||
		s.TimeToPublish.Samples != 2 || *s.TimeToPublish.P95 != 0 || s.TimeToDeploy.Samples != 1 || *s.TimeToDeploy.P50 != 1000000 ||
		s.TimeToRollback.Samples != 0 || s.TimeToRollback.P50 != nil {
		t.Fatal(s, err)
	}
	rows[1].Steps[4].ObservedAt = at
	if _, err := SummarizeDeliveries(rows); !errors.Is(err, errCheckClock) {
		t.Fatal("deployment predates publication", err)
	}
}

func TestCheckSummaryRanksEachObservedSpanAndBindsItsEvidence(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	w := CheckWindow{From: start, Until: start.Add(31 * 24 * time.Hour)}
	scope := devopsv1.ResourceScope{TenantID: "one"}
	read := func(rows []CheckSample, at time.Time) CheckMetrics {
		t.Helper()
		r, e := SummarizeChecks(scope, "shop", w, at, rows)
		if e != nil || r.Status != "READY" || r.Summary == nil || r.Items == nil || r.Digest == "" || !r.ObservedAt.Equal(at) {
			t.Fatal("missing snapshot", e)
		}
		return r
	}
	empty := read(nil, w.Until)
	if empty.Summary.Elapsed.Samples != 0 || empty.Summary.Elapsed.P50 != nil || empty.Summary.FirstClaim.P95 != nil || empty.Summary.Tasks.P99 != nil {
		t.Fatal("invented an empty percentile")
	}
	var rows []CheckSample
	for i := 20; i >= 0; i-- {
		duration, zero := int64(i), int64(0)
		r := CheckSample{RunID: devopsv1.ResourceID(string(rune('a' + i))), PipelineID: "build", StartedAt: start.Add(time.Duration(i) * time.Second), ElapsedUs: &duration, State: "SUCCEEDED", Coverage: "MISSING"}
		end := r.StartedAt.Add(time.Duration(i) * time.Microsecond)
		r.CompletedAt = &end
		switch i {
		case 20:
			r.State, r.Coverage, r.ElapsedUs, r.CompletedAt = "VERIFYING", "OPEN", nil, nil
			r.FirstClaimUs, r.Attempts = &duration, 1
		case 19:
			r.State, r.Coverage, r.Replay = "FAILED", "PARTIAL", true
			r.FirstClaimUs, r.Attempts, r.Retried, r.Reclaimed = &zero, 2, 1, 1
		case 18:
			r.State = "CANCELLED"
		case 17:
			r.State = "MANUAL_INTERVENTION"
		case 0:
			r.Coverage, r.FirstClaimUs, r.TaskUs, r.Attempts = "COMPLETE", &zero, &zero, 3
		}
		rows = append(rows, r)
	}
	report := read(rows, w.Until)
	s := report.Summary
	if s.Elapsed.Samples != 20 || *s.Elapsed.P50 != 9 || *s.Elapsed.P95 != 18 || *s.Elapsed.P99 != 19 ||
		s.FirstClaim.Samples != 3 || *s.FirstClaim.P95 != 20 || s.Tasks.Samples != 1 || *s.Tasks.P50 != 0 ||
		s.Replays != 1 || s.Succeeded != 17 || s.Cancelled != 1 || s.Manual != 1 || s.Failed != 1 || s.Open != 1 ||
		s.Complete != 1 || s.Partial != 1 || s.Missing != 18 || s.Attempts != 6 || s.Retried != 1 || s.Reclaimed != 1 {
		t.Fatalf("bad sample counts or nearest rank: %+v", s)
	}
	if report.Digest != read(rows, w.Until.Add(time.Hour)).Digest {
		t.Fatal("query time changed evidence identity")
	}
	rows[0].BindingID = "new-source"
	if report.Digest == read(rows, w.Until).Digest {
		t.Fatal("evidence change did not change digest")
	}
	for _, bad := range [][]CheckSample{{rows[1], rows[0]}, {rows[0], rows[0]}, {{StartedAt: w.Until, State: "QUEUED", Coverage: "OPEN"}}} {
		if _, e := SummarizeChecks(scope, "shop", w, w.Until, bad); e == nil {
			t.Fatal("accepted duplicate, unordered or out of window admission")
		}
	}
}

func TestObserveCheckUsesAdmittedGraphBeforeSettlement(t *testing.T) {
	connection, binding := readySource(t)
	p := mustNewPipeline(t)
	spec := p.Draft.Spec
	spec.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	tasks := devopsv1.SourceTaskVersions()
	spec.VerificationGraph = &devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{"GO_VET"}}, {Task: tasks[1], Needs: []string{}},
	}}
	p, err := UpdatePipelineDraft(p, 1, devopsv1.UpdatePipelineDraftRequest{Draft: spec}, binding, domainTime().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	a, err := ActivatePipeline(p, 2, actor, binding, domainTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	event, err := NewSourceEvent(normalizedChange(), connection, binding, domainTime().Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewPipelineRun(event, a.Pipeline, a.Revision)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := ObserveCheck(run, a.Revision, nil)
	if err != nil || queued.Execution == nil || queued.Execution.Graph.Nodes[0].Needs[0] != "GO_VET" || len(queued.Tasks) != 0 {
		t.Fatal("queued graph must not imply any task was reserved", err)
	}
	queued.Execution.Graph.Nodes[0].Needs[0] = "other"
	if a.Revision.Spec.VerificationGraph.Nodes[0].Needs[0] != "GO_VET" {
		t.Fatal("aliased immutable revision")
	}
	for _, state := range []devopsv1.PipelineRunState{devopsv1.PipelineRunFetching, devopsv1.PipelineRunVerifying} {
		run, err = AdvancePipelineRun(run, state, "", run.UpdatedAt.Add(time.Microsecond))
		if err != nil {
			t.Fatal(err)
		}
	}
	t0 := run.UpdatedAt
	t1 := t0.Add(time.Microsecond)
	window := CheckTaskWindow{Stage: "VERIFY", Attempt: 1, StartedAt: t0,
		NodeStates:  map[string]string{"GO_VET": "PASSED", "GO_TEST": "RESERVED"},
		NodeTimings: map[string]CheckNodeTiming{"GO_VET": {ReservedAt: t0, SettledAt: &t1}, "GO_TEST": {ReservedAt: t1}},
	}
	observed, err := ObserveCheck(run, a.Revision, []CheckTaskWindow{window})
	if err != nil || observed.Tasks[0].Verification != nil || observed.Tasks[0].NodeStates["GO_TEST"] != "RESERVED" {
		t.Fatal("premature settlement", err)
	}
	t.Run("receipts follow the frozen task, plan, and archive", func(t *testing.T) {
		plan, err := devopsv1.CompileVerificationGraph(*a.Revision.Spec.VerificationGraph)
		if err != nil {
			t.Fatal(err)
		}
		vet := CheckNodeReceipt{Task: tasks[1], PlanDigest: plan.PlanDigest, ToolchainImageDigest: plan.ToolchainImageDigest,
			SourceArchiveDigest: ContentDigest([]byte("source")), ContentDigest: ContentDigest([]byte("vet"))}
		test := vet
		test.Task = tasks[0]
		test.ContentDigest = ContentDigest([]byte("test"))
		progress := window
		progress.NodeReceipts = map[string]CheckNodeReceipt{"GO_VET": vet}
		got, e := ObserveCheck(run, a.Revision, []CheckTaskWindow{progress})
		if e != nil || len(got.Tasks[0].NodeReceipts) != 1 || got.Tasks[0].NodeReceipts["GO_VET"] != vet {
			t.Fatal("lost receipt before join", e)
		}
		progress.NodeReceipts["GO_TEST"] = test
		if _, e := ObserveCheck(run, a.Revision, []CheckTaskWindow{progress}); e == nil {
			t.Error("reserved sibling had a receipt")
		}
		settled := progress
		settled.NodeTimings = nil
		settled.NodeStates = map[string]string{"GO_TEST": "FAILED", "GO_VET": "PASSED"}
		read := func(items ...CheckTaskWindow) error { _, e := ObserveCheck(run, a.Revision, items); return e }
		if e := read(settled); e != nil {
			t.Fatal("receipt without node clock", e)
		}
		for name, mutate := range map[string]func(*CheckNodeReceipt){
			"sibling":              func(r *CheckNodeReceipt) { r.Task = vet.Task },
			"other version":        func(r *CheckNodeReceipt) { r.Task.Version++ },
			"other plan":           func(r *CheckNodeReceipt) { r.PlanDigest = vet.ContentDigest },
			"mixed plan encodings": func(r *CheckNodeReceipt) { r.PlanDigest = plan.ReservationDigestV1() },
			"other tool":           func(r *CheckNodeReceipt) { r.ToolchainImageDigest = vet.ContentDigest },
			"other archive":        func(r *CheckNodeReceipt) { r.SourceArchiveDigest = vet.ContentDigest },
			"reused receipt":       func(r *CheckNodeReceipt) { r.ContentDigest = vet.ContentDigest },
			"missing digest":       func(r *CheckNodeReceipt) { r.ContentDigest = "" },
		} {
			bad := settled
			bad.NodeReceipts = maps.Clone(settled.NodeReceipts)
			n := test
			mutate(&n)
			bad.NodeReceipts["GO_TEST"] = n
			if read(bad) == nil {
				t.Error(name)
			}
		}
		old := settled
		old.CompletedAt = &t0
		prior := vet
		prior.PlanDigest = plan.ReservationDigestV1()
		prior.ContentDigest = ContentDigest([]byte("prior"))
		old.NodeReceipts = map[string]CheckNodeReceipt{"GO_VET": prior}
		old.NodeStates = map[string]string{"GO_VET": "PASSED"}
		settled.Attempt = 2
		if e := read(old, settled); e != nil {
			t.Fatal("historical plan from a previous attempt", e)
		}
		old.NodeReceipts["GO_VET"] = vet
		if read(old, settled) == nil {
			t.Error("same receipt used in two attempts")
		}
		checkout := CheckTaskWindow{Stage: "FETCH", Attempt: 1, StartedAt: run.CreatedAt, CompletedAt: &t0,
			Snapshot: &CheckSourceSnapshot{HeadCommit: run.Input.Change.HeadCommit, TrustedBaseCommit: run.Input.Change.TrustedBaseCommit, ArchiveDigest: vet.SourceArchiveDigest, ArchiveBytes: 1}}
		if e := read(checkout, settled); e != nil {
			t.Fatal("matched checkout", e)
		}
		checkout.Snapshot.ArchiveDigest = vet.ContentDigest
		if read(checkout, settled) == nil {
			t.Error("wrong checkout")
		}
	})
	for name, mutate := range map[string]func(*CheckTaskWindow){
		"failed predecessor":    func(w *CheckTaskWindow) { w.NodeStates["GO_VET"] = "FAILED" },
		"unsettled predecessor": func(w *CheckTaskWindow) { w.NodeStates["GO_VET"] = "RESERVED"; w.NodeTimings = nil },
		"reversed":              func(w *CheckTaskWindow) { w.NodeTimings["GO_TEST"] = CheckNodeTiming{ReservedAt: t0} },
		"unknown":               func(w *CheckTaskWindow) { w.NodeStates["OTHER"] = "PASSED" },
		"no reservation":        func(w *CheckTaskWindow) { delete(w.NodeStates, "GO_TEST") },
		"unknown state":         func(w *CheckTaskWindow) { w.NodeStates["GO_TEST"] = "ACTIVE" },
		"unsigned status":       func(w *CheckTaskWindow) { w.NodeStates["GO_TEST"] = "PASSED" },
		"wrong report":          func(w *CheckTaskWindow) { w.ReportConfirmed = true },
	} {
		bad := window
		bad.NodeStates = maps.Clone(window.NodeStates)
		bad.NodeTimings = maps.Clone(window.NodeTimings)
		mutate(&bad)
		if _, err := ObserveCheck(run, a.Revision, []CheckTaskWindow{bad}); err == nil {
			t.Error(name)
		}
	}
	other, err := ActivatePipeline(mustNewPipeline(t), 1, actor, binding, domainTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ObserveCheck(run, other.Revision, nil); err == nil {
		t.Error("accepted different active revision")
	}
}

func TestMixedCheckVerifiesEdgesAndInstanceReceipts(t *testing.T) {
	tasks := devopsv1.SourceTaskVersions()
	params := &devopsv1.FileSizeParameters{ScriptDigest: devopsv1.FileSizeScriptDigest, FileSet: "ALL", MaxFileKiB: 2}
	plan, err := devopsv1.CompileVerificationGraph(devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{"script-1"}}, {Task: tasks[1], Needs: []string{"script-2"}},
		{Task: devopsv1.FileSizeTask(), NodeID: "script-1", Script: params, Needs: []string{}},
		{Task: devopsv1.FileSizeTask(), NodeID: "script-2", Script: params, Needs: []string{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	join := CheckVerification{Waves: plan.Waves, Conclusion: "FAILED"}
	for i, state := range []string{"NOT_RUN", "PASSED", "FAILED", "PASSED"} {
		n := plan.Graph.Nodes[i]
		step, _ := devopsv1.VerificationStepForKey(n.Key())
		join.Steps = append(join.Steps, CheckStep{VerificationStep: step, NodeID: n.NodeID, Conclusion: state})
	}
	if !join.MatchesPlan(plan) {
		t.Fatal("independent success was lost")
	}
	for i, wrong := range []string{"PASSED", "NOT_RUN", "PASSED", "FAILED"} {
		changed := join
		changed.Steps = slices.Clone(join.Steps)
		changed.Steps[i].Conclusion = wrong
		if changed.MatchesPlan(plan) {
			t.Fatal("ignored direct predecessor", i)
		}
	}
	settled := domainTime().Add(time.Millisecond)
	proof := CheckNodeReceipt{Task: devopsv1.FileSizeTask(), NodeID: "script-2", PlanDigest: plan.PlanDigest, ToolchainImageDigest: plan.ToolchainImageDigest, SourceArchiveDigest: ContentDigest([]byte("source")), ContentDigest: ContentDigest([]byte("instance"))}
	if !proof.matchesNode("script-2", plan) || proof.matchesNode("script-1", plan) {
		t.Fatal("same parameters do not identify a receipt")
	}
	check := CheckTaskTiming{CheckTaskWindow: CheckTaskWindow{Stage: "VERIFY", Attempt: 1, NodeStates: map[string]string{"script-1": "RESERVED", "script-2": "PASSED", "GO_VET": "RESERVED"},
		NodeTimings:  map[string]CheckNodeTiming{"script-1": {ReservedAt: domainTime()}, "script-2": {ReservedAt: domainTime(), SettledAt: &settled}, "GO_VET": {ReservedAt: settled}},
		NodeReceipts: map[string]CheckNodeReceipt{"script-2": proof}}}
	if !check.matchesPlan(plan) {
		t.Fatal("a pending sibling must not block a ready node")
	}
	check.NodeTimings["GO_VET"] = CheckNodeTiming{ReservedAt: settled.Add(-time.Microsecond)}
	if check.matchesPlan(plan) {
		t.Fatal("accepted a start before the direct input was ready")
	}
	check.NodeTimings["GO_VET"] = CheckNodeTiming{ReservedAt: settled}
	delete(check.NodeReceipts, "script-2")
	if check.matchesPlan(plan) {
		t.Fatal("accepted a completed script without proof")
	}
}

func TestCheckNodeIntervalsStayInsideOneAttempt(t *testing.T) {
	run := lifecycleRunAtState(t, devopsv1.PipelineRunReporting)
	at := func(us int) time.Time { return run.CreatedAt.Add(time.Duration(us) * time.Microsecond) }
	node := func(from, to int) CheckNodeTiming {
		end := at(to)
		return CheckNodeTiming{ReservedAt: at(from), SettledAt: &end}
	}
	steps := devopsv1.FixedVerificationSteps()
	passed := CheckVerification{Waves: [][]string{{"GO_TEST", "GO_VET"}}, Conclusion: "PASSED", Steps: []CheckStep{{VerificationStep: steps[0], Conclusion: "PASSED"}, {VerificationStep: steps[1], Conclusion: "PASSED"}}}
	end := at(20)
	window := CheckTaskWindow{Stage: "VERIFY", Attempt: 1, StartedAt: at(10), CompletedAt: &end, Verification: &passed}
	legacy, err := MeasureCheck(run, []CheckTaskWindow{window})
	if err != nil || legacy.Tasks[0].NodeTimings != nil {
		t.Fatal("inferred node clocks for an old graph", err)
	}
	window.NodeTimings = map[string]CheckNodeTiming{"GO_TEST": node(11, 19), "GO_VET": node(11, 18)}
	measured, err := MeasureCheck(run, []CheckTaskWindow{window})
	if err != nil {
		t.Fatal(err)
	}
	task := measured.Tasks[0]
	if *task.ElapsedUs != 10 || *task.NodeTimings["GO_TEST"].ElapsedUs != 8 || *task.NodeTimings["GO_VET"].ElapsedUs != 7 || window.NodeTimings["GO_TEST"].ElapsedUs != nil {
		t.Fatal("overlap affected the command span or the original observations")
	}
	passed.Waves = [][]string{{"GO_VET"}, {"GO_TEST"}}
	if _, err := MeasureCheck(run, []CheckTaskWindow{window}); err == nil {
		t.Fatal("started before dependency settled")
	}
	window.NodeTimings["GO_TEST"] = node(18, 18)
	measured, err = MeasureCheck(run, []CheckTaskWindow{window})
	if err != nil || *measured.Tasks[0].NodeTimings["GO_TEST"].ElapsedUs != 0 {
		t.Fatal("lost zero length measurement", err)
	}
	for name, change := range map[string]func(*CheckTaskWindow){
		"wrong stage":      func(w *CheckTaskWindow) { w.Stage = "FETCH"; w.Verification = nil },
		"fixed steps":      func(w *CheckTaskWindow) { w.Verification.Waves = nil },
		"missing end":      func(w *CheckTaskWindow) { w.NodeTimings["GO_TEST"] = CheckNodeTiming{ReservedAt: at(18)} },
		"absent instance":  func(w *CheckTaskWindow) { delete(w.NodeTimings, "GO_VET"); w.NodeTimings["script-1"] = node(11, 18) },
		"unknown":          func(w *CheckTaskWindow) { delete(w.NodeTimings, "GO_TEST"); w.NodeTimings["OTHER"] = node(18, 19) },
		"before claim":     func(w *CheckTaskWindow) { w.NodeTimings["GO_VET"] = node(9, 18) },
		"after completion": func(w *CheckTaskWindow) { w.NodeTimings["GO_TEST"] = node(18, 21) },
		"reversed":         func(w *CheckTaskWindow) { w.NodeTimings["GO_TEST"] = node(19, 18) },
		"not run": func(w *CheckTaskWindow) {
			w.Verification.Conclusion = "FAILED"
			w.Verification.Steps = []CheckStep{{VerificationStep: steps[0], Conclusion: "NOT_RUN"}, {VerificationStep: steps[1], Conclusion: "FAILED"}}
		},
	} {
		bad, v := window, passed
		bad.Verification = &v
		bad.NodeTimings = maps.Clone(window.NodeTimings)
		change(&bad)
		if _, err := MeasureCheck(run, []CheckTaskWindow{bad}); err == nil {
			t.Error("accepted invalid node evidence", name)
		}
	}
}

func TestCheckTimingSeparatesWaitsAndAttempts(t *testing.T) {
	run := lifecycleRunAtState(t, devopsv1.PipelineRunReporting)
	at := func(us int) time.Time { return run.CreatedAt.Add(time.Duration(us) * time.Microsecond) }
	run, err := AdvancePipelineRun(run, devopsv1.PipelineRunSucceeded, devopsv1.PipelineRunReasonCompleted, at(31))
	if err != nil {
		t.Fatal(err)
	}
	task := func(stage devopsv1.PipelineRunStage, attempt, start, end int) CheckTaskWindow {
		result := CheckTaskWindow{Stage: stage, Attempt: attempt, StartedAt: at(start)}
		if end > 0 {
			done := at(end)
			result.CompletedAt = &done
		}
		return result
	}
	fetch, verify, retry, report := task("FETCH", 1, 2, 4), task("VERIFY", 1, 5, 10), task("VERIFY", 2, 13, 20), task("REPORT", 1, 23, 31)
	receipt := func(conclusion, first, second string) *CheckVerification {
		pair := devopsv1.FixedVerificationSteps()
		return &CheckVerification{Conclusion: conclusion, Steps: []CheckStep{{VerificationStep: pair[0], Conclusion: first}, {VerificationStep: pair[1], Conclusion: second}}}
	}
	for _, item := range [][3]string{
		{"PASSED", "PASSED", "PASSED"}, {"FAILED", "FAILED", "NOT_RUN"}, {"FAILED", "PASSED", "FAILED"},
		{"CANCELLED", "CANCELLED", "NOT_RUN"}, {"CANCELLED", "PASSED", "CANCELLED"},
	} {
		if !receipt(item[0], item[1], item[2]).valid() {
			t.Fatal("rejected a valid fixed-profile conclusion", item)
		}
	}
	passed := receipt("PASSED", "PASSED", "PASSED")
	retry.Verification = passed
	complete := []CheckTaskWindow{fetch, verify, retry, report}
	sample, err := SampleCheck(run, complete)
	if err != nil || sample.Attempts != 4 || sample.Retried != 1 || sample.Reclaimed != 0 || *sample.TaskUs != 22 || sample.Coverage != "COMPLETE" || sample.RunID != run.ID || sample.Number != run.Input.Change.Number || sample.Revision != run.Input.PipelineRevisionDigest {
		t.Fatalf("complete sample: %+v %v", sample, err)
	}
	interrupted := retry
	interrupted.Reclaimed = true
	sample, err = SampleCheck(run, []CheckTaskWindow{fetch, verify, interrupted, report})
	if err != nil || sample.Attempts != 4 || sample.Retried != 1 || sample.Reclaimed != 1 || sample.TaskUs != nil || sample.Coverage != "PARTIAL" || *sample.FirstClaimUs != 2 {
		t.Fatalf("retry and takeover: %+v %v", sample, err)
	}
	if got, err := MeasureCheck(run, complete); err != nil || len(got.Tasks) != 4 ||
		got.Tasks[1].Verification != nil || got.Tasks[2].Verification == nil || got.Tasks[2].Verification.Steps[1].Conclusion != "PASSED" {
		t.Fatal("verification receipt attached to the wrong attempt")
	}
	if got, err := MeasureCheck(run, complete); err != nil || got.Tasks[0].Checkout != nil {
		t.Fatal("invented checkout without an archive")
	}
	snapshot := CheckSourceSnapshot{HeadCommit: run.Input.Change.HeadCommit, TrustedBaseCommit: run.Input.Change.TrustedBaseCommit, ArchiveDigest: ContentDigest([]byte("archive")), ArchiveBytes: 17, ExpandedBytes: 3, PathCount: 1}
	withSnapshot := func(w CheckTaskWindow, s CheckSourceSnapshot) CheckTaskWindow { w.Snapshot = &s; return w }
	captured := withSnapshot(fetch, snapshot)
	if got, err := MeasureCheck(run, []CheckTaskWindow{captured, verify, retry, report}); err != nil || got.Tasks[0].Checkout == nil || *got.Tasks[0].Checkout != devopsv1.ResolveCheckout(false) || *got.Tasks[0].Snapshot != snapshot {
		t.Fatal("missing pinned checkout receipt", err)
	}
	for _, change := range []func(*CheckSourceSnapshot){
		func(s *CheckSourceSnapshot) { s.HeadCommit = "" }, func(s *CheckSourceSnapshot) { s.TrustedBaseCommit = "stale" },
		func(s *CheckSourceSnapshot) { s.MergeBase = s.HeadCommit }, func(s *CheckSourceSnapshot) { s.ArchiveDigest = "broken" },
		func(s *CheckSourceSnapshot) { s.ArchiveBytes = 0 }, func(s *CheckSourceSnapshot) { s.ExpandedBytes = -1 }, func(s *CheckSourceSnapshot) { s.PathCount = devopsv1.MaximumSourcePathCount + 1 },
	} {
		bad := snapshot
		change(&bad)
		if _, err := MeasureCheck(run, []CheckTaskWindow{withSnapshot(fetch, bad), verify, retry, report}); err == nil {
			t.Fatal("accepted mismatched checkout evidence", bad)
		}
	}
	for _, windows := range [][]CheckTaskWindow{
		{captured, task("FETCH", 2, 5, 7), report}, {fetch, withSnapshot(verify, snapshot), retry, report},
		{withSnapshot(task("FETCH", 1, 2, 0), snapshot)},
	} {
		if _, err := MeasureCheck(run, windows); err == nil {
			t.Fatal("accepted snapshot on wrong attempt")
		}
	}
	trialRun := run
	trialRun.MergeTrial = &devopsv1.MergeTrial{Status: "PREPARED", MergeBase: snapshot.TrustedBaseCommit, ArchiveDigest: snapshot.ArchiveDigest}
	snapshot.MergeBase = trialRun.MergeTrial.MergeBase
	if got, err := MeasureCheck(trialRun, []CheckTaskWindow{withSnapshot(fetch, snapshot), verify, retry, report}); err != nil || got.Tasks[0].Checkout == nil || *got.Tasks[0].Checkout != devopsv1.ResolveCheckout(true) {
		t.Fatal("missing trial receipt", err)
	}
	trialRun.MergeTrial.ArchiveDigest = ContentDigest([]byte("different"))
	if _, err := MeasureCheck(trialRun, []CheckTaskWindow{withSnapshot(fetch, snapshot), verify, retry, report}); err == nil {
		t.Fatal("accepted mismatched trial archive")
	}
	wrong := receipt("PASSED", "PASSED", "PASSED")
	wrong.Steps[1].Kind = devopsv1.VerificationStepGoTest
	wrongOrdinal := receipt("PASSED", "PASSED", "PASSED")
	wrongOrdinal.Steps[1].Ordinal = 1
	for _, v := range []*CheckVerification{wrong, wrongOrdinal, {}, receipt("PASSED", "PASSED", "FAILED"),
		receipt("FAILED", "FAILED", "PASSED"), receipt("CANCELLED", "CANCELLED", "FAILED"), receipt("UNKNOWN", "PASSED", "PASSED")} {
		if v.valid() {
			t.Fatalf("accepted inconsistent step evidence %+v", v)
		}
	}
	withReceipt := func(w CheckTaskWindow, v *CheckVerification) CheckTaskWindow {
		w.Verification = v
		return w
	}
	out, err := MeasureCheck(run, complete)
	if err != nil || out.Coverage != "COMPLETE" || len(out.Tasks) != 4 ||
		*out.FirstClaimUs != 2 || *out.TaskUs != 22 || *out.GapUs != 7 || *out.ElapsedUs != 31 ||
		*out.Tasks[2].ElapsedUs != 7 || out.Tasks[2].Attempt != 2 {
		t.Fatalf("check waits or attempts miscounted: %+v %v", out, err)
	}
	recovered := verify
	recovered.Reclaimed = true
	for name, rows := range map[string][]CheckTaskWindow{
		"reclaimed":           {fetch, recovered, report},
		"missing stage":       {fetch, report},
		"missing first claim": {verify, report},
		"missing attempt":     {fetch, retry, report},
		"unresolved":          {fetch, verify, task("REPORT", 1, 20, 0)},
		"missing report":      {fetch, verify},
		"unexplained tail":    {fetch, verify, task("REPORT", 1, 20, 30)},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := MeasureCheck(run, rows)
			if err != nil || result.Coverage != "PARTIAL" || *result.ElapsedUs != 31 ||
				result.GapUs != nil || result.TaskUs != nil || len(result.Tasks) != len(rows) ||
				(result.FirstClaimUs != nil) != (rows[0].Stage == "FETCH") {
				t.Fatalf("guessed timing for incomplete evidence: %+v %v", result, err)
			}
		})
	}
	missing, err := MeasureCheck(run, nil)
	if err != nil || missing.Coverage != "MISSING" || missing.Tasks == nil || missing.FirstClaimUs != nil ||
		missing.TaskUs != nil || missing.GapUs != nil || *missing.ElapsedUs != 31 {
		t.Fatalf("missing tasks lost the known duration: %+v %v", missing, err)
	}
	open := lifecycleRunAtState(t, devopsv1.PipelineRunVerifying)
	pending, err := MeasureCheck(open, []CheckTaskWindow{fetch, task("VERIFY", 1, 5, 0)})
	if err != nil || pending.Coverage != "OPEN" || pending.ElapsedUs != nil || pending.TaskUs != nil || pending.Tasks[1].ElapsedUs != nil {
		t.Fatalf("pending command received a synthetic duration: %+v %v", pending, err)
	}
	for name, rows := range map[string][]CheckTaskWindow{
		"receipt on fetch":                   {withReceipt(fetch, passed)},
		"receipt before completion":          {fetch, withReceipt(task("VERIFY", 1, 5, 0), passed)},
		"superseded receipt":                 {fetch, withReceipt(verify, passed), retry, report},
		"failed steps in a successful check": {fetch, withReceipt(verify, receipt("FAILED", "FAILED", "NOT_RUN")), report},
		"invalid steps":                      {fetch, withReceipt(verify, wrong), report},
		"duplicate":                          {fetch, verify, task("VERIFY", 1, 13, 20), report},
		"overlap":                            {fetch, task("VERIFY", 1, 3, 10)},
		"stage regression":                   {verify, task("FETCH", 1, 11, 12)},
		"clock regression":                   {task("FETCH", 1, 2, 1)},
		"before admission":                   {task("FETCH", 1, -1, 3)},
		"late completion":                    {fetch, verify, task("REPORT", 1, 21, 32)},
		"unknown stage":                      {task("PUBLISH", 1, 2, 4)},
		"invalid attempt":                    {task("FETCH", 101, 2, 4)},
		"two open commands":                  {task("FETCH", 1, 2, 0), task("VERIFY", 1, 5, 0)},
		"sub-microsecond":                    {{Stage: "FETCH", Attempt: 1, StartedAt: at(2).Add(time.Nanosecond)}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := MeasureCheck(run, rows); err == nil || got.RunID != "" || len(got.Tasks) != 0 {
				t.Fatal("inconsistent evidence was exposed")
			}
		})
	}
}

func TestCheckIssueUsesOnlyTheRecordedStageAndTrial(t *testing.T) {
	r := lifecycleRun(t)
	move := func(run devopsv1.PipelineRun, state devopsv1.PipelineRunState, reason devopsv1.PipelineRunReason) devopsv1.PipelineRun {
		t.Helper()
		v, err := AdvancePipelineRun(run, state, reason, run.UpdatedAt.Add(time.Microsecond))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if issue, err := InspectCheck(r); issue != nil || err != nil {
		t.Fatal(issue, err)
	}
	fetch := move(r, devopsv1.PipelineRunFetching, "")
	unavailable := move(fetch, devopsv1.PipelineRunFailed, devopsv1.PipelineRunReasonSourceUnavailable)
	for _, trial := range []*devopsv1.MergeTrial{nil, {Status: "UNAVAILABLE"}, {Status: "CONFLICT"}} {
		unavailable.MergeTrial = trial
		got, err := InspectCheck(unavailable)
		if err != nil || got == nil || got.Stage != "FETCH" || got.Reason != "SOURCE_UNAVAILABLE" || got.MergeConflict != (trial != nil && trial.Status == "CONFLICT") {
			t.Fatal(got, err)
		}
	}
	unavailable.MergeTrial = nil
	unavailable.Status.Reason = devopsv1.PipelineRunReasonExecutorUnavailable
	if issue, err := InspectCheck(unavailable); issue != nil || err == nil {
		t.Fatal("invented executor failure during checkout", issue)
	}
	verify := move(fetch, devopsv1.PipelineRunVerifying, "")
	report := move(verify, devopsv1.PipelineRunReporting, "")
	for _, reason := range []devopsv1.PipelineRunReason{devopsv1.PipelineRunReasonVerificationFailed, devopsv1.PipelineRunReasonReportConflict, devopsv1.PipelineRunReasonReportUnavailable} {
		got, err := InspectCheck(move(report, devopsv1.PipelineRunFailed, reason))
		if err != nil || got == nil || got.Reason != reason || got.Stage != "REPORT" || got.MergeConflict {
			t.Fatal(got, err)
		}
	}
	uncertain := move(report, devopsv1.PipelineRunReconciling, devopsv1.PipelineRunReasonExternalEffectUncertain)
	manual := move(uncertain, devopsv1.PipelineRunManualIntervention, devopsv1.PipelineRunReasonReconciliationExhausted)
	for _, v := range []devopsv1.PipelineRun{uncertain, manual} {
		if got, err := InspectCheck(v); err != nil || got == nil || got.Reason != v.Status.Reason {
			t.Fatal(got, err)
		}
	}
}

func TestPipelineRunLifecycleSuccessAndReconciliationPaths(t *testing.T) {
	run := lifecycleRun(t)
	steps := []struct {
		state  devopsv1.PipelineRunState
		reason devopsv1.PipelineRunReason
	}{
		{state: devopsv1.PipelineRunFetching},
		{state: devopsv1.PipelineRunVerifying},
		{state: devopsv1.PipelineRunReporting},
		{state: devopsv1.PipelineRunReconciling, reason: devopsv1.PipelineRunReasonExternalEffectUncertain},
		{state: devopsv1.PipelineRunSucceeded, reason: devopsv1.PipelineRunReasonCompleted},
	}
	for index, step := range steps {
		before := run
		observedAt := before.UpdatedAt.Add(time.Microsecond)
		next, err := AdvancePipelineRun(before, step.state, step.reason, observedAt)
		if err != nil {
			t.Fatalf("advance step %d: %v", index, err)
		}
		if next.ID != before.ID || next.Input != before.Input ||
			next.InputDigest != before.InputDigest || next.CreatedAt != before.CreatedAt {
			t.Fatalf("advance step %d changed immutable input: %#v", index, next)
		}
		if next.Status.ResourceVersion != before.Status.ResourceVersion+1 ||
			!next.UpdatedAt.Equal(observedAt) || !next.Status.ObservedAt.Equal(observedAt) {
			t.Fatalf("advance step %d did not version status: %#v", index, next.Status)
		}
		run = next
	}
	if run.Status.CompletedAt == nil || !run.Status.CompletedAt.Equal(run.UpdatedAt) {
		t.Fatalf("success did not seal completion: %#v", run.Status)
	}
	if _, err := AdvancePipelineRun(
		run,
		devopsv1.PipelineRunFailed,
		devopsv1.PipelineRunReasonReportConflict,
		run.UpdatedAt.Add(time.Microsecond),
	); !errors.Is(err, ErrPipelineRunTerminal) {
		t.Fatalf("terminal transition error = %v", err)
	}
}

func TestPipelineRunLifecycleRejectsIllegalTransitionsAndReasons(t *testing.T) {
	queued := lifecycleRun(t)
	for name, test := range map[string]struct {
		state  devopsv1.PipelineRunState
		reason devopsv1.PipelineRunReason
	}{
		"skip fetch":           {state: devopsv1.PipelineRunVerifying},
		"active reason":        {state: devopsv1.PipelineRunFetching, reason: devopsv1.PipelineRunReasonCompleted},
		"wrong queued failure": {state: devopsv1.PipelineRunFailed, reason: devopsv1.PipelineRunReasonSourceUnavailable},
		"early reconciliation": {state: devopsv1.PipelineRunReconciling, reason: devopsv1.PipelineRunReasonExternalEffectUncertain},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := AdvancePipelineRun(
				queued,
				test.state,
				test.reason,
				queued.UpdatedAt.Add(time.Microsecond),
			); !errors.Is(err, ErrInvalidPipelineRunTransition) {
				t.Fatalf("transition error = %v", err)
			}
		})
	}

	fetching, err := AdvancePipelineRun(
		queued,
		devopsv1.PipelineRunFetching,
		"",
		queued.UpdatedAt.Add(time.Microsecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdvancePipelineRun(
		fetching,
		devopsv1.PipelineRunFailed,
		devopsv1.PipelineRunReasonVerificationFailed,
		fetching.UpdatedAt.Add(time.Microsecond),
	); !errors.Is(err, ErrInvalidPipelineRunTransition) {
		t.Fatalf("cross-stage failure reason error = %v", err)
	}
	if _, err := AdvancePipelineRun(
		fetching,
		devopsv1.PipelineRunCancelled,
		devopsv1.PipelineRunReasonCancelled,
		fetching.UpdatedAt,
	); !errors.Is(err, ErrInvalidPipelineRunTransition) {
		t.Fatalf("non-increasing time error = %v", err)
	}
}

func TestPipelineRunLifecycleClosesEveryNonterminalState(t *testing.T) {
	for _, state := range []devopsv1.PipelineRunState{
		devopsv1.PipelineRunQueued,
		devopsv1.PipelineRunFetching,
		devopsv1.PipelineRunVerifying,
		devopsv1.PipelineRunReporting,
		devopsv1.PipelineRunReconciling,
	} {
		run := lifecycleRunAtState(t, state)
		requestedAt := run.UpdatedAt.Add(time.Microsecond)
		requested, err := RequestPipelineRunCancellation(
			run, run.Status.ResourceVersion, state != devopsv1.PipelineRunQueued, requestedAt,
		)
		if err != nil {
			t.Fatalf("request cancellation from %s: %v", state, err)
		}
		if requested.Status.CancellationRequestedAt == nil ||
			!requested.Status.CancellationRequestedAt.Equal(requestedAt) {
			t.Fatalf("request cancellation from %s omitted request time: %#v", state, requested.Status)
		}
		if state == devopsv1.PipelineRunQueued {
			if requested.Status.State != devopsv1.PipelineRunCancelled || requested.Status.CompletedAt == nil {
				t.Fatalf("safe queued cancellation did not complete: %#v", requested.Status)
			}
			continue
		}
		cancelled, err := AdvancePipelineRun(
			requested,
			devopsv1.PipelineRunCancelled,
			devopsv1.PipelineRunReasonCancelled,
			requested.UpdatedAt.Add(time.Microsecond),
		)
		if err != nil {
			t.Fatalf("cancel %s: %v", state, err)
		}
		if cancelled.Status.Stage != run.Status.Stage || cancelled.Status.CompletedAt == nil ||
			cancelled.Status.CancellationRequestedAt == nil {
			t.Fatalf("cancel %s changed stage or omitted completion: %#v", state, cancelled.Status)
		}
	}
}

func TestPipelineRunCancellationPreventsFutureStagesAndKeepsTruthfulTerminal(t *testing.T) {
	fetching := lifecycleRunAtState(t, devopsv1.PipelineRunFetching)
	requested, err := RequestPipelineRunCancellation(
		fetching, fetching.Status.ResourceVersion, true, fetching.UpdatedAt.Add(time.Microsecond),
	)
	if err != nil || requested.Status.State != devopsv1.PipelineRunFetching || requested.Status.CompletedAt != nil {
		t.Fatalf("pending cancellation=%#v err=%v", requested, err)
	}
	if _, err := AdvancePipelineRun(
		requested, devopsv1.PipelineRunVerifying, "", requested.UpdatedAt.Add(time.Microsecond),
	); !errors.Is(err, ErrInvalidPipelineRunTransition) {
		t.Fatalf("cancellation allowed a future stage: %v", err)
	}
	failed, err := AdvancePipelineRun(
		requested, devopsv1.PipelineRunFailed, devopsv1.PipelineRunReasonCommitMismatch,
		requested.UpdatedAt.Add(time.Microsecond),
	)
	if err != nil || failed.Status.State != devopsv1.PipelineRunFailed ||
		failed.Status.CancellationRequestedAt == nil {
		t.Fatalf("definitive effect result after cancellation=%#v err=%v", failed, err)
	}

	queued := lifecycleRunAtState(t, devopsv1.PipelineRunQueued)
	if _, err := RequestPipelineRunCancellation(
		queued, queued.Status.ResourceVersion+1, false, queued.UpdatedAt.Add(time.Microsecond),
	); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale cancellation precondition error=%v", err)
	}
	if _, err := RequestPipelineRunCancellation(
		queued, queued.Status.ResourceVersion, true, queued.UpdatedAt.Add(time.Microsecond),
	); !errors.Is(err, ErrInvalidPipelineRunTransition) {
		t.Fatalf("queued run claimed an external effect: %v", err)
	}
	reporting := lifecycleRunAtState(t, devopsv1.PipelineRunReporting)
	immediate, err := RequestPipelineRunCancellation(
		reporting, reporting.Status.ResourceVersion, false, reporting.UpdatedAt.Add(time.Microsecond),
	)
	if err != nil || immediate.Status.State != devopsv1.PipelineRunCancelled {
		t.Fatalf("effect-free reporting cancellation=%#v err=%v", immediate, err)
	}
}

func FuzzPipelineRunTransitionNeverProducesInvalidStatus(f *testing.F) {
	f.Add(uint8(0), "FETCHING", "")
	f.Add(uint8(3), "RECONCILING", "EXTERNAL_EFFECT_UNCERTAIN")
	f.Add(uint8(4), "MANUAL_INTERVENTION", "RECONCILIATION_EXHAUSTED")
	f.Add(uint8(1), "SUCCEEDED", "COMPLETED")
	f.Fuzz(func(t *testing.T, currentIndex uint8, nextValue, reasonValue string) {
		states := []devopsv1.PipelineRunState{
			devopsv1.PipelineRunQueued,
			devopsv1.PipelineRunFetching,
			devopsv1.PipelineRunVerifying,
			devopsv1.PipelineRunReporting,
			devopsv1.PipelineRunReconciling,
		}
		current := states[int(currentIndex)%len(states)]
		run := lifecycleRunAtState(t, current)
		next, err := AdvancePipelineRun(
			run,
			devopsv1.PipelineRunState(nextValue),
			devopsv1.PipelineRunReason(reasonValue),
			run.UpdatedAt.Add(time.Microsecond),
		)
		if err != nil {
			return
		}
		if err := devopsv1.ValidatePipelineRun(next); err != nil {
			t.Fatalf("accepted transition produced an invalid PipelineRun: %v", err)
		}
		if next.Status.ResourceVersion != run.Status.ResourceVersion+1 ||
			next.Input != run.Input || next.InputDigest != run.InputDigest {
			t.Fatalf("accepted transition changed immutable authority: %#v", next)
		}
	})
}

func lifecycleRunAtState(t *testing.T, target devopsv1.PipelineRunState) devopsv1.PipelineRun {
	t.Helper()
	run := lifecycleRun(t)
	path := []struct {
		state  devopsv1.PipelineRunState
		reason devopsv1.PipelineRunReason
	}{
		{state: devopsv1.PipelineRunFetching},
		{state: devopsv1.PipelineRunVerifying},
		{state: devopsv1.PipelineRunReporting},
		{state: devopsv1.PipelineRunReconciling, reason: devopsv1.PipelineRunReasonExternalEffectUncertain},
	}
	if target == devopsv1.PipelineRunQueued {
		return run
	}
	for _, step := range path {
		var err error
		run, err = AdvancePipelineRun(run, step.state, step.reason, run.UpdatedAt.Add(time.Microsecond))
		if err != nil {
			t.Fatal(err)
		}
		if step.state == target {
			return run
		}
	}
	t.Fatalf("unsupported lifecycle fixture state %s", target)
	return devopsv1.PipelineRun{}
}

func lifecycleRun(t *testing.T) devopsv1.PipelineRun {
	t.Helper()
	connection, binding := readySource(t)
	pipeline := mustNewPipeline(t)
	activation, err := ActivatePipeline(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-lifecycle"},
		binding,
		domainTime().Add(time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	event, err := NewSourceEvent(
		normalizedChange(),
		connection,
		binding,
		domainTime().Add(2*time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewPipelineRun(event, activation.Pipeline, activation.Revision)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func TestProjectRiskWorkKeepsTheSubmissionClockUntilIndependentVerification(t *testing.T) {
	at := domainTime()
	risk := DeliveryRisk{Kind: "CHECK_FAILURES", State: riskActive, RunIDs: []devopsv1.ResourceID{"a", "b"}}
	f := RiskFollowUp{State: "SUBMITTED", Owner: "dev", Events: []RiskEvent{{Action: "REPORT", RecordedAt: at}}}
	work, e := f.Pending(risk, at.Add(50*time.Minute), nil)
	if e != nil || work.Task != "REVIEW" || work.Urgency != "DUE_SOON" {
		t.Fatal(work, e)
	}
	risk.State = riskCleared
	next, e := f.Pending(risk, at.Add(time.Hour), nil)
	if e != nil || next.Task != "VERIFY" || next.Urgency != "OVERDUE" || next.Since != work.Since || next.DueAt != work.DueAt {
		t.Fatal(next, e)
	}
	if duty, e := f.Reminder("tenant", "shop", "dev", risk, true, true, at.Add(time.Hour), nil); e != nil || duty.Task != "" {
		t.Fatal("project visibility allowed self-review", duty, e)
	}
	for _, state := range []string{"VERIFIED", "UNCLAIMED"} {
		if closed, e := (RiskFollowUp{State: state}).Pending(risk, at, nil); e != nil || closed.Task != "" {
			t.Fatal("retained resolved work", state, e)
		}
	}
}

func TestPersonalRiskResponsibilitiesAndReceiptIdentity(t *testing.T) {
	risk := DeliveryRisk{Kind: "CHECK_FAILURES", State: riskActive, RunIDs: []devopsv1.ResourceID{"a", "b"}}
	f := RiskFollowUp{State: "UNCLAIMED"}
	at := domainTime()
	samples := map[devopsv1.ResourceID]RiskEvidence{}
	for _, id := range risk.RunIDs {
		samples[id] = RiskEvidence{Check: CheckSample{RunID: id}, CheckProcessedAt: at}
	}
	expect := func(user string, h, v bool, want string) string {
		t.Helper()
		duty, err := f.Reminder("tenant", "shop", user, risk, h, v, at, samples)
		if err != nil {
			t.Fatal(err)
		}
		got, id := duty.Task, duty.ID
		if got != want || (want == "") != (id == "") {
			t.Fatal(f.State, user, risk.State, got, want, id)
		}
		return id
	}
	id := expect("oncall", true, false, "CLAIM")
	if expect("oncall", true, true, "CLAIM") != id || expect("second", true, false, "CLAIM") == id {
		t.Fatal("wrong recipient")
	}
	tenant, _ := f.Reminder("other", "shop", "oncall", risk, true, false, at, samples)
	project, _ := f.Reminder("tenant", "other", "oncall", risk, true, false, at, samples)
	if id == tenant.ID || id == project.ID {
		t.Fatal("receipt crossed scope")
	}
	expect("observer", false, true, "")
	risk.State = riskCleared
	expect("oncall", true, false, "")
	f = RiskFollowUp{State: "OWNED", Owner: "oncall", Events: []RiskEvent{{RecordedAt: at, Action: "CLAIM"}}}
	expect("reviewer", true, true, "")
	expect("oncall", false, true, "")
	expect("oncall", true, false, "HANDLE")
	f.State = "SUBMITTED"
	expect("oncall", true, true, "")
	expect("reviewer", true, false, "")
	verify := expect("reviewer", false, true, "VERIFY")
	risk.State = riskActive
	if expect("reviewer", false, true, "REVIEW") == verify {
		t.Fatal("missing recovery notification")
	}
	f.State = "OWNED"
	f.Events = append(f.Events, RiskEvent{RecordedAt: at, Action: "RETURN"})
	first := expect("oncall", true, false, "RETURNED")
	risk.RunIDs = append(risk.RunIDs, "c", "d")
	second := expect("oncall", true, false, "RETURNED")
	f.Events = append(f.Events, RiskEvent{RecordedAt: at, Action: "REPORT"}, RiskEvent{RecordedAt: at, Action: "RETURN"})
	if second == first || expect("oncall", true, false, "RETURNED") == second {
		t.Fatal("silenced new evidence or return")
	}
	f.State = "VERIFIED"
	expect("oncall", true, true, "")
	expect("reviewer", true, true, "")
}

func TestRiskDutyClocksAndEscalation(t *testing.T) {
	start := domainTime()
	ids := []devopsv1.ResourceID{"a", "b", "c", "d", "e", "recovery"}
	samples := map[devopsv1.ResourceID]RiskEvidence{}
	for i, id := range ids {
		at := start.Add(time.Duration(i) * time.Minute)
		samples[id] = RiskEvidence{Check: CheckSample{RunID: id}, CheckProcessedAt: at, Delivery: &DeliverySample{Steps: []DeliveryStep{{Version: 1, Phase: Deployed, ReceivedAt: at, ProcessedAt: at}}}}
	}
	f := RiskFollowUp{State: "UNCLAIMED"}
	r := DeliveryRisk{Kind: "SLOW_DELIVERY", State: riskActive, RunIDs: ids}
	// The last baseline receipt arrived after the two deviations.
	rx := start.Add(6 * time.Minute)
	samples["b"].Delivery.Steps[0].ProcessedAt = rx
	samples["recovery"].Delivery.Steps[0].ProcessedAt = start.Add(7 * time.Minute)
	check := func(actor, task, urgency string, at, since time.Time, budget time.Duration) string {
		t.Helper()
		duty, e := f.Reminder("tenant", "shop", actor, r, true, true, at, samples)
		if e != nil || duty.Task != task || duty.Urgency != urgency || (task != "" && (duty.ID == "" || !duty.Since.Equal(since) || !duty.DueAt.Equal(since.Add(budget)))) {
			t.Fatal(actor, duty, task, urgency, e)
		}
		return duty.ID
	}
	const claim = 30 * time.Minute
	deadline := rx.Add(claim)
	id := check("me", "CLAIM", "NORMAL", deadline.Add(-10*time.Minute-time.Nanosecond), rx, claim)
	if id != check("me", "CLAIM", "DUE_SOON", deadline.Add(-10*time.Minute), rx, claim) || id != check("me", "CLAIM", "DUE_SOON", deadline.Add(-time.Nanosecond), rx, claim) {
		t.Fatal("premature second reminder")
	}
	expired := check("me", "CLAIM", "OVERDUE", deadline, rx, claim)
	if expired == id || expired != check("me", "CLAIM", "OVERDUE", deadline.Add(time.Hour), rx, claim) {
		t.Fatal("overdue receipt must change exactly once")
	}
	delete(samples, "c")
	if _, err := f.Reminder("tenant", "shop", "me", r, true, false, deadline, samples); !errors.Is(err, ErrRiskConflict) {
		t.Fatal("incomplete trigger", err)
	}
	r = DeliveryRisk{Kind: "DELIVERY_FAILURE", State: riskActive, StepVersion: 1, RunIDs: ids[:1]}
	samples["a"].Delivery.Steps[0].Phase = DeployFailed
	samples["a"].Delivery.Steps[0].ProcessedAt = rx
	check("me", "CLAIM", "NORMAL", rx, rx, claim)
	r.Kind = "STALLED"
	samples["a"].Delivery.Steps[0].Phase = Building
	check("me", "CLAIM", "NORMAL", deadline, start.Add(deliverySilence), claim)
	samples["a"].Delivery.Steps[0].ProcessedAt = deadline
	check("me", "CLAIM", "NORMAL", deadline, deadline, claim)
	f = RiskFollowUp{State: "OWNED", Owner: "me", Events: []RiskEvent{{Action: "CLAIM", RecordedAt: deadline}}}
	end := deadline.Add(4 * time.Hour)
	check("peer", "", "", end.Add(-time.Nanosecond), deadline, 0)
	check("me", "HANDLE", "OVERDUE", end, deadline, 4*time.Hour)
	check("peer", "INTERVENE", "OVERDUE", end, deadline, 4*time.Hour)
	if got, err := f.Reminder("tenant", "shop", "peer", r, true, false, end, samples); err != nil || got.Task != "" {
		t.Fatal("non-reviewer escalated", got, err)
	}
	f.State = "SUBMITTED"
	f.Events = append(f.Events, RiskEvent{Action: "REPORT", RecordedAt: end})
	check("peer", "REVIEW", "NORMAL", end, end, time.Hour)
	r.State = riskCleared
	check("peer", "VERIFY", "OVERDUE", end.Add(time.Hour), end, time.Hour)
	f.State = "OWNED"
	f.Events = append(f.Events, RiskEvent{Action: "RETURN", RecordedAt: end})
	check("me", "RETURNED", "NORMAL", end, end, 4*time.Hour)
	check("peer", "INTERVENE", "OVERDUE", end.Add(4*time.Hour), end, 4*time.Hour)
}

func TestRiskContinuityRetainsTheTriggerAndAdmitsLaterRecovery(t *testing.T) {
	start := time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC)
	prior := CheckWindow{From: start, Until: start.Add(7 * 24 * time.Hour)}
	next := CheckWindow{From: prior.Until, Until: start.Add(14 * 24 * time.Hour)}
	left := next.EarlierChecks()
	if !left.Valid() || left.From != next.Until.Add(-31*24*time.Hour) || left.Until != next.From || (CheckWindow{From: left.From, Until: next.Until}).EarlierChecks().Valid() {
		t.Fatal("first-claim discovery must respect the same report horizon", left)
	}
	trigger := DeliveryRisk{Kind: "CHECK_FAILURES", State: "ACTIVE", RunIDs: []devopsv1.ResourceID{"a", "b", "c"}}
	samples := map[devopsv1.ResourceID]RiskEvidence{
		"a": {Check: CheckSample{RunID: "a", StartedAt: next.From.Add(-time.Millisecond)}},
		"b": {Check: CheckSample{RunID: "b", StartedAt: next.From}},
	}
	if !trigger.OpenedBefore(next.From, samples) || trigger.OpenedBefore(next.From.Add(-time.Millisecond), samples) {
		t.Fatal("lost cross-boundary trigger")
	}
	trigger.State = "CLEARED"
	if trigger.OpenedBefore(next.From, samples) {
		t.Fatal("recovered before first claim")
	}
	trigger.State = "VERIFYING"
	delete(samples, "b")
	if trigger.OpenedBefore(next.From, samples) {
		t.Fatal("incomplete trigger")
	}
	for _, kind := range []string{"DELIVERY_FAILURE", "STALLED"} {
		if FollowUpWindow(kind, prior, next) != prior {
			t.Fatal("single-run observations follow the original check")
		}
	}
	for _, kind := range []string{"CHECK_FAILURES", "SLOW_DELIVERY"} {
		w := FollowUpWindow(kind, prior, next)
		if !w.Valid() || w.From != start || w.Until != next.Until {
			t.Fatal("did not extend the original evidence range", kind, w)
		}
		end := next
		end.From = end.From.Add(60 * 24 * time.Hour)
		end.Until = end.Until.Add(60 * 24 * time.Hour)
		bounded := FollowUpWindow(kind, prior, end)
		if !bounded.Valid() || bounded.From != start || bounded.Until != start.Add(31*24*time.Hour) {
			t.Fatal("lost the baseline of a long-running risk", bounded)
		}
		ids := []devopsv1.ResourceID{"a", "b", "c", "d", "e", "f", "g"}
		r := DeliveryRisk{Kind: kind, RunIDs: ids}
		for _, test := range []struct {
			row  DeliveryRisk
			want bool
		}{
			{DeliveryRisk{Kind: kind, RunIDs: ids[1:]}, true},
			{DeliveryRisk{Kind: kind, RunIDs: ids[:1]}, false},
			{DeliveryRisk{Kind: kind, RunIDs: []devopsv1.ResourceID{"b", "d", "c", "e", "f"}}, false},
			{DeliveryRisk{Kind: "STALLED", StepVersion: 1, RunIDs: ids[:1]}, false},
		} {
			if r.CoversTrigger(test.row) != test.want {
				t.Fatal("merged unrelated triggers or split one incident", test)
			}
		}
	}
}

func TestHistoricalDeliveryUsesTheOriginalAdmissionAndOnlyItsOpenSignal(t *testing.T) {
	end := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	w := CheckWindow{From: end.Add(-7 * 24 * time.Hour), Until: end}
	boundary := end.Add(-31 * 24 * time.Hour)
	if w.EarlierDelivery(boundary).Valid() || w.EarlierDelivery(time.Time{}).Valid() {
		t.Fatal("overlapping admission cohorts")
	}
	span := w.EarlierDelivery(boundary.Add(-time.Nanosecond))
	if !span.Valid() || span.From != boundary.Add(-time.Second) || span.Until != boundary {
		t.Fatal("lost the last fractional second", span)
	}
	for _, kind := range []string{"STALLED", "DELIVERY_FAILURE"} {
		r := DeliveryRisk{Kind: kind, State: riskActive, RunIDs: []devopsv1.ResourceID{"old"}, StepVersion: 2}
		if !r.OpenOnRun("old") || r.OpenOnRun("sibling") {
			t.Fatal("incorrect run", kind)
		}
		r.State = riskCleared
		if r.OpenOnRun("old") {
			t.Fatal("revived a resolved delivery", kind)
		}
	}
	for _, kind := range []string{"CHECK_FAILURES", "SLOW_DELIVERY"} {
		r := DeliveryRisk{Kind: kind, State: riskActive, RunIDs: []devopsv1.ResourceID{"old", "b", "c", "d", "e"}}
		if r.OpenOnRun("old") {
			t.Fatal("inferred trend from a single admission", kind)
		}
	}
}

func TestRiskSubscriptionsKeepStablePersonalSlots(t *testing.T) {
	s := RiskSubscriptions{Items: []RiskSubscription{}}
	add := func(id devopsv1.ResourceID) RiskSubscriptionChange {
		v := s.Revision
		return RiskSubscriptionChange{Expected: &v, Subscribe: &id}
	}
	var err error
	for _, id := range []devopsv1.ResourceID{"shop", "billing", "api", "orders", "ui", "inventory", "gateway", "cart"} {
		before := s
		s, err = s.Change(add(id))
		if err != nil || !s.Valid() || s.Revision != before.Revision+1 || len(s.Items) != len(before.Items)+1 {
			t.Fatal(s, err)
		}
	}
	if _, err = s.Change(add("ninth")); !errors.Is(err, ErrRiskConflict) {
		t.Fatal("over capacity", err)
	}
	v, slot := s.Revision, uint64(2)
	cancel := RiskSubscriptionChange{Expected: &v, Unsubscribe: &slot}
	s, err = s.Change(cancel)
	if err != nil || len(s.Items) != 7 || s.Items[1].Number != 3 {
		t.Fatal(s, err)
	}
	if _, err = s.Change(add("shop")); !errors.Is(err, ErrRiskConflict) {
		t.Fatal("duplicate", err)
	}
	s, err = s.Change(add("billing"))
	if err != nil || s.Items[7].Number != 10 {
		t.Fatal(s, err)
	}
	if _, err = s.Change(cancel); !errors.Is(err, ErrRiskConflict) {
		t.Fatal("stale write", err)
	}
	v = s.Revision
	if _, err = s.Change(cancel); !errors.Is(err, ErrRiskConflict) {
		t.Fatal("retired slot", err)
	}
	for _, bad := range []RiskSubscriptionChange{{}, add("/"), {Expected: &v}, {Expected: &v, Subscribe: add("other").Subscribe, Unsubscribe: &slot}} {
		if _, err = s.Change(bad); !errors.Is(err, ErrInvalidRisk) {
			t.Fatal("malformed", err)
		}
	}
}
