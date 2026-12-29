//go:build linux

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	build "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
)

const (
	peerTenant = devops.TenantID("tenant-proof-other")
	// Each runner signs its own repository catalog. Sharing an owner would
	// change that catalog after registration and must prevent renewal.
	peerSourceOwner = "matrixpeer"
)

const nativeWebhookDSN = "MATRIX_DEVOPS_NATIVE_WEBHOOK_PROCESS_TEST_DSN"

// Requires the two private Gitea owners and a disposable loopback shared by
// Gitea and DevOps. Only the negative probes construct their own requests.
func TestNativeGiteaWebhooksAcrossTenants(t *testing.T) {
	exerciseSourceProcess(t, nativeWebhookDSN)
}

func verifyNativeWebhooks(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service,
	fetcher *executionProcessChild, upstream *url.URL, provider, api string, first, second sourceProcessRepository, peerSecret string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	target := func(tenant devops.TenantID) string {
		return api + "/v1/source-ingress/" + string(tenant) + "/" + string(sourceProcessConnectionID)
	}
	installFreightHook(t, upstream, first, target(sourceProcessTenantID), sourceProcessWebhookSecret, "pull_request")
	installFreightHook(t, upstream, second, target(peerTenant), peerSecret, "pull_request")
	a := provisionSourceProcessChange(t, upstream, first, sourceProcessFreight, false)
	b := provisionSourceProcessChange(t, upstream, second, strings.Replace(sourceProcessFreight, "5000", "6000", 1), false)
	if a.Number != b.Number || a.HeadCommit == b.HeadCommit || first.ID == second.ID {
		t.Fatal("ambiguous tenant fixture")
	}
	check := func(tenant devops.TenantID, repo sourceProcessRepository, head sourceProcessChange, key, foreignKey string) {
		t.Helper()
		// An asynchronous branch update can be delivered before MR opening.
		// Each distinct delivery must be traceable through its own SourceEvent.
		for {
			var opened bool
			err := admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delivery.source_events
                WHERE tenant_id=$1 AND document#>>'{spec,change,action}'='OPENED')`, tenant).Scan(&opened)
			if err != nil {
				t.Fatalf("waiting for Gitea MR in %s: %v", tenant, err)
			}
			if opened {
				break
			}
			waitExecutionProcessPoll(t, ctx)
		}
		rows, err := admin.Query(ctx, `SELECT e.document, min(r.id), count(r.id)
            FROM delivery.source_events e LEFT JOIN delivery.pipeline_runs r
                ON (r.tenant_id,r.source_event_id)=(e.tenant_id,e.id)
            WHERE e.tenant_id=$1 GROUP BY e.tenant_id,e.id`, tenant)
		if err != nil {
			t.Fatal(err)
		}
		type delivery struct {
			Event devops.SourceEvent
			RunID devops.ResourceID
			Count int
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[delivery])
		if err != nil || len(items) == 0 {
			t.Fatalf("read %s deliveries: %v", tenant, err)
		}
		for _, item := range items {
			event := item.Event
			if err := devops.ValidateSourceEvent(event); err != nil {
				t.Fatalf("validate event for %s: %v", tenant, err)
			}
			if item.Count != 1 || event.Scope.TenantID != tenant || event.Spec.SourceConnectionID != sourceProcessConnectionID ||
				event.Spec.ExternalRepositoryID != devops.ResourceID(strconv.FormatInt(repo.ID, 10)) {
				t.Fatalf("wrong scope, connection, repository or fan-out in %s: %d runs", tenant, item.Count)
			}
			change := event.Spec.Change
			if (change.Action != devops.ChangeOpened && change.Action != devops.ChangeUpdated) ||
				change.Number != head.Number || string(change.HeadCommit) != head.HeadCommit || string(change.TrustedBaseCommit) != head.BaseCommit {
				t.Fatalf("wrong MR snapshot for %s: %s #%d %.10s onto %.10s", tenant, change.Action, change.Number, change.HeadCommit, change.TrustedBaseCommit)
			}
			body := sourceProcessWebhookBody(t, provider, repo, head, "opened")
			postSourceProcessWebhook(t, ctx, target(tenant), event.Spec.DeliveryID, body, sourceProcessSignature(body, foreignKey), http.StatusUnauthorized)
			postSourceProcessWebhook(t, ctx, target(tenant), event.Spec.DeliveryID, body, sourceProcessSignature(body, key), http.StatusConflict)
			checked := waitSourceProcessVerifying(t, ctx, runs, tenant, item.RunID, fetcher)
			if checked.Input.SourceEventID != event.ID || checked.Input.SourceEventDigest != event.ContentDigest ||
				checked.Input.Change != event.Spec.Change || checked.Input.RepositoryBindingID != sourceProcessBindingID {
				t.Fatalf("wrong frozen input for %s", tenant)
			}
			t.Logf("native hook %s %s #%d %.10s: one run at VERIFY; foreign signature and changed replay rejected", tenant, change.Action, head.Number, head.HeadCommit)
		}
	}
	check(sourceProcessTenantID, first, a, sourceProcessWebhookSecret, peerSecret)
	check(peerTenant, second, b, peerSecret, sourceProcessWebhookSecret)
}

// The two tenants deliberately share resource names, delivery IDs and MR
// numbers. Only the source, tenant scope and credentials disambiguate them.
func TestGraphTenantRotationWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, rotationSlotDSN)
}

type tenantCheck struct {
	run  devops.PipelineRun
	repo sourceProcessRepository
	head sourceProcessChange
}

func queueTenantChecks(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service, fetcher *executionProcessChild, provider, api string, upstream *url.URL, first, peer tenantCheck, secret string) []tenantCheck {
	t.Helper()
	send := func(check tenantCheck, tenant devops.TenantID, action, key, delivery string) {
		t.Helper()
		target := api + "/v1/source-ingress/" + string(tenant) + "/" + string(sourceProcessConnectionID)
		payload := sourceProcessWebhookBody(t, provider, check.repo, check.head, action)
		if tenant == peerTenant {
			postSourceProcessWebhook(t, ctx, target, delivery, payload, sourceProcessSignature(payload, sourceProcessWebhookSecret), http.StatusUnauthorized)
		}
		for range 2 {
			postSourceProcessWebhook(t, ctx, target, delivery, payload, sourceProcessSignature(payload, key), http.StatusNoContent)
		}
	}
	next := tenantCheck{repo: first.repo, head: correctFreightThreshold(t, upstream, first.repo, first.head, false)}
	send(next, sourceProcessTenantID, "synchronized", sourceProcessWebhookSecret, "123e4567-e89b-42d3-a456-000000000703")
	id := waitForCorrectedFreight(t, ctx, admin, first.run, next.head)
	next.run = waitSourceProcessVerifying(t, ctx, runs, sourceProcessTenantID, id, fetcher)
	send(peer, peerTenant, "opened", secret, sourceProcessDeliveryID)
	id = readSourceProcessRun(t, ctx, admin, peerTenant).ID
	peer.run = waitSourceProcessVerifying(t, ctx, runs, peerTenant, id, fetcher)
	if first.repo.owner == peer.repo.owner || first.repo.ID == peer.repo.ID || first.head.Number != peer.head.Number || first.run.Scope == peer.run.Scope || first.run.Scope != next.run.Scope ||
		first.run.Input.PipelineRevisionID != next.run.Input.PipelineRevisionID || first.run.Input.RepositoryBindingDigest == peer.run.Input.RepositoryBindingDigest {
		t.Fatal("distinct repositories and matching project-local IDs required")
	}
	for _, check := range []tenantCheck{first, next, peer} {
		if check.run.PipelineID != first.run.PipelineID || check.run.ProjectID != first.run.ProjectID || string(check.run.Input.Change.HeadCommit) != check.head.HeadCommit {
			t.Fatal("unexpected source or project in competing input")
		}
	}
	if peer.run.MergeTrial != nil {
		t.Fatal("other tenant received a trial snapshot")
	}
	for _, check := range []tenantCheck{first, next} {
		var digest string
		if err := admin.QueryRow(ctx, `SELECT archive_digest FROM delivery.source_archives WHERE tenant_id=$1 AND run_id=$2`, check.run.Scope.TenantID, check.run.ID).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		trial := check.run.MergeTrial
		if trial == nil || trial.Status != "PREPARED" || trial.MergeBase == check.head.BaseCommit || trial.MergeBase != check.head.TrialAncestor || trial.ArchiveDigest != digest {
			t.Fatal("missing original common base or prepared archive")
		}
		t.Logf("trial %.10s + %.10s based on %.10s verified archive %.19s", check.head.HeadCommit, check.head.BaseCommit, trial.MergeBase, digest)
	}
	// FETCH finished first for both graph inputs. Rotation must give the
	// newer sequential check a turn before the second ready graph.
	return []tenantCheck{first, peer, next}
}

func waitGraphCompetition(t *testing.T, ctx context.Context, admin *pgx.Conn, worker *executionProcessChild, checks []tenantCheck) {
	t.Helper()
	for {
		if exited, err := worker.poll(); exited {
			t.Fatal("first worker exited", err)
		}
		var eligible bool
		var id string
		err := admin.QueryRow(ctx, `SELECT k.run_id, delivery.executor_room(v.tenant_id,v.pipeline_id,v.pipeline_revision_digest,false)
      AND k.verification_nodes ? 'GO_VET' AND NOT (k.verification_nodes ? 'GO_TEST')
      AND (SELECT count(*)=3 AND count(DISTINCT archive_digest)=3 FROM delivery.source_archives)
      AND (SELECT count(*)=3 FROM delivery.pipeline_runs WHERE state='VERIFYING')
      AND (SELECT count(*)=1 FROM delivery.pipeline_run_tasks WHERE stage='VERIFY')
      AND (SELECT a.completed_at < b.completed_at FROM delivery.pipeline_run_tasks a, delivery.pipeline_run_tasks b
        WHERE a.run_id=$1 AND a.stage='FETCH' AND b.run_id=$2 AND b.stage='FETCH')
      FROM delivery.pipeline_run_tasks k JOIN delivery.pipeline_runs v ON v.tenant_id=k.tenant_id AND v.id=k.run_id
      WHERE k.stage='VERIFY' AND k.verification_nodes IS NOT NULL`, checks[2].run.ID, checks[1].run.ID).Scan(&id, &eligible)
		if err == nil {
			if id != string(checks[0].run.ID) || !eligible {
				t.Fatalf("first graph must leave room for another eligible graph: id=%s eligible=%t", id, eligible)
			}
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func verifyTenantExecution(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service, g *signedSlotGate, live *nodeProbeProcesses, checks []tenantCheck) {
	t.Helper()
	worker := g.launchWorker()
	defer worker.stop()
	waitGraphCompetition(t, ctx, admin, worker, checks)
	second := g.launchCompetingWorker()
	defer second.stop()
	// Hold back both runners until the second worker has chosen a tenant.
	// No changes to availability, priority, the claim clock or the leases.
	for {
		var id string
		err := admin.QueryRow(ctx, `SELECT run_id FROM delivery.pipeline_run_tasks WHERE stage='VERIFY' AND run_id<>$1`, checks[0].run.ID).Scan(&id)
		if err == nil {
			if id != string(checks[1].run.ID) {
				t.Fatal("the older second graph took the other tenant's turn", id)
			}
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if exited, err := second.poll(); exited {
			t.Fatal("second worker exited", err)
		}
		waitExecutionProcessPoll(t, ctx)
	}
	temp := t.TempDir()
	chmodExact(t, temp, 0700)
	env, _ := configureProcessRunner(t, temp, g.socket, g.runnerAddress, reserveExecutionProcessAddress(t), g.pki)
	peer := startExecutionProcess(t, requiredExecutionProcessBinary(t, executionProcessRunnerEnvironment), env)
	defer peer.stop()
	live.runner = live.startRunner(0)
	defer live.runner.stop()
	g.readLiveGraph(checks[0].run.ID)
	for _, check := range checks {
		r := waitExecutionProcessRunReporting(t, ctx, runs, check.run.Scope.TenantID, check.run.ID, worker, second, live.runner, peer, g.gateway, live.gateway, live.api)
		if r.Input != check.run.Input || r.InputDigest != check.run.InputDigest {
			t.Fatal("changed input while workers competed")
		}
	}
	rows, err := admin.Query(ctx, `SELECT k.run_id,k.fencing_token,k.last_claimed_at,k.completed_at
   FROM delivery.pipeline_run_tasks k WHERE k.stage='VERIFY' ORDER BY k.last_claimed_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var claimed []string
	for rows.Next() {
		var id string
		var fence int
		var start, done time.Time
		if err := rows.Scan(&id, &fence, &start, &done); err != nil || fence != 1 || !start.Before(done) {
			t.Fatal("unexpected verification lease", err)
		}
		claimed = append(claimed, id)
	}
	if rows.Err() != nil || !slices.Equal(claimed, []string{string(checks[0].run.ID), string(checks[1].run.ID), string(checks[2].run.ID)}) {
		t.Fatal("unexpected VERIFY claim order", claimed, rows.Err())
	}
	t.Log("VERIFY claims: first graph, peer sequential, second graph; capacity available throughout selection")
}

const freightFailure = "subtotal 5000: fee 650, want 0"

func (u sourceProcessUsers) checkTenantPreview(t *testing.T, ctx context.Context, api, foreign string, id devops.ResourceID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	target := api + "/v1/runs/" + string(id)
	stream := target + "/log-stream?afterSequence=0&lang=zh-CN"
	start := time.Now()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, stream, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+u.root)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if readFreightPreview(t, id, res) {
			break
		}
	}
	u.call(http.MethodGet, stream, foreign, nil, http.StatusNotFound)
	var page devops.PipelineRunLogPage
	raw := u.call(http.MethodGet, target+"/logs?node=GO_TEST&attempt=1", u.root, nil, http.StatusOK)
	if json.Unmarshal(raw, &page) != nil || page.RunID != id || page.NextSequence != 0 || len(page.Chunks) != 0 {
		t.Fatal("preview was published as archived evidence")
	}
	t.Logf("live freight failure after %s, no archived test output, other tenant refused", time.Since(start))
}

func readFreightPreview(t *testing.T, id devops.ResourceID, res *http.Response) bool {
	t.Helper()
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatal("follow signed check", res.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 512<<10))
	for {
		var frame struct {
			Type, Reason string
			Page         devops.PipelineRunLogPage
			Previews     []devops.VerificationLogPreview
		}
		if err := dec.Decode(&frame); err != nil {
			t.Fatal(err)
		}
		if frame.Type == "END" && frame.Reason == "CONTINUE" {
			return false
		}
		var insight struct {
			Type, Markdown  string
			RunID           devops.ResourceID
			ThroughSequence uint64
			State           devops.PipelineRunState
		}
		if frame.Type != "PAGE" || devops.ValidatePipelineRunLogPage(frame.Page) != nil || frame.Page.RunID != id ||
			frame.Page.NextSequence != 0 || len(frame.Page.Chunks) != 0 || dec.Decode(&insight) != nil ||
			insight.Type != "INSIGHT" || insight.State != devops.PipelineRunVerifying || insight.RunID != id ||
			insight.ThroughSequence != 0 || strings.Contains(insight.Markdown, freightFailure) {
			t.Fatal("expected live output before terminal evidence", frame.Type, frame.Reason, insight.State)
		}
		for _, p := range frame.Previews {
			if devops.ValidateVerificationLogPreview(p) != nil || p.Node.Attempt != 1 ||
				p.ObservedAt.After(frame.Page.ReadAt) || !frame.Page.ReadAt.Before(p.ExpiresAt) {
				t.Fatal("invalid or expired runner observation")
			}
			if p.Node.Task == "GO_TEST" && strings.Contains(p.Content, freightFailure) {
				return true
			}
		}
	}
}

func verifyTenantReports(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service, reporter *executionProcessChild, upstream *url.URL, winner string, checks []tenantCheck) {
	t.Helper()
	regular, err := executorgatewayhttp.RunnerID(executionProcessRunnerIdentity)
	if err != nil || regular == winner {
		t.Fatal("runner identity", err)
	}
	for i, check := range checks {
		r := check.run
		rejected := i == 0
		current := waitSourceProcessReported(t, ctx, runs, r.Scope.TenantID, r.ID, reporter, rejected)
		if current.Input != r.Input || current.InputDigest != r.InputDigest || !r.MergeTrial.Equal(current.MergeTrial) {
			t.Fatal("report identity mismatch")
		}
		status := assertSourceProcessProviderStatus(t, upstream, check.repo, check.head, current)
		other := peerTenant
		if r.Scope.TenantID == peerTenant {
			other = sourceProcessTenantID
			assertSlotReport(t, ctx, admin, current, regular, status, false, build.Assignment{})
		} else {
			assertGraphSlotReport(t, ctx, admin, current, winner, status, rejected, nil)
		}
		if _, err := runs.Get(ctx, runcontrol.GetQuery{Authorization: authForTenant(other, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, r.ID), RunID: r.ID}); !errors.Is(err, runcontrol.ErrNotFound) {
			t.Fatal("foreign run exposed", err)
		}
		read := func(tenant devops.TenantID) (string, error) {
			var log strings.Builder
			var after uint64
			for {
				page, err := runs.Logs(ctx, runcontrol.LogQuery{Authorization: authForTenant(tenant, iam.ActionDevOpsLogRead, iam.ResourcePipelineRun, r.ID), RunID: r.ID, AfterSequence: after})
				if err != nil {
					return "", err
				}
				for _, chunk := range page.Chunks {
					log.WriteString(chunk.Content)
				}
				if !page.HasMore {
					return log.String(), nil
				}
				if page.NextSequence <= after {
					t.Fatal("log cursor did not advance")
				}
				after = page.NextSequence
			}
		}
		if _, err := read(other); !errors.Is(err, runcontrol.ErrNotFound) {
			t.Fatal("foreign logs exposed", err)
		}
		own, err := read(r.Scope.TenantID)
		failures := strings.Count(own, freightFailure)
		if err != nil || own == "" || failures > 1 || (failures == 1) != rejected ||
			strings.Contains(own, "matrixprocessgate/warehouse") != (r.Scope.TenantID == sourceProcessTenantID) {
			t.Fatal("logs not specific to this input", err)
		}
		t.Logf("tenant %s MR #%d head %.10s %s, status %d; foreign detail and logs inaccessible", r.Scope.TenantID, check.head.Number, check.head.HeadCommit, current.Status.State, status)
	}
}

// Re-read the same admission window as workers progress and grants change.
// The reporting endpoint and individual run details authorize separately.
func projectMetricsURL(api string, run devops.PipelineRun) string {
	from := run.CreatedAt.UTC().Truncate(time.Second)
	q := url.Values{"from": {from.Format(time.RFC3339)}, "until": {from.Add(time.Hour).Format(time.RFC3339)}, "pipelineId": {string(run.PipelineID)}}
	return api + "/v1/projects/" + string(run.ProjectID) + "/check-metrics?" + q.Encode()
}

func readProjectMetrics(t *testing.T, endpoint, credential string, run devops.PipelineRun, count int, call func(string, string, string, any, int) []byte) domain.CheckMetrics {
	t.Helper()
	var report domain.CheckMetrics
	raw := call(http.MethodGet, endpoint, credential, nil, http.StatusOK)
	if err := json.Unmarshal(raw, &report); err != nil || report.Scope != run.Scope || report.ProjectID != run.ProjectID ||
		report.Window.PipelineID != run.PipelineID || !report.Window.Valid() || report.Status != "READY" ||
		report.Summary == nil || report.ObservedAt.IsZero() || len(report.Items) != count || report.Items == nil || report.Digest == "" {
		t.Fatal("incorrect project check metrics", run.Scope.TenantID, count, len(report.Items), err)
	}
	if count == 0 && *report.Summary != (domain.CheckSummary{}) {
		t.Fatal("invisible run influenced metrics")
	}
	return report
}

func verifyTenantViews(t *testing.T, ctx context.Context, api, changes, primary, peer string, checks []tenantCheck, call func(string, string, string, any, int) []byte) {
	t.Helper()
	if len(checks) != 3 {
		t.Fatal("missing competing checks")
	}
	for _, tenant := range []devops.TenantID{sourceProcessTenantID, peerTenant} {
		owner, other := primary, peer
		if tenant == peerTenant {
			owner, other = peer, primary
		}
		want := make(map[devops.ResourceID]devops.PipelineRun)
		for _, check := range checks {
			if check.run.Scope.TenantID == tenant {
				want[check.run.ID] = check.run
			}
		}
		var page mainline.ChangePage
		raw := call(http.MethodGet, changes, owner, nil, http.StatusOK)
		if json.Unmarshal(raw, &page) != nil || page.Scope.TenantID != tenant || page.NextAfter != "" || len(page.Items) != len(want) {
			t.Fatal("unexpected tenant change list", tenant, len(page.Items))
		}
		anchor := checks[0].run
		if tenant == peerTenant {
			anchor = checks[1].run
		}
		endpoint := projectMetricsURL(api, anchor)
		report := readProjectMetrics(t, endpoint, owner, anchor, len(want), call)
		s := report.Summary
		if s.Succeeded != 1 || s.Failed != len(want)-1 || s.Replays != 0 || s.Open != 0 || s.Elapsed.Samples != len(want) ||
			s.FirstClaim.Samples != len(want) || s.Tasks.Samples != s.Complete || s.Elapsed.P95 == nil ||
			report.Digest != readProjectMetrics(t, endpoint, owner, anchor, len(want), call).Digest {
			t.Fatal("incorrect or unstable outcome distribution", tenant, *s)
		}
		for i, row := range report.Items {
			if row.RunID != page.Items[i].RunID || row.InputDigest != page.Items[i].InputDigest || row.State != page.Items[i].CheckState || row.Replay ||
				row.BindingID != page.Items[i].BindingID || row.Revision != page.Items[i].Revision {
				t.Fatal("report crossed admission or tenant boundary")
			}
			var timing domain.CheckTiming
			raw := call(http.MethodGet, changes+"/"+string(row.RunID)+"/timing?pipelineId="+string(row.PipelineID), owner, nil, http.StatusOK)
			if err := json.Unmarshal(raw, &timing); err != nil || timing.Scope != report.Scope || timing.RunID != row.RunID || timing.InputDigest != row.InputDigest ||
				timing.Coverage != row.Coverage || len(timing.Tasks) != row.Attempts || timing.ElapsedUs == nil || row.ElapsedUs == nil || *timing.ElapsedUs != *row.ElapsedUs ||
				timing.FirstClaimUs == nil || row.FirstClaimUs == nil || *timing.FirstClaimUs != *row.FirstClaimUs || (row.TaskUs == nil) != (timing.TaskUs == nil) ||
				row.TaskUs != nil && *row.TaskUs != *timing.TaskUs {
				t.Fatal("report differs from exact timing", err)
			}
			if tenant == sourceProcessTenantID {
				if timing.Execution == nil || len(timing.Execution.Graph.Nodes) != 4 || len(timing.Tasks) != 3 {
					t.Fatal("missing admitted mixed graph")
				}
				task := timing.Tasks[1]
				if task.Stage != "VERIFY" || task.Attempt != 1 || len(task.NodeReceipts) != 4 || task.NodeReceipts["script-1"].ContentDigest == task.NodeReceipts["script-2"].ContentDigest {
					t.Fatal("missing independent script proofs")
				}
				for key, want := range map[string]string{"script-1": "[stdout] scope=GO maxFileKiB=256 oversized=0\n", "script-2": "[stdout] scope=ALL maxFileKiB=512 oversized=0\n"} {
					receipt := task.NodeReceipts[key]
					if receipt.NodeID != key || receipt.Task != devops.FileSizeTask() || task.NodeStates[key] != "PASSED" || task.NodeTimings[key].SettledAt == nil {
						t.Fatal("incorrect task receipt", key)
					}
					node := devops.VerificationLogNode{Task: devops.SourceFileSize, NodeID: key, Attempt: 1}
					archived, _, _ := followProcessNode(t, ctx, api, owner, row.RunID, node, 0, true)
					if len(archived.Chunks) != 1 || archived.Chunks[0].Content != want || archived.Chunks[0].Node() != node {
						t.Fatal("script instance logs crossed", key)
					}
					path := api + "/v1/runs/" + string(row.RunID)
					call(http.MethodGet, path+"/logs?node="+key+"&attempt=1", other, nil, http.StatusNotFound)
					call(http.MethodGet, path+"/log-stream?afterSequence=0&lang=en&node="+key+"&attempt=1", other, nil, http.StatusNotFound)
				}
				t.Log("two separately signed script outputs confirmed via timing and log streams; foreign reads denied")
			}

		}
		t.Logf("metrics %s: runs=%d passed=%d failed=%d attempts=%d reclaimed=%d complete=%d partial=%d elapsedP95Us=%d", tenant, len(want), s.Succeeded, s.Failed, s.Attempts, s.Reclaimed, s.Complete, s.Partial, *s.Elapsed.P95)
		for _, item := range page.Items {
			r, ok := want[item.RunID]
			if !ok || item.Head != r.Input.Change.HeadCommit || item.InputDigest != r.InputDigest {
				t.Fatal("tenant change list exposed unrelated input")
			}
			delete(want, item.RunID)
			target := api + "/v1/runs/" + string(r.ID)
			var run devops.PipelineRun
			raw = call(http.MethodGet, target, owner, nil, http.StatusOK)
			if json.Unmarshal(raw, &run) != nil || devops.ValidatePipelineRun(run) != nil || run.Scope != r.Scope || run.ID != r.ID || run.Input != r.Input || run.InputDigest != r.InputDigest {
				t.Fatal("owner read different run")
			}
			var log devops.PipelineRunLogPage
			raw = call(http.MethodGet, target+"/logs", owner, nil, http.StatusOK)
			if json.Unmarshal(raw, &log) != nil || devops.ValidatePipelineRunLogPage(log) != nil || log.RunID != r.ID || len(log.Chunks) == 0 {
				t.Fatal("owner missing run logs")
			}
			call(http.MethodGet, target, other, nil, http.StatusNotFound)
			call(http.MethodGet, target+"/logs", other, nil, http.StatusNotFound)
			call(http.MethodGet, changes+"/"+string(r.ID)+"?pipelineId="+string(r.PipelineID), other, nil, http.StatusForbidden)
		}
		t.Logf("IAM tenant %s: %d visible changes, owner read and reciprocal isolation confirmed", tenant, len(page.Items))
	}
}
