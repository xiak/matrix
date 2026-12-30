//go:build linux

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	build "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/runnerlog"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Each lane requires a clean disposable authority and an isolated, eligible
// Docker/runsc engine. Never send these gates to a shared Docker socket.
const (
	deliveryPublicationDSN = "MATRIX_DEVOPS_DELIVERY_PUBLICATION_PROCESS_TEST_DSN"
	deliveryBuildDSN       = "MATRIX_DEVOPS_DELIVERY_BUILD_PROCESS_TEST_DSN"
	idleSlotDSN            = "MATRIX_DEVOPS_IDLE_SLOT_PROCESS_TEST_DSN"
	rotationSlotDSN        = "MATRIX_DEVOPS_GRAPH_ROTATION_PROCESS_TEST_DSN"
	powerLossGraphDSN      = "MATRIX_DEVOPS_GRAPH_LOSS_PROCESS_TEST_DSN"
	graphSlotDSN           = "MATRIX_DEVOPS_GRAPH_PROCESS_TEST_DSN"
	repairSlotDSN          = "MATRIX_DEVOPS_REPAIR_SLOT_PROCESS_TEST_DSN"
	lostSlotDSN            = "MATRIX_DEVOPS_LOST_SLOT_PROCESS_TEST_DSN"
)

// Requires an independent Gitea reviewer and the same isolated runsc
// engine as the MR gate. The installation has no registry or hosting keys.
func TestDelegatedMainlineBuildWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, deliveryBuildDSN)
}

func TestDelegatedPublicationWithZotGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, deliveryPublicationDSN)
}

// The two real commands consume the same Gitea head but sign separate
// results. Only the initial active graph revision is seeded.
func TestGraphSandboxWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, graphSlotDSN)
}

// The east runner launcher must signal the loss of its dedicated VM with
// exit 86 after the GO_TEST sandbox has started. The control plane, gateway
// and west runner survive on the other VM. Do not shorten either lease.
func TestGraphMachineRecoveryWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, powerLossGraphDSN)
}

func TestDelegatedPoolBuildWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, repairSlotDSN)
}

// The primary loses contact after a confirmed claim. The IAM outage
// overlaps the lease expiry, so the standby must reauthorize after recovery.
func TestDelegatedPoolRecoversLostSlotWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, lostSlotDSN)
}

// Natural expiry uses the actual initial account policy, without changing
// any clock, row, session setting or credential. Allow 40 min for this gate.
func TestDelegatedPoolSurvivesOwnerIdleExpiry(t *testing.T) {
	exerciseSourceProcess(t, idleSlotDSN)
}

const heartbeatProcessDSN = "MATRIX_DEVOPS_HEARTBEAT_PROCESS_TEST_DSN"

func TestDelegatedPoolHeartbeatWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, heartbeatProcessDSN)
}

type poolInstallation struct {
	// A single installation can have two accounts with independent pool
	// signers and endpoints. Only the tenant node issuer is shared.
	nodeRoots          []byte
	issueNode          func(int64, string) ([]byte, []byte)
	signed             *signedSlotGate
	plain              string
	start              func(*nodeProbeProcesses) string
	gitCert, readToken []byte
}

// The takeover gate drives two wire clients for a cancellation. The
// business gates run the actual node process with a dedicated sandbox.
type signedSlotGate struct {
	twoOrigins                  bool
	adminAddress, runnerAddress string
	snapshot                    []byte
	publication                 *publicationFault
	delivery                    bool
	idle, loseFirst             bool
	workerReady                 string
	restartGateway              func() *executionProcessChild

	socket                string
	compete               func(*nodeProbeProcesses)
	competingChecks       []tenantCheck
	launchCompetingWorker func() *executionProcessChild
	launchWorker          func() *executionProcessChild
	gateway               *executionProcessChild
	build                 func(*nodeProbeProcesses, *executionProcessChild, bool)

	verificationRoute      string
	readLiveGraph          func(devops.ResourceID)
	readSettledNode        func(devops.ResourceID)
	readGraphLogs          func(devops.ResourceID)
	winner                 string
	workerDSN, archiveRoot string
	run                    devops.PipelineRun
	pki                    executionProcessPKI
	certificates           [3]tls.Certificate
}

func newSlotRoute(t *testing.T) (string, string) {
	t.Helper()
	now := time.Now()
	server, sk, sca := executionProcessCA(t, "mr-server", 81, now)
	client, ck, cca := executionProcessCA(t, "mr-client", 82, now)
	serverCert, serverKey := executionProcessLeaf(t, server, sk, 83, now, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"127.0.0.1"}, "")
	clientCert, clientKey := executionProcessLeaf(t, client, ck, 84, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, "spiffe://matrix.internal/devops/executor-gateway")
	addr := reserveExecutionProcessAddress(t)
	route := func(cert, key, ca []byte) string {
		dir := t.TempDir()
		chmodExact(t, dir, 0700)
		writeExecutionProcessFile(t, dir, "address", []byte(addr), 0600)
		writeExecutionProcessFile(t, dir, "tls.crt", cert, 0600)
		writeExecutionProcessFile(t, dir, "tls.key", key, 0600)
		writeExecutionProcessFile(t, dir, "ca.crt", ca, 0600)
		return dir
	}
	return route(serverCert, serverKey, cca), route(clientCert, clientKey, sca)
}

func (g *signedSlotGate) prepare(t *testing.T, c *domain.Capacity, p *domain.PoolPolicy) {
	t.Helper()
	g.pki = newExecutionProcessPKI(t)
	now := time.Now()
	ca, key, pem := executionProcessCA(t, "slot-ca", 70, now)
	g.pki.runnerCA = pem
	for i, name := range []string{"east", "west", "foreign"} {
		tenant := c.Scope.TenantID
		if i == 2 {
			tenant = "tenant-proof-other"
		}
		scope := strings.TrimSuffix(strings.TrimPrefix(devops.PoolRunnerPrefix(tenant), "pool-"), "-")
		uri := executionProcessRunnerNamespace + "/nodes/mxp-" + scope + "-" + name + "/slots/1"
		crt, priv := executionProcessLeaf(t, ca, key, int64(71+i), now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, uri)
		cert, err := tls.X509KeyPair(crt, priv)
		if err != nil {
			t.Fatal(err)
		}
		g.certificates[i] = cert
		id, err := executorgatewayhttp.RunnerID(uri)
		if err != nil {
			t.Fatal(err)
		}
		if i != 2 {
			c.Nodes = append(c.Nodes, domain.PoolNode{ID: id, Name: name, State: "OFFLINE"})
		}
	}
	slices.SortFunc(c.Nodes, func(a, b domain.PoolNode) int { return strings.Compare(a.ID, b.ID) })
	p.Nodes = c.Nodes[0].ID + "," + c.Nodes[1].ID
	p.MinNodes = 1
}

func (g *signedSlotGate) launch(t *testing.T, ctx context.Context) string {
	t.Helper()
	tmp := t.TempDir()
	chmodExact(t, tmp, 0700)
	spool := makeExecutionProcessDirectory(t, tmp, "spool", 0700)
	gatewayEnv, workerEnv, admin, address, ready, workerReady := configureExecutionGateway(t, tmp, spool, g.workerDSN, g.archiveRoot, g.pki)
	g.adminAddress, g.runnerAddress = admin, address
	if g.twoOrigins {
		// Each pool listens on 18448 at its own gateway IP. Only the shared
		// runner endpoint listens on both, within a loopback-only guest.
		interfaces, err := net.Interfaces()
		if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
			t.Fatal("dual pool test requires a disconnected Linux guest")
		}
		for i, option := range gatewayEnv {
			const name = "MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_LISTEN_ADDRESS="
			if option == name+address {
				gatewayEnv[i] = name + strings.Replace(address, "127.0.0.1:", "0.0.0.0:", 1)
			}
		}
	}
	gatewayEnv = append(gatewayEnv, "MATRIX_DEVOPS_MR_GATEWAY_DIRECTORY="+g.verificationRoute)
	launch := func(env string, config []string, probe string) *executionProcessChild {
		binary := requiredExecutionProcessBinary(t, env)
		child := startExecutionProcess(t, binary, config)
		t.Cleanup(func() {
			child.stop()
			assertExecutionProcessOutputSafe(t, []*executionProcessChild{child}, g.workerDSN, string(g.pki.serverKey), string(g.pki.adminKey))
		})
		waitExecutionProcessHTTPStatus(t, ctx, child, "http://"+probe+"/ready", 200)
		return child
	}
	g.restartGateway = func() *executionProcessChild { return launch(executionProcessGatewayEnvironment, gatewayEnv, ready) }
	g.launchCompetingWorker = func() *executionProcessChild {
		peer := slices.Clone(workerEnv)
		listen := reserveExecutionProcessAddress(t)
		for i, entry := range peer {
			if strings.HasPrefix(entry, "MATRIX_DEVOPS_BUILD_WORKER_ID=") {
				peer[i] = entry + "-peer"
			}
			if strings.HasPrefix(entry, "MATRIX_DEVOPS_BUILD_WORKER_LISTEN_ADDRESS=") {
				peer[i] = "MATRIX_DEVOPS_BUILD_WORKER_LISTEN_ADDRESS=" + listen
			}
		}
		return launch(executionProcessBuildWorkerEnvironment, peer, listen)
	}
	g.workerReady = workerReady
	g.gateway = g.restartGateway()
	g.launchWorker = func() *executionProcessChild {
		return launch(executionProcessBuildWorkerEnvironment, workerEnv, workerReady)
	}
	return address
}

func receiveSlotSource(t *testing.T, ctx context.Context, worker *executionProcessChild, peer *executorgatewayhttp.RunnerClient, run devops.PipelineRun, runnerSet string) (build.Assignment, []byte) {
	t.Helper()
	for {
		if exited, e := worker.poll(); exited {
			t.Fatal("worker stopped", e, worker.output())
		}
		var buf bytes.Buffer
		a, ok, e := peer.Claim(ctx, func(build.Assignment) (io.Writer, error) { return &buf, nil })
		if e != nil {
			t.Fatal("claim", e)
		}
		if ok {
			if a.Mode != build.AssignmentExecute || a.Request.TenantID != run.Scope.TenantID || a.Request.RunID != run.ID ||
				a.Request.InputDigest != run.InputDigest || a.Request.RunnerSet != runnerSet || domain.ContentDigest(buf.Bytes()) != a.Request.SourceArchiveDigest {
				t.Fatal("assignment mismatch")
			}
			return a, buf.Bytes()
		}
		if ctx.Err() != nil {
			t.Fatal("task never assigned", ctx.Err())
		}
		time.Sleep(180 * time.Millisecond)
	}
}

func (g *signedSlotGate) takeover(t *testing.T, ctx context.Context, policy domain.PoolPolicy, cancelRun func() func() devops.PipelineRun, revokeClaim func()) {
	t.Helper()
	address := g.launch(t, ctx)
	ctx, stop := context.WithTimeout(ctx, 145*time.Second)
	defer stop()
	gateway := g.gateway
	worker := g.launchWorker()
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(g.pki.serverCA) {
		t.Fatal("gateway CA")
	}
	client := func(i int) *executorgatewayhttp.RunnerClient {
		peer, e := executorgatewayhttp.NewRunnerClient("https://"+address, executionProcessGatewayName, g.certificates[i], trust, executionProcessRunnerNamespace)
		if e != nil {
			t.Fatal(e)
		}
		return peer
	}
	first, second, foreign := client(0), client(1), client(2)
	g.winner = second.RunnerID()
	a, src := receiveSlotSource(t, ctx, worker, first, g.run, policy.Nodes)
	if a.FencingToken != 1 {
		t.Fatal("first lease")
	}
	t.Logf("assigned real source %d bytes, fence %d", len(src), a.FencingToken)
	content := "[stdout] freight source received\n"
	progress := runnerlog.Progress{NativeBytes: int64(len(content)), NormalizedBytes: int64(len(content)), LastSequence: 1}
	if e := first.Publish(ctx, a, a.Request.Steps[0], runnerlog.Progress{}, progress, []runnerlog.Chunk{{Sequence: 1, Content: content}}); e != nil {
		t.Fatal("first slot log", e)
	}

	gateway.crash(t)
	gateway = g.restartGateway()
	time.Sleep(time.Until(a.LeaseExpiresAt))
	if _, ok, e := foreign.Claim(ctx, func(build.Assignment) (io.Writer, error) { t.Fatal("cross tenant source"); return nil, nil }); e != nil || ok {
		t.Fatal("foreign claim", e)
	}
	start := time.Now()
	b, recovered := receiveSlotSource(t, ctx, worker, second, g.run, policy.Nodes)
	if b.FencingToken != 2 || b.Request != a.Request || !bytes.Equal(src, recovered) {
		t.Fatal("changed snapshot or stale lease")
	}
	t.Logf("recovered the same source %s after expiry", time.Since(start))
	read := cancelRun()
	start = time.Now()
	for {
		r, e := second.Renew(ctx, b)
		if e != nil {
			t.Fatal("renew", e)
		}
		if r.CancellationRequested {
			if !r.LeaseExpiresAt.Equal(b.LeaseExpiresAt) {
				t.Fatal("cancel extended the lease")
			}

			break
		}
		time.Sleep(550 * time.Millisecond)
	}
	revokeClaim()
	if _, err := second.Renew(ctx, b); !errors.Is(err, executorgatewayhttp.ErrRunnerStale) {
		t.Fatal("renewal after revocation", err)
	}
	signed := func(peer *executorgatewayhttp.RunnerClient, a build.Assignment, pass bool) error {
		q := a.Request
		r := build.Receipt{
			TenantID: q.TenantID, RunID: q.RunID, CommandID: q.CommandID, InputDigest: q.InputDigest, SourceArchiveDigest: q.SourceArchiveDigest,
			PipelineRevisionID: q.PipelineRevisionID, PipelineRevisionDigest: q.PipelineRevisionDigest,
			ExecutorID: peer.RunnerID(), ExecutorProfile: q.ExecutorProfile, ToolchainImageDigest: q.ToolchainImageDigest,
			Conclusion: build.ConclusionCancelled, Steps: [2]build.StepReceipt{
				{Ordinal: q.Steps[0].Ordinal, Kind: q.Steps[0].Kind, Conclusion: build.StepConclusionCancelled},
				{Ordinal: q.Steps[1].Ordinal, Kind: q.Steps[1].Kind, Conclusion: build.StepConclusionNotRun},
			},
		}
		if pass {
			r.Conclusion = build.ConclusionPassed
			r.Steps[0].Conclusion = build.StepConclusionPassed
			r.Steps[1].Conclusion = build.StepConclusionPassed
		}
		r.ContentDigest = build.DigestReceipt(r)
		return peer.Complete(ctx, a, r)
	}
	if err := signed(first, a, false); !errors.Is(err, executorgatewayhttp.ErrRunnerStale) {
		t.Fatal("old fence", err)
	}
	if err := signed(second, b, true); !errors.Is(err, executorgatewayhttp.ErrRunnerStale) {
		t.Fatal("success after cancellation", err)
	}
	if err := signed(second, b, false); err != nil {
		t.Fatal("new fence", err)
	}
	for {
		if exited, e := worker.poll(); exited {
			t.Fatal("worker did not survive cancellation", e, worker.output())
		}
		r := read()
		if r.Status.State == devops.PipelineRunCancelled {
			break
		}
		if r.Status.State != devops.PipelineRunVerifying || ctx.Err() != nil {
			t.Fatal("cancellation state", r.Status.State, ctx.Err())
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("signed cancellation processed in %s", time.Since(start))
	gateway.crash(t)
	g.restartGateway()
	if err := signed(second, b, false); err != nil {
		t.Fatal("replay after restart", err)
	}
	waitExecutionProcessHTTPStatus(t, ctx, worker, "http://"+g.workerReady+"/ready", http.StatusOK)
	worker.stop()
	g.snapshot = src
}

// Exercise automatic dispatch and takeover with the exact Gitea snapshot,
// real IAM decisions and two mTLS clients. Clients supply controlled test
// outcomes. This lane has no sandbox and must never imply a passed MR.
func (g *signedSlotGate) verifyGraph(t *testing.T, ctx context.Context, admin *pgx.Conn, run devops.PipelineRun) {
	t.Helper()
	ctx, stop := context.WithTimeout(ctx, 45*time.Second)
	defer stop()
	trust := x509.NewCertPool()
	pair, err := tls.X509KeyPair(g.pki.adminCertificate, g.pki.adminKey)
	if err != nil || !trust.AppendCertsFromPEM(g.pki.serverCA) {
		t.Fatal("gateway identity", err)
	}
	client, err := executorgatewayhttp.NewAdminClient("https://"+g.adminAddress, executionProcessGatewayName, pair, trust)
	if err != nil {
		t.Fatal(err)
	}
	worker := g.launchWorker()
	defer func() { worker.stop() }()
	peer := func(i int) *executorgatewayhttp.RunnerClient {
		r, e := executorgatewayhttp.NewRunnerClient("https://"+g.runnerAddress, executionProcessGatewayName, g.certificates[i], trust, executionProcessRunnerNamespace)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	type claim struct {
		a      build.Assignment
		client *executorgatewayhttp.RunnerClient
	}
	claims := map[string]claim{}
	for i := range 2 {
		r := peer(i)
		for {
			if done, e := worker.poll(); done {
				t.Fatal("graph worker stopped before dispatch", e, worker.output())
			}
			var body bytes.Buffer
			a, ok, e := r.Claim(ctx, func(build.Assignment) (io.Writer, error) { return &body, nil })
			if e != nil || ctx.Err() != nil {
				t.Fatal("graph claim", e, ctx.Err())
			}
			if !ok {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if a.Request.RunID != run.ID || a.Request.InputDigest != run.InputDigest || a.Request.PipelineRevisionDigest != run.Input.PipelineRevisionDigest ||
				a.Request.SourceArchiveDigest != domain.ContentDigest(g.snapshot) || !bytes.Equal(body.Bytes(), g.snapshot) || a.Request.Steps.Len() != 1 ||
				a.Mode != build.AssignmentExecute || a.FencingToken != 1 {
				t.Fatal("graph snapshot or step changed")
			}
			claims[a.Request.Node.Task.ID] = claim{a, r}
			break
		}
		if i == 0 {
			if _, ok, e := peer(2).Claim(ctx, func(build.Assignment) (io.Writer, error) {
				t.Fatal("foreign runner read graph source")
				return nil, nil
			}); ok || e != nil {
				t.Fatal("foreign graph claim", e)
			}
		}
	}
	// Both CLAIM and LOG revalidate the slot under claim authority.
	// Each signed terminal decision uses a separate receipt grant.
	checkSessions := func(wantChecks, wantReceipts int) {
		t.Helper()
		var claimsCount, receipts, sessions int
		if e := admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE action_name='devops.executor-pool.claim'),
		count(*) FILTER(WHERE action_name='devops.executor-pool.receipt'),count(DISTINCT document#>>'{subject,roleSession,sessionId}')
		FROM iam.authorization_decisions WHERE allowed AND action_name IN ('devops.executor-pool.claim','devops.executor-pool.receipt')`).Scan(&claimsCount, &receipts, &sessions); e != nil || claimsCount != wantChecks || receipts != wantReceipts || sessions != wantChecks+wantReceipts {
			t.Fatalf("expected %d slot checks and %d receipts under separate sessions, got %d/%d/%d: %v", wantChecks, wantReceipts, claimsCount, receipts, sessions, e)
		}
	}
	checkSessions(6, 1)
	// Send both independently signed samples before either node can finish.
	for _, id := range []string{"GO_TEST", "GO_VET"} {
		c := claims[id]
		content := "[stdout] " + id + " output\n"
		if err := c.client.Preview(ctx, c.a, int64(len(content)), content); err != nil {
			t.Fatal("send live output", id, err)
		}
		if _, visible, err := client.ReadLogs(ctx, c.a.Request, 0); err != nil || visible {
			t.Fatal("preview changed durable output", id, err)
		}
	}
	g.readLiveGraph(run.ID)
	for i, id := range []string{"GO_VET", "GO_TEST"} {
		c, ok := claims[id]
		if !ok {
			t.Fatal("missing graph task", id)
		}
		q := c.a.Request
		// Publish on the actual mTLS route. Both assignments start at
		// sequence one; the run cursor must advance in arrival order.
		content := "[stdout] " + id + " output\n"
		progress := runnerlog.Progress{NativeBytes: int64(len(content)), NormalizedBytes: int64(len(content)), LastSequence: 1}
		if err := c.client.Publish(ctx, c.a, q.Steps[0], runnerlog.Progress{}, progress, []runnerlog.Chunk{{Sequence: 1, Content: content}}); err != nil {
			t.Fatal("publish graph log", id, err)
		}
		// A slot can still lose its signing authority. The spool only
		// exposes its output when the signed result is terminal.
		if _, visible, err := client.ReadLogs(ctx, q, 0); err != nil || visible {
			t.Fatal("unconfirmed graph log visible", id, err)
		}
		outcome := build.ConclusionPassed
		if i == 1 {
			outcome = build.ConclusionFailed
		}
		r := build.Receipt{Node: q.Node, TenantID: q.TenantID, RunID: q.RunID, CommandID: q.CommandID, InputDigest: q.InputDigest,
			SourceArchiveDigest: q.SourceArchiveDigest, PipelineRevisionID: q.PipelineRevisionID, PipelineRevisionDigest: q.PipelineRevisionDigest,
			ExecutorProfile: q.ExecutorProfile, ToolchainImageDigest: q.ToolchainImageDigest, ExecutorID: c.client.RunnerID(), Conclusion: outcome,
			Steps: build.Steps[build.StepReceipt]{{Ordinal: q.Steps[0].Ordinal, Kind: q.Steps[0].Kind, Conclusion: build.StepConclusion(outcome)}}}
		r.ContentDigest = build.DigestReceipt(r)
		if err := c.client.Complete(ctx, c.a, r); err != nil {
			t.Fatal("signed graph result", id, err)
		}
		// A real process must persist the first result before its peer has
		// completed. Force only the worker lease due; runner leases stay live.
		var command string
		for {
			if exited, e := worker.poll(); exited {
				t.Fatal("graph worker stopped before join", id, e, worker.output())
			}
			var fence int64
			var stored, state string
			if e := admin.QueryRow(ctx, `SELECT task.command_id,task.fencing_token,
				coalesce(task.verification_nodes->$3::text->'observation'->'receipt'->>'conclusion',''),r.state
				FROM delivery.pipeline_run_tasks task JOIN delivery.pipeline_runs r ON r.tenant_id=task.tenant_id AND r.id=task.run_id
				WHERE task.tenant_id=$1 AND task.run_id=$2 AND task.stage='VERIFY'`, run.Scope.TenantID, run.ID, id).Scan(&command, &fence, &stored, &state); e != nil {
				t.Fatal("read automatic node settlement", e)
			}
			if stored == string(outcome) && (i == 0 || state == "REPORTING") {
				if fence != int64(i+1) || i == 0 && state != "VERIFYING" {
					t.Fatal("incorrect run or worker fence", state, fence)
				}
				break
			}
			if ctx.Err() != nil {
				t.Fatal("graph settlement timed out", id, state, fence, stored)
			}
			time.Sleep(100 * time.Millisecond)
		}
		batch, found, err := client.ReadLogs(ctx, q, 0)
		if err != nil || !found || len(batch.Chunks) != 1 || batch.Chunks[0].Content != content {
			t.Fatal("read graph output", id, err)
		}
		if i == 0 {
			g.readSettledNode(run.ID)
			worker.crash(t)
			makeRunTaskDue(t, ctx, admin, command)
			worker = g.launchWorker()
		}
	}
	checkSessions(10, 3)
	var verified bool
	if e := admin.QueryRow(ctx, `SELECT b.executor_id IS NULL AND b.conclusion='FAILED' AND t.verification_verdict=b.conclusion
		AND b.document->'waves'='[["GO_TEST","GO_VET"]]'::jsonb AND t.verification_joined_at IS NOT NULL
		AND b.document#>>'{steps,0,receiptDigest}'=t.verification_nodes#>>'{GO_TEST,observation,receipt,contentDigest}'
		AND b.document#>>'{steps,1,receiptDigest}'=t.verification_nodes#>>'{GO_VET,observation,receipt,contentDigest}'
		FROM delivery.build_receipts b JOIN delivery.pipeline_run_tasks t USING(tenant_id,run_id,command_id)
		WHERE b.tenant_id=$1 AND b.run_id=$2`, run.Scope.TenantID, run.ID).Scan(&verified); e != nil || !verified {
		t.Fatal("unbound graph receipt", e)
	}
	t.Logf("verified %d Gitea snapshot bytes via automatic dispatch, worker takeover and reverse completion joined FAILED", len(g.snapshot))
}

const nodeProbeDSN = "MATRIX_DEVOPS_POOL_PROCESS_TEST_DSN"

// Use an isolated network namespace for the enrolled runner protocol (18448).
// This gate deliberately withholds Docker and all user/service credentials
// from both runner and gateway. A live connection must not admit a job.
func TestPoolNodeConnectionsWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, nodeProbeDSN)
}

type nodeProbeProcesses struct {
	confirmed      []domain.ArtifactVersion
	publication    string
	builds, root   string
	restartedAt    time.Time
	provisionRoute func(domain.ExecutorProfile, domain.Enrollment)
	// In the fault exercise the east wire client stops after obtaining the
	// exact archive. Only the west runner may execute the replacement lease.
	lost                       *executorgatewayhttp.RunnerClient
	primary, backup, runnerSet string
	primaryKey                 string
	schedule                   string
	renewal                    *executorgatewayhttp.PoolRoutes
	afterSignature             func()
	heartbeats                 string
	api                        *executionProcessChild
	afterReport                func(domain.NodeChallenge, domain.NodeReport)
	probes                     *executorgatewayhttp.PoolRoutes
	routes                     string
	gateway, runner            *executionProcessChild
	startGateway               func() *executionProcessChild
	startRunner                func(int) *executionProcessChild
	ready                      [2]string
}

func (r *nodeProbeProcesses) Configured(id string) bool { return r.renewal.Configured(id) }
func (r *nodeProbeProcesses) Attest(ctx context.Context, q domain.HeartbeatChallenge) (domain.CapacityRenewal, error) {
	report, err := r.renewal.Attest(ctx, q)
	if err == nil && r.afterSignature != nil {
		fn := r.afterSignature
		r.afterSignature = nil
		fn()
	}
	return report, err
}

// Interleave a real control plane update after the gateway has signed, but
// before the ledger can return its observation. No IAM response is stubbed.
func (r *nodeProbeProcesses) ProbeNodes(ctx context.Context, q domain.NodeChallenge) (domain.NodeReport, bool, error) {
	report, ok, err := r.probes.ProbeNodes(ctx, q)
	if ok && err == nil && r.afterReport != nil {
		apply := r.afterReport
		r.afterReport = nil
		apply(q, report)
	}
	return report, ok, err
}

func startPoolNodes(t *testing.T, ctx context.Context, pool domain.PoolWorkload, key ed25519.PrivateKey, capacity *domain.Capacity, policy *domain.PoolPolicy, installation *poolInstallation) *nodeProbeProcesses {
	t.Helper()
	root := t.TempDir()
	socket := root + "/unavailable.sock"
	slot := installation.signed
	if slot != nil {
		socket = slot.socket
	} else {
		// The observation and renewal gates deliberately withhold Docker.
		offline, e := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
		if e != nil {
			t.Fatal(e)
		}
		offline.SetUnlinkOnClose(false)
		if e = offline.Close(); e != nil {
			t.Fatal(e)
		}
		chmodExact(t, socket, 0600)
	}

	dir := func(parent, name string) string { return makeExecutionProcessDirectory(t, parent, name, 0700) }
	store := func(root, name string, b []byte) { writeExecutionProcessFile(t, root, name, b, 0400) }
	save := func(root, name string, value any) {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		store(root, name, b)
	}
	workload, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	rig := &nodeProbeProcesses{routes: dir(root, "routes"), probes: &executorgatewayhttp.PoolRoutes{}}
	host, names, leaf := "127.0.0.1", []string{"east", "west"}, int64(90)
	secondary := slot != nil && slot.twoOrigins && slot.runnerAddress != ""
	if secondary {
		host, names, leaf = "127.0.0.2", []string{"north", "south"}, 190
	}
	const observer = "spiffe://matrix.test/devops/pool-observer"
	now := time.Now()
	serverCA, serverKey, serverRoots := executionProcessCA(t, "pool-gateway", 80, now)
	crt, k := executionProcessLeaf(t, serverCA, serverKey, 81, now, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, slices.Compact([]string{"127.0.0.1", host}), "")
	if installation.issueNode == nil {
		nodeCA, nodeKey, roots := executionProcessCA(t, "pool-nodes", 82, now)
		installation.nodeRoots = roots
		installation.issueNode = func(serial int64, id string) ([]byte, []byte) {
			return executionProcessLeaf(t, nodeCA, nodeKey, serial, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, id)
		}
	}
	nodeRoots := installation.nodeRoots
	runnerAddress, serverName, runnerRoots := "127.0.0.1:18447", "127.0.0.1", serverRoots
	if secondary {
		runnerAddress = strings.Replace(slot.runnerAddress, "127.0.0.1:", host+":", 1)
		serverName, runnerRoots = executionProcessGatewayName, slot.pki.serverCA
	} else if slot != nil {
		slot.pki = newExecutionProcessPKI(t)
		if slot.compete != nil || slot.twoOrigins {
			// Accept both a standard runner and the explicitly enrolled pool
			// at one gateway. Their work must remain disjoint.
			slot.pki.runnerCA = append(slot.pki.runnerCA, nodeRoots...)
		} else {
			slot.pki.runnerCA = nodeRoots
		}
		runnerAddress = slot.launch(t, ctx)
		serverName, runnerRoots = executionProcessGatewayName, slot.pki.serverCA
	}

	obsCA, obsKey, obsRoots := executionProcessCA(t, "observations", 84, now)
	issue := func(serial int64, identity string) ([]byte, []byte) {
		return executionProcessLeaf(t, obsCA, obsKey, serial, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, identity)
	}
	obsCrt, obsPriv := issue(85, observer)
	authority := x509.NewCertPool()
	pair, err := tls.X509KeyPair(obsCrt, obsPriv)
	if err != nil || !authority.AppendCertsFromPEM(serverRoots) {
		t.Fatal("invalid probe trust roots", err)
	}
	address := reserveExecutionProcessAddress(t)
	origin := "https://" + address
	if err = rig.probes.Register(workload, origin, pair, authority); err != nil {
		t.Fatal(err)
	}
	config := dir(rig.routes, workload)
	store(config, "ca.pem", serverRoots)
	store(config, "client.crt", obsCrt)
	store(config, "client.key", obsPriv)
	save(rig.routes, "routes.json", map[string]any{"routes": []any{map[string]string{"workloadId": workload, "origin": origin}}})

	gatewayRoot := dir(root, "gateway")
	rig.root = gatewayRoot
	store(gatewayRoot, "pool-observer-ca.pem", obsRoots)
	store(gatewayRoot, "pool-runner-ca.pem", nodeRoots)
	store(gatewayRoot, "pool-server.crt", crt)
	store(gatewayRoot, "pool-server.key", k)
	store(gatewayRoot, "signer", []byte(hex.EncodeToString(key.Seed())))
	var slots []map[string]string
	var ids []string
	var envs [2][]string
	for i, name := range names {
		tenant := strings.TrimSuffix(strings.TrimPrefix(devops.PoolRunnerPrefix(pool.Tenant), "pool-"), "-")
		uri := executionProcessRunnerNamespace + "/nodes/mxp-" + tenant + "-" + name + "/slots/1"
		id, e := executorgatewayhttp.RunnerID(uri)
		if e != nil {
			t.Fatal(e)
		}
		slots = append(slots, map[string]string{"name": name, "identity": uri})
		if slot != nil {
			if i == 0 {
				rig.primary = id
				if !secondary {
					slot.winner = id
				}
			} else {
				rig.backup = id
			}
		}
		capacity.Nodes = append(capacity.Nodes, domain.PoolNode{ID: id, Name: name, State: "OFFLINE"})
		ids = append(ids, id)
		creds := dir(root, name+"-credentials")
		cert, priv := installation.issueNode(leaf+int64(i), uri)
		if slot != nil && i == 0 {
			block, _ := pem.Decode(cert)
			if block == nil {
				t.Fatal("missing runner certificate")
			}
			client, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			rig.primaryKey = base64.RawURLEncoding.EncodeToString(client.RawSubjectPublicKeyInfo)
		}
		if slot != nil && slot.loseFirst && i == 0 {
			roots := x509.NewCertPool()
			credential, e := tls.X509KeyPair(cert, priv)
			if e != nil || !roots.AppendCertsFromPEM(runnerRoots) {
				t.Fatal("east slot identity", e)
			}
			rig.lost, e = executorgatewayhttp.NewRunnerClient("https://"+runnerAddress, serverName, credential, roots, executionProcessRunnerNamespace)
			if e != nil {
				t.Fatal(e)
			}
		}
		store(creds, "client.crt", cert)
		store(creds, "client.key", priv)
		store(creds, "server-ca.pem", runnerRoots)
		store(creds, "pool-ca.pem", serverRoots)
		chmodExact(t, creds, 0500)
		t.Cleanup(func() { chmodExact(t, creds, 0700) })
		storage := dir(root, name+"-storage")
		rig.ready[i] = reserveExecutionProcessAddress(t)
		envs[i] = []string{
			"MATRIX_DEVOPS_RUNNER_JOURNAL_ROOT=" + dir(storage, "journal"),
			"MATRIX_DEVOPS_RUNNER_WORKSPACE_ROOT=" + dir(storage, "workspaces"),
			"MATRIX_DEVOPS_RUNNER_STORAGE_ROOT=" + storage,
			"MATRIX_DEVOPS_RUNNER_DOCKER_SOCKET=" + socket,
			"MATRIX_DEVOPS_RUNNER_LISTEN_ADDRESS=" + rig.ready[i],
			"MATRIX_DEVOPS_RUNNER_GATEWAY_ORIGIN=https://" + runnerAddress,
			"MATRIX_DEVOPS_RUNNER_GATEWAY_SERVER_NAME=" + serverName,
			"MATRIX_DEVOPS_RUNNER_POOL_ORIGIN=https://" + host + ":18448",
			"MATRIX_DEVOPS_RUNNER_CLIENT_IDENTITY=" + uri,
			"MATRIX_DEVOPS_RUNNER_NAMESPACE=" + executionProcessRunnerNamespace,
			"MATRIX_DEVOPS_RUNNER_REPORT_PRESENCE=1",
			"CREDENTIALS_DIRECTORY=" + creds,
		}
	}
	slices.Sort(ids)
	slices.SortFunc(capacity.Nodes, func(a, b domain.PoolNode) int { return strings.Compare(a.ID, b.ID) })
	policy.Nodes, policy.MinNodes = strings.Join(ids, ","), 1
	rig.runnerSet = policy.Nodes
	workers := map[string]any{"address": host + ":18448", "namespace": executionProcessRunnerNamespace, "nodes": slots,
		"observation": map[string]any{"address": address, "clientIdentity": observer, "ownerId": pool.Owner.ID, "poolId": pool.Pool}}
	if len(installation.readToken) > 0 {
		installClient := func(dirName, identity string, serial int64) (string, string, []byte, tls.Certificate) {
			addr := reserveExecutionProcessAddress(t)
			ca, key, roots := executionProcessCA(t, dirName, serial, now)
			cert, priv := executionProcessLeaf(t, ca, key, serial+1, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, identity)
			cred, err := tls.X509KeyPair(cert, priv)
			if err != nil {
				t.Fatal(err)
			}
			parent := dir(root, dirName)
			config := dir(parent, workload)
			store(config, "ca.pem", serverRoots)
			store(config, "client.crt", cert)
			store(config, "client.key", priv)
			save(parent, "routes.json", map[string]any{"routes": []any{map[string]any{"origin": "https://" + addr, "workloadId": workload,
				"pool": map[string]any{"tenantId": pool.Tenant, "connectionId": pool.Connection, "ownerId": pool.Owner.ID, "poolId": pool.Pool, "publicKey": pool.Signer}}}})
			return parent, addr, roots, cred
		}
		if slot != nil {
			const schedule = "spiffe://matrix.test/devops/mr-scheduler"
			parent, addr, roots, _ := installClient("schedule", schedule, 88)
			rig.schedule = parent
			workers["verification"] = map[string]any{"address": addr, "clientIdentity": schedule, "ownerId": pool.Owner.ID, "poolId": pool.Pool}
			store(gatewayRoot, "pool-verification-ca.pem", roots)
			if slot.delivery {
				const identity = "spiffe://matrix.test/devops/mainline-builder"
				parent, addr, roots, _ := installClient("mainline", identity, 121)
				rig.builds = parent
				workers["mainlineBuild"] = map[string]any{"address": addr, "clientIdentity": identity, "ownerId": pool.Owner.ID, "poolId": pool.Pool}
				store(gatewayRoot, "pool-build-ca.pem", roots)
				if slot.publication != nil {
					const publisher = "spiffe://matrix.test/devops/mainline-publisher"
					parent, addr, roots, _ := installClient("publisher", publisher, 125)
					rig.publication = parent
					workers["publication"] = map[string]any{"address": addr, "clientIdentity": publisher, "ownerId": pool.Owner.ID, "poolId": pool.Pool}
					store(gatewayRoot, "pool-publication-ca.pem", roots)
					slot.publication.start(t, crt, k)
				}
				store(gatewayRoot, "fetch", installation.readToken)
			}
		}
		const client = "spiffe://matrix.test/devops/pool-heartbeat"
		parent, addr, roots, credential := installClient("heartbeats", client, 86)
		rig.renewal = &executorgatewayhttp.PoolRoutes{}
		if rig.renewal.Register(workload, "https://"+addr, credential, authority) != nil {
			t.Fatal("invalid renewal client")
		}
		rig.heartbeats = parent
		workers["heartbeat"] = map[string]any{"address": addr, "clientIdentity": client, "ownerId": pool.Owner.ID, "poolId": pool.Pool}
		store(gatewayRoot, "pool-heartbeat-ca.pem", roots)
		store(gatewayRoot, "git.crt", installation.gitCert)
		store(gatewayRoot, "hook-token", installation.readToken)
		store(gatewayRoot, "registry.crt", serverRoots)
		capacity.RegistryPin = domain.ContentDigest(serverRoots)
	}
	// Preinstall the exact approved registration in the isolated test
	// gateway. Neither gateway-token nor hosting-token is provisioned.
	rig.provisionRoute = func(profile domain.ExecutorProfile, enrollment domain.Enrollment) {
		root := gatewayRoot
		if _, err := os.Stat(filepath.Join(root, "pool.json")); err == nil {
			root = dir(root, "route-"+strings.TrimPrefix(profile.Digest(), "sha256:"))
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		profile.PublicKey = ""
		const gateway = "https://127.0.0.1:18445"
		const registry = "https://127.0.0.1:28446"
		save(root, "pool.json", map[string]any{"profile": profile, "gateway": gateway, "registry": registry, "runnerSocket": socket})
		save(root, "request.json", map[string]any{"destination": enrollment.Destination, "gateway": gateway, "registry": registry, "runnerSocket": socket})
	}
	save(gatewayRoot, "environment.json", map[string]any{
		"scope": capacity.Scope, "sourceConnectionId": pool.Connection, "source": capacity.Source,
		"registry": "https://127.0.0.1:28446", "runnerSocket": socket, "gateway": "https://127.0.0.1:18445", "workers": workers,
	})
	mainlineBin := requiredExecutionProcessBinary(t, "MATRIX_DEVOPS_POOL_PROCESS_MAINLINE_BINARY")
	runnerBin := requiredExecutionProcessBinary(t, executionProcessRunnerEnvironment)
	rig.startGateway = func() *executionProcessChild {
		child := startExecutionProcess(t, mainlineBin, nil, "serve", gatewayRoot)
		// Wait for the actual mTLS endpoint before starting runners or timing
		// a post-restart read. This handshake cannot create a node heartbeat.
		brief, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		q := domain.NodeChallenge{Workload: workload, Version: policy.Version, Selected: policy.Nodes, Nonce: domain.ContentDigest([]byte("readiness"))}
		for {
			if exited, err := child.poll(); exited {
				t.Fatal("gateway failed to start", err, child.output())
			}
			if report, ok, err := rig.probes.ProbeNodes(brief, q); ok && err == nil && report.Verify(pool, q, time.Now()) == nil {
				return child
			}
			select {
			case <-brief.Done():
				child.stop()
				t.Fatal("gateway mTLS not ready")
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	rig.startRunner = func(i int) *executionProcessChild { return startExecutionProcess(t, runnerBin, envs[i]) }
	t.Cleanup(func() { rig.runner.stop(); rig.gateway.stop() })
	rig.gateway = rig.startGateway()
	// The same issuer also signs this leaf. A matching issuer alone must
	// never let a build worker read the installed observer's namespace.
	other, err := tls.X509KeyPair(issue(86, executionProcessAdminIdentity))
	wrong := new(executorgatewayhttp.PoolRoutes)
	if err != nil || wrong.Register(workload, origin, other, authority) != nil {
		t.Fatal("invalid alternate certificate", err)
	}
	q := domain.NodeChallenge{Workload: workload, Version: policy.Version, Selected: policy.Nodes, Nonce: domain.ContentDigest([]byte("wrong client"))}
	brief, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if report, ok, e := wrong.ProbeNodes(brief, q); !ok || e == nil || brief.Err() != nil || report != (domain.NodeReport{}) {
		t.Fatal("non-observer read a node report or timed out", e)
	}
	if report, ok, e := rig.probes.ProbeNodes(brief, q); !ok || e != nil || report.Verify(pool, q, time.Now()) != nil || report.Connected != 0 {
		t.Fatal("probing changed node count", e)
	}
	if slot != nil {
		return rig
	}
	rig.runner = rig.startRunner(0)
	rig.waitIneligible(t, ctx, 0)
	return rig
}

// Install both private client entries before starting the real API. Keep
// each workload's mTLS material in its own directory.
func joinPoolClients(t *testing.T, dirs ...string) string {
	t.Helper()
	dst := t.TempDir()
	chmodExact(t, dst, 0700)
	type catalog struct {
		Routes []json.RawMessage `json:"routes"`
	}
	var out catalog
	for _, dir := range dirs {
		raw, err := os.ReadFile(filepath.Join(dir, "routes.json"))
		var c catalog
		if err != nil || json.Unmarshal(raw, &c) != nil || len(c.Routes) != 1 {
			t.Fatal("expected one workload per installation")
		}
		var r struct {
			Workload string `json:"workloadId"`
		}
		if json.Unmarshal(c.Routes[0], &r) != nil || !filepath.IsLocal(r.Workload) || filepath.Base(r.Workload) != r.Workload {
			t.Fatal("invalid workload")
		}
		if err := os.Rename(filepath.Join(dir, r.Workload), filepath.Join(dst, r.Workload)); err != nil {
			t.Fatal(err)
		}
		out.Routes = append(out.Routes, c.Routes[0])
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	writeExecutionProcessFile(t, dst, "routes.json", raw, 0400)
	return dst
}

func (r *nodeProbeProcesses) waitIneligible(t *testing.T, ctx context.Context, i int) {
	t.Helper()
	brief, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	waitExecutionProcessHTTPStatus(t, brief, r.runner, "http://"+r.ready[i]+"/ready", http.StatusServiceUnavailable)
	if exited, err := r.gateway.poll(); exited {
		t.Fatal("node gateway failed", err, r.gateway.output())
	}
}

func (r *nodeProbeProcesses) advance(t *testing.T, ctx context.Context, second int) {
	switch second {
	case 2:
		r.runner.crash(t)
	case 30:
		r.runner = r.startRunner(1)
		r.waitIneligible(t, ctx, 1)
	case 62:
		r.gateway.crash(t)
	case 72:
		r.gateway = r.startGateway()
	}
}
func (r *nodeProbeProcesses) verify(t *testing.T, second int, observation mainline.PoolObservation) {
	t.Helper()
	n := observation.Nodes
	if n == nil {
		t.Fatal("no independent node evidence", second)
	}
	if second == 62 {
		if n.Status != "UNAVAILABLE" || n.Connected != nil || !n.ObservedAt.IsZero() || n.Selected != 0 {
			t.Fatal("lost gateway returned an observation", second, n.Status)
		}
		t.Log("gateway unavailable, no stale counts")
		return
	}
	if n.Status != "VERIFIED" || n.Selected != 2 || n.Connected == nil || n.ObservedAt.IsZero() || *n.Connected > 1 {
		t.Fatal("bad node snapshot", second, n.Status, n.Selected)
	}
	if second == 20 && *n.Connected != 0 || (second == 1 || second >= 40 && second != 72) && *n.Connected != 1 {
		t.Fatal("wrong live count", second, *n.Connected)
	}
	t.Logf("capacity=%v connected=%d/%d at %ds", observation.Online, *n.Connected, n.Selected, second)
}
