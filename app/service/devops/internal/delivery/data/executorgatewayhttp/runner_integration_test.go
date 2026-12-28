package executorgatewayhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorspoolfile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnerjournalfile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/runnerlog"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/buildexecution"
)

func startPoolSlots(t *testing.T, spool *executorspoolfile.Spool) (gatewayTestPKI, *httptest.Server, *atomic.Int64, func(devopsv1.TenantID, string, int64) (*RunnerClient, tls.Certificate)) {
	t.Helper()
	pki := newGatewayTestPKI(t)
	now := time.Now().UTC()
	ca, key := createTestCA(t, "rotating-enrolled-slots", 22, now)
	pki.runnerRoots.AddCert(ca)
	clock := new(atomic.Int64)
	clock.Store(now.UnixMicro())
	server := startRunnerServer(t, spool, pki, func() time.Time { return time.UnixMicro(clock.Load()).UTC() })
	slot := func(tenant devopsv1.TenantID, name string, serial int64) (*RunnerClient, tls.Certificate) {
		prefix := strings.TrimSuffix(strings.TrimPrefix(devopsv1.PoolRunnerPrefix(tenant), "pool-"), "-")
		uri := runnerNamespace + "/nodes/mxp-" + prefix + "-" + name + "/slots/1"
		cert := issueTestCertificate(t, ca, key, serial, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, []string{uri})
		c, e := NewRunnerClient(server.URL, gatewayServerName, cert, pki.serverRoots, runnerNamespace)
		if e != nil || !devopsv1.IsPoolRunner(c.RunnerID()) {
			t.Fatalf("pool runner %v", e)
		}
		return c, cert
	}
	return pki, server, clock, slot
}

func TestNodeClaimsKeepSourceLogsAndProofsSeparate(t *testing.T) {
	ctx := t.Context()
	spool := gatewaySpool(t)
	pki, server, clock, slot := startPoolSlots(t, spool)
	base, archive := gatewayExecutionFixture(t, 'e')
	first, cert := slot(base.TenantID, "alpha", 41)
	second, _ := slot(base.TenantID, "beta", 42)
	outsider, _ := slot("other-tenant", "gamma", 43)
	ids := []string{first.RunnerID(), second.RunnerID()}
	sort.Strings(ids)
	base.RunnerSet = strings.Join(ids, ",")
	base.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	base.Steps = devopsbuildv1.Steps[devopsv1.VerificationStep]{}
	tasks := devopsv1.SourceTaskVersions()
	graph := devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{}}, {Task: tasks[1], Needs: []string{}},
	}}
	adminServer := startAdminServer(t, spool, pki)
	admin, err := NewAdminClient(adminServer.URL, gatewayServerName, pki.adminCertificate, pki.serverRoots)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := buildexecution.ReconcileNodes(base, graph, nil, false)
	if err != nil || len(decision.Ready) != 2 || decision.Conclusion != "" {
		t.Fatal("initial dispatch", err)
	}
	for _, request := range decision.Ready {
		if _, err := admin.create(ctx, request, bytes.NewReader(archive)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(request devopsbuildv1.Request) buildexecution.NodeExecution {
		t.Helper()
		o, err := admin.control(ctx, request, devopsbuildv1.ControlObserve)
		if err != nil {
			t.Fatal(err)
		}
		return buildexecution.NodeExecution{Request: request, Observation: &o}
	}
	// A signed client from before the graph profile must not consume a
	// lease or see the archive, even with the right certificate.
	old := newRunnerHTTPClient(t, cert, pki.serverRoots)
	body, _ := devopsbuildv1.EncodeClaim()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+runnerClaimsPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", runnerContentType(devopsbuildv1.DocumentMediaType, true))
	req.Header.Set("Accept", devopsbuildv1.FramedMediaType)
	req.Header.Set(runnerProofHeader, runnerProofVersion)
	res, err := old.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	assertEmptyRunnerResponse(t, res, http.StatusNoContent)
	if _, ok, err := outsider.Claim(ctx, func(devopsbuildv1.Assignment) (io.Writer, error) {
		t.Error("foreign claim received source")
		return io.Discard, nil
	}); err != nil || ok {
		t.Fatal("foreign claim", ok, err)
	}
	type claim struct {
		client     *RunnerClient
		assignment devopsbuildv1.Assignment
		valid      bool
		err        error
	}
	claims := make(chan claim, 2)
	take := func(client *RunnerClient) {
		var dst bytes.Buffer
		a, ok, err := client.Claim(ctx, func(devopsbuildv1.Assignment) (io.Writer, error) { return &dst, nil })
		claims <- claim{client, a, ok && bytes.Equal(archive, dst.Bytes()), err}
	}
	go take(first)
	go take(second)
	a, b := <-claims, <-claims
	if !a.valid || !b.valid || a.assignment.ExecutionID == b.assignment.ExecutionID ||
		a.assignment.Request.Node.Task == b.assignment.Request.Node.Task ||
		a.assignment.FencingToken != 1 || b.assignment.FencingToken != 1 {
		t.Fatalf("independent claims: %v %v", a.err, b.err)
	}
	pass := func(c claim) devopsbuildv1.Receipt {
		receipt := gatewayReceipt(c.assignment.Request, c.client.RunnerID(), devopsbuildv1.ConclusionPassed, devopsbuildv1.StepConclusionPassed, "")
		receipt.Node = c.assignment.Request.Node
		receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
		return receipt
	}
	finish := func(c claim) devopsbuildv1.Receipt {
		t.Helper()
		task := c.assignment.Request
		step := task.Steps[0]
		line := "[stdout] " + string(step.Kind) + " ok\n"
		n := int64(len(line))
		next := runnerlog.Progress{NativeBytes: n, NormalizedBytes: n, LastSequence: 1}
		chunks := []runnerlog.Chunk{{Sequence: 1, Content: line}}
		for _, wrong := range []devopsv1.VerificationStep{{}, devopsv1.FixedVerificationSteps()[2-step.Ordinal]} {
			if err := c.client.Publish(ctx, c.assignment, wrong, runnerlog.Progress{}, next, chunks); !errors.Is(err, ErrRunnerInvalid) {
				t.Fatal("unassigned log", err)
			}
		}
		if err := c.client.Publish(ctx, c.assignment, step, runnerlog.Progress{}, next, chunks); err != nil {
			t.Fatal("publish log", err)
		}
		for range 2 {
			if err := c.client.Complete(ctx, c.assignment, pass(c)); err != nil {
				t.Fatal("complete", err)
			}
		}
		o, err := admin.control(ctx, task, devopsbuildv1.ControlObserve)
		if err != nil || o.Receipt == nil || o.Receipt.RunnerProof.FencingToken != c.assignment.FencingToken ||
			devopsbuildv1.ValidateReceipt(task, *o.Receipt) != nil || devopsbuildv1.ValidateReceiptShape(*o.Receipt) == nil {
			t.Fatal("incomplete proof", err)
		}
		batch, ok, err := admin.ReadLogs(ctx, task, 0)
		if err != nil || !ok || batch.Step != step || len(batch.Chunks) != 1 || batch.Chunks[0].Content != line || batch.Chunks[0].Sequence != 1 {
			t.Fatal("node logs", err)
		}
		return *o.Receipt
	}
	left := finish(a)
	partial := []buildexecution.NodeExecution{read(a.assignment.Request), read(b.assignment.Request)}
	decision, err = buildexecution.ReconcileNodes(base, graph, partial, false)
	if err != nil || decision.Conclusion != "" || len(decision.Ready) != 0 || partial[1].Observation.State != devopsbuildv1.ExecutionAssigned {
		t.Fatal("premature join or redispatch", err)
	}
	decision, err = buildexecution.ReconcileNodes(base, graph, partial, true)
	if err != nil || decision.Conclusion != "" || len(decision.Ready) != 0 || len(decision.Cancel) != 1 || decision.Cancel[0] != b.assignment.Request {
		t.Fatal("pending cancellation", err)
	}
	clock.Store(b.assignment.LeaseExpiresAt.UnixMicro())
	take(a.client)
	next := <-claims
	if !next.valid || next.assignment.Request != b.assignment.Request || next.assignment.FencingToken != 2 {
		t.Fatal("takeover", next.err)
	}
	if err := b.client.Complete(ctx, b.assignment, pass(b)); !errors.Is(err, ErrRunnerStale) {
		t.Fatal("expired completion", err)
	}
	right := finish(next)
	if devopsbuildv1.ValidateReceipt(a.assignment.Request, right) == nil || devopsbuildv1.ValidateReceipt(b.assignment.Request, left) == nil {
		t.Fatal("swapped evidence accepted")
	}
	if o, err := spool.Observe(ctx, a.assignment.Request); err != nil || o.Receipt == nil || *o.Receipt != left {
		t.Fatal("sibling proof replaced", err)
	}
	settled := []buildexecution.NodeExecution{read(b.assignment.Request), read(a.assignment.Request)}
	for range 2 {
		decision, err = buildexecution.ReconcileNodes(base, graph, settled, false)
		if err != nil || decision.Conclusion != devopsbuildv1.ConclusionPassed || len(decision.Ready) != 0 {
			t.Fatal("join", err)
		}
		settled[0], settled[1] = settled[1], settled[0]
	}
	settled[0].Observation.Receipt.RunnerProof.FencingToken--
	if _, err := buildexecution.ReconcileNodes(base, graph, settled, false); !errors.Is(err, buildexecution.ErrInvalidReceipt) {
		t.Fatal("altered proof joined", err)
	}

}

func TestSerialNodeDispatchRequiresVerifiedPredecessor(t *testing.T) {
	ctx := t.Context()
	spool := gatewaySpool(t)
	_, _, _, slot := startPoolSlots(t, spool)
	base, archive := gatewayExecutionFixture(t, 'c')
	client, _ := slot(base.TenantID, "first", 55)
	base.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	base.RunnerSet = client.RunnerID()
	base.Steps = devopsbuildv1.Steps[devopsv1.VerificationStep]{}
	tasks := devopsv1.SourceTaskVersions()
	graph := devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{tasks[1].ID}}, {Task: tasks[1], Needs: []string{}},
	}}
	next := func(states ...buildexecution.NodeExecution) buildexecution.NodeDecision {
		t.Helper()
		decision, err := buildexecution.ReconcileNodes(base, graph, states, false)
		if err != nil {
			t.Fatal(err)
		}
		return decision
	}
	rejected := func(states ...buildexecution.NodeExecution) {
		t.Helper()
		if _, err := buildexecution.ReconcileNodes(base, graph, states, false); err == nil {
			t.Fatal("invalid dispatch snapshot accepted")
		}
	}
	run := func(task devopsbuildv1.Request, conclusion devopsbuildv1.Conclusion) buildexecution.NodeExecution {
		t.Helper()
		createGatewayExecution(t, spool, task, archive)
		assignment, ok, err := client.Claim(ctx, func(devopsbuildv1.Assignment) (io.Writer, error) { return io.Discard, nil })
		if err != nil || !ok || assignment.Request != task {
			t.Fatal("claim", err)
		}
		receipt := gatewayReceipt(task, client.RunnerID(), conclusion, devopsbuildv1.StepConclusion(conclusion), "")
		receipt.Node = task.Node
		receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
		if err := client.Complete(ctx, assignment, receipt); err != nil {
			t.Fatal("completion", err)
		}
		observed, err := spool.Observe(ctx, task)
		if err != nil {
			t.Fatal(err)
		}
		record := buildexecution.NodeExecution{Request: task, Observation: &observed}
		unsigned := observed
		unsigned.Receipt = &receipt
		rejected(buildexecution.NodeExecution{Request: task, Observation: &unsigned})
		return record
	}
	checks := next().Ready
	if len(checks) != 1 || checks[0].Node.Task != tasks[1] {
		t.Fatal("expected vet only")
	}
	unknown := buildexecution.NodeExecution{Request: checks[0]}
	if waiting := next(unknown); len(waiting.Ready) != 0 || waiting.Conclusion != "" {
		t.Fatal("recreated uncertain work")
	}
	rejected(unknown, unknown)
	first := run(checks[0], devopsbuildv1.ConclusionPassed)
	following := next(first)
	if len(following.Ready) != 1 || following.Ready[0].Node.Task != tasks[0] || following.Conclusion != "" {
		t.Fatal("successor not released")
	}
	rejected(buildexecution.NodeExecution{Request: following.Ready[0]})
	second := run(following.Ready[0], devopsbuildv1.ConclusionFailed)
	if joined := next(second, first); joined.Conclusion != devopsbuildv1.ConclusionFailed || len(joined.Ready) != 0 {
		t.Fatal("failed node retried")
	}
	graph.Nodes[0].Needs = []string{}
	rejected(first)
	graph.Nodes[0].Needs = []string{tasks[1].ID}
	base.CommandID = string(base.RunID) + ":verify:2"
	rejected(first)
	failed := run(next().Ready[0], devopsbuildv1.ConclusionFailed)
	if joined := next(failed); joined.Conclusion != devopsbuildv1.ConclusionFailed || len(joined.Ready) != 0 {
		t.Fatal("failed predecessor released successor")
	}
	base.CommandID = string(base.RunID) + ":verify:3"
	task := next().Ready[0]
	createGatewayExecution(t, spool, task, archive)
	cancelled, err := spool.Cancel(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	if joined := next(buildexecution.NodeExecution{Request: task, Observation: &cancelled}); joined.Conclusion != devopsbuildv1.ConclusionCancelled || len(joined.Ready) != 0 {
		t.Fatal("cancelled task released successor")
	}
}

func TestPooledRunnerPinsTheClaimKeyAndSignsOnlyTheWinningFence(t *testing.T) {
	ctx := t.Context()
	spool := gatewaySpool(t)
	pki, server, clock, slot := startPoolSlots(t, spool)
	request, archive := gatewayExecutionFixture(t, 'e')
	first, firstCert := slot(request.TenantID, "one", 31)
	nextKey, _ := slot(request.TenantID, "one", 32)
	spare, spareCert := slot(request.TenantID, "two", 33)
	outsider, _ := slot("other-tenant", "one", 34)
	ids := []string{first.RunnerID(), spare.RunnerID()}
	sort.Strings(ids)
	request.RunnerSet = strings.Join(ids, ",")
	createGatewayExecution(t, spool, request, archive)
	var received bytes.Buffer
	dst := func(devopsbuildv1.Assignment) (io.Writer, error) { return &received, nil }
	if _, ok, e := outsider.Claim(ctx, dst); e != nil || ok || received.Len() != 0 {
		t.Fatalf("foreign task %t %v", ok, e)
	}
	legacy, _ := devopsbuildv1.EncodeClaim()
	assertEmptyRunnerResponse(t, postRunner(t, newRunnerHTTPClient(t, firstCert, pki.serverRoots), server.URL+runnerClaimsPath, devopsbuildv1.FramedMediaType, legacy), http.StatusForbidden)
	// Exercise the old document parser with the actual new client's request.
	// X-Matrix-Runner-Proof alone would have allowed legacy allocation.
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureResponse(w)
		if _, ok := readDocumentRequest(w, r); ok {
			t.Error("pool claim was accepted as a legacy request")
		}
		writeEmpty(w, http.StatusBadRequest)
	}))
	old.TLS = server.TLS.Clone()
	old.StartTLS()
	t.Cleanup(old.Close)
	signed, err := NewRunnerClient(old.URL, gatewayServerName, firstCert, pki.serverRoots, runnerNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := signed.Claim(ctx, dst); !errors.Is(err, ErrRunnerRejected) || ok || received.Len() != 0 {
		t.Fatalf("legacy gateway %t %v", ok, err)
	}
	a, ok, e := first.Claim(ctx, dst)
	if e != nil || !ok || a.FencingToken != 1 || !bytes.Equal(received.Bytes(), archive) {
		t.Fatalf("original claim %t %v", ok, e)
	}
	if _, e := nextKey.Renew(ctx, a); !errors.Is(e, ErrRunnerStale) {
		t.Fatalf("same identity, new key extended an old lease: %v", e)
	}
	terminal := func(peer *RunnerClient) devopsbuildv1.Receipt {
		return gatewayReceipt(request, peer.RunnerID(), devopsbuildv1.ConclusionPassed, devopsbuildv1.StepConclusionPassed, devopsbuildv1.StepConclusionPassed)
	}
	if e := nextKey.Complete(ctx, a, terminal(nextKey)); !errors.Is(e, ErrRunnerStale) {
		t.Fatalf("different key won existing lease: %v", e)
	}
	clock.Store(a.LeaseExpiresAt.UnixMicro())
	received.Reset()
	b, ok, e := spare.Claim(ctx, dst)
	if e != nil || !ok || b.FencingToken != a.FencingToken+1 || a.Request != b.Request || !bytes.Equal(received.Bytes(), archive) {
		t.Fatalf("reclaimed %t %v", ok, e)
	}
	if e := first.Complete(ctx, a, terminal(first)); !errors.Is(e, ErrRunnerStale) {
		t.Fatalf("old signature advanced current attempt: %v", e)
	}
	result := terminal(spare)
	doc, e := devopsbuildv1.EncodeCompletion(request, devopsbuildv1.Completion{
		APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind, ExecutionID: b.ExecutionID, FencingToken: b.FencingToken, Receipt: result,
	})
	if e != nil {
		t.Fatal(e)
	}
	wire := newRunnerHTTPClient(t, spareCert, pki.serverRoots)
	for _, proofs := range [][]string{nil, {"AA"}, {"AA", "AQ"}, {"**"}} {
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, spare.executionTarget(b.ExecutionID, "complete"), bytes.NewReader(doc))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", runnerContentType(devopsbuildv1.DocumentMediaType, true))
		req.Header.Set("Accept", devopsbuildv1.DocumentMediaType)
		req.Header.Set(runnerProofHeader, runnerProofVersion)
		for _, proof := range proofs {
			req.Header.Add(runnerSignatureHeader, proof)
		}
		res, e := wire.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		assertEmptyRunnerResponse(t, res, http.StatusBadRequest)
	}
	before, e := spool.Observe(ctx, request)
	if e != nil || before.Receipt != nil {
		t.Fatal("unverified result escaped", e)
	}
	for range 2 {
		if err := spare.Complete(ctx, b, result); err != nil {
			t.Fatalf("signed completion: %v", err)
		}
	}
	got, e := spool.Observe(ctx, request)
	if e != nil || got.Receipt == nil || got.Receipt.RunnerProof.FencingToken != b.FencingToken || got.Receipt.ExecutorID != spare.RunnerID() || devopsbuildv1.ValidateReceipt(request, *got.Receipt) != nil {
		t.Fatal("winning result", e)
	}
	// Recomputing the public checksum cannot grant a different lease or
	// authorize a changed submission with the same execution ID.
	for _, edit := range []func(*devopsbuildv1.Receipt){
		func(r *devopsbuildv1.Receipt) { r.RunnerProof.FencingToken++ },
		func(r *devopsbuildv1.Receipt) { r.RunnerProof.PublicKey = r.RunnerProof.Signature },
		func(r *devopsbuildv1.Receipt) { r.RunnerProof.Signature = "AA" },
		func(r *devopsbuildv1.Receipt) { r.RunnerProof.RequestDigest = request.InputDigest },
		func(r *devopsbuildv1.Receipt) { r.ExecutorID = first.RunnerID() },
	} {
		bad := *got.Receipt
		edit(&bad)
		bad.ContentDigest = devopsbuildv1.DigestReceipt(bad)
		if devopsbuildv1.ValidateReceiptShape(bad) == nil {
			t.Fatal("tampered persisted proof")
		}
	}
	mutated := request
	mutated.RunnerSet = spare.RunnerID()
	if devopsbuildv1.ValidateReceipt(mutated, *got.Receipt) == nil {
		t.Fatal("signature transplanted to a changed runner set")
	}
}

// Keep a TLS 1.3 connection open past the leaf deadline. A fresh handshake
// would fail by itself, so require actual connection reuse for this gate.
func TestRunnerRequiresLiveCertificateAfterHandshake(t *testing.T) {
	pki := newGatewayTestPKI(t)
	now := time.Now().UTC()
	ca, key := createTestCA(t, "short-lived", 41, now)
	pki.runnerRoots.AddCert(ca)
	until := now.Truncate(time.Second).Add(4 * time.Second)
	cert := issueTestCertificate(t, ca, key, 42, until.Add(-time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, []string{runnerOneIdentity})
	server := startRunnerServer(t, gatewaySpool(t), pki, time.Now)
	c, e := NewRunnerClient(server.URL, gatewayServerName, cert, pki.serverRoots, runnerNamespace)
	if e != nil {
		t.Fatal(e)
	}
	dst := func(devopsbuildv1.Assignment) (io.Writer, error) { return io.Discard, nil }
	if _, ok, e := c.Claim(t.Context(), dst); e != nil || ok {
		t.Fatal("valid connection", e)
	}
	// Sleep uses elapsed time. Certificate validity uses wall time, which
	// can move during a sleep on a virtualized runner. Check the precondition
	// before issuing exactly one post-expiry request on the live connection.
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || !leaf.NotAfter.Equal(until) {
		t.Fatal("unexpected leaf expiry", err)
	}
	started := time.Now()
	for remaining := time.Until(leaf.NotAfter); remaining > 0; remaining = time.Until(leaf.NotAfter) {
		if time.Since(started)+remaining > 10*time.Second {
			t.Fatal("wall clock did not reach certificate deadline")
		}
		time.Sleep(remaining)
	}

	var reused atomic.Bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }})
	if _, ok, e := c.Claim(ctx, dst); !reused.Load() || ok || !errors.Is(e, ErrRunnerRejected) {
		t.Fatalf("expired connection reused=%t claim=%t wall offset=%v err=%v", reused.Load(), ok, time.Since(leaf.NotAfter), e)
	}
}

func TestRunnerClientAndJournalCompleteDurableMTLSRoundTrip(t *testing.T) {
	spool := gatewaySpool(t)
	pki := newGatewayTestPKI(t)
	request, archive := gatewayExecutionFixture(t, '9')
	createGatewayExecution(t, spool, request, archive)
	now := request.StartedAt.Add(2 * time.Second)
	server := startRunnerServer(t, spool, pki, func() time.Time { return now })
	client, err := NewRunnerClient(
		server.URL, gatewayServerName, pki.runnerOneCertificate,
		pki.serverRoots, runnerNamespace,
	)
	if err != nil {
		t.Fatal(err)
	}
	journalRoot := t.TempDir()
	if err := os.Chmod(journalRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := runnerjournalfile.New(journalRoot, client.RunnerID())
	if err != nil {
		t.Fatal(err)
	}

	claim, err := journal.BeginClaim(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	assignment, found, err := client.Claim(context.Background(), claim.Destination)
	if err != nil || !found {
		_ = claim.Abort()
		t.Fatalf("claim found=%t assignment=%#v err=%v", found, assignment, err)
	}
	received, err := claim.Commit(context.Background())
	if err != nil || received.Phase != port.RunnerJournalReceived ||
		received.Assignment != assignment {
		t.Fatalf("durable claim = %#v / %v", received, err)
	}
	started, err := journal.MarkEffectStarted(
		context.Background(), received.Assignment, now.Add(time.Second),
	)
	if err != nil || started.Phase != port.RunnerJournalEffectStarted {
		t.Fatalf("durable effect marker = %#v / %v", started, err)
	}

	now = now.Add(2 * time.Second)
	renewal, err := client.Renew(context.Background(), started.Assignment)
	if err != nil {
		t.Fatalf("renew over mTLS: %v", err)
	}
	renewed, err := journal.ApplyRenewal(
		context.Background(), started.Assignment, renewal,
	)
	if err != nil || !renewed.Assignment.LeaseExpiresAt.Equal(renewal.LeaseExpiresAt) {
		t.Fatalf("durable renewal = %#v / %v", renewed, err)
	}
	progress := renewed
	for _, step := range request.Steps {
		progress, err = journal.MarkStepStarted(
			context.Background(), progress.Assignment, step,
			now.Add(time.Duration(step.Ordinal)*time.Second),
		)
		if err != nil {
			t.Fatalf("durable step start = %#v / %v", progress, err)
		}
		progress, err = journal.RecordStepConclusion(
			context.Background(), progress.Assignment, step,
			devopsbuildv1.StepConclusionPassed, runnerlog.Progress{},
		)
		if err != nil {
			t.Fatalf("durable step conclusion = %#v / %v", progress, err)
		}
	}
	receipt := gatewayReceipt(
		request, client.RunnerID(), devopsbuildv1.ConclusionPassed,
		devopsbuildv1.StepConclusionPassed, devopsbuildv1.StepConclusionPassed,
	)
	terminal, err := journal.RecordReceipt(
		context.Background(), progress.Assignment, receipt,
	)
	if err != nil || terminal.Phase != port.RunnerJournalTerminal {
		t.Fatalf("durable terminal receipt = %#v / %v", terminal, err)
	}
	if err := client.Complete(context.Background(), progress.Assignment, receipt); err != nil {
		t.Fatalf("complete over mTLS: %v", err)
	}
	acknowledged, err := journal.Acknowledge(
		context.Background(), progress.Assignment, receipt,
	)
	if err != nil || acknowledged.Phase != port.RunnerJournalAcknowledged {
		t.Fatalf("durable acknowledgement = %#v / %v", acknowledged, err)
	}

	restarted, err := runnerjournalfile.New(journalRoot, client.RunnerID())
	if err != nil {
		t.Fatalf("restart completed journal: %v", err)
	}
	loaded, err := restarted.Load(context.Background(), assignment.ExecutionID)
	if err != nil || loaded.Phase != port.RunnerJournalAcknowledged ||
		loaded.Receipt == nil || *loaded.Receipt != receipt {
		t.Fatalf("restarted completed entry = %#v / %v", loaded, err)
	}
	status, err := spool.Observe(context.Background(), request)
	if err != nil || status.State != devopsbuildv1.ExecutionTerminal ||
		status.Receipt == nil || *status.Receipt != receipt {
		t.Fatalf("gateway terminal state = %#v / %v", status, err)
	}
}

func TestRunnerClientRecoversLocallyTerminalReceiptAfterLeaseExpiry(t *testing.T) {
	spool := gatewaySpool(t)
	pki := newGatewayTestPKI(t)
	request, archive := gatewayExecutionFixture(t, '8')
	createGatewayExecution(t, spool, request, archive)
	now := request.StartedAt.Add(2 * time.Second)
	server := startRunnerServer(t, spool, pki, func() time.Time { return now })
	client, err := NewRunnerClient(
		server.URL, gatewayServerName, pki.runnerOneCertificate,
		pki.serverRoots, runnerNamespace,
	)
	if err != nil {
		t.Fatal(err)
	}
	journalRoot := t.TempDir()
	if err := os.Chmod(journalRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := runnerjournalfile.New(journalRoot, client.RunnerID())
	if err != nil {
		t.Fatal(err)
	}

	claim, err := journal.BeginClaim(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	assignment, found, err := client.Claim(context.Background(), claim.Destination)
	if err != nil || !found {
		_ = claim.Abort()
		t.Fatalf("initial claim found=%t assignment=%#v err=%v", found, assignment, err)
	}
	received, err := claim.Commit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	started, err := journal.MarkEffectStarted(
		context.Background(), received.Assignment, now.Add(time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	started, err = journal.MarkStepStarted(
		context.Background(), started.Assignment, request.Steps[0], now.Add(2*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := journal.RecordStepConclusion(
		context.Background(), started.Assignment, request.Steps[0],
		devopsbuildv1.StepConclusionFailed, runnerlog.Progress{},
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt := gatewayReceipt(
		request, client.RunnerID(), devopsbuildv1.ConclusionFailed,
		devopsbuildv1.StepConclusionFailed, devopsbuildv1.StepConclusionNotRun,
	)
	terminal, err := journal.RecordReceipt(
		context.Background(), failed.Assignment, receipt,
	)
	if err != nil || terminal.Phase != port.RunnerJournalTerminal {
		t.Fatalf("local terminal = %#v / %v", terminal, err)
	}

	now = assignment.LeaseExpiresAt.Add(time.Microsecond)
	if err := client.Complete(
		context.Background(), terminal.Assignment, receipt,
	); !errors.Is(err, ErrRunnerStale) {
		t.Fatalf("expired completion error = %v", err)
	}
	recoveryClaim, err := journal.BeginClaim(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	recovery, found, err := client.Claim(
		context.Background(), recoveryClaim.Destination,
	)
	if err != nil || !found || recovery.Mode != devopsbuildv1.AssignmentObserve ||
		recovery.FencingToken != assignment.FencingToken+1 {
		_ = recoveryClaim.Abort()
		t.Fatalf("recovery claim found=%t assignment=%#v err=%v", found, recovery, err)
	}
	recovered, err := recoveryClaim.Commit(context.Background())
	if err != nil || recovered.Phase != port.RunnerJournalTerminal ||
		recovered.Receipt == nil || *recovered.Receipt != receipt {
		t.Fatalf("recovered local terminal = %#v / %v", recovered, err)
	}
	if err := client.Complete(
		context.Background(), recovered.Assignment, receipt,
	); err != nil {
		t.Fatalf("recovered completion: %v", err)
	}
	acknowledged, err := journal.Acknowledge(
		context.Background(), recovered.Assignment, receipt,
	)
	if err != nil || acknowledged.Phase != port.RunnerJournalAcknowledged {
		t.Fatalf("recovered acknowledgement = %#v / %v", acknowledged, err)
	}
}

func TestRunnerClientClaimsRenewsAndCompletesCurrentFence(t *testing.T) {
	spool := gatewaySpool(t)
	pki := newGatewayTestPKI(t)
	request, archive := gatewayExecutionFixture(t, 'a')
	createGatewayExecution(t, spool, request, archive)
	now := request.StartedAt.Add(2 * time.Second)
	server := startRunnerServer(t, spool, pki, func() time.Time { return now })
	client, err := NewRunnerClient(
		server.URL, gatewayServerName, pki.runnerOneCertificate,
		pki.serverRoots, runnerNamespace,
	)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewRunnerClient(
		server.URL, gatewayServerName, pki.runnerTwoCertificate,
		pki.serverRoots, runnerNamespace,
	)
	if err != nil {
		t.Fatal(err)
	}
	if client.RunnerID() != testRunnerID(t, runnerOneIdentity) ||
		other.RunnerID() == client.RunnerID() {
		t.Fatalf("runner identities=%q/%q", client.RunnerID(), other.RunnerID())
	}

	var received bytes.Buffer
	assignment, found, err := client.Claim(
		context.Background(),
		func(devopsbuildv1.Assignment) (io.Writer, error) { return &received, nil },
	)
	if err != nil || !found || assignment.Mode != devopsbuildv1.AssignmentExecute ||
		!bytes.Equal(received.Bytes(), archive) {
		t.Fatalf(
			"client claim=%#v found=%t bytes=%d err=%v",
			assignment, found, received.Len(), err,
		)
	}
	if _, err := other.Renew(context.Background(), assignment); !errors.Is(err, ErrRunnerStale) {
		t.Fatalf("other runner renewal error=%v", err)
	}
	now = now.Add(time.Second)
	renewal, err := client.Renew(context.Background(), assignment)
	if err != nil || renewal.CancellationRequested ||
		!renewal.LeaseExpiresAt.Equal(now.Add(executorspoolfile.RunnerLeaseDuration)) {
		t.Fatalf("client renewal=%#v err=%v", renewal, err)
	}
	if _, err := spool.Cancel(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	renewal, err = client.Renew(context.Background(), assignment)
	if err != nil || !renewal.CancellationRequested {
		t.Fatalf("client cancellation renewal=%#v err=%v", renewal, err)
	}

	receipt := gatewayReceipt(
		request, client.RunnerID(), devopsbuildv1.ConclusionCancelled,
		devopsbuildv1.StepConclusionCancelled, devopsbuildv1.StepConclusionNotRun,
	)
	if err := other.Complete(context.Background(), assignment, receipt); !errors.Is(err, ErrRunnerInvalid) {
		t.Fatalf("other runner receipt identity error=%v", err)
	}
	if err := client.Complete(context.Background(), assignment, receipt); err != nil {
		t.Fatalf("client complete error=%v", err)
	}
	if err := client.Complete(context.Background(), assignment, receipt); err != nil {
		t.Fatalf("client completion replay error=%v", err)
	}
	changed := gatewayReceipt(
		request, client.RunnerID(), devopsbuildv1.ConclusionFailed,
		devopsbuildv1.StepConclusionFailed, devopsbuildv1.StepConclusionNotRun,
	)
	if err := client.Complete(context.Background(), assignment, changed); !errors.Is(err, ErrRunnerStale) {
		t.Fatalf("changed completion error=%v", err)
	}
	bound := false
	if _, found, err := client.Claim(
		context.Background(),
		func(devopsbuildv1.Assignment) (io.Writer, error) {
			bound = true
			return nil, nil
		},
	); err != nil || found || bound {
		t.Fatalf(
			"terminal claim found=%t destination-bound=%t err=%v",
			found, bound, err,
		)
	}
}

func TestRunnerClientRejectsNonRunnerCertificateAndConfiguration(t *testing.T) {
	pki := newGatewayTestPKI(t)
	for name, certificate := range map[string]tls.Certificate{
		"admin identity":    pki.adminCertificate,
		"outside namespace": pki.runnerOutsideCertificate,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewRunnerClient(
				"https://gateway.test", gatewayServerName, certificate,
				pki.serverRoots, runnerNamespace,
			); err == nil {
				t.Fatal("non-runner client certificate was accepted")
			}
		})
	}
	if _, err := NewRunnerClient(
		"http://gateway.test", gatewayServerName, pki.runnerOneCertificate,
		pki.serverRoots, runnerNamespace,
	); err == nil {
		t.Fatal("non-TLS runner origin was accepted")
	}
	if _, err := NewRunnerClient(
		"https://gateway.test", "UPPER.gateway.test", pki.runnerOneCertificate,
		pki.serverRoots, runnerNamespace,
	); err == nil {
		t.Fatal("noncanonical runner server identity was accepted")
	}
	if _, err := NewRunnerClient(
		"https://gateway.test", gatewayServerName, pki.runnerOneCertificate,
		pki.serverRoots, "https://not-spiffe",
	); err == nil {
		t.Fatal("non-SPIFFE runner namespace was accepted")
	}
}

func TestRunnerMTLSListenerBindsIdentityFenceAndArchive(t *testing.T) {
	spool := gatewaySpool(t)
	pki := newGatewayTestPKI(t)
	request, archive := gatewayExecutionFixture(t, 'a')
	createGatewayExecution(t, spool, request, archive)
	now := request.StartedAt.Add(2 * time.Second)
	server := startRunnerServer(t, spool, pki, func() time.Time { return now })
	runnerOne := newRunnerHTTPClient(t, pki.runnerOneCertificate, pki.serverRoots)
	runnerTwo := newRunnerHTTPClient(t, pki.runnerTwoCertificate, pki.serverRoots)
	runnerOneID := testRunnerID(t, runnerOneIdentity)

	assignment, receivedArchive, found := claimRunner(
		t, runnerOne, server.URL, true,
	)
	if !found || assignment.Mode != devopsbuildv1.AssignmentExecute ||
		assignment.FencingToken != 1 || assignment.Request != request ||
		!bytes.Equal(receivedArchive, archive) {
		t.Fatalf(
			"execute assignment=%#v found=%t archive=%d",
			assignment, found, len(receivedArchive),
		)
	}
	if _, _, found := claimRunner(t, runnerTwo, server.URL, false); found {
		t.Fatal("second runner received an in-flight execution")
	}

	renewalRequest, err := devopsbuildv1.EncodeRenewalRequest(
		assignment.ExecutionID, assignment.FencingToken,
	)
	if err != nil {
		t.Fatal(err)
	}
	response := postRunner(
		t, runnerTwo,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/renew",
		devopsbuildv1.DocumentMediaType, renewalRequest,
	)
	assertEmptyRunnerResponse(t, response, http.StatusConflict)

	now = now.Add(time.Second)
	response = postRunner(
		t, runnerOne,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/renew",
		devopsbuildv1.DocumentMediaType, renewalRequest,
	)
	renewal := decodeRunnerRenewal(t, response, request)
	if renewal.CancellationRequested ||
		!renewal.LeaseExpiresAt.Equal(now.Add(executorspoolfile.RunnerLeaseDuration)) {
		t.Fatalf("renewal=%#v", renewal)
	}
	if _, err := spool.Cancel(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	response = postRunner(
		t, runnerOne,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/renew",
		devopsbuildv1.DocumentMediaType, renewalRequest,
	)
	renewal = decodeRunnerRenewal(t, response, request)
	if !renewal.CancellationRequested {
		t.Fatalf("renewal omitted cancellation: %#v", renewal)
	}

	receipt := gatewayReceipt(
		request, runnerOneID, devopsbuildv1.ConclusionCancelled,
		devopsbuildv1.StepConclusionCancelled,
		devopsbuildv1.StepConclusionNotRun,
	)
	completion := devopsbuildv1.Completion{
		APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind,
		ExecutionID: assignment.ExecutionID, FencingToken: assignment.FencingToken,
		Receipt: receipt,
	}
	completionContent, err := devopsbuildv1.EncodeCompletion(request, completion)
	if err != nil {
		t.Fatal(err)
	}
	response = postRunner(
		t, runnerTwo,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/complete",
		devopsbuildv1.DocumentMediaType, completionContent,
	)
	assertEmptyRunnerResponse(t, response, http.StatusConflict)
	response = postRunner(
		t, runnerOne,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/complete",
		devopsbuildv1.DocumentMediaType, completionContent,
	)
	assertEmptyRunnerResponse(t, response, http.StatusNoContent)
	response = postRunner(
		t, runnerOne,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/complete",
		devopsbuildv1.DocumentMediaType, completionContent,
	)
	assertEmptyRunnerResponse(t, response, http.StatusNoContent)

	changedReceipt := gatewayReceipt(
		request, runnerOneID, devopsbuildv1.ConclusionFailed,
		devopsbuildv1.StepConclusionFailed,
		devopsbuildv1.StepConclusionNotRun,
	)
	completion.Receipt = changedReceipt
	completionContent, err = devopsbuildv1.EncodeCompletion(request, completion)
	if err != nil {
		t.Fatal(err)
	}
	response = postRunner(
		t, runnerOne,
		server.URL+runnerExecutionsPath+"/"+url.PathEscape(assignment.ExecutionID)+"/complete",
		devopsbuildv1.DocumentMediaType, completionContent,
	)
	assertEmptyRunnerResponse(t, response, http.StatusConflict)
	if _, _, found := claimRunner(t, runnerOne, server.URL, false); found {
		t.Fatal("terminal execution was assigned again")
	}
}

func TestRunnerRecoveryAssignmentNeverCarriesArchive(t *testing.T) {
	spool := gatewaySpool(t)
	pki := newGatewayTestPKI(t)
	request, archive := gatewayExecutionFixture(t, 'a')
	createGatewayExecution(t, spool, request, archive)
	now := request.StartedAt.Add(time.Second)
	server := startRunnerServer(t, spool, pki, func() time.Time { return now })
	runnerOne := newRunnerHTTPClient(t, pki.runnerOneCertificate, pki.serverRoots)
	runnerTwo := newRunnerHTTPClient(t, pki.runnerTwoCertificate, pki.serverRoots)
	first, receivedArchive, found := claimRunner(t, runnerOne, server.URL, true)
	if !found || first.Mode != devopsbuildv1.AssignmentExecute ||
		!bytes.Equal(receivedArchive, archive) {
		t.Fatalf("first assignment=%#v archive=%d", first, len(receivedArchive))
	}
	now = first.LeaseExpiresAt
	if _, _, found := claimRunner(t, runnerTwo, server.URL, false); found {
		t.Fatal("expired possible effect moved to another runner")
	}
	recovery, recoveryArchive, found := claimRunner(t, runnerOne, server.URL, false)
	if !found || recovery.Mode != devopsbuildv1.AssignmentObserve ||
		recovery.FencingToken != first.FencingToken+1 || len(recoveryArchive) != 0 {
		t.Fatalf("recovery=%#v found=%t archive=%d", recovery, found, len(recoveryArchive))
	}
}

func TestRunnerListenerRejectsOtherRolesTLSVersionsAndAuthority(t *testing.T) {
	spool := gatewaySpool(t)
	pki := newGatewayTestPKI(t)
	server := startRunnerServer(t, spool, pki, time.Now)
	claim, err := devopsbuildv1.EncodeClaim()
	if err != nil {
		t.Fatal(err)
	}

	for name, certificate := range map[string]tls.Certificate{
		"admin root":        pki.adminCertificate,
		"outside namespace": pki.runnerOutsideCertificate,
	} {
		t.Run(name, func(t *testing.T) {
			client := newRunnerHTTPClient(t, certificate, pki.serverRoots)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			request, requestErr := http.NewRequestWithContext(
				ctx, http.MethodPost, server.URL+runnerClaimsPath, bytes.NewReader(claim),
			)
			if requestErr != nil {
				t.Fatal(requestErr)
			}
			request.Header.Set("Content-Type", devopsbuildv1.DocumentMediaType)
			request.Header.Set("Accept", devopsbuildv1.FramedMediaType)
			if _, requestErr = client.Do(request); requestErr == nil {
				t.Fatal("unauthorized runner TLS identity was accepted")
			}
		})
	}

	tls12Client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		ServerName:   gatewayServerName,
		RootCAs:      pki.serverRoots,
		Certificates: []tls.Certificate{pki.runnerOneCertificate},
	}}}
	if _, err := tls12Client.Get(server.URL); err == nil {
		t.Fatal("TLS 1.2 runner connection was accepted")
	}

	runnerOne := newRunnerHTTPClient(t, pki.runnerOneCertificate, pki.serverRoots)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, server.URL+runnerClaimsPath, bytes.NewReader(claim),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", devopsbuildv1.DocumentMediaType)
	request.Header.Set("Accept", devopsbuildv1.FramedMediaType)
	request.Header["Authorization"] = []string{"", "Bearer must-not-enter"}
	response, err := runnerOne.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEmptyRunnerResponse(t, response, http.StatusBadRequest)

	request, err = http.NewRequestWithContext(
		ctx, http.MethodPost, server.URL+runnerClaimsPath+"?runner=forged",
		bytes.NewReader(claim),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", devopsbuildv1.DocumentMediaType)
	request.Header.Set("Accept", devopsbuildv1.FramedMediaType)
	response, err = runnerOne.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEmptyRunnerResponse(t, response, http.StatusBadRequest)

	response = postRunner(
		t, runnerOne, server.URL+executionsPath,
		devopsbuildv1.DocumentMediaType, claim,
	)
	assertEmptyRunnerResponse(t, response, http.StatusNotFound)
}

func createGatewayExecution(
	t *testing.T,
	spool *executorspoolfile.Spool,
	request devopsbuildv1.Request,
	archive []byte,
) {
	t.Helper()
	var submission bytes.Buffer
	if err := devopsbuildv1.WriteSubmission(
		&submission, request, bytes.NewReader(archive),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Create(context.Background(), &submission); err != nil {
		t.Fatal(err)
	}
}

func claimRunner(
	t *testing.T,
	client *http.Client,
	origin string,
	wantArchive bool,
) (devopsbuildv1.Assignment, []byte, bool) {
	t.Helper()
	claim, err := devopsbuildv1.EncodeClaim()
	if err != nil {
		t.Fatal(err)
	}
	response := postRunner(
		t, client, origin+runnerClaimsPath, devopsbuildv1.FramedMediaType, claim,
	)
	if response.StatusCode == http.StatusNoContent {
		assertEmptyRunnerResponse(t, response, http.StatusNoContent)
		return devopsbuildv1.Assignment{}, nil, false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != devopsbuildv1.FramedMediaType ||
		response.ContentLength <= 8 || len(response.TransferEncoding) != 0 {
		t.Fatalf("claim response=%d headers=%v", response.StatusCode, response.Header)
	}
	var archive bytes.Buffer
	assignment, err := devopsbuildv1.ReadAssignment(
		response.Body,
		func(devopsbuildv1.Assignment) (io.Writer, error) {
			if wantArchive {
				return &archive, nil
			}
			return nil, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return assignment, archive.Bytes(), true
}

func decodeRunnerRenewal(
	t *testing.T,
	response *http.Response,
	request devopsbuildv1.Request,
) devopsbuildv1.Renewal {
	t.Helper()
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != devopsbuildv1.DocumentMediaType ||
		int64(len(content)) != response.ContentLength {
		t.Fatalf("renew response=%d headers=%v err=%v", response.StatusCode, response.Header, err)
	}
	renewal, err := devopsbuildv1.DecodeRenewal(request, content)
	if err != nil {
		t.Fatal(err)
	}
	return renewal
}

func postRunner(
	t *testing.T,
	client *http.Client,
	target string,
	accept string,
	content []byte,
) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, target, bytes.NewReader(content),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", devopsbuildv1.DocumentMediaType)
	request.Header.Set("Accept", accept)
	request.Header.Set("User-Agent", "matrix-devops-runner/v1")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func assertEmptyRunnerResponse(t *testing.T, response *http.Response, status int) {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != status || len(body) != 0 ||
		response.Header.Get("Cache-Control") != "no-store" ||
		response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf(
			"runner response=%d headers=%v body=%q err=%v",
			response.StatusCode, response.Header, body, err,
		)
	}
}

func startRunnerServer(
	t *testing.T,
	spool *executorspoolfile.Spool,
	pki gatewayTestPKI,
	now func() time.Time,
) *httptest.Server {
	t.Helper()
	httpHandler, err := NewRunnerHandler(spool, runnerNamespace)
	if err != nil {
		t.Fatal(err)
	}
	handler := httpHandler.(*runnerHandler)
	handler.now = now
	tlsConfig, err := NewRunnerTLSConfig(
		pki.serverCertificate, pki.runnerRoots, runnerNamespace,
	)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func newRunnerHTTPClient(
	t *testing.T,
	certificate tls.Certificate,
	serverRoots *x509.CertPool,
) *http.Client {
	t.Helper()
	transport := &http.Transport{
		Proxy:              nil,
		DialContext:        (&net.Dialer{Timeout: time.Second}).DialContext,
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			ServerName: gatewayServerName, RootCAs: serverRoots,
			Certificates: []tls.Certificate{certificate},
			NextProtos:   []string{"http/1.1"},
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("runner redirects are disabled")
		},
	}
}

func testRunnerID(t *testing.T, identity string) string {
	t.Helper()
	value, err := RunnerID(identity)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
