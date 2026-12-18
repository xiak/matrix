package authorityprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/test/saashosting"
)

const protectedWrites = 3456
const protectedClients = 192

func recoveryProgress(t *testing.T, ctx context.Context, db *pgx.Conn) (term, through int, digest string) {
	t.Helper()
	h := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
	if err := db.QueryRow(ctx, "SELECT (site_state->>'term')::int,(site_state->>'through')::int,site_state->>'digest' FROM audit_"+hex.EncodeToString(h[:12])+".workspace").Scan(&term, &through, &digest); err != nil {
		t.Fatal(err)
	}
	return
}

func exerciseProtection(t *testing.T, ctx context.Context, root, dir string, team serviceTeam, address url.URL, paas string, runtime managedProductRuntime) []string {
	type doc = map[string]any
	role := os.Getenv("MATRIX_REGIONAL_SIDE")
	if (role != "primary" && role != "standby" && role != "edge") || !filepath.IsAbs(dir) || auditExperiment() != "shared" {
		t.Fatal("invalid recovery trial")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(name)
		}
		return strings.TrimSpace(string(b))
	}
	signal := func(name string, data []byte) { writeProtectedFile(t, dir, name, data) }
	received := func(name string) bool { _, e := os.Stat(filepath.Join(dir, name)); return e == nil }
	binary := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-business-audit", "./app/service/businessaudit/cmd/matrix-business-audit")
	meter := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	db, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("recovery database")
	}
	defer db.Close(ctx)
	login, pass := "continuity_runtime", testSecret()
	if _, err := db.Exec(ctx, "CREATE ROLE "+login+" LOGIN PASSWORD '"+pass+"'"); err != nil {
		t.Fatal("workspace identity")
	}
	dsn := address
	dsn.User = url.UserPassword(login, pass)
	index := "matrix-" + sharedID("recovery-index")[:24] + "-events"
	revision := sharedID("plan")
	plan := doc{"revision": revision, "tier": "professional", "maxPending": 4096, "retentionDays": 30, "eventsPerDay": 4096, "eventsPerSecond": 1024, "concurrentQueries": 8, "maxExport": 0, "maxEventBytes": 1024}
	site := func(name string) doc { return doc{"host": read(name + "-id"), "region": name + "-zone"} }
	contract := doc{"space": regionalSpace, "source": "contracts", "actions": []string{"contract.approved"}, "index": index, "plan": plan, "policy": doc{"silenceSeconds": 26, "stabilitySeconds": 30}, "edge": site("edge"), "primary": site("primary"), "standby": site("standby")}
	input := doc{"contract": contract, "role": role, "dsn": dsn.String()}
	secrets := []string{pass}
	var links []doc
	for _, name := range []string{"primary", "standby"} {
		if name != role && role != "edge" {
			continue
		}
		key := read(name + "/binding-key")
		secrets = append(secrets, key)
		links = append(links, doc{"from": site("edge"), "to": site(name), "directory": filepath.Join(dir, name), "key": key})
	}
	input["links"] = links
	var cluster trialSearch
	var deny func()
	credential := testSecret()
	if role == "edge" {
		team.stack = nil
		secrets = append(secrets, credential)
		input["credential"] = credential
		input["expiresAt"] = time.Now().UTC().Add(time.Hour)
	} else {
		cluster = openSearchTrial(t, ctx, &team, paas, runtime)
		projection, check, _, keys := regionalProjection(t, cluster, index)
		secrets = append(secrets, keys...)
		deny = check
		input["projection"] = projection
	}
	collect := ledgerAndELK(t, ctx, team, address, meter)
	env := []string{"MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + writeProtectedFile(t, t.TempDir(), "protection", encodeTrial(t, input)), "MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + t.TempDir()}
	provision := exec.CommandContext(ctx, binary, "provision-protection")
	provision.Env = append(slices.Clone(env), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE="+writeProtectedFile(t, t.TempDir(), "admin", []byte(address.String())))
	if e := provision.Run(); e != nil {
		t.Fatal("protect provision", e)
	}
	route := exec.CommandContext(ctx, binary, "protection-route")
	route.Env = env
	raw, e := route.Output()
	if e != nil {
		t.Fatal("protection route", e)
	}
	fingerprint := strings.TrimSpace(string(raw))
	api := trialAPI{}
	if role == "edge" {
		regionalQuote(t, ctx, root, dir, fingerprint)
		cert, private, trust := trialTLS(t)
		addr := freeAddress(t)
		env = append(env, "MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS="+addr, "MATRIX_BUSINESS_AUDIT_TLS_KEY_FILE="+writeProtectedFile(t, t.TempDir(), "key", private), "MATRIX_BUSINESS_AUDIT_TLS_CERT_FILE="+writeProtectedFile(t, t.TempDir(), "cert", cert))
		api.endpoint = "https://" + addr
		api.client = &http.Client{Timeout: 29 * time.Second, Transport: &http.Transport{MaxIdleConns: 256, MaxIdleConnsPerHost: 256, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}}}
		defer api.client.CloseIdleConnections()
		awaitRegional(t, nil, func() bool { return received("primary-started") && received("standby-started") })
		for _, r := range []string{"primary", "standby"} {
			if read(r+"-started") != fingerprint {
				t.Fatal("site contract mismatch")
			}
		}
	}
	begin := collect()
	at := time.Now()
	cmd := exec.CommandContext(ctx, binary, "protect")
	cmd.Env = env
	child := startChildCommand(t, cmd)
	t.Cleanup(child.stop)
	if role != "edge" {
		signal("started", []byte(fingerprint))
		if role == "primary" {
			awaitRegional(t, child, func() bool { return received("edge-inject") })
			recoverStation(t, ctx, team, child, cluster, signal, received)
		}
		awaitRegional(t, child, func() bool { return received("edge-verified") })
		awaitRegional(t, child, func() bool {
			term, n, _ := recoveryProgress(t, ctx, db)
			return term == 3 && n == protectedWrites+1
		})
		term, n, head := recoveryProgress(t, ctx, db)
		if head != read("edge-verified") {
			t.Fatal("different evidence chain")
		}
		verifyRegionalLedger(t, ctx, db, n)
		deny()
		var result struct{ Count int }
		if json.Unmarshal(cluster.native(t, "GET", cluster.es, "/"+index+"/_count", nil), &result) != nil || result.Count != n {
			t.Fatal("incomplete index")
		}
		t.Logf("RECOVERY site=%s term=%d postgres=%d searchable=%d digestMatch=true foreign=denied", role, term, n, result.Count)
	} else {
		awaitRegional(t, child, func() bool {
			r, e := api.client.Get(api.endpoint + "/ready")
			if e != nil {
				return false
			}
			r.Body.Close()
			return r.StatusCode == 204
		})
		api.call(t, testSecret(), "usage", nil, 403)
		v := auditSubscriber{source: credential, space: regionalSpace, capacity: 4096, tier: "professional", revision: revision, index: index}
		api.pulse(t, v, 1)
		runProtectedLoad(t, ctx, db, api, credential, signal, received, read)
		api.auditUsage(t, v, protectedWrites+1)
		verifyRegionalLedger(t, ctx, db, protectedWrites+1)
		term, through, head := recoveryProgress(t, ctx, db)
		if term != 3 || through != protectedWrites+1 || len(head) != 64 {
			t.Fatal("return incomplete", term, through)
		}
		signal("verified", []byte(head))
	}
	accountRegional(t, dir, role, team, begin, collect(), child, at)
	return secrets
}

// The external fault injector neither owns the witness nor writes its route.
// Stop the primary business application and every data-plane container.
func recoverStation(t *testing.T, ctx context.Context, team serviceTeam, child *childProcess, cluster trialSearch, signal func(string, []byte), received func(string) bool) {
	var ids []string
	for _, p := range append([]managedProductFixture{team.resource}, team.stack...) {
		name := strings.TrimPrefix(p.runtimeDirectory, "managed-")
		id := saashosting.Docker(t, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project="+localcontainer.ProjectName(p.tenantID, p.installationID), "--filter", "label=com.docker.compose.service="+name)
		if len(id) != 64 {
			t.Fatal("site resource", name)
		}
		ids = append(ids, id)
	}
	if len(ids) != 4 {
		t.Fatal("expected PG and shared ELK")
	}
	pid := strconv.Itoa(child.command.Process.Pid)
	lost := time.Now()
	if e := exec.CommandContext(ctx, "kill", "-STOP", pid).Run(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		saashosting.Docker(t, append([]string{"unpause"}, ids...)...)
		if e := exec.CommandContext(ctx, "kill", "-CONT", pid).Run(); e != nil {
			t.Fatal(e)
		}
		signal("restored", []byte(time.Now().UTC().Format(time.RFC3339Nano)))
		t.Logf("RECOVERY resourcesRestoredAfterMs=%d", time.Since(lost).Milliseconds())
	}()
	saashosting.Docker(t, append([]string{"pause"}, ids...)...)
	for _, id := range ids {
		if saashosting.Docker(t, "inspect", "--format", "{{.State.Paused}}", id) != "true" {
			t.Fatal("site still up")
		}
	}
	if r, e := (&http.Client{Timeout: time.Second}).Get(cluster.es); e == nil {
		r.Body.Close()
		t.Fatal("search reachable")
	}
	signal("lost", []byte(lost.UTC().Format(time.RFC3339Nano)))
	t.Log("RECOVERY outage application=stopped postgres=paused elasticsearch=paused logstash=paused kibana=paused")
	awaitRegional(t, child, func() bool { return received("edge-restore") })
}

type protectionReceipt struct {
	Sequence                   int
	EventID, Workspace, Digest string
}
type acknowledgedEvent struct {
	protectionReceipt
	At       time.Time
	Start    time.Time
	Response []byte
}

func runProtectedLoad(t *testing.T, ctx context.Context, db *pgx.Conn, api trialAPI, key string, signal func(string, []byte), received func(string) bool, read func(string) string) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	call := func(method, path string, body []byte) (int, []byte) {
		req, e := http.NewRequestWithContext(ctx, method, api.endpoint+"/v1/"+path, bytes.NewReader(body))
		if e != nil {
			return 0, nil
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		r, e := api.client.Do(req)
		if e != nil {
			return 0, nil
		}
		defer r.Body.Close()
		data, e := io.ReadAll(io.LimitReader(r.Body, 8192))
		if e != nil {
			return 0, nil
		}
		return r.StatusCode, data
	}
	var accepted, retries, bad, probes atomic.Int64
	results := make([]acknowledgedEvent, protectedWrites)
	began := time.Now()
	ref := api.call(t, key, "receipts/event-001", nil, 200)
	var writers sync.WaitGroup
	done := make(chan struct{})
	for k := range protectedClients {
		writers.Go(func() {
			for i := k; i < protectedWrites; i += protectedClients {
				id := fmt.Sprintf("audit-%05d", i)
				raw, _ := json.Marshal(map[string]string{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actorRef": "clerk", "action": "contract.approved", "targetRef": "invoice", "outcome": "success", "correlationId": id})
				first := time.Now()
				for ctx.Err() == nil {
					status, data := call("POST", "events", raw)
					at := time.Now()
					if status == 0 || status == 503 {
						retries.Add(1)
						time.Sleep(250 * time.Millisecond)
						continue
					}
					var receipt protectionReceipt
					if status != 200 || json.Unmarshal(data, &receipt) != nil || receipt.EventID != id || receipt.Workspace != regionalSpace || receipt.Sequence < 2 || receipt.Sequence > protectedWrites+1 {
						bad.Add(1)
						return
					}
					results[i] = acknowledgedEvent{receipt, at, first, data}
					accepted.Add(1)
					break
				}
				if ctx.Err() != nil {
					return
				}
			}
		})
	}
	go func() { writers.Wait(); close(done) }()
	finished := false
	var lost, restored, switched, returned time.Time
	var frozen, back, observed, last int
	var sent, restoring bool
	clock := func(file string) time.Time {
		at, e := time.Parse(time.RFC3339Nano, read(file))
		if e != nil {
			t.Fatal("missing clock", file)
		}
		return at
	}
	for !finished || returned.IsZero() || restored.IsZero() {
		if ctx.Err() != nil || bad.Load() != 0 || received("relay-failed") {
			t.Fatal("traffic", ctx.Err(), accepted.Load(), bad.Load(), last, observed)
		}
		term, count, _ := recoveryProgress(t, ctx, db)
		if term < last || term > 3 || count < observed || term > last+1 {
			t.Fatal("regressed or oscillating decision", term, count)
		}
		if last != term {
			t.Logf("RECOVERY epoch=%d previousThrough=%d nowThrough=%d confirmed=%d", term, observed, count, accepted.Load())
			if term == 2 {
				frozen = count
				switched = time.Now()
			}
			if term == 3 {
				back = count
				returned = time.Now()
			}
			last = term
		}
		observed = count
		if !sent && accepted.Load() >= 384 && term == 1 {
			signal("inject", []byte("stop"))
			sent = true
		}
		if lost.IsZero() && received("primary-lost") {
			lost = clock("primary-lost")
		}
		if !restoring && term == 2 && !lost.IsZero() && count >= frozen+384 {
			signal("restore", []byte("restore"))
			restoring = true
		}
		if restored.IsZero() && received("primary-restored") {
			restored = clock("primary-restored")
		}
		code, data := call("GET", "receipts/event-001", nil)
		if code != 200 || !bytes.Equal(ref, data) {
			t.Fatal("historical receipt unavailable", code)
		}
		probes.Add(1)
		select {
		case <-done:
			finished = true
		default:
		}
		time.Sleep(100 * time.Millisecond)
	}
	<-done
	if accepted.Load() != protectedWrites || bad.Load() != 0 || switched.Before(lost) || returned.Before(restored) || back <= frozen || frozen < 385 {
		t.Fatal("unverified transition", frozen, back, accepted.Load())
	}
	h := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
	rows, err := db.Query(ctx, "SELECT seq,digest,event_id FROM audit_"+hex.EncodeToString(h[:12])+".evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	bySeq := map[int][2]string{}
	for rows.Next() {
		var n int
		var d, id string
		if err := rows.Scan(&n, &d, &id); err != nil {
			t.Fatal(err)
		}
		bySeq[n] = [2]string{d, id}
	}
	if rows.Err() != nil || len(bySeq) != protectedWrites+1 {
		t.Fatal("witness count")
	}
	var failover, failback, ended, prior time.Time
	var before, during, after int
	times := make([]time.Duration, 0, protectedWrites)
	for _, r := range results {
		if bySeq[r.Sequence] != [2]string{r.Digest, r.EventID} {
			t.Fatal("duplicate or missing acknowledgement", r.Sequence)
		}
		delete(bySeq, r.Sequence)
		if r.At.Before(lost) {
			before++
			if r.Sequence > frozen {
				t.Fatal("acknowledged history beyond takeover")
			}
			if r.At.After(prior) {
				prior = r.At
			}
		}
		if r.Sequence > frozen && r.Sequence <= back {
			if failover.IsZero() || r.At.Before(failover) {
				failover = r.At
			}
			if r.At.Before(restored) {
				during++
			}
		}
		if r.Sequence > back {
			after++
			if failback.IsZero() || r.At.Before(failback) {
				failback = r.At
			}
		}
		if r.At.After(ended) {
			ended = r.At
		}
		times = append(times, r.At.Sub(r.Start))
	}
	if before == 0 || during == 0 || failover.Before(lost) || failback.Before(restored) || after == 0 {
		t.Fatal("cutover outside traffic", before, during, after)
	}
	slices.Sort(times)
	for k := range 24 {
		ack := results[k*protectedWrites/24]
		status, data := call("GET", "receipts/"+ack.EventID, nil)
		if status != 200 || !bytes.Equal(data, ack.Response) {
			t.Fatal("changed receipt after return")
		}
	}
	t.Logf("RECOVERY clients=%d writes=%d elapsedSeconds=%.3f transientAttempts=%d invalid=%d probes=%d p99Ms=%d unique=%d", protectedClients, accepted.Load(), ended.Sub(began).Seconds(), retries.Load(), bad.Load(), probes.Load(), times[len(times)*99/100].Milliseconds(), len(results))
	t.Logf("RECOVERY before=%d outageWrites=%d after=%d term2Ms=%d rtoMs=%d successGapMs=%d rpoMissing=0 rpoMs=0 term3Ms=%d returnWriteMs=%d", before, during, after, switched.Sub(lost).Milliseconds(), failover.Sub(lost).Milliseconds(), failover.Sub(prior).Milliseconds(), returned.Sub(restored).Milliseconds(), failback.Sub(restored).Milliseconds())
}
