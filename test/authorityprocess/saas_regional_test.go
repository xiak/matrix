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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/test/saashosting"
)

const regionalWrites = 32 * 112
const regionalSpace = "business-contracts"

// The two independent provider hosts share only synthetic, authenticated
// artifacts. The workload never sees the provider transport credentials.
func awaitRegional(t *testing.T, child *childProcess, cond func() bool) {
	t.Helper()
	for attempt := range 1800 {
		if attempt%10 == 0 && os.Getenv("MATRIX_REGIONAL_SCENARIO") == "recovery" {
			if _, err := os.Stat(filepath.Join(os.Getenv("MATRIX_REGIONAL_STUDY"), "relay-failed")); err == nil {
				t.Fatal("recovery relay exited")
			}
		}
		if child != nil {
			assertAuthorityProcessRunning(t, "audit", child)
		}
		if cond() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("regional peer did not converge")
}

func regionalFiles(t *testing.T, path, pattern string) []string {
	v, err := filepath.Glob(filepath.Join(path, pattern))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type regionalReading struct {
	CPU      int64 `json:"cpuNanoseconds"`
	At       time.Time
	Bytes    int64
	Identity string
}
type regionalSnapshot map[string]regionalReading
type regionalEffort struct {
	CPU     int64 `json:"cpuNs"`
	Running int64 `json:"runningMs"`
	Storage int64 `json:"byteMs,omitempty"`
}

func accountRegional(t *testing.T, dir, role string, team serviceTeam, start, end regionalSnapshot, app *childProcess, at time.Time) {
	recordRegional(t, dir, role, team, start, end, app, at, 0)
}
func recordRegional(t *testing.T, dir, role string, team serviceTeam, start, end regionalSnapshot, app *childProcess, at time.Time, sent int64) {
	warm, active := map[string]regionalEffort{}, map[string]regionalEffort{}
	for _, p := range append([]managedProductFixture{team.resource}, team.stack...) {
		service := strings.TrimPrefix(p.runtimeDirectory, "managed-")
		before, after := start[p.installationID], end[p.installationID]
		if before.Identity == "" || before.Identity != after.Identity || after.CPU < before.CPU || !after.At.After(before.At) {
			t.Fatal("meter discontinuity", service)
		}
		run := after.At.Sub(before.At).Milliseconds()
		active[service] = regionalEffort{after.CPU - before.CPU, run, run * max(after.Bytes, before.Bytes)}
		if role != "source" {
			id := saashosting.Docker(t, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project="+localcontainer.ProjectName(p.tenantID, p.installationID), "--filter", "label=com.docker.compose.service="+service)
			started, e := time.Parse(time.RFC3339Nano, saashosting.Docker(t, "inspect", "--format", "{{.State.StartedAt}}", id))
			if e != nil || !started.Before(before.At) {
				t.Fatal("preheat start", service)
			}
			elapsed := before.At.Sub(started).Milliseconds()
			warm[service] = regionalEffort{before.CPU, elapsed, elapsed * before.Bytes}
			t.Logf("REGIONAL preheat component=%s seconds=%.2f cpuMs=%d", service, float64(elapsed)/1000, before.CPU/1000000)
		}
	}
	app.stop()
	state := app.command.ProcessState
	active["web"] = regionalEffort{(state.UserTime() + state.SystemTime()).Nanoseconds(), time.Since(at).Milliseconds(), 0}
	var packets []string
	if sent == 0 {
		packets = regionalFiles(t, dir, "out/*.*")
		if role == "edge" || role == "primary" || role == "standby" {
			packets = regionalFiles(t, dir, "*/out/*.*")
		}
		for _, f := range packets {
			if !strings.HasSuffix(f, ".batch") && !strings.HasSuffix(f, ".proof") {
				continue
			}
			info, err := os.Stat(f)
			if err != nil {
				t.Fatal(err)
			}
			sent += info.Size()
		}
	}
	if sent <= 0 {
		t.Fatal("network meter")
	}
	if len(packets) == 0 {
		t.Logf("REGIONAL site=%s sent=%d webMs=%d", role, sent, active["web"].Running)
		if os.Getenv("MATRIX_AUDIT_WAN_DIR") != "" {
			for name, x := range active {
				t.Logf("WAN component=%s cpuNs=%d activeMs=%d byteMs=%d", name, x.CPU, x.Running, x.Storage)
			}
		}
	} else {
		t.Logf("REGIONAL site=%s packets=%d sent=%d webMs=%d", role, len(packets), sent, active["web"].Running)
	}
	writeProtectedFile(t, dir, "usage.json", encodeTrial(t, map[string]any{"side": role, "active": active, "warm": warm, "sentBytes": sent}))
}

func exerciseRegional(t *testing.T, ctx context.Context, root, dir string, team serviceTeam, address url.URL, paas string, runtime managedProductRuntime) []string {
	type doc = map[string]any
	role := os.Getenv("MATRIX_REGIONAL_SIDE")
	scenario := os.Getenv("MATRIX_REGIONAL_SCENARIO")
	if scenario == "recovery" {
		return exerciseProtection(t, ctx, root, dir, team, address, paas, runtime)
	}
	if (scenario != "planned" && scenario != "failover") || (role != "source" && role != "target") || !filepath.IsAbs(dir) || auditExperiment() != "shared" {
		t.Fatal("invalid regional gate")
	}
	read := func(name string) string {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(name)
		}
		return strings.TrimSpace(string(b))
	}
	shared := read("binding-key")
	if len(shared) != 64 {
		t.Fatal("transport key")
	}
	cluster := openSearchTrial(t, ctx, &team, paas, runtime)
	binary := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-business-audit", "./app/service/businessaudit/cmd/matrix-business-audit")
	meter := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	collect := ledgerAndELK(t, ctx, team, address, meter)
	db, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("ledger connection")
	}
	defer db.Close(ctx)
	index := "matrix-" + sharedID("index")[:24] + "-events"
	projection, deny, writer, secrets := regionalProjection(t, cluster, index)
	secrets = append(secrets, shared)
	source := "contracts"
	reservation, revision := sharedID("seat"), sharedID("plan")
	link := doc{"from": doc{"host": read("source-id"), "region": "origin-zone"}, "to": doc{"host": read("target-id"), "region": "destination-zone"}, "directory": dir, "key": shared}
	startApp := func(command string, env []string) *childProcess {
		cmd := exec.CommandContext(ctx, binary)
		if command != "" {
			cmd.Args = append(cmd.Args, command)
		}
		cmd.Env = env
		child := startChildCommand(t, cmd)
		t.Cleanup(child.stop)
		return child
	}
	config := func(data any) string {
		return "MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + writeProtectedFile(t, t.TempDir(), "regional-config", encodeTrial(t, data))
	}
	signal := func(name string) { writeProtectedFile(t, dir, name, []byte("ready")) }
	received := func(name string) bool { _, e := os.Stat(filepath.Join(dir, name)); return e == nil }
	if role == "target" {
		// Reject the first attempt with a real ELK permission mismatch.
		cluster.grantIndex(t, "regional-add", writer, index, "read")
		env := []string{config(doc{"from": standbyPool, "to": "business-audit", "reservation": reservation, "source": source, "revision": revision, "space": regionalSpace, "projection": projection, "link": link})}
		signal("target-ready")
		awaitRegional(t, nil, func() bool { return received("source-ready") })
		begin := collect()
		at := time.Now()
		child := startApp("receive", env)
		awaitRegional(t, child, func() bool { return len(regionalFiles(t, dir, "out/*.proof")) >= 1 })
		cluster.grantIndex(t, "regional-add", writer, index, "create_doc")
		signal("restored")
		awaitRegional(t, child, func() bool { return received("verified") })
		deny()
		var count struct{ Count int }
		if json.Unmarshal(cluster.native(t, "GET", cluster.es, "/"+index+"/_count", nil), &count) != nil || count.Count != regionalWrites+1 {
			t.Fatal("target not complete", count.Count)
		}
		t.Logf("REGIONAL target searchable=%d foreign=denied", count.Count)
		accountRegional(t, dir, role, team, begin, collect(), child, at)
		return secrets
	}
	login, password := "regional_runtime", testSecret()
	if _, err := db.Exec(ctx, "CREATE ROLE "+login+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal("workspace role")
	}
	dsn := address
	dsn.User = url.UserPassword(login, password)
	credential := testSecret()
	secrets = append(secrets, credential, password)
	plan := doc{"revision": revision, "tier": "professional", "maxPending": 4096, "retentionDays": 30, "eventsPerDay": 4096, "eventsPerSecond": 512, "concurrentQueries": 8, "maxExport": 0, "maxEventBytes": 1024}
	ws := doc{"id": regionalSpace, "projection": projection, "dsn": dsn.String(), "plan": plan, "sources": []any{doc{"id": source, "credential": credential, "audience": "business-audit-ingest", "expiresAt": time.Now().Add(time.Hour), "actions": []string{"contract.approved"}}}, "relocation": doc{"from": standbyPool, "to": "business-audit", "reservation": reservation, "link": link}}
	common := []string{config(doc{"workspaces": []any{ws}}), "MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + t.TempDir()}
	admin := append(slices.Clone(common), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE="+writeProtectedFile(t, t.TempDir(), "admin", []byte(address.String())))
	op := func(command string, body []byte) string {
		cmd := exec.CommandContext(ctx, binary, command)
		cmd.Env = admin
		cmd.Stdin = bytes.NewReader(body)
		b, e := cmd.Output()
		if e != nil {
			t.Fatal("operator", command, e)
		}
		return strings.TrimSpace(string(b))
	}
	op("provision", nil)
	route := op("route", nil)
	basis := regionalQuote(t, ctx, root, dir, route)
	cert, private, trust := trialTLS(t)
	addr := freeAddress(t)
	env := append(slices.Clone(common), "MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS="+addr, "MATRIX_BUSINESS_AUDIT_TLS_KEY_FILE="+writeProtectedFile(t, t.TempDir(), "key", private), "MATRIX_BUSINESS_AUDIT_TLS_CERT_FILE="+writeProtectedFile(t, t.TempDir(), "cert", cert))
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}}}
	defer client.CloseIdleConnections()
	api := trialAPI{endpoint: "https://" + addr, client: client}
	signal("source-ready")
	awaitRegional(t, nil, func() bool { return received("target-ready") })
	begin := collect()
	at := time.Now()
	child := startApp("", env)
	awaitRegional(t, child, func() bool {
		resp, e := client.Get(api.endpoint + "/ready")
		if e != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 204
	})
	v := auditSubscriber{source: credential, capacity: 4096, space: regionalSpace, tier: "professional", revision: revision, index: index}
	api.pulse(t, v, 1)
	awaitRegional(t, child, func() bool { return pendingRegional(t, api, credential) == 0 })
	api.call(t, testSecret(), "usage", nil, 403)
	decide := func(epoch int) string {
		return op("relocate", encodeTrial(t, doc{"route": route, "basis": basis, "from": standbyPool, "to": "business-audit", "reservation": reservation, "revision": revision, "epoch": epoch}))
	}
	campaign := startRegionalLoad(t, ctx, api, credential)
	defer campaign.cancel()
	awaitRegional(t, child, func() bool { return campaign.accepted.Load() >= 64 })
	rollback := time.Now()
	if decide(31) != "aborted" || decide(31) != "aborted" {
		t.Fatal("target rejection was not durable")
	}
	rollbackDuration := time.Since(rollback)
	awaitRegional(t, child, func() bool { return received("restored") })
	deny()
	cluster.native(t, "POST", cluster.es, "/"+index+"/_refresh", nil)
	var old struct{ Count int64 }
	if json.Unmarshal(cluster.native(t, "GET", cluster.es, "/"+index+"/_count", nil), &old) != nil || old.Count < 1 {
		t.Fatal("rollback lost source")
	}
	t.Logf("REGIONAL rollback=retained ms=%d local=%d writes=%d", rollbackDuration.Milliseconds(), old.Count, campaign.accepted.Load())
	var es string
	for _, p := range team.stack {
		if p.runtimeDirectory == "managed-elasticsearch" {
			es = saashosting.Docker(t, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project="+localcontainer.ProjectName(p.tenantID, p.installationID), "--filter", "label=com.docker.compose.service=elasticsearch")
		}
	}
	if len(es) != 64 {
		t.Fatal("source ES identity")
	}
	func() {
		started := time.Now()
		if scenario == "failover" {
			saashosting.Docker(t, "pause", es)
			defer saashosting.Docker(t, "unpause", es)
			check := &http.Client{Timeout: time.Second}
			if res, e := check.Get(cluster.es); e == nil {
				res.Body.Close()
				t.Fatal("source still reachable")
			}
		}
		before := campaign.accepted.Load()
		result := decide(33)
		cutDuration := time.Since(started)
		if result != "committed" || decide(33) != "committed" {
			t.Fatal("regional failover")
		}
		successes := campaign.accepted.Load()
		if successes <= before || successes >= regionalWrites {
			t.Fatal("cutover outside active traffic", before, successes)
		}
		t.Logf("REGIONAL mode=%s cutoverMs=%d writesDuring=%d writesAtCut=%d pending=%d", scenario, cutDuration.Milliseconds(), successes-before, successes, pendingRegional(t, api, credential))
	}()
	<-campaign.done
	awaitRegional(t, child, func() bool { return pendingRegional(t, api, credential) == 0 })
	lag := time.Since(campaign.ended)
	campaign.finish(t)
	api.auditUsage(t, v, regionalWrites+1)
	verifyRegionalLedger(t, ctx, db, regionalWrites+1)
	t.Logf("REGIONAL consistency=verified rows=%d lagAfterLastWriteMs=%d", regionalWrites+1, lag.Milliseconds())
	deny()
	signal("verified")
	accountRegional(t, dir, role, team, begin, collect(), child, at)
	return secrets
}

func sharedID(s string) string {
	h := sha256.Sum256([]byte(os.Getenv("MATRIX_REGIONAL_TRIAL_ID") + "/" + s))
	return hex.EncodeToString(h[:])
}

func ledgerAndELK(t *testing.T, ctx context.Context, team serviceTeam, address url.URL, meter string) func() regionalSnapshot {
	key := testSecret()
	conn, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("meter login")
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "CREATE ROLE commerce_meter LOGIN PASSWORD '"+key+"'"); err != nil {
		t.Fatal("meter create")
	}
	address.User = url.UserPassword("commerce_meter", key)
	sample := trialMeter(t, ctx, meter, "", address.String(), team)
	return func() regionalSnapshot {
		var out regionalSnapshot
		if json.Unmarshal(sample(), &out) != nil || len(out) != 1+len(team.stack) {
			t.Fatal("regional meters")
		}
		return out
	}
}

func pendingRegional(t *testing.T, api trialAPI, key string) int {
	var state struct{ Pending int }
	if json.Unmarshal(api.call(t, key, "usage", nil, 200), &state) != nil {
		t.Fatal("usage")
	}
	return state.Pending
}

func verifyRegionalLedger(t *testing.T, ctx context.Context, c *pgx.Conn, want int) {
	d := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
	var n, unique, broken int
	if err := c.QueryRow(ctx, "SELECT count(*),count(distinct event_id),count(*) filter(where seq<>pos OR prev<>expected) FROM (SELECT seq,event_id,row_number() OVER (ORDER BY seq) pos,receipt->>'previousDigest' prev,coalesce(lag(digest) OVER (ORDER BY seq),'') expected FROM audit_"+hex.EncodeToString(d[:12])+".evidence) a").Scan(&n, &unique, &broken); err != nil || n != want || unique != want || broken != 0 {
		t.Fatal("ledger continuity", err, n, unique, broken)
	}
}

type regionalLoad struct {
	accepted, errors atomic.Int64
	cancel           context.CancelFunc
	done, stopped    chan struct{}
	probes           int
	gap              time.Duration
	started, ended   time.Time
	latencies        []time.Duration
}

func startRegionalLoad(t *testing.T, ctx context.Context, api trialAPI, key string) *regionalLoad {
	ctx, cancel := context.WithCancel(ctx)
	load := &regionalLoad{cancel: cancel, done: make(chan struct{}), stopped: make(chan struct{}), started: time.Now(), latencies: make([]time.Duration, regionalWrites)}
	reference := api.call(t, key, "receipts/event-001", nil, 200)
	request := func(method, path string, data []byte) ([]byte, bool) {
		r, e := http.NewRequestWithContext(ctx, method, api.endpoint+"/v1/"+path, bytes.NewReader(data))
		if e != nil {
			return nil, false
		}
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Content-Type", "application/json")
		res, e := api.client.Do(r)
		if e != nil {
			return nil, false
		}
		defer res.Body.Close()
		out, e := io.ReadAll(io.LimitReader(res.Body, 8192))
		return out, e == nil && res.StatusCode == 200
	}
	go func() {
		defer close(load.stopped)
		last := time.Now()
		for ctx.Err() == nil {
			b, ok := request("GET", "receipts/event-001", nil)
			if ctx.Err() != nil {
				return
			}
			if !ok || !bytes.Equal(reference, b) {
				load.errors.Add(1)
			} else {
				load.probes++
				load.gap = max(load.gap, time.Since(last))
				last = time.Now()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	go func() {
		defer close(load.done)
		var seq sync.Map
		const parallel = 32
		var workers sync.WaitGroup
		for worker := range parallel {
			workers.Go(func() {
				for i := worker; i < regionalWrites; i += parallel {
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Until(load.started.Add(time.Duration(i/parallel) * 800 * time.Millisecond))):
					}
					id := fmt.Sprintf("job-%05d", i)
					event, _ := json.Marshal(map[string]string{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actorRef": "clerk", "action": "contract.approved", "targetRef": "invoice", "outcome": "success", "correlationId": id})
					start := time.Now()
					b, ok := request("POST", "events", event)
					load.latencies[i] = time.Since(start)
					var receipt struct {
						Sequence           int
						EventID, Workspace string
					}
					if !ok || json.Unmarshal(b, &receipt) != nil || receipt.EventID != id || receipt.Workspace != regionalSpace || receipt.Sequence < 2 || receipt.Sequence > regionalWrites+1 {
						load.errors.Add(1)
						continue
					}
					if _, dup := seq.LoadOrStore(receipt.Sequence, true); dup {
						load.errors.Add(1)
						continue
					}
					if worker == 0 {
						again, ok := request("POST", "events", event)
						if !ok || !bytes.Equal(again, b) {
							load.errors.Add(1)
						}
					}
					load.accepted.Add(1)
				}
			})
		}
		workers.Wait()
		load.ended = time.Now()
	}()
	return load
}

func (c *regionalLoad) finish(t *testing.T) {
	c.cancel()
	<-c.stopped
	slices.Sort(c.latencies)
	t.Logf("REGIONAL writers=32 submitted=%d retries=%d accepted=%d probes=%d errors=%d maxProbeGapMs=%d elapsed=%.3f p99Ms=%d maxWriteMs=%d", regionalWrites, regionalWrites/32, c.accepted.Load(), c.probes, c.errors.Load(), c.gap.Milliseconds(), c.ended.Sub(c.started).Seconds(), c.latencies[len(c.latencies)*99/100].Milliseconds(), c.latencies[len(c.latencies)-1].Milliseconds())
	if c.accepted.Load() != regionalWrites || c.errors.Load() != 0 || c.probes == 0 {
		t.Fatal("business interruption")
	}
}

func regionalQuote(t *testing.T, ctx context.Context, root, dir, route string) string {
	type doc = map[string]any
	if len(route) != 64 {
		t.Fatal("approved route")
	}
	rate := func(minor, block int64) doc {
		return doc{"version": "regional-trial-v1", "minor": minor, "block": block}
	}
	costs := map[string]int64{"web": 3, "postgres": 2, "elasticsearch": 8, "logstash": 5, "kibana": 4}
	running := doc{}
	mode := os.Getenv("MATRIX_AUDIT_SEGMENT_TRIAL")
	wan := os.Getenv("MATRIX_AUDIT_WAN_DIR") != ""
	// Reserve the same active capacity per million, but pay for warm-up
	// once per continuous installation. Lock the quote before traffic.
	volume := int64(1_000_000)
	if wan {
		v, _ := readTopology(t)
		volume = max(volume, int64(v.Writes))
	}
	reserve := func(perMillion int64) int64 { return (perMillion*volume + 999999) / 1000000 }
	protected := wan || os.Getenv("MATRIX_REGIONAL_SCENARIO") == "recovery" || mode != ""
	seconds, cpu := int64(180000), int64(45000000000)
	if protected {
		seconds, cpu = 420000, 85000000000
	}
	effort := func(warm bool) doc {
		result := doc{}
		seconds, cpu := seconds, cpu
		storage := int64(1 << 27)
		if wan && !warm {
			seconds, cpu, storage = reserve(2400000), reserve(700000000000), reserve(3<<30)
		}
		for k, price := range costs {
			if warm && k == "web" {
				continue
			}
			running[k] = rate(price, 36000000)
			u := doc{"cpuNs": cpu, "runningMs": seconds}
			if k == "postgres" {
				u["byteMs"] = storage * seconds
			}
			result[k] = u
		}
		return result
	}
	source := doc{"route": route, "side": "source", "active": effort(false), "sentBytes": 16 << 20}
	target := doc{"route": route, "side": "target", "active": effort(false), "warm": effort(true), "sentBytes": 8192}
	terms := doc{"currency": "CNY", "route": route, "targetBps": 3000, "budgetMinor": 5, "minimumMinor": 0, "plan": []doc{source, target}, "tariff": doc{"cpu": rate(6, time.Hour.Nanoseconds()), "egress": rate(50, 1<<30), "storage": rate(25, (1<<30)*int64(744*3600000)), "running": running}}
	if protected {
		source["side"], source["warm"], source["sentBytes"] = "primary", effort(true), 16384
		target["side"], target["sentBytes"] = "standby", 16384
		active, warm := effort(false), effort(true)
		for _, k := range []string{"elasticsearch", "logstash", "kibana"} {
			delete(active, k)
			delete(warm, k)
		}
		edge := doc{"route": route, "side": "edge", "active": active, "warm": warm, "sentBytes": 112 << 20}
		if mode == "compare" || mode == "extended" {
			// Reserve a per-voter network allowance before any traffic or election.
			bytes := int64(3 << 20)
			if mode == "extended" {
				bytes = 7 << 20
			}
			for _, site := range []doc{source, target, edge} {
				site["sentBytes"] = bytes
			}
		}
		terms["tariff"].(doc)["protection"] = true
		terms["budgetMinor"] = 16
		if wan {
			terms["budgetMinor"] = reserve(150)
			for _, v := range []doc{source, target, edge} {
				// The three voters share a 192 MiB forecast per million events.
				v["sentBytes"] = reserve(64 << 20)
			}
		}
		terms["plan"] = []doc{source, target, edge}
	}
	binary := buildAuthorityBinary(t, ctx, root, dir, "matrix-commerce", "./app/service/commerce/cmd/matrix-commerce")
	file := writeProtectedFile(t, dir, "fees.json", encodeTrial(t, terms))
	cmd := exec.CommandContext(ctx, binary, "migration-cost")
	cmd.Env = []string{"MATRIX_COMMERCE_MIGRATION_FILE=" + file}
	data, err := cmd.Output()
	var result struct {
		Basis                   string
		QuoteMinor              int
		OverBudget, BelowTarget bool
	}
	if err != nil || json.Unmarshal(data, &result) != nil || len(result.Basis) != 64 || result.BelowTarget || result.OverBudget || result.QuoteMinor < 1 {
		t.Fatal("quote", err)
	}
	writeProtectedFile(t, dir, "quote.json", data)
	t.Logf("REGIONAL quotedBeforeMigrationFen=%d", result.QuoteMinor)
	return result.Basis
}

func regionalProjection(t *testing.T, cluster trialSearch, index string) (map[string]any, func(), string, []string) {
	type doc = map[string]any
	peer := "matrix-" + sharedID("peer")[:24] + "-events"
	for _, id := range []string{index, peer} {
		cluster.native(t, "PUT", cluster.es, "/"+id, doc{"settings": map[string]int{"number_of_shards": 1, "number_of_replicas": 0}, "mappings": doc{"dynamic": false, "properties": doc{"submission": doc{"properties": doc{"record": doc{"type": "flattened"}, "documentId": doc{"type": "keyword"}}}}}})
	}
	cluster.views(t, []auditSubscriber{{tier: "regional", index: index}})
	key, transit, writer, reader, foreign := testSecret(), testSecret(), testSecret(), testSecret(), testSecret()
	secrets := []string{cluster.writer, cluster.admin, key, transit, writer, reader, foreign}
	add := cluster.grantIndex(t, "regional-add", writer, index, "create_doc")
	check := cluster.grantIndex(t, "regional-read", reader, index, "read")
	cluster.grantIndex(t, "regional-peer", foreign, peer, "read")
	deny := func() {
		cluster.restricted(t, "GET", "/"+index+"/_search", "regional-peer", foreign, nil, 403)
		cluster.restricted(t, "GET", "/"+peer+"/_search", "regional-read", reader, nil, 403)
		cluster.restricted(t, "PUT", "/"+peer+"/_create/attempt", "regional-add", writer, doc{"test": "rejected"}, 403)
	}
	deny()
	projection := doc{"index": index, "search": cluster.es, "input": cluster.ls, "ingest": doc{"username": "matrix", "password": cluster.writer}, "verify": check, "shared": doc{"space": regionalSpace, "key": key, "append": add, "transit": cluster.index, "transfer": cluster.grantIndex(t, "regional-transfer", transit, cluster.index, "read", "delete")}}

	return projection, deny, writer, secrets
}
