package authorityprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/test/saashosting"
)

// Independent experiments keep the shared and dedicated installations on
// separate team accounts. The elasticity trial runs two stacks together.
func auditExperiment() string { return os.Getenv("MATRIX_AUDIT_TIERS") }

const (
	settleMinutes = 3
	warmMinutes   = 3
	billedMinutes = 5
	steadySeconds = billedMinutes * 60
)

func configureAuditStudy(t *testing.T, root string, study, pricing map[string]any, buyer, other trialParty) {
	raw, err := os.ReadFile(filepath.Join(root, "app", "service", "businessaudit", "testdata", "trial-pricing.json"))
	if err != nil || !json.Valid(raw) {
		t.Fatal("trial internal pricing")
	}
	pricing["business-audit"] = json.RawMessage(raw)
	quoted := func(tier string) string {
		if placementTrial() {
			return "trial-business-audit"
		}
		return "audit-" + tier
	}
	study["scope"].(map[string]any)["seconds"] = steadySeconds
	switch auditExperiment() {
	case "shared":
		delete(study, "buyer")
		delete(study, "quote")
		study["dimension"] = "eventsPerDay"
		if poolTrial() != "" {
			study["capacity"] = map[string]any{"maxMembers": 2, "limits": map[string]int{"eventsPerDay": 24, "eventsPerSecond": 6, "concurrentQueries": 3}}
			return
		}
		study["pool"] = []map[string]string{{"id": "basic", "buyer": buyer.account, "quote": quoted("basic")}, {"id": "professional", "buyer": other.account, "quote": quoted("professional")}}
	case "enterprise":
		study["quote"] = quoted("enterprise")
	default:
		t.Fatal("unknown experiment")
	}
}

type auditSubscriber struct {
	reservation                                                                         string
	tier, space, source, role, password, verify, appendKey, encryption, index, revision string
	plan                                                                                json.RawMessage
	capacity, monthly                                                                   int
}

func (c *commercialTrial) selectTier(t *testing.T, tier string, scale int, buyer, other trialParty) auditSubscriber {
	t.Helper()
	size := 8 << scale
	v := auditSubscriber{tier: tier, space: "company-" + tier, role: "audit_" + tier, password: testSecret(), source: testSecret(), verify: testSecret(), capacity: size}
	if placementTrial() {
		line, ok := c.plans[tier]
		if !ok || line.Profile != tier {
			t.Fatal("unconfirmed tier", tier)
		}
		v.plan, v.revision, v.monthly = line.Parameters, line.Revision, line.Price
		return v
	}
	req := map[string]any{"product": "business-audit", "revision": "audit-tiers-v1", "region": "local-primary", "currency": "CNY", "isolation": "workspace", "mode": "preset", "profile": tier,
		"needs": map[string]int{"eventsPerDay": size, "eventsPerSecond": 2 << scale, "retentionDays": 30 * (scale + 1), "maxPending": size, "maxEventBytes": 1024, "maxExport": 0, "concurrentQueries": 1 << scale}}
	var options []struct {
		Fingerprint, Profile        string
		TotalMinor, AdjustmentMinor int
	}
	if json.Unmarshal(c.api.call(t, buyer.key, "evaluations", req, 200), &options) != nil || len(options) != 1 || options[0].Profile != tier || options[0].TotalMinor != []int{2500, 4800, 9300}[scale] || options[0].AdjustmentMinor != []int{100, 0, 0}[scale] {
		t.Fatal("protected customer price", tier, options)
	}
	v.revision = options[0].Fingerprint
	v.monthly = options[0].TotalMinor
	number := "audit-" + tier
	snapshot := c.api.call(t, buyer.key, "quotes", map[string]any{"id": number, "request": req, "fingerprint": v.revision}, 200)
	for _, private := range []string{"forecastMinor", "targetBps", "budgetMinor", "costNano", "chargesNano"} {
		if bytes.Contains(snapshot, []byte(private)) {
			t.Fatal("finance data in quotation")
		}
	}
	c.api.call(t, other.key, "quotes/"+number, nil, 404)
	var ack struct{ Parameters json.RawMessage }
	var plan struct {
		Tier, Revision string
		EventsPerDay   int
	}
	if json.Unmarshal(c.api.call(t, buyer.key, "quotes/"+number+"/confirm", map[string]string{"fingerprint": v.revision}, 200), &ack) != nil || json.Unmarshal(ack.Parameters, &plan) != nil || plan.Revision != v.revision || plan.Tier != v.tier || plan.EventsPerDay != size {
		t.Fatal("tier handoff")
	}
	v.plan = ack.Parameters
	t.Logf("confirmed %s capacity=%d monthlyFen=%d adjustmentFen=%d", tier, size, v.monthly, options[0].AdjustmentMinor)
	return v
}

func (p trialSearch) grantIndex(t *testing.T, name, key, index string, privileges ...string) map[string]string {
	p.native(t, "PUT", p.es, "/_security/role/"+name, map[string]any{"indices": []any{map[string]any{"names": []string{index}, "privileges": privileges}}})
	p.native(t, "PUT", p.es, "/_security/user/"+name, map[string]any{"password": key, "roles": []string{name}})
	return map[string]string{"username": name, "password": key}
}

func (p trialSearch) restricted(t *testing.T, method, path, login, key string, body any, want int) {
	var data []byte
	if body != nil {
		data = encodeTrial(t, body)
	}
	req, err := http.NewRequest(method, p.es+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal("request")
	}
	req.SetBasicAuth(login, key)
	req.Header.Set("Content-type", "application/json")
	client := newProcessHTTPClient()
	client.Timeout = 8 * time.Second
	defer client.CloseIdleConnections()
	res, err := client.Do(req)
	if err != nil {
		t.Fatal("role verification")
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		t.Fatal("scope of index role", method, want, res.StatusCode)
	}
}

func (p trialSearch) views(t *testing.T, subscribers []auditSubscriber) {
	for _, v := range subscribers {
		var view, read struct {
			Data struct{ ID, Title string } `json:"data_view"`
		}
		payload := map[string]any{"data_view": map[string]string{"name": "audit-" + v.tier, "title": v.index}}
		if json.Unmarshal(p.native(t, "POST", p.kb, "/api/data_views/data_view", payload), &view) != nil || view.Data.ID == "" ||
			json.Unmarshal(p.native(t, "GET", p.kb, "/api/data_views/data_view/"+view.Data.ID, nil), &read) != nil || read.Data != view.Data || read.Data.Title != v.index {
			t.Fatal("invalid data view", v.tier)
		}
	}
}

func exerciseAuditTiers(t *testing.T, ctx context.Context, root, dir string, team serviceTeam, address url.URL, c *commercialTrial, paas string, runtime managedProductRuntime) []string {
	t.Helper()
	var tenants []auditSubscriber
	shared := auditExperiment() == "shared"
	if shared {
		if poolTrial() == "professional" {
			tenants = []auditSubscriber{c.selectTier(t, "professional", 1, c.buyer, c.other)}
		} else {
			tenants = []auditSubscriber{c.selectTier(t, "basic", 0, c.buyer, c.other)}
			if twoSharedBuyers() {
				tenants = append(tenants, c.selectTier(t, "professional", 1, c.other, c.buyer))
			}
		}
	} else {
		tenants = []auditSubscriber{c.selectTier(t, "enterprise", 2, c.buyer, c.other)}
	}
	cluster := openSearchTrial(t, ctx, &team, paas, runtime)
	return hostAudit(t, ctx, root, dir, team, address, c, tenants, cluster, func(h *auditHost) {
		runTierTraffic(t, h.api, tenants, h.collect, cluster, team, c)
	})
}

type auditHost struct {
	moved    *auditHost
	resident func() json.RawMessage
	team     serviceTeam
	api      trialAPI
	tenants  []auditSubscriber
	collect  func() json.RawMessage
	cluster  trialSearch
	sent     map[string]int
	close    func(auditSubscriber)
}

func hostAudit(t *testing.T, ctx context.Context, root, dir string, team serviceTeam, address url.URL, c *commercialTrial, tenants []auditSubscriber, cluster trialSearch, exercise func(*auditHost)) []string {
	shared := auditExperiment() == "shared"
	binary := buildAuthorityBinary(t, ctx, root, dir, "matrix-business-audit", "./app/service/businessaudit/cmd/matrix-business-audit")
	image := trialImage(t, ctx, root, "businessaudit", "business-audit")
	meter := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	db, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("trial PostgreSQL")
	}
	defer db.Close(ctx)
	cert, private, trust := trialTLS(t)
	pair, err := tls.X509KeyPair(cert, private)
	if err != nil {
		t.Fatal("tls")
	}
	search, input := trialRelay(t, team.resource.tenantID, cluster.es, pair), trialRelay(t, team.resource.tenantID, cluster.ls, pair)
	meterKey := testSecret()
	credentials := []string{cluster.admin, cluster.writer, meterKey}
	login := func(name, key string) string {
		if _, err := db.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" LOGIN PASSWORD '"+key+"'"); err != nil {
			t.Fatal("create runtime login")
		}
		dsn := address
		dsn.User = url.UserPassword(name, key)
		if name != "commerce_meter" {
			dsn.Host = trialGateway(t, team.resource.tenantID, address.Host)
		}
		return dsn.String()
	}
	meterDB := team.reserveMeter
	if meterDB == "" {
		meterDB = login("commerce_meter", meterKey)
	}
	var transfer map[string]string
	if shared {
		key := testSecret()
		credentials = append(credentials, key)
		transfer = cluster.grantIndex(t, "sealed-transfer", key, cluster.index, "read", "delete")
	}
	var workspaces []any
	for i := range tenants {
		v := &tenants[i]
		v.index = cluster.index
		projection := map[string]any{"input": input, "search": search, "ingest": map[string]string{"username": "matrix", "password": cluster.writer}}
		if shared {
			v.index = "matrix-" + testSecret()[:24] + "-events"
			cluster.native(t, "PUT", cluster.es, "/"+v.index, map[string]any{"settings": map[string]int{"number_of_shards": 1, "number_of_replicas": 0}, "mappings": map[string]any{"dynamic": false, "properties": map[string]any{"submission": map[string]any{"properties": map[string]any{"record": map[string]string{"type": "flattened"}, "documentId": map[string]string{"type": "keyword"}}}}}})
			v.appendKey, v.encryption = testSecret(), testSecret()
			writer := cluster.grantIndex(t, "add-"+v.tier, v.appendKey, v.index, "create_doc")
			projection["shared"] = map[string]any{"space": v.space, "transit": cluster.index, "transfer": transfer, "key": v.encryption, "append": writer}
			credentials = append(credentials, v.appendKey, v.encryption)
		}
		projection["index"] = v.index
		projection["verify"] = cluster.grantIndex(t, "read-"+v.tier, v.verify, v.index, "read")
		credentials = append(credentials, v.source, v.password, v.verify)
		ws := map[string]any{"id": v.space, "dsn": login(v.role, v.password), "plan": v.plan, "projection": projection,
			"sources": []any{map[string]any{"id": "contracts", "credential": v.source, "audience": "business-audit-ingest", "expiresAt": time.Now().Add(time.Hour), "actions": []string{"contract.approved"}}}}
		if c.transfer != nil {
			credentials = append(credentials, c.transfer.prepare(t, c, ws, team.resource.tenantID, pair, v)...)
		}
		workspaces = append(workspaces, ws)
	}
	cluster.views(t, tenants)
	files := map[string][]byte{"config": encodeTrial(t, map[string]any{"workspaces": workspaces}), "cert": cert, "private": private}
	policyDir := t.TempDir()
	cmd := exec.CommandContext(ctx, binary, "provision")
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE=" + writeProtectedFile(t, dir, "tier-admin", []byte(address.String())),
		"MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + policyDir, "MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + writeProtectedFile(t, dir, "tier-config", files["config"])}
	if err := cmd.Run(); err != nil {
		t.Fatal("provision tier workspaces", err)
	}
	if c.transfer != nil {
		c.transfer.route = map[string]string{"config": filepath.Join(dir, "tier-config"), "directory": policyDir, "dsnFile": filepath.Join(dir, "tier-admin"), "target": "business-audit", "reservation": tenants[0].reservation}
	}
	settings := map[string]string{"MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS": ":8443", "SSL_CERT_FILE": "/run/secrets/cert"}
	for i, v := range tenants {
		id := sha256.Sum256([]byte("business-audit/v1/" + v.space))
		schema := "audit_" + hex.EncodeToString(id[:12])
		policy := schema + ".json"
		settings[[]string{"TEST_POLICY_NAME", "TEST_SECOND_POLICY"}[i]] = policy
		raw, err := os.ReadFile(filepath.Join(policyDir, policy))
		if err != nil {
			t.Fatal("workspace policy")
		}
		files[[]string{"terms", "second"}[i]] = raw
		if shared {
			cluster.restricted(t, "GET", "/"+cluster.index+"/_search", "read-"+v.tier, v.verify, nil, 403)
		}
		if len(tenants) > 1 {
			peer := tenants[1-i]
			var allowed bool
			if db.QueryRow(ctx, "select has_schema_privilege($1,$2,'usage')", peer.role, schema).Scan(&allowed) != nil || allowed {
				t.Fatal("cross-schema grant")
			}
			cluster.restricted(t, "GET", "/"+v.index+"/_search", "read-"+peer.tier, peer.verify, nil, 403)
			cluster.restricted(t, "PUT", "/"+v.index+"/_create/probe", "add-"+peer.tier, peer.appendKey, map[string]string{"probe": "wrong"}, 403)
			cluster.restricted(t, "DELETE", "/"+v.index, "add-"+peer.tier, peer.appendKey, nil, 403)
		}
	}
	client := newProcessHTTPClient()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}
	defer client.CloseIdleConnections()
	saashosting.Exercise(t, ctx, team.resource.tenantID, image, settings, files, func(base, _ string) {
		api := trialAPI{endpoint: base, client: client}
		for n := 0; ; n++ {
			if res, err := client.Get(base + "/ready"); err == nil {
				res.Body.Close()
				if res.StatusCode == 204 {
					break
				}
			}
			if n >= 140 {
				t.Fatal("audit runtime readiness")
			}
			time.Sleep(125 * time.Millisecond)
		}
		api.call(t, c.buyer.key, "usage", nil, 403)
		for _, v := range tenants {
			api.call(t, v.source, "events", map[string]string{"workspace": "other"}, 400)
			api.call(t, v.source, "usage?workspace=other", nil, 400)
		}
		collect := trialMeter(t, ctx, meter, image, meterDB, team)
		var resident func() json.RawMessage
		if c.transfer != nil {
			home := team
			home.stack = nil
			resident = trialMeter(t, ctx, meter, image, meterDB, home)
		}
		exercise(&auditHost{resident: resident, team: team, api: api, tenants: tenants, collect: collect, cluster: cluster, sent: map[string]int{}, close: func(v auditSubscriber) {
			input := encodeTrial(t, map[string]any{"space": v.space, "expectedGeneration": 1, "reference": "offboard-" + v.tier, "action": "close"})
			op := exec.CommandContext(ctx, binary, "subscription", v.space)
			op.Env = append(cmd.Env, "MATRIX_BUSINESS_AUDIT_CHANGE_FILE="+writeProtectedFile(t, t.TempDir(), "change", input))
			out, err := op.Output()
			var result struct {
				State       string
				RetainUntil time.Time
			}
			if err != nil || json.Unmarshal(out, &result) != nil || result.State != "closed" || !result.RetainUntil.After(time.Now()) {
				t.Fatal("retaining subscription close", err)
			}
		}})
	})
	return credentials
}

func (api trialAPI) auditUsage(t *testing.T, v auditSubscriber, expected int) {
	var state struct {
		Accepted, ConfirmedThrough, Pending int
		Plan                                struct{ Tier, Revision string }
	}
	if json.Unmarshal(api.call(t, v.source, "usage", nil, 200), &state) != nil || state.Plan.Tier != v.tier || state.Plan.Revision != v.revision || state.Accepted != expected || state.Pending != 0 || state.ConfirmedThrough != expected {
		t.Fatal("delivery fell behind", v.tier, state.Accepted, state.ConfirmedThrough, state.Pending)
	}
}
func (api trialAPI) pulse(t *testing.T, v auditSubscriber, n int) {
	id := fmt.Sprintf("event-%03d", n)
	event := map[string]string{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339), "actorRef": "clerk-" + v.tier, "action": "contract.approved", "targetRef": "invoice", "outcome": "success", "correlationId": "approve"}
	if n > v.capacity {
		if !bytes.Contains(api.call(t, v.source, "events", event, 429), []byte("daily_limit")) {
			t.Fatal("wrong quota")
		}
		return
	}
	receipt := api.call(t, v.source, "events", event, 200)
	var got struct {
		Workspace, EventID string
		Sequence           int
	}
	if json.Unmarshal(receipt, &got) != nil || got.Workspace != v.space || got.EventID != id || got.Sequence != n || !bytes.Equal(receipt, api.call(t, v.source, "events", event, 200)) || !bytes.Equal(receipt, api.call(t, v.source, "receipts/"+id, nil, 200)) {
		t.Fatal("receipt boundary", v.tier)
	}
}
func runTierTraffic(t *testing.T, api trialAPI, tenants []auditSubscriber, collect func() json.RawMessage, cluster trialSearch, team serviceTeam, c *commercialTrial) {
	sample := func() []json.RawMessage {
		readings := make([]json.RawMessage, len(c.hosts)+1)
		var wg sync.WaitGroup
		for i, h := range c.hosts {
			wg.Add(1)
			go func() { defer wg.Done(); readings[i+1] = h.collect() }()
		}
		readings[0] = collect()
		wg.Wait()
		return readings
	}
	var start time.Time
	var initial, final []json.RawMessage
	var before, after, prev json.RawMessage
	// A ready endpoint can still be doing first-start background work.
	// Use a fixed settling period for both stacks, without selecting a
	// quiet minute retrospectively or spending the daily write allowance.
	ready := time.Now()
	for minute := 1; minute <= settleMinutes; minute++ {
		time.Sleep(time.Until(ready.Add(time.Duration(minute) * time.Minute)))
		for _, v := range tenants {
			api.auditUsage(t, v, 0)
		}
		t.Logf("settled minute %d", minute)
	}
	extra := 0
	if poolTrial() != "" {
		extra = billedMinutes
	}
	sent := make([]int, len(tenants))
	for minute := 0; minute < warmMinutes+billedMinutes+extra; minute++ {
		index := (minute - warmMinutes) % billedMinutes
		base := time.Now()
		if minute >= warmMinutes && index == 0 {
			if minute > warmMinutes {
				c.learn(t, tenants, start, before, after)
			}
			initial = sample()
			before = initial[0]
			prev = before
			start = time.Now().UTC().Truncate(time.Microsecond)
		}
		if minute >= warmMinutes {
			base = start.Add(time.Duration(index) * time.Minute)
		}
		for j := range 8 {
			time.Sleep(time.Until(base.Add(time.Duration(j) * time.Minute / 8)))
			for i, v := range tenants {
				per := v.capacity / (warmMinutes + billedMinutes)
				// Keep the original daily allowance. In a calibration study
				// replay the same three bursts in both five-minute windows.
				if extra != 0 && (minute == 1 || (minute >= warmMinutes && index%2 != 0)) {
					continue
				}
				if j%(8/per) == 0 {
					if len(c.hosts) > 0 {
						h := c.hosts[i]
						entity := []string{"one", "two"}[sent[i]%h.count]
						h.api.call(t, h.key, "enterprises/"+entity, nil, 200)
					}
					sent[i]++
					api.pulse(t, v, sent[i])
					if minute == 0 && j == 0 && i == 0 && len(tenants) > 1 {
						api.call(t, tenants[1].source, "receipts/event-001", nil, 403)
					}
				}
			}
		}
		// Confirm the same workload every minute, without including stack
		// provisioning or the first index creation in the measured series.
		time.Sleep(time.Until(base.Add(58 * time.Second)))
		for i, v := range tenants {
			api.auditUsage(t, v, sent[i])
			if index == billedMinutes-1 && minute >= warmMinutes {
				expected := v.capacity
				if minute < warmMinutes+extra {
					expected = 5 * v.capacity / 8
				}
				if sent[i] != expected {
					t.Fatal("traffic pattern", sent[i], expected)
				}
			}
		}
		time.Sleep(time.Until(base.Add(time.Minute)))
		if minute < warmMinutes {
			t.Logf("warm-up minute %d no backlog", minute+1)
			continue
		}
		final = sample()
		after = final[0]
		type snap map[string]struct {
			CPUNanoseconds int64
			At             time.Time
			Identity       string
		}
		var a, b snap
		if json.Unmarshal(prev, &a) != nil || json.Unmarshal(after, &b) != nil || len(a) != 5 || len(b) != 5 {
			t.Fatal("sample")
		}
		cpu := 0.0
		for k, l := range a {
			r := b[k]
			duration := r.At.Sub(l.At).Seconds()
			if r.Identity != l.Identity || duration < 58 || duration > 62 || r.CPUNanoseconds < l.CPUNanoseconds {
				t.Fatal("unstable resource")
			}
			cpu += float64(r.CPUNanoseconds-l.CPUNanoseconds) * 60 / duration / 1e9
		}
		stage := "steady"
		if minute < warmMinutes+extra {
			stage = "reference"
		}
		t.Logf("%s minute %d totalCPU=%.6f backlog=0", stage, index+1, cpu)
		prev = after
	}
	for i, v := range tenants {
		api.pulse(t, v, v.capacity+1)
		api.auditUsage(t, v, v.capacity)
		cluster.native(t, "POST", cluster.es, "/"+v.index+"/_refresh", nil)
		var docs struct {
			Hits struct {
				Hits []struct {
					Index  string `json:"_index"`
					Source struct {
						Submission struct {
							Record struct {
								Receipt struct{ Workspace string }
								Event   struct{ ActorRef string }
							}
						}
					} `json:"_source"`
				}
			}
		}
		raw := cluster.native(t, "POST", cluster.es, "/"+v.index+"/_search", map[string]int{"size": 64})
		if json.Unmarshal(raw, &docs) != nil || len(docs.Hits.Hits) != v.capacity {
			t.Fatal("indexed quantity", v.tier, len(docs.Hits.Hits))
		}
		for _, entry := range docs.Hits.Hits {
			if entry.Index != v.index || entry.Source.Submission.Record.Receipt.Workspace != v.space || entry.Source.Submission.Record.Event.ActorRef != "clerk-"+v.tier {
				t.Fatal("foreign event")
			}
		}
		cluster.restricted(t, "GET", "/"+v.index+"/_search", "read-"+v.tier, v.verify, nil, 200)
		if len(tenants) > 1 {
			peer := tenants[1-i]
			cluster.restricted(t, "GET", "/"+peer.index+"/_search", "read-"+v.tier, v.verify, nil, 403)
		}
		t.Logf("tier=%s indexed=%d excess=429 replay=stable", v.tier, v.capacity)
	}
	if auditExperiment() == "shared" {
		cluster.native(t, "POST", cluster.es, "/"+cluster.index+"/_refresh", nil)
		var n struct{ Count int }
		if json.Unmarshal(cluster.native(t, "GET", cluster.es, "/"+cluster.index+"/_count", nil), &n) != nil || n.Count != 0 {
			t.Fatal("sealed transit was not drained", n.Count)
		}
	}
	c.verifyTierBill(t, team, tenants, start, before, after)
	for i, h := range c.hosts {
		c.api.call(t, c.finance.key, "studies/"+h.team.center()+"/solution-margin", nil, 422)
		c.verifyMargin(t, h.team, start, initial[i+1], final[i+1], h.revision)
		c.verifyPlacement(t, h, tenants[i].tier, start)
	}
	if poolTrial() != "" {
		c.releasePool(t, tenants, team.credential)
	}
}

func auditRevision(t *testing.T, tenants []auditSubscriber) string {
	if auditExperiment() != "shared" {
		return tenants[0].revision
	}
	var revisions []string
	for _, v := range tenants {
		revisions = append(revisions, v.revision)
	}
	h := sha256.Sum256(encodeTrial(t, revisions))
	return hex.EncodeToString(h[:])
}

func (c *commercialTrial) verifyTierBill(t *testing.T, team serviceTeam, tenants []auditSubscriber, start time.Time, before, after json.RawMessage) {
	path := "studies/business-audit"
	rev := auditRevision(t, tenants)
	body := map[string]any{"before": before, "after": after, "revision": strings.Repeat("a", 64), "start": start}
	c.api.call(t, c.collector.key, path+"/observations", body, 409)
	body["revision"] = rev
	c.api.call(t, c.finance.key, path+"/margin", nil, 422)
	for _, k := range []string{team.credential, c.buyer.key, c.other.key, c.collector.key} {
		c.api.call(t, k, path+"/margin", nil, 403)
	}
	for range 2 {
		c.api.call(t, c.collector.key, path+"/observations", body, 204)
	}
	var bill struct {
		CostNano, RevenueNano, GrossNano, MonthSeconds int64
		Charges                                        []trialCharge
		Portions                                       map[string]struct {
			Profile                                                          string
			MonthlyMinor, CostNano, RevenueNano, GrossNano, GrossBPS, Weight int64
			ChargesNano                                                      map[string]int64
			Pricing                                                          struct {
				TargetBPS, EstimatedMonthlyCostMinor, RecommendedMinimumMinor, BudgetMinor int64
				OverBudget, BelowTarget                                                    bool
			}
		}
	}
	if json.Unmarshal(c.api.call(t, c.finance.key, path+"/margin", nil, 200), &bill) != nil || len(bill.Portions) != len(tenants) || len(bill.Charges) != 11 {
		t.Fatal("finance report")
	}
	var statement struct {
		Summary    struct{ RuntimeNano int64 }
		Incomplete bool
	}
	if json.Unmarshal(c.api.call(t, team.credential, "costs", nil, 200), &statement) != nil || statement.Incomplete || statement.Summary.RuntimeNano != bill.CostNano {
		t.Fatal("provider balance")
	}
	remaining, income := bill.CostNano, bill.RevenueNano
	for _, v := range tenants {
		id := c.shareKey(v.tier)
		row := bill.Portions[id]
		price := row.Pricing
		amount := int64(0)
		for _, line := range bill.Charges {
			share, ok := row.ChargesNano[line.Meter]
			if !ok || share < 0 {
				t.Fatal("missing charge")
			}
			if len(tenants) == 2 && v.tier == "basic" && share != (line.Nano+1)/3 {
				t.Fatal("allocation differs from reservation")
			}
			amount += share
		}
		n, d := row.CostNano*bill.MonthSeconds, int64(steadySeconds*10000000)
		if row.Profile != v.tier || row.MonthlyMinor != int64(v.monthly) || row.CostNano != amount || row.GrossNano != row.RevenueNano-row.CostNano || price.TargetBPS != 3000 || price.EstimatedMonthlyCostMinor != (n+d-1)/d || price.BelowTarget != (n*10 > row.MonthlyMinor*7*d) || price.OverBudget != (n > price.BudgetMinor*d) {
			t.Fatal("margin or warning", v.tier)
		}
		remaining -= amount
		income -= row.RevenueNano
		t.Logf("FIN tier=%s priceFen=%d revenueNano=%d costNano=%d grossNano=%d bps=%d estimateFen=%d floorFen=%d budgetFen=%d over=%t below=%t", v.tier, v.monthly, row.RevenueNano, amount, row.GrossNano, row.GrossBPS, price.EstimatedMonthlyCostMinor, price.RecommendedMinimumMinor, price.BudgetMinor, price.OverBudget, price.BelowTarget)
	}
	if remaining != 0 || income != 0 {
		t.Fatal("conservation")
	}
	for _, line := range bill.Charges {
		unallocated := line.Nano
		for _, p := range bill.Portions {
			unallocated -= p.ChargesNano[line.Meter]
		}
		if unallocated != 0 {
			t.Fatal("duplicate or omitted expense")
		}
		line.verify(t, steadySeconds)
	}
	t.Logf("TOTAL seconds=%d monthSeconds=%d costNano=%d revenueNano=%d grossNano=%d", steadySeconds, bill.MonthSeconds, bill.CostNano, bill.RevenueNano, bill.GrossNano)
}
