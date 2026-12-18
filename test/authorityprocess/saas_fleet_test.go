package authorityprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/test/saashosting"
)

const standbyPool = "audit-reserve"

func predictiveTrial() bool { return poolTrial() == "predictive" }
func movementStudy() bool   { return predictiveTrial() || poolTrial() == "reactive" }
func elasticTrial() bool    { return poolTrial() == "elastic" || movementStudy() }

type poolStatus struct {
	Moving, Hosting  bool
	LastMove         string
	Changed          time.Time
	RetainedRevision string
	Phase            string
	Version          int
	Current          struct {
		Members int
		Used    map[string]int
	}
	Reservations map[string]string
}

func (c *commercialTrial) status(t *testing.T, id string) poolStatus {
	t.Helper()
	var v poolStatus
	if json.Unmarshal(c.api.call(t, c.finance.key, "studies/"+id+"/capacity", nil, 200), &v) != nil || v.Current.Members != len(v.Reservations) {
		t.Fatal("pool snapshot")
	}
	return v
}

type spareStack struct {
	worker *childProcess
	ids    []string
}

func startStandby(t *testing.T, ctx context.Context, root, dir string, team serviceTeam, route ...map[string]string) spareStack {
	bin := t.TempDir()
	cfg := map[string]any{"pool": standbyPool}
	if len(route) == 1 {
		cfg["relocation"] = route[0]
		bin = filepath.Dir(route[0]["config"])
	}
	binary := buildAuthorityBinary(t, ctx, root, bin, "matrix-pool-worker", "./app/service/commerce/cmd/matrix-pool-worker")
	pins := map[string]any{}
	var ids []string
	for _, p := range team.stack {
		name := strings.TrimPrefix(p.runtimeDirectory, "managed-")
		id := saashosting.Docker(t, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project="+localcontainer.ProjectName(p.tenantID, p.installationID), "--filter", "label=com.docker.compose.service="+name)
		if len(id) != 64 {
			t.Fatal("engine identity")
		}
		ids = append(ids, id)
		pins[name] = map[string]string{"container": id, "image": p.imageID}
	}
	cfg["engines"] = pins
	command := exec.CommandContext(ctx, binary)
	command.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"),
		"MATRIX_COMMERCE_POLICY_FILE=" + filepath.Join(dir, "commercial-policy"),
		"MATRIX_COMMERCE_DATABASE_DSN_FILE=" + filepath.Join(dir, "trial-conn"),
		"MATRIX_COMMERCE_STANDBY_FILE=" + writeProtectedFile(t, t.TempDir(), "pins", encodeTrial(t, cfg))}
	return spareStack{worker: startChildCommand(t, command), ids: ids}
}

func (stack spareStack) wait(t *testing.T, c *commercialTrial, want string) {
	t.Helper()
	for n := 0; n < 210; n++ {
		assertAuthorityProcessRunning(t, "pool-worker", stack.worker)
		v := c.status(t, standbyPool)
		if v.Phase == want {
			for _, id := range stack.ids {
				status := saashosting.Docker(t, "inspect", "--format", "{{.State.Status}}", id)
				if want == "parked" && (status != "exited" || v.Current.Members != 0) || (want == "ready" || want == "maintenance" || want == "warm") && (status != "running" || saashosting.Docker(t, "inspect", "--format", "{{.State.Health.Status}}", id) != "healthy") {
					t.Fatal("ELK observation did not converge")
				}
			}
			t.Logf("SCALE phase=%s version=%d members=%d engines=3", want, v.Version, v.Current.Members)
			return
		}
		if n%15 == 0 {
			t.Logf("SCALE waiting=%s current=%s", want, v.Phase)
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal("pool reconciliation timeout", want)
}

// An independent IAM buyer and mandate consume the next pool. Filling
// the primary, comparing or publishing a quote must never wake a standby.
func (c *commercialTrial) overflowOrder(t *testing.T, spare spareStack) auditSubscriber {
	type doc = map[string]any
	brief := doc{"template": "retail-search-v1", "environment": "sandbox", "region": "local-primary", "isolation": "dedicated-db", "placement": "auto", "recovery": "best-effort", "budgetMinor": 6000,
		"needs": doc{"enterprises": 1, "retentionHours": 24, "eventsPerDay": 8, "typicalBytes": 192, "maxEventBytes": 1024, "eventsPerSecond": 2, "peakSeconds": 1, "onlineDays": 7, "retentionDays": 30, "concurrentQueries": 1, "maxExport": 0}}
	option := doc{"identity": "application", "tenancy": doc{"mode": "recommend"}, "audit": doc{"mode": "recommend"}}
	var result []struct {
		Pool struct {
			Ordinal  int
			ScaleOut bool
		}
		Plan struct {
			Items []struct {
				Placement string
				Selected  struct {
					Profile, Fingerprint string
					TotalMinor           int
				}
			}
		}
		Resources []struct {
			Forecast   struct{ TotalNano int64 }
			Assessment struct {
				BelowTarget bool
				TargetBps   int
			}
		}
		Digest string
	}
	sa, buyer := c.delegate.key, c.overflow.key
	raw := c.api.call(t, sa, "workbench/compare", doc{"brief": brief, "options": []doc{option}}, 200)
	if json.Unmarshal(raw, &result) != nil || len(result) != 1 || len(result[0].Plan.Items) != 2 || len(result[0].Resources) != 2 || result[0].Pool.Ordinal != 2 || result[0].Pool.ScaleOut == predictiveTrial() || bytes.Contains(raw, []byte(standbyPool)) {
		t.Fatal("standby placement")
	}
	line, r := result[0].Plan.Items[1], result[0].Resources[1]
	if line.Placement != "shared" || line.Selected.Profile != "basic" || r.Assessment.BelowTarget || r.Assessment.TargetBps != 3000 || int64(line.Selected.TotalMinor)*7000000 < r.Forecast.TotalNano {
		t.Fatal("uncovered capacity")
	}
	standby := "parked"
	if predictiveTrial() {
		standby = "warm"
	}
	var sheet struct{ Fingerprint string }
	raw = c.api.call(t, sa, "solutions", doc{"id": "trial", "brief": brief, "option": option, "digest": result[0].Digest}, 200)
	if json.Unmarshal(raw, &sheet) != nil || bytes.Contains(raw, []byte("scaleOut")) || bytes.Contains(raw, []byte("reference")) || bytes.Contains(raw, []byte(standbyPool)) || c.status(t, standbyPool).Phase != standby {
		t.Fatal("disclosed or started standby before approval")
	}
	start := time.Now()
	for range 2 {
		c.api.call(t, buyer, "solutions/trial/accept", doc{"fingerprint": sheet.Fingerprint}, 200)
	}
	key := doc{"fingerprint": line.Selected.Fingerprint}
	const path = "quotes/trial-business-audit/confirm"
	if !predictiveTrial() {
		c.api.call(t, buyer, path, key, 409)
		if p := c.status(t, standbyPool); p.Phase != "starting" || p.Current.Members != 1 {
			t.Fatal("missing starting reservation")
		}
	} else if p := c.status(t, standbyPool); p.Phase != "ready" || p.Current.Members != 1 {
		t.Fatal("warm capacity not ready")
	}
	spare.wait(t, c, "ready")
	var ack struct{ Parameters json.RawMessage }
	var plan struct{ Tier, Revision string }
	if json.Unmarshal(c.api.call(t, buyer, path, key, 200), &ack) != nil || json.Unmarshal(ack.Parameters, &plan) != nil || plan.Tier != "basic" || plan.Revision != line.Selected.Fingerprint {
		t.Fatal("overflow handoff")
	}
	t.Logf("SCALE full=24 admitted=8 seconds=%.2f priceFen=%d estimateNano=%d", time.Since(start).Seconds(), line.Selected.TotalMinor, r.Forecast.TotalNano)
	var reservation string
	for k := range c.status(t, standbyPool).Reservations {
		reservation = k
	}
	if reservation == "" {
		t.Fatal("missing elastic receipt")
	}
	return auditSubscriber{reservation: reservation, tier: "basic", space: "company-extra", role: "audit_extra", source: testSecret(), password: testSecret(), verify: testSecret(), capacity: 8, monthly: line.Selected.TotalMinor, plan: ack.Parameters, revision: plan.Revision}
}

func (h *auditHost) send(t *testing.T, v auditSubscriber) {
	h.sent[v.space]++
	h.api.pulse(t, v, h.sent[v.space])
}

func (h *auditHost) confirm(t *testing.T) {
	t.Helper()
	for _, v := range h.tenants {
		h.api.auditUsage(t, v, h.sent[v.space])
		h.cluster.native(t, "POST", h.cluster.es, "/"+v.index+"/_refresh", nil)
		var count struct{ Count int }
		if json.Unmarshal(h.cluster.native(t, "GET", h.cluster.es, "/"+v.index+"/_count", nil), &count) != nil || count.Count != h.sent[v.space] {
			t.Fatal("index lag", v.tier, count.Count)
		}
	}
}

func (c *commercialTrial) exit(t *testing.T, h *auditHost, buyer trialParty) {
	h.confirm(t)
	id := h.team.center()
	v := h.tenants[len(h.tenants)-1]
	h.close(v)
	info := c.status(t, id)
	var reservation string
	for key, tier := range info.Reservations {
		if tier == v.tier && key == v.reservation {
			reservation = key
		}
	}
	if reservation == "" {
		t.Fatal("reservation missing")
	}
	req := map[string]any{"version": info.Version, "reservation": reservation}
	path := "studies/" + id + "/releases"
	c.api.call(t, buyer.key, path, req, 403)
	c.api.call(t, h.team.credential, path, req, 204)
	c.api.call(t, h.team.credential, path, req, 409)
	c.api.call(t, buyer.key, "quotes/trial-business-audit/confirm", map[string]string{"fingerprint": v.revision}, 409)
	h.tenants = h.tenants[:len(h.tenants)-1]
	t.Logf("EXIT pool=%s tier=%s retained=true remaining=%d", id, v.tier, len(h.tenants))
}

// A parked stack retains its ledger. Report this expense separately; no
// absent customer may absorb it. Use the same synthetic PG tariff as trialStudy.
func ledgerMeter(t *testing.T, ctx context.Context, root string, team *serviceTeam, address url.URL) func() json.RawMessage {
	conn, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("standby ledger")
	}
	defer conn.Close(ctx)
	key := testSecret()
	if _, err := conn.Exec(ctx, "CREATE ROLE commerce_meter LOGIN PASSWORD '"+key+"'"); err != nil {
		t.Fatal("reserve meter")
	}
	address.User = url.UserPassword("commerce_meter", key)
	team.reserveMeter = address.String()
	ledger := *team
	ledger.stack = nil
	meter := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	return trialMeter(t, ctx, meter, "", team.reserveMeter, ledger)
}

// Each bill is replayed again after scale-in. A separate, unbilled
// calibration window separates two bills for the same primary occupants.
func (c *commercialTrial) window(t *testing.T, name string, idle func() json.RawMessage, hosts ...*auditHost) func() {
	sample := func() []json.RawMessage {
		values := make([]json.RawMessage, len(hosts)+1)
		var wg sync.WaitGroup
		for i, h := range hosts {
			wg.Add(1)
			go func() { defer wg.Done(); values[i] = h.collect() }()
		}
		if idle != nil {
			values[len(hosts)] = idle()
		}
		wg.Wait()
		return values
	}
	initial := sample()
	start := time.Now().UTC().Truncate(time.Microsecond)
	events := 0
	for i := range 5 {
		time.Sleep(time.Until(start.Add(time.Duration(i) * time.Minute)))
		for _, h := range hosts {
			for _, peer := range h.participants() {
				for _, v := range peer.tenants {
					if i == 0 || !movementStudy() && name != "low" && i == 2 || name == "expanded" && (v.tier == "professional" || h.team.center() == standbyPool) {
						peer.send(t, v)
						events++
					}
				}
			}
		}
		time.Sleep(time.Until(start.Add(time.Duration(i)*time.Minute + 50*time.Second)))
		for _, h := range hosts {
			for _, peer := range h.participants() {
				peer.confirm(t)
			}
		}
		t.Logf("LOAD window=%s minute=%d delivered=%d pending=0", name, i+1, events)
	}
	time.Sleep(time.Until(start.Add(steadySeconds * time.Second)))
	final := sample()
	var sales, cost, price, month, overhead int64
	var cpu, elkCPU int64
	var seats, reserved int
	account := func(l trialCharge) {
		l.verify(t, steadySeconds)
		if l.Unit == "cpu-nanosecond" {
			cpu += l.Quantity
			if l.Service == "elasticsearch" || l.Service == "kibana" || l.Service == "logstash" {
				elkCPU += l.Quantity
			}
		}
	}
	history := map[string][]byte{}
	for i, h := range hosts {
		id := h.team.center()
		path := "studies/" + id + "/"
		info := c.status(t, id)
		seats += info.Current.Members
		reserved += info.Current.Used["eventsPerDay"]
		var roster []auditSubscriber
		for _, peer := range h.participants() {
			roster = append(roster, peer.tenants...)
		}
		body := map[string]any{"before": initial[i], "after": final[i], "revision": auditRevision(t, roster), "start": start}
		if name == "calibration" {
			c.api.call(t, c.collector.key, path+"calibrations", body, 204)
			if c.status(t, id).Version != info.Version+1 {
				t.Fatal("calibration missing")
			}
			continue
		}
		for range 2 {
			c.api.call(t, c.collector.key, path+"observations", body, 204)
		}
		var bill struct {
			CostNano, RevenueNano, MonthSeconds, MonthlyMinor int64
			Charges                                           []trialCharge
			Portions                                          map[string]struct {
				Profile                                       string
				MonthlyMinor, CostNano, RevenueNano, GrossBps int64
				Pricing                                       struct {
					TargetBps   int
					BelowTarget bool
				}
			}
		}
		raw := c.api.call(t, c.finance.key, path+"margin", nil, 200)
		if json.Unmarshal(raw, &bill) != nil || len(bill.Portions) != len(roster) || len(bill.Charges) != 11 || bill.MonthSeconds <= 0 || bill.RevenueNano <= 0 {
			t.Fatal("fleet bill")
		}
		history[path+"margin/"+strconv.Itoa(info.Version)] = raw
		var net, expense, allocated int64
		for _, line := range bill.Charges {
			account(line)
			expense += line.Nano
		}
		for _, v := range roster {
			for member, tier := range info.Reservations {
				if tier != v.tier || v.reservation != member {
					continue
				}
				p := bill.Portions[member]
				if p.Profile != tier || p.MonthlyMinor != int64(v.monthly) || p.CostNano <= 0 || p.Pricing.TargetBps != 3000 || p.Pricing.BelowTarget != (p.CostNano*bill.MonthSeconds > p.MonthlyMinor*7000000*steadySeconds) {
					t.Fatal("fleet allocation/alert", tier)
				}
				net += p.RevenueNano
				allocated += p.CostNano
				t.Logf("SHARE window=%s pool=%s tier=%s priceFen=%d costNano=%d bps=%d alert=%t", name, id, tier, p.MonthlyMinor, p.CostNano, p.GrossBps, p.Pricing.BelowTarget)
			}
		}
		if net != bill.RevenueNano || expense != bill.CostNano || allocated != expense {
			t.Fatal("fleet conservation")
		}
		cost += expense
		sales += net
		month = bill.MonthSeconds
		price += bill.MonthlyMinor
	}
	if idle != nil {
		info := c.status(t, standbyPool)
		if len(info.RetainedRevision) != 64 || info.Phase != "parked" {
			t.Fatal("inactive ledger missing")
		}
		const path = "studies/" + standbyPool + "/"
		body := map[string]any{"before": initial[len(hosts)], "after": final[len(hosts)], "revision": info.RetainedRevision, "start": start}
		if name == "calibration" && info.Hosting {
			c.api.call(t, c.collector.key, path+"calibrations", body, 204)
			return nil
		}
		if !info.Hosting {
			c.api.call(t, c.collector.key, path+"calibrations", body, 400)
		}
		c.api.call(t, c.collector.key, path+"observations", body, 204)
		var bill struct {
			CostNano, RevenueNano int64
			Portions              map[string]any
			Charges               []trialCharge
		}
		raw := c.api.call(t, c.finance.key, path+"margin", nil, 200)
		want := 3
		if info.Hosting {
			want = 5
		}
		if json.Unmarshal(raw, &bill) != nil || len(bill.Charges) != want || len(bill.Portions) != 0 || bill.RevenueNano != 0 || bill.CostNano <= 0 {
			t.Fatal("reserve costs charged to tenant")
		}
		for _, line := range bill.Charges {
			account(line)
			overhead += line.Nano
		}
		if overhead != bill.CostNano {
			t.Fatal("ledger cost")
		}
		history[path+"margin/"+strconv.Itoa(info.Version)] = raw
	}
	if name == "calibration" {
		return nil
	}
	total := cost + overhead
	const fleetPath = poolPath + "fleet-margin"
	c.api.call(t, c.buyer.key, fleetPath, nil, 403)
	var report struct {
		Active                                                                                                                          int
		RevenueNano, CostNano, RetainedNano, MonthlyMinor, MonthlyForecastNano, MonthlyEquivalentNano, ForecastBps, GrossBps, TargetBps int64
		BelowTarget                                                                                                                     bool
		Versions                                                                                                                        map[string]int
	}
	if json.Unmarshal(c.api.call(t, c.finance.key, fleetPath, nil, 200), &report) != nil || len(report.Versions) != 2 || report.Active != len(hosts) || report.RevenueNano != sales || report.CostNano != total || report.RetainedNano != overhead || report.MonthlyMinor != price || report.MonthlyForecastNano <= 0 || report.MonthlyEquivalentNano != total*month/steadySeconds || report.TargetBps != 3000 || report.BelowTarget {
		t.Fatal("consolidated fleet margin")
	}
	t.Logf("UTIL window=%s seats=%d/%d quota=%d/%d totalCpuNS=%d elkCpuNS=%d", name, seats, 2*len(hosts), reserved, 24*len(hosts), cpu, elkCPU)
	t.Logf("PORTFOLIO window=%s estimateNano=%d monthlyNano=%d forecastBps=%d actualBps=%d", name, report.MonthlyForecastNano, report.MonthlyEquivalentNano, report.ForecastBps, report.GrossBps)
	t.Logf("FLEET window=%s pools=%d events=%d monthSeconds=%d activeNano=%d retainedNano=%d costNano=%d revenueNano=%d quoteFen=%d bps=%d", name, len(hosts), events, month, cost, overhead, total, sales, price, (sales-total)*10000/sales)
	if total*month > price*7000000*steadySeconds {
		t.Fatal("fleet under target", name)
	}
	return func() {
		for path, raw := range history {
			if !bytes.Equal(raw, c.api.call(t, c.finance.key, path, nil, 200)) {
				t.Fatal("pool history changed")
			}
		}
	}
}

func exerciseFleet(t *testing.T, ctx context.Context, root, dir string, teams []serviceTeam, db url.URL, c *commercialTrial, paas string, runtime managedProductRuntime) []string {
	primary, reserve := teams[1], teams[len(teams)-1]
	dsn := db
	dsn.Host = *reserve.installation.Endpoint
	dsn.User = url.UserPassword("matrix_service", string(reserve.password))
	idle := ledgerMeter(t, ctx, root, &reserve, dsn)
	extra := openSearchTrial(t, ctx, &reserve, paas, runtime)
	const sentinel = "retention-sentinel"
	extra.native(t, "PUT", extra.es, "/"+sentinel+"/_doc/1?refresh=true", map[string]string{"owner": "reserved"})
	spare := startStandby(t, ctx, root, dir, reserve)
	defer func() { spare.worker.stop() }()
	spare.wait(t, c, "parked")
	if c.browser != nil {
		c.browser(t, false)
	}
	if c.status(t, "business-audit").Current.Used["eventsPerDay"] != 24 {
		t.Fatal("primary not full")
	}
	on := openSearchTrial(t, ctx, &primary, paas, runtime)
	subs := []auditSubscriber{c.selectTier(t, "basic", 0, c.buyer, c.other), c.selectTier(t, "professional", 1, c.other, c.buyer)}
	for i := range subs {
		subs[i].reservation = c.shareKey(subs[i].tier)
		if subs[i].reservation == "" {
			t.Fatal("missing primary purchase")
		}
	}
	var sensitive []string
	first := hostAudit(t, ctx, root, t.TempDir(), primary, db, c, subs, on, func(h *auditHost) {
		for _, v := range h.tenants {
			h.send(t, v)
		}
		time.Sleep(90 * time.Second)
		h.confirm(t)
		full := func() {}
		if !movementStudy() {
			full = c.window(t, "full", idle, h)
		}
		if predictiveTrial() {
			v := c.status(t, standbyPool)
			if v.Phase != "warm" {
				t.Fatalf("forecast not ready at scheduled order: %s", v.Phase)
			}
			spare.wait(t, c, "warm")
			t.Logf("PREDICT healthyLeadSeconds=%.2f", time.Since(v.Changed).Seconds())
		}
		for i := range teams {
			teams[i].credential = teams[i].newSession(t)
			sensitive = append(sensitive, teams[i].credential)
		}
		primary.credential, reserve.credential = teams[1].credential, teams[len(teams)-1].credential
		h.team.credential = primary.credential
		for _, p := range []*trialParty{&c.buyer, &c.other, &c.finance, &c.collector, &c.overflow, &c.delegate} {
			p.key = p.newSession(t)
			sensitive = append(sensitive, p.key)
		}
		t.Log("SCALE providers and customers reauthenticated under the original grants")
		v := c.overflowOrder(t, spare)
		if !bytes.Contains(extra.native(t, "GET", extra.es, "/"+sentinel+"/_doc/1", nil), []byte("reserved")) {
			t.Fatal("retained document")
		}
		var retainedIndex string
		var retainedEvents int
		const maintenance = "studies/" + standbyPool + "/maintenance"
		if predictiveTrial() {
			c.transfer = &movementTrial{primary: h}
		}
		keys := hostAudit(t, ctx, root, t.TempDir(), reserve, dsn, c, []auditSubscriber{v}, extra, func(second *auditHost) {
			c.api.call(t, reserve.credential, maintenance, map[string]any{"version": c.status(t, standbyPool).Version, "action": "enter"}, 409)
			second.send(t, second.tenants[0])
			h.api.call(t, v.source, "usage", nil, 403)
			second.api.call(t, h.tenants[0].source, "usage", nil, 403)
			if movementStudy() {
				retainedIndex = second.tenants[0].index
				retainedEvents = c.exerciseMovement(t, ctx, root, dir, &spare, h, second)
				return
			}
			c.window(t, "calibration", nil, h)
			second.confirm(t)
			expanded := c.window(t, "expanded", nil, h, second)
			retainedIndex = second.tenants[0].index
			retainedEvents = second.sent[v.space]
			start := time.Now()
			c.exit(t, second, c.overflow)
			if c.status(t, standbyPool).Phase != "cooling" {
				t.Fatal("missing grace")
			}
			spare.wait(t, c, "parked")
			if time.Since(start) < 30*time.Second {
				t.Fatal("early park")
			}
			t.Logf("SCALE parkedAfterSeconds=%.2f preservedDocument=true", time.Since(start).Seconds())
			expanded()
		})
		sensitive = append(sensitive, keys...)
		low := func() {}
		if !movementStudy() {
			c.exit(t, h, c.other)
			low = c.window(t, "low", idle, h)
		}
		c.exit(t, h, c.buyer)
		full()
		low()
		h.cluster.native(t, "GET", on.es, "/_cluster/health", nil)
		spare.wait(t, c, "parked")
		// Termination must revoke Kibana's token and Logstash's ES grants.
		// Verify the old evidence before allowing the disposable PaaS
		// installations to go through their normal independent cleanup.
		req := map[string]any{"version": c.status(t, standbyPool).Version, "action": "enter"}
		for _, key := range []string{primary.credential, c.overflow.key, c.finance.key, c.collector.key} {
			c.api.call(t, key, maintenance, req, 403)
		}
		c.api.call(t, reserve.credential, maintenance, req, 204)
		c.api.call(t, reserve.credential, maintenance, req, 409)
		spare.wait(t, c, "maintenance")
		var proof struct{ Count int }
		if retainedEvents == 0 || json.Unmarshal(extra.native(t, "GET", extra.es, "/"+retainedIndex+"/_count", nil), &proof) != nil || (proof.Count != retainedEvents && (!predictiveTrial() || proof.Count != retainedEvents+1)) {
			t.Fatal("evidence not preserved across scale-in")
		}
		c.api.call(t, c.overflow.key, "quotes/trial-business-audit/confirm", map[string]string{"fingerprint": v.revision}, 409)
		low()
		t.Logf("FLEET verified history stable, protected primary healthy, retained=%d after maintenance recovery", proof.Count)
	})
	return append(first, sensitive...)
}
