package publication_test

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

// This fixture sends only public peer identity and fixed trial commands.
// Both machines run the same test binary. No remote shell or Docker API.
type peerSite struct{ Zone, IP, Peer, Control, Entrance string }
type mesh struct {
	SameRegion bool
	Hosts      []peerSite
	Local      int
}

func trialMesh(t *testing.T) (m mesh) {
	dir := os.Getenv("MATRIX_NOTICE_MESH")
	if dir == "" {
		return m
	}
	b, e := os.ReadFile(filepath.Join(dir, "topology.json"))
	check(t, e)
	check(t, json.Unmarshal(b, &m))
	if len(m.Hosts) != 2 || m.Local < 0 || m.Local > 1 || m.Hosts[0].IP == m.Hosts[1].IP || m.Hosts[0].Peer == m.Hosts[1].Peer || m.Hosts[0].Control == m.Hosts[1].Control || (m.Hosts[0].Zone == m.Hosts[1].Zone) != m.SameRegion {
		t.Fatal("site placement or identity mismatch")
	}
	for _, v := range m.Hosts {
		if !net.ParseIP(v.IP).IsPrivate() || v.Peer == "" || v.Control == "" || v.Zone == "" {
			t.Fatal("invalid host")
		}
	}
	return m
}
func (m mesh) control(t *testing.T) *tls.Conn {
	dir := os.Getenv("MATRIX_NOTICE_MESH")
	self, other := m.Hosts[m.Local], m.Hosts[1-m.Local]
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(other.Control)) {
		t.Fatal("control identity missing")
	}
	cert, e := tls.LoadX509KeyPair(filepath.Join(dir, "control.crt"), filepath.Join(dir, "control.key"))
	check(t, e)
	conf := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: roots, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	if m.Local == 1 {
		l, e := tls.Listen("tcp4", self.IP+":18302", conf)
		check(t, e)
		defer l.Close()
		c, e := l.Accept()
		check(t, e)
		return c.(*tls.Conn)
	}
	for range 180 {
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", other.IP+":18302", conf)
		if e == nil {
			return c
		}
		time.Sleep(time.Second)
	}
	t.Fatal("standby unreachable")
	return nil
}

type labCommand struct{ Op, Director, Release string }
type standbyLab struct {
	*trial
	site, ip string
}

func (l standbyLab) operate(cmd labCommand) cost.Snapshot {
	switch cmd.Op {
	case "begin":
		if len(l.containers) != 0 || cmd.Release != "team/notify/lab/1.0.0" {
			l.t.Fatal("invalid trial deployment")
		}
		image := l.image("matrix-notification", "standby")
		pw := secret()
		address := l.start("spare", 5672, []string{"-e", "RABBITMQ_DEFAULT_USER=notify", "-e", "RABBITMQ_DEFAULT_PASS=" + pw, "--hostname", "spare", "-e", "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS=+S 2:2"}, "rabbitmq:3.13-alpine")
		cfg := doc{"rabbit": "amqp://notify:" + pw + "@spare:5672/", "station": doc{"site": l.site, "release": cmd.Release, "directorCertificate": cmd.Director, "bindings": []string{"audit", "tenancy"}}}
		opts := l.options("NOTIFICATION", map[string][]byte{"CONFIG_FILE": raw(cfg)}, map[string]string{})
		forward := l.start("station", 8443, opts, image)
		if l.ip != "" {
			listener, e := net.Listen("tcp4", l.ip+":18301")
			check(l.t, e)
			l.t.Cleanup(func() { listener.Close() })
			go func() {
				for {
					p, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						defer p.Close()
						q, e := net.DialTimeout("tcp", forward, time.Second)
						if e != nil {
							return
						}
						defer q.Close()
						go func() { _, _ = io.Copy(p, q); p.Close() }()
						_, _ = io.Copy(q, p)
					}()
				}
			}()
		}
		for n := 0; ; n++ {
			c, e := amqp.DialConfig("amqp://notify:"+pw+"@"+address+"/", amqp.Config{Dial: amqp.DefaultDial(time.Second)})
			if e == nil {
				_ = c.Close()
				break
			}
			if n >= 100 {
				l.t.Fatal("standby AMQP not ready")
			}
			time.Sleep(200 * time.Millisecond)
		}
	case "deny", "allow":
		read := ".*"
		if cmd.Op == "deny" {
			read = "^$"
		}
		l.docker("exec", l.containers["spare"], "rabbitmqctl", "set_permissions", "-p", "/", "notify", ".*", ".*", read)
		return nil
	case "sample":
	case "pause", "unpause":
		l.docker(cmd.Op, l.containers["station"])
		return nil
	default:
		l.t.Fatal("unknown operation")
	}
	out := cost.Snapshot{}
	for service, key := range map[string]string{"matrix-notification": "station", "rabbitmq": "spare"} {
		id := l.containers[key]
		var cpu int64
		at := time.Now()
		if cmd.Op == "begin" {
			var e error
			at, e = time.Parse(time.RFC3339Nano, l.docker("inspect", "--format", "{{.State.StartedAt}}", id))
			check(l.t, e)
		} else {
			fields := strings.Fields(l.docker("exec", id, "cat", "/sys/fs/cgroup/cpu.stat"))
			if len(fields) < 2 || fields[0] != "usage_usec" {
				l.t.Fatal("missing cgroup")
			}
			n, e := strconv.ParseInt(fields[1], 10, 64)
			check(l.t, e)
			cpu = n * 1000
			at = time.Now()
		}
		out[service] = cost.Reading{Account: "team", Resource: l.site + "/" + service, Identity: id, CPU: &cpu, At: at.UTC()}
	}
	return out
}
func TestNotificationStandby(t *testing.T) {
	if os.Getenv("MATRIX_POOL_COSTS") != "regional" || os.Getenv("MATRIX_NOTICE_MESH") == "" {
		t.Skip("requires an isolated pair")
	}
	m := trialMesh(t)
	if m.Local != 1 {
		t.Skip("standby only")
	}
	dir := os.Getenv("MATRIX_NOTICE_MESH")
	c := m.control(t)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Minute))
	x := &trial{t: t, bin: os.Getenv("MATRIX_PUBLICATION_BIN"), network: "t13-standby-" + secret()[:10], containers: map[string]string{}, trust: []byte(m.Hosts[1].Peer)}
	var e error
	x.private, e = os.ReadFile(filepath.Join(dir, "peer.key"))
	check(t, e)
	x.docker("network", "create", x.network)
	t.Cleanup(func() { x.docker("network", "rm", x.network) })
	l := standbyLab{x, m.Hosts[1].Zone, m.Hosts[1].IP}
	in := bufio.NewScanner(c)
	for in.Scan() {
		var cmd labCommand
		check(t, json.Unmarshal(in.Bytes(), &cmd))
		if cmd.Op == "done" {
			return
		}
		check(t, json.NewEncoder(c).Encode(l.operate(cmd)))
	}
	t.Fatal("control ended before cleanup")
}

func (m mesh) standBy(x *trial) (string, string, func(labCommand) cost.Snapshot) {
	if len(m.Hosts) == 0 {
		y := &trial{t: x.t, bin: x.bin, network: x.network, containers: map[string]string{}}
		y.issueTrialCert()
		return "station:8443", string(y.trust), standbyLab{y, "second", ""}.operate
	}
	t := x.t
	if m.Local != 0 {
		t.Fatal("driver only")
	}
	c := m.control(t)
	t.Cleanup(func() { _ = json.NewEncoder(c).Encode(labCommand{Op: "done"}); _ = c.Close() })
	in := json.NewDecoder(c)
	return m.Hosts[1].IP + ":18301", m.Hosts[1].Peer, func(cmd labCommand) cost.Snapshot {
		_ = c.SetDeadline(time.Now().Add(time.Minute))
		check(t, json.NewEncoder(c).Encode(cmd))
		var s cost.Snapshot
		check(t, in.Decode(&s))
		return s
	}
}

type poolSite struct {
	Healthy                                                        bool
	Transfers, Rollbacks, Restorations, Stops, Failovers, Revision int64
	Pools                                                          map[int]struct {
		Site, Generation, State string
		Members                 []string
	}
}
type fault struct {
	Name          string
	Start, End    time.Time
	Before, After int64
}

const handoffPath = "dispatch-pools/transfer"

func (g notificationTrial) siteStatus(site string) poolSite {
	var v poolSite
	for range 120 {
		v = poolSite{}
		check(g.t, json.Unmarshal(g.call(g.url, g.collector, "dispatch-pools", nil, 200), &v))
		p := v.Pools[1]
		if v.Healthy && len(v.Pools) == 1 && p.State == "ready" && p.Site == site && p.Generation != "" && slices.Equal(p.Members, []string{"audit", "tenancy"}) {
			return v
		}
		time.Sleep(75 * time.Millisecond)
	}
	g.t.Fatalf("site %s not ready %+v", site, v)
	return v
}

func regionalPolicy(site string) usecase.DeliveryPolicy {
	plan := forecastPlan(false)
	plan.Pool.Dispatch.IdleSeconds = 60
	// Only this trial profile buys a second worker and broker. Both
	// reservations share the extra capacity, including unsuccessful moves.
	p := plan.Profiles["peak-webhook"]
	phase := func(seconds int64) map[string]cost.Effort {
		part := cost.Effort{Running: seconds * 1000, CPU: seconds * 700000000}
		return map[string]cost.Effort{"matrix-notification": part, "rabbitmq": part}
	}
	p.Forecast.Transit = &cost.PoolTransit{Site: site, Warm: phase(24), Migration: phase(120), Sent: 4 << 20, Received: 4 << 20}
	plan.Profiles = map[string]usecase.DeliveryProfile{"regional": p}
	return plan
}

// 128 concurrent senders in repeated waves throughout each disruption.
// The probe and each measured subscription have independent receiver keys.
func TestRegionalNotificationPool(t *testing.T) {
	if os.Getenv("MATRIX_POOL_COSTS") != "regional" || os.Getenv("MATRIX_PUBLICATION_BIN") == "" {
		t.Skip("requires isolated deployments")
	}
	mesh := trialMesh(t)
	origin, site := "local", "second"
	if len(mesh.Hosts) > 0 {
		origin, site = mesh.Hosts[0].Zone, mesh.Hosts[1].Zone
	}
	c, pw, image := trialCenter(t, regionalPolicy(site))
	address, cert, operate := mesh.standBy(c.trial)
	a, b := newSubscriber(c.trial, "audit"), newSubscriber(c.trial, "tenancy")
	operator := secret()
	g := notificationTrial{center: c, subscribers: []subscriber{a, b}, collector: secret(), brokerPassword: pw}
	for _, m := range g.subscribers {
		c.change(m.binding, "subscribe", 0, 204)
	}
	config := c.routerConfig(0, pw, a.sinks, map[string]doc{"audit": a.route(), "tenancy": b.route()}, g.collector)
	config["routes"].(doc)["operatorDigest"] = digest(operator)
	config["standby"] = doc{"site": site, "address": address, "certificate": cert, "bindings": []string{"audit", "tenancy"}}
	g.url = c.launchRouter("router", image, config)
	source, tenantKey := secret(), secret()
	audit := g.consumerChannel("audit", a.key, source, "webhook")
	tenants := g.consumerChannel("tenancy", b.key, tenantKey, "webhook")
	g.call(tenants, tenantKey, "enterprises", doc{"id": "acme", "name": "Acme"}, 200)
	command := func(v poolSite, to string) doc {
		return doc{"destination": to, "pool": 1, "generation": v.Pools[1].Generation, "revision": v.Revision}
	}
	first := command(g.siteStatus("home"), site)
	for _, key := range []string{a.key, b.key, g.collector, a.meter, b.meter} {
		g.call(g.url, key, handoffPath, first, 403)
	}
	g.call(g.url, operator, "dispatch-pools", nil, 403)
	g.call(g.url, operator, handoffPath, command(g.siteStatus("home"), "other"), 409)
	q := g.openQuote("cross-site", "regional")
	t.Log("quote locked", origin, site, q.Estimated.TotalNano, q.Pool.ForecastRevenueNano)
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading("webhook"), Standby: &usecase.StandbySamples{}}
	r.Standby.Before = operate(labCommand{"begin", string(c.trust), q.Order.Release})
	if r.Start.Transit == nil || r.Start.Transit.Site != site {
		t.Fatal("missing wire meter")
	}
	const label = "deliver"
	const n = 10000
	const stages = 8
	const direct = n - stages
	type receiptTimes struct {
		sync.Mutex
		at []time.Time
	}
	clocks := map[string]*receiptTimes{}
	for _, m := range g.subscribers {
		expectCount(m.sinks, m.binding, label, "webhook", direct)
		clock := &receiptTimes{}
		clocks[m.binding] = clock
		m.sinks.observe.Store(&observation{record: func() { clock.Lock(); clock.at = append(clock.at, time.Now()); clock.Unlock() }})
	}
	var wg sync.WaitGroup
	var active, peak, admitted, rejected atomic.Int64
	running := make(chan struct{})
	start := time.Now()
	for _, m := range g.subscribers {
		for slot := range 64 {
			wg.Go(func() {
				<-running
				for i := slot; i < direct; i += 64 {
					time.Sleep(time.Until(start.Add(time.Duration(i/64) * 320 * time.Millisecond)))
					request := doc{"id": messageID(label, i), "kind": kind(m.binding), "channel": "webhook"}
					v := active.Add(1)
					for prior := peak.Load(); v > prior && !peak.CompareAndSwap(prior, v); prior = peak.Load() {
					}
					code, _, e := g.request(g.url, m.key, "messages", request)
					active.Add(-1)
					if code != 200 || e != nil {
						rejected.Add(1)
						return
					}
					admitted.Add(1)
				}
			})
		}
	}
	close(running)
	defer wg.Wait()
	var spans []fault
	stage := func(name string, fn func()) {
		for _, m := range g.subscribers {
			m.sinks.observe.Load().expected.Add(1)
		}
		g.call(audit, source, "events", doc{"eventId": name, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actorRef": "agent", "action": "contract.approved", "targetRef": "invoice", "outcome": "failure", "correlationId": name}, 200)
		g.call(tenants, tenantKey, "enterprises/acme/invitations", doc{"subject": "member-" + name}, 200)
		before := g.reading("webhook").Transit.Returned
		f := fault{Name: name, Start: time.Now(), Before: before}
		prior := admitted.Load()
		fn()
		f.End = time.Now()
		if f.End.Sub(f.Start) < time.Second {
			time.Sleep(time.Second - f.End.Sub(f.Start))
		}
		if admitted.Load() == prior || rejected.Load() != 0 {
			t.Fatal("no concurrent ingress", name, prior, rejected.Load())
		}
		f.After = g.reading("webhook").Transit.Returned
		spans = append(spans, f)
		t.Log(name, f.End.Sub(f.Start), admitted.Load(), "standby tickets", f.After)
	}
	time.Sleep(3 * time.Second)
	// Close the warm window before requesting the first handoff.
	r.Standby.Ready = operate(labCommand{Op: "sample"})
	stage("migrate", func() {
		g.call(g.url, operator, handoffPath, first, 204)
		g.siteStatus(site)
	})
	g.call(g.url, operator, handoffPath, first, 409)
	g.assertConsumers(map[string]int{"audit": 0, "tenancy": 0})
	time.Sleep(4 * time.Second)
	stage("failover", func() {
		operate(labCommand{Op: "pause"})
		if g.siteStatus("home").Failovers != 1 {
			t.Fatal("no automatic takeover")
		}
	})
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 1})
	time.Sleep(3 * time.Second)
	stage("rollback", func() {
		before := g.siteStatus("home")
		g.call(g.url, operator, handoffPath, command(before, site), 503)
		after := g.siteStatus("home")
		if after.Rollbacks != 1 || after.Transfers != 1 || after.Stops != before.Stops {
			t.Fatal("failed target displaced source", after)
		}
	})
	operate(labCommand{Op: "unpause"})
	// Keep declare and write access. Only basic.consume will fail, after
	// the old owner has stopped and the target has passed preparation.
	operate(labCommand{Op: "deny"})
	stage("activation", func() {
		g.call(g.url, operator, handoffPath, command(g.siteStatus("home"), site), 503)
		after := g.siteStatus("home")
		if after.Rollbacks != 2 || after.Restorations != 1 || after.Transfers != 1 {
			t.Fatal("source did not recover after fencing", after)
		}
	})
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 1})
	operate(labCommand{Op: "allow"})
	time.Sleep(2 * time.Second)
	stage("retry", func() {
		g.call(g.url, operator, handoffPath, command(g.siteStatus("home"), site), 204)
		g.siteStatus(site)
	})
	time.Sleep(5 * time.Second)
	stage("return", func() {
		g.call(g.url, operator, handoffPath, command(g.siteStatus(site), "home"), 204)
		if g.siteStatus("home").Transfers != 3 {
			t.Fatal("unconfirmed return")
		}
	})
	// Stop the actual Rabbit application while keeping the same container
	// and cgroup counters. The route must initiate outbound failover too.
	time.Sleep(2 * time.Second)
	stage("broker", func() {
		g.docker("exec", g.containers["broker"], "rabbitmqctl", "stop_app")
		if g.siteStatus(site).Failovers != 2 {
			t.Fatal("standby did not take over")
		}
	})
	time.Sleep(3 * time.Second)
	g.docker("exec", g.containers["broker"], "rabbitmqctl", "start_app")
	stage("restore", func() {
		g.call(g.url, operator, handoffPath, command(g.siteStatus(site), "home"), 204)
		if g.siteStatus("home").Transfers != 4 {
			t.Fatal("recovered broker not serving")
		}
	})
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 1})
	wg.Wait()
	if len(spans) != stages || rejected.Load() != 0 || admitted.Load() != 2*direct || peak.Load() < 64 {
		t.Fatal("incomplete load", admitted.Load(), peak.Load())
	}
	for {
		v := g.reading("webhook")
		if v.Delivered-r.Start.Delivered == 2*n && v.Unresolved == 0 {
			break
		}
		if time.Since(start) > 150*time.Second {
			t.Fatal("unresolved", v)
		}
		time.Sleep(100 * time.Millisecond)
	}
	g.finishHandoffs("webhook")
	r.Drained = g.snapshot()
	r.Standby.Drained = operate(labCommand{Op: "sample"})
	r.End = g.reading("webhook")
	if r.End.Attempts-r.Start.Attempts != 2*n || spans[1].Before < 100 || spans[5].Before-spans[4].Before < 100 || spans[7].Before-spans[6].Before < 100 {
		t.Fatal("missing or repeated handoff")
	}
	report := doc{}
	var all []int64
	for index, m := range g.subscribers {
		g.verifyCount(m.sinks, m.binding, label, "webhook", direct)
		delays := g.deliveryTimes(m.binding, label, direct)
		schema := "tenancy"
		if m.binding == "audit" {
			schema = "audit_" + digest("business-audit/v1/beta")[:24]
		}
		ids := strings.Fields(g.docker("exec", g.containers["database"], "psql", "-U", "postgres", "-d", m.binding, "-Atc", "SELECT message_id FROM "+schema+".notification_receipts"))
		observed := m.sinks.observe.Load()
		if len(ids) != stages || observed.expected.Load() != 0 {
			t.Fatal("missing business notification", m.binding, len(ids))
		}
		for _, id := range ids {
			if _, ok := observed.business.LoadAndDelete(digest(m.binding + "/" + id)); !ok {
				t.Fatal("wrong SaaS handoff")
			}
			var record struct {
				ID, Kind, State, Channel string
				Accepted, Delivered      time.Time
			}
			check(t, json.Unmarshal(g.call(g.url, m.key, "messages/"+id, nil, 200), &record))
			if record.ID != id || record.State != "delivered" || record.Kind != kind(m.binding) || record.Channel != "webhook" || record.Delivered.Before(record.Accepted) {
				t.Fatal("business receipt mismatch")
			}
			delays = append(delays, record.Delivered.Sub(record.Accepted).Microseconds())
			g.call(g.url, g.subscribers[1-index].key, "messages/"+id, nil, 404)
		}
		t.Log(m.binding, len(ids), "live SaaS records matched, foreign reads denied")
		all = append(all, delays...)
		clock := clocks[m.binding]
		clock.Lock()
		times := slices.Clone(clock.at)
		clock.Unlock()
		if len(times) != n {
			t.Fatal("unexpected receipt count", len(times))
		}
		gaps := doc{}
		var longest, baseline int64
		for i := 1; i < len(times); i++ {
			interval := times[i].Sub(times[i-1]).Microseconds()
			if times[i].Before(spans[0].Start) {
				baseline = max(baseline, interval)
			}
			longest = max(longest, interval)
		}
		for _, f := range spans {
			var gap int64
			for i := 1; i < len(times); i++ {
				if times[i].Before(f.Start) || times[i-1].After(f.End) {
					continue
				}
				gap = max(gap, times[i].Sub(times[i-1]).Microseconds())
			}
			if gap == 0 || !times[0].Before(f.Start) || !times[len(times)-1].After(f.End) {
				t.Fatal("missing live receiver", f.Name)
			}
			gaps[f.Name] = gap
		}
		report[m.binding] = doc{"latencyUs": quantiles(delays), "gapUs": gaps, "worstGapUs": longest, "baselineGapUs": baseline}
	}
	invalid := r
	invalid.Standby = nil
	g.call(g.endpoint, g.identities["collector"], quotesPath+"/cross-site/receipt", invalid, 422)
	bill := g.settle(q, r)
	for _, entry := range bill.Allocations {
		if entry.Margin.Assessment.BelowTarget || entry.Expense.WarmNano <= 0 || entry.Expense.MigrationNano <= 0 || entry.Expense.NetworkNano <= 0 {
			t.Fatal("incomplete charge", entry)
		}
	}
	g.portals(doc{"pool": true, "regional": true, "accountant": g.identities["accountant"], "finance": g.identities["audit-finance"], "id": "cross-site"})
	t.Logf("REGIONAL %s", raw(doc{"origin": origin, "site": site, "peak": peak.Load(), "accepted": r.End.Delivered - r.Start.Delivered, "direct": admitted.Load(), "business": 2 * stages, "errors": rejected.Load(), "events": spans, "tenants": report, "latencyUs": quantiles(all), "forecast": q.Estimated, "quoted": q.Pool.ForecastRevenueNano, "bill": bill, "samples": r.Standby}))
}
