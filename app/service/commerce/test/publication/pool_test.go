package publication_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

// The two product accounts run the same reserved workloads before and
// after consolidation. Each offer is locked before the first ingress.
func comparisonPlan() usecase.DeliveryPolicy {
	plan := notificationPlan()
	for name, p := range plan.Profiles {
		extra := int64(120)
		if p.Channel == "email" {
			extra += 180
		}
		for k, v := range p.Forecast.Active {
			v.Running += extra * 1000
			v.CPU += extra * 700000000
			p.Forecast.Active[k] = v
		}
		p.Forecast.ReservedMS += extra * 1000
		plan.Profiles[name] = p
	}
	return plan
}

type subscriber struct {
	binding, key, meter string
	sinks               *sandbox
}

func newSubscriber(x *trial, binding string) subscriber {
	s := x.receivers()
	s.up.Store(true)
	return subscriber{binding, secret(), secret(), s}
}
func (m subscriber) route() doc {
	to := "sink@example.invalid"
	if m.binding == "tenancy" {
		to = "tenant@example.invalid"
	}
	return doc{"consumer": m.binding, "tenant": cBinding(m.binding), "digest": digest(m.key), "meterDigest": digest(m.meter), "kinds": []string{kind(m.binding)}, "webhook": m.sinks.webhook, "secret": m.sinks.secret, "mailbox": to}
}
func trialCenter(t *testing.T, plan usecase.DeliveryPolicy) (*center, string, string) {
	x, owner, runtime := newTrial(t, os.Getenv("MATRIX_PUBLICATION_BIN"))
	pw := x.startResources()
	image := x.image("matrix-notification", "1.0.0")
	c := x.registry(owner, runtime, []string{image}, &plan)
	c.change("dev", "draft", 0, 204)
	c.change("dev", "submit", 0, 204)
	c.change("reviewer", "approve", 0, 204)
	return c, pw, image
}
func compareWindows(t *testing.T, mode string, run func(*testing.T, schedule, []string)) {
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || os.Getenv("MATRIX_POOL_COSTS") != mode {
		t.Skip("requires the isolated notification pool trial")
	}
	ran := false
	for _, load := range schedules {
		if filter := os.Getenv("MATRIX_COST_LOAD"); filter != "" && load.name != filter {
			continue
		}
		var channels []string
		for _, channel := range []string{"inbox", "webhook", "email"} {
			if filter := os.Getenv("MATRIX_COST_CHANNEL"); filter == "" || filter == channel {
				channels = append(channels, channel)
			}
		}
		if len(channels) > 0 {
			ran = true
			t.Run(load.name, func(t *testing.T) { run(t, load, channels) })
		}
	}
	if !ran {
		t.Fatal("no matching pool trial")
	}
}

func TestSeparateNotificationDeployments(t *testing.T) {
	compareWindows(t, "separate", func(t *testing.T, load schedule, channels []string) {
		type deployment struct {
			c       *center
			url     string
			account subscriber
		}
		var sites []deployment
		for _, name := range []string{"audit", "tenancy"} {
			c, pw, image := trialCenter(t, comparisonPlan())
			c.change(name, "subscribe", 0, 204)
			m := newSubscriber(c.trial, name)
			url := c.startRouter(0, image, pw, m.sinks, map[string]doc{name: m.route()})
			sites = append(sites, deployment{c, url, m})
		}
		for _, channel := range channels {
			t.Run(channel, func(t *testing.T) {
				for _, site := range sites {
					t.Run(site.account.binding, func(t *testing.T) {
						t.Parallel()
						c, m := site.c, site.account
						prior := c.t
						c.t = t
						defer func() { c.t = prior }()
						t.Log("dedicated", m.binding, channel, time.Now().UTC())
						c.bundle(site.url, m.key, m.meter, m.sinks, load, channel, m.binding)
					})
				}
			})
		}
	})
}

type notificationTrial struct {
	*center
	url, collector, standby string
	subscribers             []subscriber
	brokerPassword          string
}

func pooledTrial(t *testing.T, unit int64) notificationTrial {
	plan := comparisonPlan()
	plan.Pool = &usecase.NotificationPool{ID: "messages", Capacity: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"messages-per-minute": 5 * unit}}, Reservations: map[string]int64{"audit": 3 * unit, "tenancy": 2 * unit, "other": 1}}
	c, pw, image := trialCenter(t, plan)
	group := notificationTrial{center: c, collector: secret(), brokerPassword: pw}
	routes := map[string]doc{}
	for _, binding := range []string{"audit", "tenancy"} {
		c.change(binding, "subscribe", 0, 204)
		m := newSubscriber(c.trial, binding)
		group.subscribers = append(group.subscribers, m)
		routes[binding] = m.route()
	}
	c.change("other", "subscribe", 0, 422)
	if unit == 4 {
		c.verifyPoolAdoption()
		group.standby = secret()
		routes["other"] = doc{"consumer": "other", "tenant": cBinding("other"), "digest": digest(group.standby), "kinds": []string{"audit.failure"}}
	}
	group.url = c.meteredRouter(0, image, pw, group.subscribers[0].sinks, routes, group.collector)
	for _, m := range group.subscribers {
		c.call(group.url, m.key, "pool-meters/inbox", nil, 403)
		c.call(group.url, m.meter, "pool-meters/inbox", nil, 403)
	}
	c.call(group.url, group.collector, "meters/inbox", nil, 403)
	c.call(group.url, group.collector, "messages", nil, 403)
	return group
}

const quotesPath = "products/bundle-quotes"

// Reopen a populated registry under dedicated pricing, then enable the
// pool without republishing, replaying purchases or rewriting quotes.
func (c *center) verifyPoolAdoption() {
	ctx := c.t.Context()
	release := c.builds[0].Key()
	var prior usecase.Policy
	check(c.t, json.Unmarshal(raw(c.policy), &prior))
	d := prior.Publishing.Delivery[release]
	pool := d.Pool
	d.Pool = nil
	prior.Publishing.Delivery[release] = d
	reload := func(p usecase.Policy) error {
		db, err := postgres.New(c.admin, p)
		check(c.t, err)
		return db.Provision(ctx)
	}
	check(c.t, reload(prior))
	db, e := postgres.New(c.runtime, prior)
	check(c.t, e)
	before := usecase.Service{Policy: prior, DB: db, Now: time.Now}
	actor, e := prior.Authorize("team", "accountant", time.Now())
	check(c.t, e)
	record, e := before.QuoteDelivery(ctx, actor, usecase.DeliveryOrder{ID: "dedicated", Release: release, Binding: "audit", Profile: "low-inbox"})
	check(c.t, e)
	if record.Quote.Pool != nil {
		c.t.Fatal("unexpected shared rate")
	}
	pool.Capacity.MaxMembers = 1
	d.Pool = pool
	prior.Publishing.Delivery[release] = d
	if e := reload(prior); e != cost.Exhausted {
		c.t.Fatal("capacity below installed subscriptions", e)
	}
	check(c.t, db.Check(ctx))
	check(c.t, reload(c.policy))
	var after usecase.DeliveryRecord
	check(c.t, json.Unmarshal(c.call(c.endpoint, c.identities["accountant"], quotesPath+"/dedicated", nil, 200), &after))
	if !bytes.Equal(raw(after), raw(record)) {
		c.t.Fatal("dedicated quote changed on adoption")
	}
	c.t.Log("existing subscriptions and original dedicated quote retained, unsafe capacity reduction refused")
}

func (g notificationTrial) openQuote(id, profile string) usecase.DeliveryQuote {
	order := usecase.DeliveryOrder{ID: id, Profile: profile, Release: g.builds[0].Key()}
	var v usecase.DeliveryRecord
	check(g.t, json.Unmarshal(g.call(g.endpoint, g.identities["accountant"], quotesPath, order, 200), &v))
	if v.Bill != nil || v.Quote.Pool == nil || len(v.Quote.Pool.Members) != len(g.subscribers) {
		g.t.Fatal("missing pool contract")
	}
	return v.Quote
}
func (g notificationTrial) finishHandoffs(channel string) {
	if channel == "webhook" {
		g.call(g.url, g.collector, "pool-meters/webhook/flush", true, 204)
	}
}
func (g notificationTrial) reading(channel string) notification.Reading {
	var r notification.Reading
	check(g.t, json.Unmarshal(g.call(g.url, g.collector, "pool-meters/"+channel, nil, 200), &r))
	return r
}
func (g notificationTrial) settle(q usecase.DeliveryQuote, r usecase.DeliveryReceipt) usecase.DeliveryBill {
	url := quotesPath + "/" + q.Order.ID
	var rec usecase.DeliveryRecord
	for range 2 {
		g.call(g.endpoint, g.identities["collector"], url+"/receipt", r, 204)
	}
	check(g.t, json.Unmarshal(g.call(g.endpoint, g.identities["accountant"], url, nil, 200), &rec))
	if rec.Bill == nil || q.PriceMinor != rec.Quote.PriceMinor || len(rec.Bill.Allocations) != len(g.subscribers) {
		g.t.Fatal("pool bill missing")
	}
	var checkSum cost.DeliveryExpense
	var revenue int64
	for _, m := range g.subscribers {
		role := g.identities[m.binding+"-finance"]
		other := "tenancy"
		if m.binding == "tenancy" {
			other = "audit"
		}
		// The accountant can look up quotes in its own account. A provider
		// record must be indistinguishable from an unknown identifier.
		g.call(g.endpoint, role, url, nil, 404)
		g.call(g.endpoint, role, url+"/shares/"+other, nil, 403)
		g.call(g.endpoint, g.identities[m.binding], url+"/shares/"+m.binding, nil, 403)
		statement := g.call(g.endpoint, role, url+"/shares/"+m.binding, nil, 200)
		if bytes.Contains(statement, []byte(other)) || bytes.Contains(statement, []byte("tariff")) || bytes.Contains(statement, []byte("manifest")) {
			g.t.Fatal("private pool data in statement")
		}
		var v usecase.DeliveryStatement
		check(g.t, json.Unmarshal(statement, &v))
		member := q.Pool.Members[m.binding]
		if v.Binding != m.binding || !reflect.DeepEqual(v.Allocation, rec.Bill.Allocations[m.binding]) || !reflect.DeepEqual(v.Rate, member.Rate) || v.ForecastRevenueNano != member.ForecastRevenueNano || v.PriceMinor != member.PriceMinor || v.Active != member.Active || v.PerMinute != member.PerMinute || v.Estimated != member.Estimated {
			g.t.Fatal("tenant ledger mismatch")
		}
		e := v.Allocation.Expense
		checkSum.WarmNano += e.WarmNano
		checkSum.MigrationNano += e.MigrationNano
		checkSum.NetworkNano += e.NetworkNano
		checkSum.ActiveNano += e.ActiveNano
		checkSum.IdleNano += e.IdleNano
		checkSum.ChannelNano += e.ChannelNano
		checkSum.EgressNano += e.EgressNano
		checkSum.LaborNano += e.LaborNano
		checkSum.LaborMS += e.LaborMS
		checkSum.TotalNano += e.TotalNano
		revenue += v.Allocation.Margin.RevenueNano
	}
	if checkSum != rec.Bill.Expense || revenue != rec.Bill.Margin.RevenueNano {
		g.t.Fatal("pool conservation failed")
	}
	return *rec.Bill
}

func TestNotificationPoolLifecycle(t *testing.T) {
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || os.Getenv("MATRIX_POOL_COSTS") != "lifecycle" {
		t.Skip("requires notification pool trial")
	}
	g := pooledTrial(t, 4)
	g.call(g.url, g.standby, "messages", nil, 403)
	a, b := g.subscribers[0], g.subscribers[1]
	auditKey, tenantKey := secret(), secret()
	audit := g.consumer("audit", a.key, auditKey)
	tenants := g.consumer("tenancy", b.key, tenantKey)
	g.call(tenants, tenantKey, "enterprises", doc{"id": "acme", "name": "Acme"}, 200)
	q := g.openQuote("lifecycle", "low-inbox")
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading("inbox")}
	event := doc{"eventId": "rejected", "occurredAt": time.Now().UTC().Format(time.RFC3339), "actorRef": "agent", "action": "contract.approved", "targetRef": "invoice", "outcome": "failure", "correlationId": "approve"}
	g.call(audit, auditKey, "events", event, 200)
	g.call(tenants, tenantKey, "enterprises/acme/invitations", doc{"subject": "member"}, 200)
	g.waitKind(g.url, a.key, "audit.failure")
	g.waitKind(g.url, b.key, "tenant.invitation")
	for _, m := range g.subscribers {
		msg := doc{"kind": kind(m.binding), "id": "same", "channel": "inbox"}
		g.call(g.url, m.key, "messages", msg, 200)
		g.call(g.url, m.key, "messages", msg, 200)
		g.waitFor(g.url, m.key, "messages/same", "delivered")
	}
	g.call(g.url, a.key, "messages", doc{"kind": kind(a.binding), "id": "only-audit", "channel": "inbox"}, 200)
	g.waitFor(g.url, a.key, "messages/only-audit", "delivered")
	g.call(g.url, b.key, "messages/only-audit", nil, 404)
	g.call(g.url, b.key, "messages/only-audit/replay", true, 404)
	g.call(g.url, b.key, "messages", doc{"kind": "audit.failure", "id": "bad", "channel": "inbox"}, 403)
	r.Drained = g.snapshot()
	r.End = g.reading("inbox")
	bill := g.settle(q, r)
	if bill.Allocations["audit"].Load.Delivered != 3 || bill.Allocations["tenancy"].Load.Delivered != 2 || !bill.Margin.Assessment.BelowTarget {
		t.Fatal("low utilization, duplicate or scope")
	}
	t.Log("two real SaaS origins confirmed, 3:2 traffic, scoped statements, sparse-load alert")
	g.portals(doc{"pool": true, "accountant": g.identities["accountant"], "finance": g.identities["audit-finance"], "id": "lifecycle"})
	stale := g.openQuote("changed", "low-inbox")
	g.change("audit", "pause", 0, 204)
	g.change("other", "subscribe", 0, 422)
	g.call(g.url, a.key, "messages", nil, 403)
	// The paused holder pays only for its reservation. The other team
	// keeps sending without acquiring or paying for the held capacity.
	held := g.openQuote("held", "low-inbox")
	partial := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading("inbox")}
	g.call(g.url, b.key, "messages", doc{"kind": kind(b.binding), "id": "held", "channel": "inbox"}, 200)
	g.waitFor(g.url, b.key, "messages/held", "delivered")
	partial.Drained = g.snapshot()
	partial.End = g.reading("inbox")
	paused := g.settle(held, partial)
	idle := paused.Allocations[a.binding]
	if idle.Load.Delivered != 0 || idle.Margin.RevenueNano != 0 || idle.Expense.TotalNano <= 0 || !idle.Margin.Assessment.BelowTarget || paused.Allocations[b.binding].Load.Delivered != 1 {
		t.Fatal("paused charge or attribution", paused)
	}
	t.Log("paused capacity charged with no usage or revenue, active subscriber independently settled")
	g.change("audit", "resume", 0, 204)
	// Start after the previous bill. Only the intervening membership
	// history can invalidate this otherwise fresh, non-overlapping sample.
	interrupted := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading("inbox")}
	// Redis uses fixed UTC minute buckets. Cross-boundary retries are
	// permitted, so perform this short check away from a bucket edge.
	if sec := time.Now().UTC().Second(); sec > 45 {
		time.Sleep(time.Duration(61-sec) * time.Second)
	}
	admitted := 0
	for i := range 13 {
		code, _, err := g.request(g.url, a.key, "messages", doc{"kind": kind(a.binding), "id": fmt.Sprintf("quota-%d", i), "channel": "inbox"})
		check(t, err)
		if code == 429 {
			break
		}
		if code != 200 {
			t.Fatal("admission", code)
		}
		admitted++
	}
	if admitted != 9 && admitted != 12 {
		t.Fatal("tenant quota bypassed")
	}
	g.call(g.url, a.key, "messages", doc{"kind": kind(a.binding), "id": "same", "channel": "inbox"}, 200)
	g.call(g.url, b.key, "messages", doc{"kind": kind(b.binding), "id": "independent", "channel": "inbox"}, 200)
	g.waitFor(g.url, b.key, "messages/independent", "delivered")
	for i := range admitted {
		g.waitFor(g.url, a.key, fmt.Sprintf("messages/quota-%d", i), "delivered")
	}
	interrupted.Drained = g.snapshot()
	interrupted.End = g.reading("inbox")
	g.call(g.endpoint, g.identities["collector"], quotesPath+"/"+stale.Order.ID+"/receipt", interrupted, 409)
	g.change("audit", "cancel", 0, 204)
	g.change("other", "subscribe", 0, 204)
	g.call(g.url, g.standby, "messages", doc{"kind": "audit.failure", "id": "reused", "channel": "inbox"}, 200)
	g.waitFor(g.url, g.standby, "messages/reused", "delivered")
	g.call(g.url, g.standby, "messages/only-audit", nil, 404)
	g.call(g.url, a.key, "messages", nil, 403)
	g.call(g.url, b.key, "messages/same", nil, 200)
	g.call(g.endpoint, g.identities["audit-finance"], quotesPath+"/lifecycle/shares/audit", nil, 200)
	t.Log("capacity rejection, independent quota, pause protection, changed roster rejection, release and reuse verified")
}

func TestSharedNotificationDeployment(t *testing.T) {
	compareWindows(t, "shared", func(t *testing.T, load schedule, channels []string) {
		g := pooledTrial(t, 10000)
		g.sourceProbe(map[string]string{"peak": "inbox", "medium": "webhook", "low": "email"}[load.name])
		for _, channel := range channels {
			g.measurePool(load, channel)
		}
	})
}

func (g notificationTrial) sourceProbe(channel string) {
	a, b := g.subscribers[0], g.subscribers[1]
	type receipt struct{ ID, Channel, Kind, State string }
	recent := func(m subscriber) []receipt {
		var all []receipt
		check(g.t, json.Unmarshal(g.call(g.url, m.key, "messages", nil, 200), &all))
		return all
	}
	var prior = map[string]bool{}
	for _, m := range g.subscribers {
		for _, v := range recent(m) {
			prior[m.binding+"/"+v.ID] = true
		}
	}
	source, operator := secret(), secret()
	audit := g.consumerChannel("audit", a.key, source, channel)
	tenants := g.consumerChannel("tenancy", b.key, operator, channel)
	sink := func(m subscriber) (*sandbox, string) {
		if channel == "email" {
			if m.binding == "tenancy" {
				return a.sinks, "tenant-mail"
			}
			return a.sinks, "email"
		}
		return m.sinks, channel
	}
	if channel != "inbox" {
		for _, m := range g.subscribers {
			s, k := sink(m)
			s.expected.Store("probe/"+k, "waiting")
		}
	}
	g.call(tenants, operator, "enterprises", doc{"id": "acme", "name": "Acme"}, 200)
	g.call(audit, source, "events", doc{"eventId": "probe", "occurredAt": time.Now().UTC().Format(time.RFC3339), "actorRef": "agent", "action": "contract.approved", "targetRef": "invoice", "outcome": "failure", "correlationId": "approve"}, 200)
	g.call(tenants, operator, "enterprises/acme/invitations", doc{"subject": "member"}, 200)
	for i, m := range g.subscribers {
		var records []receipt
		for range 90 {
			records = nil
			for _, v := range recent(m) {
				if !prior[m.binding+"/"+v.ID] {
					records = append(records, v)
				}
			}
			if len(records) == 1 && records[0].State == "delivered" {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if len(records) != 1 || records[0].Channel != channel || records[0].Kind != kind(m.binding) || records[0].State != "delivered" {
			g.t.Fatal("wrong source or channel")
		}
		g.call(g.url, g.subscribers[1-i].key, "messages/"+records[0].ID, nil, 404)
		if channel != "inbox" {
			s, k := sink(m)
			if v, _ := s.expected.LoadAndDelete("probe/" + k); v != digest(m.binding+"/"+records[0].ID) {
				g.t.Fatal("wrong receiving subscription")
			}
		}
	}
	g.finishHandoffs(channel)
	g.t.Log("live audit failure and tenant invitation isolated via", channel)
	// The paired benchmark measures only notification resources. Do not
	// let application polling or upstream probe handoffs enter its window.
	g.stop("audit")
	g.stop("tenancy")
}
func (g notificationTrial) measurePool(load schedule, channel string) {
	const volume = 10000
	address := g.docker("port", g.containers["broker"], "5672")
	conn, err := amqp.DialConfig("amqp://notify:"+g.brokerPassword+"@"+address+"/", amqp.Config{Dial: amqp.DefaultDial(5 * time.Second)})
	if err != nil {
		g.t.Fatal("queue observer unavailable")
	}
	defer conn.Close()
	probe, err := conn.Channel()
	check(g.t, err)
	maxReady := map[string]int{}
	observe := func() {
		for _, m := range g.subscribers {
			queue, e := probe.QueueInspect("notify." + digest(g.builds[0].Key()+":"+m.binding))
			check(g.t, e)
			maxReady[m.binding] = max(maxReady[m.binding], queue.Messages)
			if queue.Messages > 32 {
				g.t.Fatalf("subscription %s backlog admitted beyond dispatch window: %d", m.binding, queue.Messages)
			}
		}
	}
	id := load.name + "-" + channel
	q := g.openQuote(id, id)
	g.t.Logf("locked pool %s audit=%d tenancy=%d", id, q.Pool.Members["audit"].PriceMinor, q.Pool.Members["tenancy"].PriceMinor)
	receiver := func(m subscriber) *sandbox {
		if channel == "email" {
			return g.subscribers[0].sinks
		}
		return m.sinks
	}
	for _, m := range g.subscribers {
		expectMessages(receiver(m), m.binding, id, channel)
	}
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading(channel)}
	failures := make(chan error, len(g.subscribers))
	start := time.Now()
	for _, m := range g.subscribers {
		go func() { failures <- g.submit(g.url, m.key, m.binding, id, channel, load, start) }()
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for pending := len(g.subscribers); pending > 0; {
		select {
		case e := <-failures:
			check(g.t, e)
			pending--
		case <-tick.C:
			observe()
		}
	}
	g.t.Logf("submitted %s for both accounts in %s", id, time.Since(start))
	for {
		observe()
		v := g.reading(channel)
		if v.Delivered-r.Start.Delivered == volume*2 && v.Unresolved == 0 {
			break
		}
		if time.Since(start) > drainTimeout(q) {
			g.t.Fatal("undrained pool", v.Delivered, v.Unresolved)
		}
		time.Sleep(time.Second)
	}
	elapsed := time.Since(start)
	g.finishHandoffs(channel)
	r.Drained = g.snapshot()
	if load.idleSeconds > 0 {
		time.Sleep(time.Duration(load.idleSeconds) * time.Second)
		r.AfterIdle = g.snapshot()
	}
	r.End = g.reading(channel)
	for _, m := range g.subscribers {
		g.verifyBatch(receiver(m), m.binding, id, channel)
		got := g.call(g.url, m.key, "messages/"+messageID(id, 0), nil, 200)
		if !bytes.Contains(got, []byte(kind(m.binding))) {
			g.t.Fatal("crossed message namespace")
		}
	}
	bill := g.settle(q, r)
	for binding, v := range bill.Allocations {
		if v.Load.Delivered != volume || v.Margin.Assessment.BelowTarget || v.Margin.Assessment.OverBudget {
			g.t.Error("account gate", binding, v)
		}
	}
	g.t.Logf("RESULT %s", raw(doc{"profile": id, "binding": "pool", "maxReady": maxReady, "elapsedMs": elapsed.Milliseconds(), "confirmed": volume * 2, "forecast": q.Estimated, "priceMinor": q.PriceMinor, "reservations": q.Pool.Members, "bill": bill}))
	if id == "medium-inbox" {
		g.portals(doc{"pool": true, "accountant": g.identities["accountant"], "finance": g.identities["audit-finance"], "id": id})
	}
}
