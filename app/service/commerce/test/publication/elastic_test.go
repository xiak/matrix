package publication_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

// Run each deployment separately on the same host. Each ledger contains
// actual ten-thousand-message batches, including every idle reservation.
func TestDispatchEconomics(t *testing.T) {
	mode := os.Getenv("MATRIX_POOL_COSTS")
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || (mode != "fixed" && mode != "elastic") {
		t.Skip("requires isolated dispatch comparison")
	}
	ran := false
	for _, channel := range []string{"email", "inbox", "webhook"} {
		if filter := os.Getenv("MATRIX_COST_CHANNEL"); filter != "" && filter != channel {
			continue
		}
		ran = true
		t.Run(channel, func(t *testing.T) {
			plan := dispatchPlan(mode == "elastic")
			c, pw, image := trialCenter(t, plan)
			a, b := newSubscriber(c.trial, "audit"), newSubscriber(c.trial, "tenancy")
			c.change("audit", "subscribe", 0, 204)
			g := notificationTrial{center: c, collector: secret(), subscribers: []subscriber{a}, brokerPassword: pw}
			g.url = c.meteredRouter(0, image, pw, a.sinks, map[string]doc{"audit": a.route(), "tenancy": b.route()}, g.collector)
			run := func(id, profile string, rate int64, idle int) {
				g.dispatchWindow(id, channel, schedule{name: profile, perSecond: rate, idleSeconds: int64(idle)}, a.sinks)
			}
			run("solo-a", "medium", 90, 12)
			c.change("tenancy", "subscribe", 0, 204)
			c.change("other", "subscribe", 0, 422)
			g.subscribers = []subscriber{a, b}
			g.sourceProbe(channel)
			run("full", "peak", 0, 0)
			if mode == "elastic" && channel == "inbox" {
				g.portals(doc{"pool": true, "commitment": true, "elastic": true, "accountant": g.identities["accountant"], "finance": g.identities["audit-finance"], "id": "full"})
			}
			run("skew", "medium", 160, 12)
			c.change("audit", "cancel", 0, 204)
			if mode == "elastic" {
				g.awaitCancellation("audit")
			}
			c.call(g.url, a.key, "messages", nil, 403)
			g.subscribers = []subscriber{b}
			run("solo-b", "low", 40, 18)
			c.change("tenancy", "cancel", 0, 204)
			if mode == "elastic" {
				g.awaitCancellation("tenancy")
				g.awaitPoolCount(0, 0)
			}
		})
	}
	if !ran {
		t.Fatal("unknown channel")
	}
}
func (g notificationTrial) dispatchWindow(id, channel string, load schedule, smtp *sandbox) {
	if channel == "email" {
		load.perSecond = map[string]int64{"solo-a": 38, "full": 24, "skew": 42, "solo-b": 30}[id]
	}
	total := 0
	receiver := func(m subscriber) *sandbox {
		if channel == "email" {
			return smtp
		}
		return m.sinks
	}
	count := func(m subscriber) int {
		if id == "skew" && m.binding == "tenancy" {
			return 0
		}
		return 10000
	}
	for _, m := range g.subscribers {
		n := count(m)
		total += n
		expectCount(receiver(m), m.binding, id, channel, n)
	}
	q := g.openQuote(id, load.name+"-"+channel)
	elastic := q.Pool.Occupancy.Dispatch != nil
	if elastic {
		if len(q.Pool.Occupancy.Reservations) != len(g.subscribers) {
			g.t.Fatal("pool allocation")
		}
		if len(g.subscribers) == 2 && q.Pool.Members["audit"].DispatchPool == q.Pool.Members["tenancy"].DispatchPool {
			g.t.Fatal("overloaded pool")
		}
	}
	g.t.Log("locked", channel, id, total, load.perSecond, time.Now().UTC())
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading(channel)}
	start := time.Now()
	done := make(chan error, len(g.subscribers))
	for _, m := range g.subscribers {
		go func() { done <- g.submitCount(g.url, m.key, m.binding, id, channel, load, start, count(m)) }()
	}
	var during, after *poolObservation
	if elastic {
		active := total / 10000
		during = g.awaitPoolCount(len(g.subscribers), active)
	}
	for range g.subscribers {
		check(g.t, <-done)
	}
	var bytesAtDelivery int64
	for {
		v := g.reading(channel)
		if v.Delivered-r.Start.Delivered == int64(total) && v.Unresolved == 0 {
			bytesAtDelivery = v.SentBytes
			break
		}
		if time.Since(start) > drainTimeout(q) {
			g.t.Fatal("undrained dispatch", v.Delivered-r.Start.Delivered, total)
		}
		time.Sleep(300 * time.Millisecond)
	}
	elapsed := time.Since(start)
	g.finishHandoffs(channel)
	r.Drained = g.snapshot()
	if load.idleSeconds > 0 {
		time.Sleep(time.Second * time.Duration(load.idleSeconds))
		r.AfterIdle = g.snapshot()
	}
	r.End = g.reading(channel)
	if elastic && load.idleSeconds > 0 {
		after = g.awaitPoolCount(len(g.subscribers), 0)
	}
	for _, m := range g.subscribers {
		g.verifyCount(receiver(m), m.binding, id, channel, count(m))
		if count(m) > 0 {
			got := g.call(g.url, m.key, "messages/"+messageID(id, 0), nil, 200)
			if !bytes.Contains(got, []byte(kind(m.binding))) {
				g.t.Fatal("crossed binding")
			}
		} else {
			g.call(g.url, m.key, "messages/"+messageID(id, 0), nil, 404)
		}
	}
	bill := g.settle(q, r)
	for _, m := range g.subscribers {
		part := bill.Allocations[m.binding]
		if part.Load.Delivered != int64(count(m)) || part.Margin.Assessment.BelowTarget || part.Charge == nil {
			g.t.Error("incomplete or below target", m.binding, part.Margin)
		}
	}
	g.t.Logf("RESULT %s", raw(doc{"closingBytes": r.End.SentBytes - bytesAtDelivery, "during": during, "after": after, "mode": os.Getenv("MATRIX_POOL_COSTS"), "channel": channel, "scenario": id, "profile": q.Order.Profile, "rate": load.perSecond, "idle": load.idleSeconds, "elapsedMs": elapsed.Milliseconds(), "reservation": q.Pool, "forecast": q.Estimated, "plannedMs": q.Forecast.ReservedMS, "bill": bill}))
}

func dispatchPlan(elastic bool) usecase.DeliveryPolicy {
	plan := comparisonPlan()
	plan.Pool = &usecase.NotificationPool{ID: "messages", Capacity: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"messages-per-minute": 50000}}, Reservations: map[string]int64{"audit": 30000, "tenancy": 20000, "other": 1}, Commitment: &quote.CapacityPricing{MinimumHourlyMinor: 75, PoolHourlyMinor: 155}}
	if elastic {
		plan.Pool.Dispatch = &usecase.DispatchPolicy{PerPool: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"messages-per-minute": 30000}}, MaxPools: 2, IdleSeconds: 4}
	}
	return plan
}

type poolObservation struct {
	Revision      int64
	Healthy       bool
	Starts, Stops int64
	Pools         map[int]struct {
		State   string
		Members []string
		Pending int64
	}
}

func (g notificationTrial) awaitPoolCount(reserved, live int) *poolObservation {
	g.t.Helper()
	var last poolObservation
	for range 150 {
		var v poolObservation
		check(g.t, json.Unmarshal(g.call(g.url, g.collector, "dispatch-pools", nil, 200), &v))
		last = v
		ready, parked := 0, 0
		for _, p := range v.Pools {
			switch p.State {
			case "ready":
				ready++
			case "parked":
				parked++
			}
		}
		if v.Healthy && v.Revision >= g.revision && len(v.Pools) == reserved && ready == live && parked == reserved-live {
			return &v
		}
		time.Sleep(200 * time.Millisecond)
	}
	g.t.Fatalf("expected %d live in %d assigned pools; got %+v", live, reserved, last)
	return nil
}
func (g notificationTrial) awaitCancellation(id string) {
	g.t.Helper()
	for range 150 {
		var view usecase.Studio
		check(g.t, json.Unmarshal(g.call(g.endpoint, g.identities[id], "products", nil, 200), &view))
		if len(view.Connections) == 1 && view.Connections[0].State == "cancelled" {
			g.revision = view.Revision
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	g.t.Fatal("cancellation did not release", id)
}

func (g notificationTrial) observeQueues() (*amqp.Channel, func()) {
	g.t.Helper()
	address := g.docker("port", g.containers["broker"], "5672")
	conn, err := amqp.DialConfig("amqp://notify:"+g.brokerPassword+"@"+address+"/", amqp.Config{Dial: amqp.DefaultDial(4 * time.Second)})
	if err != nil {
		g.t.Fatal("broker observer unavailable")
	}
	ch, err := conn.Channel()
	check(g.t, err)
	return ch, func() { _ = conn.Close() }
}

func (g notificationTrial) assertConsumers(active map[string]int) {
	g.t.Helper()
	ch, closeObserver := g.observeQueues()
	defer closeObserver()
	for id, n := range active {
		q, err := ch.QueueInspect("notify." + digest(g.builds[0].Key()+":"+id))
		check(g.t, err)
		if q.Consumers != n {
			g.t.Fatalf("%s consumers %d want %d", id, q.Consumers, n)
		}
	}
}

// Exercise actual AMQP consumers and the durable Redis fence during a
// broker outage, router restart and terminal failure, outside cost samples.
func TestDispatchLifecycle(t *testing.T) {
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || os.Getenv("MATRIX_POOL_COSTS") != "dispatch" {
		t.Skip("requires isolated dispatch trial")
	}
	c, pw, image := trialCenter(t, dispatchPlan(true))
	a, b := newSubscriber(c.trial, "audit"), newSubscriber(c.trial, "tenancy")
	g := notificationTrial{center: c, collector: secret(), subscribers: []subscriber{a, b}, brokerPassword: pw, standby: secret()}
	routes := map[string]doc{"audit": a.route(), "tenancy": b.route(), "other": {"consumer": "other", "tenant": "beta", "digest": digest(g.standby), "kinds": []string{"audit.failure"}}}
	g.url = c.meteredRouter(0, image, pw, a.sinks, routes, g.collector)
	g.awaitPoolCount(0, 0)
	for _, key := range []string{a.key, a.meter, g.standby} {
		g.call(g.url, key, "dispatch-pools", nil, 403)
		g.call(g.url, key, "pool-meters/webhook/flush", true, 403)
	}
	g.call(g.endpoint, g.identities["accountant"], "notification-dispatch", doc{"release": g.builds[0].Key()}, 403)
	g.call(g.url, g.collector, "pool-meters/webhook/flush", doc{"tenant": "beta"}, 400)
	c.change("audit", "subscribe", 0, 204)
	g.awaitPoolCount(1, 1)
	g.assertConsumers(map[string]int{"audit": 1})
	c.change("tenancy", "subscribe", 0, 204)
	c.change("other", "subscribe", 0, 422)
	g.awaitPoolCount(2, 2)
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 1})
	g.awaitPoolCount(2, 0)
	g.assertConsumers(map[string]int{"audit": 0, "tenancy": 0})
	c.change("other", "subscribe", 0, 422)
	t.Log("full reservation woke second pool, quiet pools parked with both quotas protected")
	send := func(m subscriber, id string, code int) {
		g.call(g.url, m.key, "messages", doc{"id": id, "kind": kind(m.binding), "channel": "inbox"}, code)
	}
	send(a, "wake", 200)
	send(a, "wake", 200)
	g.waitFor(g.url, a.key, "messages/wake", "delivered")
	g.call(g.url, b.key, "messages/wake", nil, 404)
	g.awaitPoolCount(2, 1)
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 0})
	c.change("tenancy", "pause", 0, 204)
	send(b, "paused", 403)
	c.change("other", "subscribe", 0, 422)
	c.change("tenancy", "resume", 0, 204)
	g.stop("broker")
	const volume = 100
	for _, m := range g.subscribers {
		for i := range volume {
			send(m, messageID("outage", i), 200)
		}
	}
	a.sinks.up.Store(false)
	g.call(g.url, a.key, "messages", doc{"id": "webhook", "channel": "webhook", "kind": kind("audit")}, 200)
	c.change("audit", "cancel", 0, 204)
	send(a, "late", 403)
	c.change("other", "subscribe", 0, 422)
	g.stop("router")
	g.url = g.restart("router")
	g.ready("router", g.url)
	g.docker("start", g.containers["broker"])
	g.waitFor(g.url, b.key, "messages/outage-00099", "delivered")
	g.waitFor(g.url, a.key, "messages/webhook", "dead")
	c.change("other", "subscribe", 0, 422)
	g.call(g.url, b.key, "messages/webhook/replay", true, 404)
	for _, m := range g.subscribers {
		g.waitFor(g.url, m.key, "messages/outage-00099", "delivered")
		g.verifyCount(m.sinks, m.binding, "outage", "inbox", volume)
	}
	t.Log("200 accepted messages recovered across broker and router outage, terminal failure retains its reservation")
	a.sinks.up.Store(true)
	g.call(g.url, a.key, "messages/webhook/replay", true, 200)
	g.awaitCancellation("audit")
	g.verifyCount(a.sinks, "audit", "outage", "inbox", volume)
	if a.sinks.attempts.Load() != 5 {
		t.Fatal("terminal replay did not reach receiver", a.sinks.attempts.Load())
	}
	g.call(g.url, a.key, "messages/wake", nil, 403)
	c.change("other", "subscribe", 0, 204)
	v := g.awaitPoolCount(1, 1)
	if len(v.Pools[1].Members) != 2 {
		t.Fatal("freed capacity was not reused")
	}
	g.assertConsumers(map[string]int{"audit": 0, "other": 1, "tenancy": 1})
	g.call(g.url, g.standby, "messages/wake", nil, 404)
	send(b, "survivor", 200)
	g.waitFor(g.url, b.key, "messages/survivor", "delivered")
	c.change("other", "cancel", 0, 204)
	g.awaitCancellation("other")
	c.change("tenancy", "cancel", 0, 204)
	g.awaitCancellation("tenancy")
	last := g.awaitPoolCount(0, 0)
	if last.Starts != last.Stops {
		t.Fatalf("consumer leak %+v", last)
	}
	t.Log("terminal replay completed, seat reused without receipt access, final pool stopped")
}

// Change only the deployment policy on a populated single-pool installation.
// Queue names, credentials, Redis keys and signed-off offers must survive.
func TestDispatchAdoption(t *testing.T) {
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || os.Getenv("MATRIX_POOL_COSTS") != "dispatch" {
		t.Skip("requires installed pool trial")
	}
	c, pw, image := trialCenter(t, dispatchPlan(false))
	a, b := newSubscriber(c.trial, "audit"), newSubscriber(c.trial, "tenancy")
	g := notificationTrial{center: c, subscribers: []subscriber{a, b}, collector: secret()}
	routes := map[string]doc{"audit": a.route(), "tenancy": b.route()}
	c.change("audit", "subscribe", 0, 204)
	c.change("tenancy", "subscribe", 0, 204)
	g.url = g.meteredRouter(0, image, pw, a.sinks, routes, g.collector)
	exercise := func(q usecase.DeliveryQuote, id string) {
		r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading("inbox")}
		for _, m := range g.subscribers {
			c.call(g.url, m.key, "messages", doc{"id": id, "kind": kind(m.binding), "channel": "inbox"}, 200)
			g.waitFor(g.url, m.key, "messages/"+id, "delivered")
		}
		r.Drained = g.snapshot()
		r.End = g.reading("inbox")
		g.settle(q, r)
	}
	record := func(id string) []byte {
		return g.call(g.endpoint, g.identities["accountant"], quotesPath+"/"+id, nil, 200)
	}
	exercise(g.openQuote("history", "low-inbox"), "prior")
	pending := g.openQuote("open", "low-inbox")
	before, open := record("history"), record("open")
	old := g.call(g.url, a.key, "messages/prior", nil, 200)
	// Keep the old deployment stopped. The replacement reuses its data.
	g.stop("router")
	var next usecase.Policy
	check(t, json.Unmarshal(raw(c.policy), &next))
	key := g.builds[0].Key()
	pool := next.Publishing.Delivery[key].Pool
	pool.Dispatch = dispatchPlan(true).Pool.Dispatch
	pool.Dispatch.LeadMillis = 2400
	pool.Dispatch.BurstPerSecond = 12
	apply := func() error {
		owner, e := postgres.New(g.admin, next)
		check(t, e)
		return owner.Provision(t.Context())
	}
	pool.Dispatch.MaxPools = 1
	if e := apply(); e != cost.Exhausted {
		t.Fatal("accepted insufficient dispatch capacity", e)
	}
	if !bytes.Equal(before, record("history")) {
		t.Fatal("failed adoption changed existing policy")
	}
	pool.Dispatch.MaxPools = 2
	check(t, apply())
	c.policy = next
	c.serveRegistry()
	g.url = g.deployRouter("next", 0, image, pw, a.sinks, routes, g.collector)
	g.containers["router"] = g.containers["next"]
	if !bytes.Equal(before, record("history")) || !bytes.Equal(open, record("open")) {
		t.Fatal("historical ledger changed")
	}
	if !bytes.Equal(old, g.call(g.url, a.key, "messages/prior", nil, 200)) {
		t.Fatal("prior receipt changed")
	}
	g.call(g.url, a.key, "messages", doc{"id": "prior", "kind": kind(a.binding), "channel": "inbox"}, 200)
	if g.reading("inbox").Delivered != 0 {
		t.Fatal("redelivered on activation")
	}
	exercise(pending, "retained")
	if !bytes.Equal(before, record("history")) {
		t.Fatal("historical settlement overwritten")
	}
	q := g.openQuote("adopted", "low-inbox")
	if len(q.Pool.Occupancy.Reservations) != 2 || q.Pool.Occupancy.Dispatch.LeadMillis != 2400 || pending.Pool.Occupancy.Dispatch != nil || pending.PriceMinor != q.PriceMinor {
		t.Fatal("old order repriced")
	}
	t.Log("unsafe policy rejected; installed receipts, reservations and prior ledger retained; original open order settled")
}
