package publication_test

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

// Use the same admissible reservation and cost envelope on both sides.
// Consumer placement is the only input changed by the experiment.
func forecastPlan(enabled bool) usecase.DeliveryPolicy {
	p := dispatchPlan(true)
	d := p.Pool.Dispatch
	d.PerPool.Limits["messages-per-minute"] = 50000
	d.IdleSeconds = 3
	if enabled {
		d.LeadMillis = 2400
		d.BurstPerSecond = 12
	}
	return p
}

func TestForecastDelivery(t *testing.T) {
	mode := os.Getenv("MATRIX_POOL_COSTS")
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || (mode != "reactive" && mode != "predictive") {
		t.Skip("requires a notification scheduling trial")
	}
	ran := false
	for _, ch := range []string{"inbox", "webhook", "email"} {
		if filter := os.Getenv("MATRIX_COST_CHANNEL"); filter != "" && filter != ch {
			continue
		}
		ran = true
		t.Run(ch, func(t *testing.T) {
			g := forecastDeployment(t, mode == "predictive")
			g.sourceProbe(ch)
			g.awaitPoolCount(1, 0)
			g.forecastWindow(mode, ch)
			if mode == "predictive" && ch == "inbox" {
				g.portals(doc{"pool": true, "predictive": true, "commitment": true, "accountant": g.identities["accountant"], "finance": g.identities["audit-finance"], "id": "cadence"})
			}
		})
	}
	if !ran {
		t.Fatal("unknown trial channel")
	}
}

func forecastDeployment(t *testing.T, enabled bool) notificationTrial {
	c, pw, image := trialCenter(t, forecastPlan(enabled))
	a, b := newSubscriber(c.trial, "audit"), newSubscriber(c.trial, "tenancy")
	g := notificationTrial{center: c, subscribers: []subscriber{a, b}, collector: secret(), brokerPassword: pw}
	c.change("audit", "subscribe", 0, 204)
	c.change("tenancy", "subscribe", 0, 204)
	g.url = c.meteredRouter(0, image, pw, a.sinks, map[string]doc{"audit": a.route(), "tenancy": b.route()}, g.collector)
	return g
}

type forecastObservation struct {
	poolObservation
	Prewarms, Migrations, Consolidations, Rollbacks int64
}

func (g notificationTrial) forecastStatus() forecastObservation {
	var v forecastObservation
	check(g.t, json.Unmarshal(g.call(g.url, g.collector, "dispatch-pools", nil, 200), &v))
	if !v.Healthy || v.Revision < g.revision {
		g.t.Fatal("invalid runtime sample", v)
	}
	return v
}

func (v forecastObservation) serving() int {
	n, members := 0, 0
	for _, p := range v.Pools {
		if p.State == "ready" {
			n++
			members += len(p.Members)
		}
	}
	if members != 2 {
		return 0
	}
	return n
}

const pulses = 8
const batches = 1240
const trickle = 10

func (g notificationTrial) forecastWindow(mode, ch string) {
	g.t.Helper()
	rate, period := int64(180), 18*time.Second
	if ch == "email" {
		rate, period = 24, 64*time.Second
	}
	high := time.Duration(batches) * time.Second / time.Duration(rate)
	sink := func(m subscriber) *sandbox {
		if ch == "email" {
			return g.subscribers[0].sinks
		}
		return m.sinks
	}
	label := func(i int) string { return fmt.Sprintf("pulse%d", i) }
	for i := range pulses {
		for _, m := range g.subscribers {
			expectCount(sink(m), m.binding, label(i), ch, batches)
			expectCount(sink(m), m.binding, label(i)+"tail", ch, trickle)
		}
	}
	queues, closeObserver := g.observeQueues()
	defer closeObserver()
	// The control-plane snapshot can trail the AMQP subscription by a
	// whole tick. Measure queue readiness on both sides, on the same clock.
	consuming := func() bool {
		ready := true
		for _, m := range g.subscribers {
			q, e := queues.QueueInspect("notify." + digest(g.builds[0].Key()+":"+m.binding))
			check(g.t, e)
			if q.Consumers > 1 {
				g.t.Fatal("overlapping consumers", m.binding)
			}
			ready = ready && q.Consumers == 1
		}
		return ready
	}
	q := g.openQuote("cadence", "medium-"+ch)
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading(ch)}
	start := time.Now().Add(100 * time.Millisecond)
	var events []doc
	for i := range pulses {
		at := start.Add(time.Duration(i)*period + time.Duration(i*110%400)*time.Millisecond)
		time.Sleep(time.Until(at.Add(-3 * time.Second)))
		var available time.Time
		var prior forecastObservation
		// Observe externally. No forecast, tick or schedule is sent to the router.
		for {
			prior = g.forecastStatus()
			if consuming() {
				if available.IsZero() {
					available = time.Now()
				}
			} else {
				available = time.Time{}
			}
			if !time.Now().Before(at) {
				break
			}
			time.Sleep(min(40*time.Millisecond, time.Until(at)))
		}
		sent := time.Now()
		if sent.Sub(at) > 500*time.Millisecond {
			g.t.Fatal("missed traffic schedule")
		}
		done := make(chan error, 2)
		for _, m := range g.subscribers {
			go func() {
				err := g.submitCount(g.url, m.key, m.binding, label(i), ch, schedule{perSecond: rate}, sent, batches)
				if err == nil {
					err = g.submitCount(g.url, m.key, m.binding, label(i)+"tail", ch, schedule{perSecond: 2}, sent.Add(high), trickle)
				}
				done <- err
			}()
		}
		for available.IsZero() {
			if consuming() {
				available = time.Now()
				break
			}
			if time.Since(sent) > 4*time.Second {
				g.t.Fatal("no active consumers")
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(time.Until(sent.Add(3 * time.Second)))
		peak := g.forecastStatus()
		for range g.subscribers {
			check(g.t, <-done)
		}
		low := g.forecastStatus()
		if peak.serving() == 0 || low.serving() != 1 {
			g.t.Fatal("not serving the planned workload", peak, low)
		}
		if mode == "predictive" && (peak.serving() != 2 || low.Consolidations <= prior.Consolidations || low.Rollbacks != 0 || i >= 3 && (prior.serving() != 2 || !available.Before(sent))) {
			g.t.Fatal("expected prewarm, split and online consolidation", i, prior, peak, low)
		}
		ready := available.Sub(sent).Microseconds()
		events = append(events, doc{"pulse": i + 1, "readyUs": ready, "before": prior.serving(), "peak": peak.serving(), "low": low.serving(), "prewarms": low.Prewarms, "moves": low.Migrations, "merges": low.Consolidations, "starts": low.Starts, "stops": low.Stops})
		g.t.Log("pulse", ch, i+1, "readyUs", ready, "pools", prior.serving(), peak.serving(), low.serving(), "merges", low.Consolidations)
	}
	for {
		v := g.reading(ch)
		if v.Delivered-r.Start.Delivered == 20000 && v.Unresolved == 0 {
			break
		}
		if time.Since(start) > period*pulses+time.Minute {
			g.t.Fatal("failed to drain", v.Delivered-r.Start.Delivered)
		}
		time.Sleep(100 * time.Millisecond)
	}
	g.finishHandoffs(ch)
	r.Drained = g.snapshot()
	time.Sleep(time.Until(start.Add(pulses * period)))
	r.AfterIdle = g.snapshot()
	r.End = g.reading(ch)
	var all, learned, first, tail []int64
	byMember := map[string]doc{}
	for _, m := range g.subscribers {
		var lat []int64
		for i := range pulses {
			for _, batch := range []struct {
				name string
				n    int
			}{{label(i), batches}, {label(i) + "tail", trickle}} {
				g.verifyCount(sink(m), m.binding, batch.name, ch, batch.n)
				sample := g.deliveryTimes(m.binding, batch.name, batch.n)
				lat = append(lat, sample...)
				for _, us := range sample {
					if us >= int64(20*time.Second/time.Microsecond) {
						g.t.Fatal("delivery stalled for an outbox lease", m.binding, batch.name, us)
					}
				}
				if i >= 3 {
					learned = append(learned, sample...)
					if batch.n == batches {
						first = append(first, sample[0])
					} else {
						tail = append(tail, sample...)
					}
				}
			}
		}
		all = append(all, lat...)
		byMember[m.binding] = quantiles(lat)
	}
	bill := g.settle(q, r)
	if bill.Usage.Attempts != 20000 || bill.Usage.Delivered != 20000 || bill.Margin.Assessment.BelowTarget {
		g.t.Fatal("incomplete delivery or margin", bill.Margin)
	}
	for _, part := range bill.Allocations {
		if part.Load.Delivered != 10000 || part.Margin.Assessment.BelowTarget {
			g.t.Fatal("subscriber shortfall", part.Margin)
		}
	}
	g.t.Logf("RESULT %s", raw(doc{"mode": mode, "channel": ch, "rate": rate, "periodSeconds": period.Seconds(), "events": events, "latencyUs": quantiles(all), "learnedUs": quantiles(learned), "firstUs": quantiles(first), "tailUs": quantiles(tail), "byMemberUs": byMember, "reservation": q.Pool, "bill": bill, "forecast": q.Estimated, "plannedMs": q.Forecast.ReservedMS}))
}

// Retrieve timestamps from the durable receipts after closing the window.
// Accepted and delivered are both stamped on the same notification host.
func (g notificationTrial) deliveryTimes(binding, label string, n int) []int64 {
	times := strings.Fields(g.docker("exec", g.containers["redis"], "redis-cli", "--raw", "EVAL", `local res={}
 for i=0,tonumber(ARGV[2])-1 do
 local k=ARGV[1]..string.format('-%05d',i)
 local v=cjson.decode(redis.call('HGET',KEYS[1],k))
 table.insert(res,v.accepted)
 table.insert(res,v.delivered)
 end return res`, "1", "notification:{"+binding+"}:receipts", label, fmt.Sprint(n)))
	if len(times) != 2*n {
		g.t.Fatal("missing timing evidence", label, len(times))
	}
	lat := make([]int64, n)
	for i := range n {
		a, e := time.Parse(time.RFC3339Nano, times[i*2])
		check(g.t, e)
		b, e := time.Parse(time.RFC3339Nano, times[i*2+1])
		check(g.t, e)
		lat[i] = b.Sub(a).Microseconds()
		if lat[i] < 0 {
			g.t.Fatal("unreliable receipt clock")
		}
	}
	return lat
}
func quantiles(v []int64) doc {
	slices.Sort(v)
	rank := func(n int) int64 { return v[(len(v)*n-1)/100] }
	return doc{"count": len(v), "p50": rank(50), "p95": rank(95), "p99": rank(99), "max": rank(100)}
}

// Limit only this isolated broker account to its already live connection.
// The planner must keep routing on the source until another link can be
// authorized, then move the busy tenant, and consolidate while both send.
func TestForecastRollback(t *testing.T) {
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || os.Getenv("MATRIX_POOL_COSTS") != "migration" {
		t.Skip("requires an isolated AMQP broker")
	}
	g := forecastDeployment(t, true)
	for _, m := range g.subscribers {
		g.call(g.url, m.key, "dispatch-pools", nil, 403)
		g.call(g.url, m.meter, "dispatch-pools", nil, 403)
	}
	g.awaitPoolCount(1, 1)
	ctl := func(action, limit string) {
		g.docker("exec", g.containers["broker"], "rabbitmqctl", action, "notify", limit)
	}
	ctl("set_user_limits", `{"max-connections":1}`)
	a, b := g.subscribers[0], g.subscribers[1]
	g.call(g.url, a.key, "messages", doc{"id": "wake", "kind": kind(a.binding), "channel": "inbox"}, 200)
	g.waitFor(g.url, a.key, "messages/wake", "delivered")
	g.call(g.url, b.key, "messages/wake", nil, 404)
	home := g.awaitPoolCount(1, 1)
	start := time.Now()
	done := make(chan error, 2)
	for _, m := range g.subscribers {
		go func() {
			e := g.submitCount(g.url, m.key, m.binding, "busy", "inbox", schedule{perSecond: 60}, start, 720)
			if e == nil {
				e = g.submitCount(g.url, m.key, m.binding, "quiet", "inbox", schedule{perSecond: 2}, start.Add(12*time.Second), 16)
			}
			done <- e
		}()
	}
	var v forecastObservation
	for time.Since(start) < 6*time.Second {
		v = g.forecastStatus()
		if v.Rollbacks > 0 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if v.Rollbacks == 0 || v.Migrations != 0 || v.serving() != 1 || v.Starts != home.Starts || v.Stops != home.Stops {
		t.Fatal("did not retain the original owner", v)
	}
	for _, m := range g.subscribers {
		g.waitFor(g.url, m.key, "messages/busy-00059", "delivered")
	}
	t.Log("target refused by broker, both tenants delivered on original connection", v.Rollbacks)
	ctl("clear_user_limits", "max-connections")
	g.awaitPoolCount(2, 2)
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 1})
	// Interrupt one live tenant publication between Redis lease and
	// AMQP confirmation. The old token must never reclaim the delivery.
	var interrupted string
	for n := 0; n < 12 && interrupted == ""; n++ {
		interrupted = g.docker("exec", g.containers["redis"], "redis-cli", "--raw", "EVAL", `
local now=redis.call('TIME')
local ms=now[1]*1000+math.floor(now[2]/1000)
for _,id in ipairs(redis.call('ZRANGE',KEYS[1],0,63)) do
 if redis.call('HGET',KEYS[2],id) or tonumber(redis.call('ZSCORE',KEYS[1],id))<=ms then
  redis.call('ZADD',KEYS[1],ms+20000,id)
  redis.call('HSET',KEYS[2],id,'interrupted')
  return id
 end
end
return ''`, "2", "notification:{tenancy}:due", "notification:{tenancy}:tickets")
	}
	if interrupted == "" {
		t.Fatal("no live lease to interrupt")
	}
	stalled := time.Now()
	for range g.subscribers {
		check(t, <-done)
	}
	g.awaitPoolCount(1, 1)
	g.assertConsumers(map[string]int{"audit": 1, "tenancy": 1})
	v = g.forecastStatus()
	if v.Rollbacks == 0 || v.Migrations != 2 || v.Consolidations != 1 || v.Starts-v.Stops != 1 {
		t.Fatal("failed split or live merge", v)
	}
	g.waitFor(g.url, b.key, "messages/"+interrupted, "delivered")
	if time.Since(stalled) >= 20*time.Second {
		t.Fatal("did not recover before lease expiry")
	}
	t.Log("interrupted ticket confirmed before expiry", interrupted, time.Since(stalled))
	for _, m := range g.subscribers {
		g.waitFor(g.url, m.key, "messages/quiet-00015", "delivered")
		g.verifyCount(m.sinks, m.binding, "busy", "inbox", 720)
		g.verifyCount(m.sinks, m.binding, "quiet", "inbox", 16)
	}
	if r := g.reading("inbox"); r.Attempts != 1473 || r.Delivered != 1473 || r.Unresolved != 0 {
		t.Fatal("unreconciled migration", r)
	}
	g.change("audit", "cancel", 0, 204)
	g.awaitCancellation("audit")
	g.call(g.url, a.key, "messages/busy-00059", nil, 403)
	g.call(g.url, b.key, "messages/busy-00059", nil, 200)
	g.change("tenancy", "cancel", 0, 204)
	g.awaitCancellation("tenancy")
	last := g.awaitPoolCount(0, 0)
	if last.Starts != last.Stops {
		t.Fatal("leaked links")
	}
	t.Log("1473 delivered with 1473 attempts, one successful split and online merge after rollback")
}
