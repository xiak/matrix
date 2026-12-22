package publication_test

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

type schedule struct {
	name                                  string
	perSecond, activeSeconds, idleSeconds int64
}

var schedules = []schedule{{"peak", 0, 190, 0}, {"medium", 90, 240, 20}, {"low", 40, 340, 60}}

// Price before starting the workload. Internal CNY fen, synthetic rates.
// These are planning envelopes, never calculated from the observed bill.
func notificationPlan() usecase.DeliveryPolicy {
	rate := func(minor, block int64) cost.Rate {
		return cost.Rate{Version: "notification-trial-v1", Minor: minor, Block: block}
	}
	tariff := cost.DeliveryTariff{
		CPU: rate(6, time.Hour.Nanoseconds()), Running: map[string]cost.Rate{}, Webhook: rate(10, 10000), Email: rate(1000, 10000),
		Egress: rate(80, 1<<30), Labor: rate(10000, time.Hour.Milliseconds()), LaborBPS: 100,
	}
	for service, v := range map[string]int64{"matrix-notification": 3, "redis": 2, "rabbitmq": 3} {
		tariff.Running[service] = rate(v, (10 * time.Hour).Milliseconds())
	}
	effort := func(seconds, cpuPercent int64) map[string]cost.Effort {
		if seconds == 0 {
			return nil
		}
		e := map[string]cost.Effort{}
		for service := range tariff.Running {
			e[service] = cost.Effort{Running: seconds * 1000, CPU: seconds * cpuPercent * 10000000}
		}
		return e
	}
	p := usecase.DeliveryPolicy{Center: "team", Tariff: tariff, Profiles: map[string]usecase.DeliveryProfile{}}
	for _, load := range schedules {
		for _, channel := range []string{"inbox", "webhook", "email"} {
			seconds, budget := load.activeSeconds, int64(35)
			u := cost.DeliveryUsage{Attempts: 10000, Delivered: 10000, Idle: effort(load.idleSeconds, 3)}
			switch channel {
			case "webhook":
				seconds += 60
				u.Accepted = 10000
				u.SentBytes = 10000 * 1024
				budget = 55
			case "email":
				seconds += 240
				u.Accepted = 10000
				u.SentBytes = 10000 * 4096
				budget = 1100
			}
			u.Active = effort(seconds, 70)
			u.ReservedMS = (seconds + load.idleSeconds) * 1000
			p.Profiles[load.name+"-"+channel] = usecase.DeliveryProfile{Channel: channel, TargetBPS: 3000, BudgetMinor: budget, Forecast: u}
		}
	}
	return p
}

func TestNotificationEconomics(t *testing.T) {
	dir := os.Getenv("MATRIX_PUBLICATION_BIN")
	if dir == "" || os.Getenv("MATRIX_NOTIFICATION_COSTS") != "1" {
		t.Skip("requires an isolated Docker Desktop notification trial")
	}
	ran := false
	for _, load := range schedules {
		if filter := os.Getenv("MATRIX_COST_LOAD"); filter != "" && filter != load.name {
			continue
		}
		t.Run(load.name, func(t *testing.T) {
			x, owner, runtime := newTrial(t, dir)
			pw := x.startResources()
			image := x.image("matrix-notification", "1.0.0")
			plan := notificationPlan()
			c := x.registry(owner, runtime, []string{image}, &plan)
			c.change("dev", "draft", 0, 204)
			c.change("dev", "submit", 0, 204)
			c.change("reviewer", "approve", 0, 204)
			c.change("audit", "subscribe", 0, 204)
			sinks := x.receivers()
			sinks.up.Store(true)
			key, meter := secret(), secret()
			url := c.startRouter(0, image, pw, sinks, map[string]doc{"audit": {"consumer": "audit", "tenant": "beta", "digest": digest(key), "meterDigest": digest(meter), "kinds": []string{"audit.failure"}, "webhook": sinks.webhook, "secret": sinks.secret, "mailbox": "sink@example.invalid"}})
			x.call(url, key, "meters/inbox", nil, 403)
			for _, channel := range []string{"inbox", "webhook", "email"} {
				if filter := os.Getenv("MATRIX_COST_CHANNEL"); filter != "" && filter != channel {
					continue
				}
				ran = true
				c.bundle(url, key, meter, sinks, load, channel, "audit")
			}
		})
	}
	if !ran {
		t.Fatal("no matching scenarios")
	}
}

func (c *center) snapshot() cost.Snapshot {
	m := c.builds[0]
	out := cost.Snapshot{}
	for k, v := range c.sample() {
		ref := m.Bindings[k]
		id := ref
		if k == m.Application {
			ref = m.Artifact
			id = c.containers["router"]
		}
		out[k] = cost.Reading{Identity: id, Resource: ref, Account: m.Provider, At: v.at.UTC(), CPU: &v.cpu}
	}
	return out
}

// The watchdog must cover the entire planned active window. Extra drain
// time is measured and charged at the original terms, even on a loss.
func drainTimeout(q usecase.DeliveryQuote) time.Duration {
	planned := time.Duration(q.Forecast.Active[q.Contract.Application].Running) * time.Millisecond
	return max(12*time.Minute, planned+planned/2)
}

func (c *center) bundle(url, key, meter string, sinks *sandbox, load schedule, channel, binding string) {
	const count = 10000
	const resource = "products/bundle-quotes"
	id := load.name + "-" + channel
	order := usecase.DeliveryOrder{ID: id, Release: c.builds[0].Key(), Binding: binding, Profile: id}
	account, collector := c.identities["accountant"], c.identities["collector"]
	var locked, settled usecase.DeliveryRecord
	c.call(c.endpoint, c.identities["audit"], resource, order, 403)
	c.call(c.endpoint, collector, resource, order, 403)
	c.call(c.endpoint, c.identities["dev"], resource, order, 403)
	check(c.t, json.Unmarshal(c.call(c.endpoint, account, resource, order, 200), &locked))
	duplicate := order
	duplicate.ID += "-overlap"
	c.call(c.endpoint, account, resource, duplicate, 200)
	conflict := order
	conflict.Profile = load.name + "-email"
	if channel == "email" {
		conflict.Profile = load.name + "-inbox"
	}
	c.call(c.endpoint, account, resource, conflict, 409)
	if locked.Bill != nil || locked.Quote.PriceMinor < 5 {
		c.t.Fatal("invalid initial quote")
	}
	c.t.Logf("locked %s forecast=%d price_fen=%d", id, locked.Quote.Estimated.TotalNano, locked.Quote.PriceMinor)
	expectMessages(sinks, binding, id, channel)
	reading := func() notification.Reading {
		var v notification.Reading
		check(c.t, json.Unmarshal(c.call(url, meter, "meters/"+channel, nil, 200), &v))
		return v
	}
	r := usecase.DeliveryReceipt{Before: c.snapshot(), Start: reading()}
	start := time.Now()
	check(c.t, c.submit(url, key, binding, id, channel, load, start))
	c.t.Logf("submitted %s %s in %s", binding, id, time.Since(start))
	for {
		v := reading()
		if v.Delivered-r.Start.Delivered == count && v.Unresolved == 0 {
			break
		}
		if time.Since(start) > drainTimeout(locked.Quote) {
			c.t.Fatalf("incomplete delivery %+v", v)
		}
		time.Sleep(time.Second)
	}
	elapsed := time.Since(start)
	r.Drained = c.snapshot()
	if load.idleSeconds > 0 {
		time.Sleep(time.Duration(load.idleSeconds) * time.Second)
		r.AfterIdle = c.snapshot()
	}
	r.End = reading()
	c.verifyBatch(sinks, binding, id, channel)
	path := resource + "/" + id
	c.call(c.endpoint, account, path+"/receipt", r, 403)
	c.call(c.endpoint, collector, path, nil, 403)
	c.call(c.endpoint, collector, path+"/receipt", r, 204)
	c.call(c.endpoint, collector, path+"/receipt", r, 204)
	changed := r
	changed.InterventionMS++
	c.call(c.endpoint, collector, path+"/receipt", changed, 409)
	c.call(c.endpoint, collector, resource+"/"+duplicate.ID+"/receipt", r, 409)
	shifted := r
	shifted.Start.Delivered += count
	shifted.Start.Attempts += count
	shifted.End.Delivered += count
	shifted.End.Attempts += count
	if channel != "inbox" {
		shifted.Start.Accepted += count
		shifted.End.Accepted += count
	}
	c.call(c.endpoint, collector, resource+"/"+duplicate.ID+"/receipt", shifted, 409)
	c.call(c.endpoint, c.identities["audit"], path, nil, 403)
	check(c.t, json.Unmarshal(c.call(c.endpoint, account, path, nil, 200), &settled))
	if settled.Bill == nil || settled.Quote.PriceMinor != locked.Quote.PriceMinor || !settled.Quote.Issued.Equal(locked.Quote.Issued) {
		c.t.Fatal("unsettled or repriced")
	}
	b := settled.Bill
	var retry usecase.DeliveryRecord
	check(c.t, json.Unmarshal(c.call(c.endpoint, account, resource, order, 200), &retry))
	if retry.Bill == nil || retry.Bill.Margin != b.Margin || !retry.Quote.Issued.Equal(locked.Quote.Issued) {
		c.t.Fatal("replayed order changed settled quote")
	}
	c.t.Logf("RESULT %s", raw(doc{"binding": binding, "profile": id, "confirmed": count, "elapsedMs": elapsed.Milliseconds(), "forecast": locked.Quote.Estimated, "priceMinor": locked.Quote.PriceMinor, "bill": b}))
	if b.Margin.Assessment.BelowTarget || b.Margin.Assessment.OverBudget {
		c.t.Error("cost protection alert", id)
	}
	c.portals(doc{"accountant": account, "id": id, "price": fmt.Sprintf("¥%.2f", float64(locked.Quote.PriceMinor)/100), "total": fmt.Sprintf("¥%.6f", float64(b.Expense.TotalNano)/1e9)})
}

func kind(binding string) string {
	if binding == "tenancy" {
		return "tenant.invitation"
	}
	return "audit.failure"
}
func messageID(id string, i int) string { return fmt.Sprintf("%s-%05d", id, i) }
func expectMessages(sinks *sandbox, binding, id, channel string) {
	expectCount(sinks, binding, id, channel, 10000)
}
func expectCount(sinks *sandbox, binding, id, channel string, count int) {
	if channel != "inbox" {
		for i := range count {
			code := channel
			if channel == "email" && binding == "tenancy" {
				code = "tenant-mail"
			}
			sinks.expected.Store(digest(binding+"/"+messageID(id, i)), code)
		}
	}
}
func (c *center) submit(url, key, binding, id, channel string, load schedule, start time.Time) error {
	return c.submitCount(url, key, binding, id, channel, load, start, 10000)
}
func (c *center) submitCount(url, key, binding, id, channel string, load schedule, start time.Time, count int) error {
	var wg sync.WaitGroup
	failures := make(chan int, count)

	const workers = 20
	for j := range workers {
		wg.Go(func() {
			for i := j; i < count; i += workers {
				if load.perSecond > 0 {
					time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(load.perSecond))))
				}
				msg := doc{"id": messageID(id, i), "kind": kind(binding), "channel": channel}
				for retry := 0; ; retry++ {
					code, _, e := c.request(url, key, "messages", msg)
					if code == 200 && e == nil {
						break
					}
					if retry >= 5 || e == nil && code != 429 && code < 500 {
						failures <- code
						break
					}
					time.Sleep(time.Duration(retry+1) * time.Second)
				}
			}
		})
	}
	wg.Wait()
	close(failures)
	if len(failures) > 0 {
		return fmt.Errorf("%s submission failures %d (first HTTP %d)", binding, len(failures), <-failures)
	}
	return nil

}
func (c *center) verifyBatch(sinks *sandbox, binding, id, channel string) {
	c.verifyCount(sinks, binding, id, channel, 10000)
}
func (c *center) verifyCount(sinks *sandbox, binding, id, channel string, count int) {
	// Independently reconcile every accepted ID at the receiver and every
	// durable receipt. Keep verification CPU outside the paid window.
	done := c.docker("exec", c.containers["redis"], "redis-cli", "--raw", "EVAL", `local n=0
 for i=0,tonumber(ARGV[4])-1 do
 local k=ARGV[1]..string.format('-%05d',i)
 local r=redis.call('HGET',KEYS[1],k)
 if r then local m=cjson.decode(r)
 if m.state=='delivered' and m.attempts>=1 and m.channel==ARGV[2] and m.id==k and m.kind==ARGV[3] then n=n+1 end end
 end return n`, "1", "notification:{"+binding+"}:receipts", id, channel, kind(binding), fmt.Sprint(count))
	if done != fmt.Sprint(count) {
		c.t.Fatal("missing durable receipts", done)
	}
	if channel != "inbox" {
		for i := range count {
			if v, _ := sinks.expected.LoadAndDelete(digest(binding + "/" + messageID(id, i))); v != "accepted" {
				c.t.Fatal("missing receiver confirmation", i)
			}
		}
	}

}
