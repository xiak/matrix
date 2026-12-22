package publication_test

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

type sample struct {
	cpu int64
	at  time.Time
}

func (x *trial) sample() map[string]sample {
	values := map[string]sample{}
	for _, service := range []string{"matrix-notification", "rabbitmq", "redis"} {
		name := map[string]string{"matrix-notification": "router", "rabbitmq": "broker", "redis": "redis"}[service]
		fields := strings.Fields(x.docker("exec", x.containers[name], "cat", "/sys/fs/cgroup/cpu.stat"))
		if len(fields) < 2 || fields[0] != "usage_usec" {
			x.t.Fatal("cgroup v2 required")
		}
		v, e := strconv.ParseInt(fields[1], 10, 64)
		check(x.t, e)
		values[service] = sample{v * 1000, time.Now()}
	}
	return values
}
func (c *center) measure(url, key string) {
	// synthetic-window-v1, CNY fen. Running covers allocated memory and
	// local disk. CPU is measured separately. No external delivery fee.
	tariff := usecase.BundleTerms{Pricing: quote.Pricing{TargetBPS: 3000, BudgetMinor: 3, ForecastMinor: 2}, Tariff: cost.DeliveryTariff{CPU: cost.Rate{Version: "synthetic-window-v1", Minor: 6, Block: time.Hour.Nanoseconds()}, Running: map[string]cost.Rate{}}}
	for service, v := range map[string]int64{"matrix-notification": 3, "redis": 2, "rabbitmq": 3} {
		tariff.Tariff.Running[service] = cost.Rate{Version: "synthetic-window-v1", Minor: v, Block: (10 * time.Hour).Milliseconds()}
	}
	const count = 10000
	before := c.sample()
	start := time.Now()
	var wg sync.WaitGroup
	failures := make(chan int, count)
	for j := range 16 {
		wg.Go(func() {
			for i := j; i < count; i += 16 {
				msg := doc{"id": fmt.Sprintf("volume-%05d", i), "kind": "audit.failure", "channel": "inbox"}
				code, _, err := c.request(url, key, "messages", msg)
				if err != nil || code != 200 {
					failures <- code
				}
			}
		})
	}
	wg.Wait()
	close(failures)
	if len(failures) != 0 {
		c.t.Fatal("submission failures", len(failures), <-failures)
	}
	// Verify every delivered receipt, including attempt count. Do not infer
	// volume from queue depth, a counter, or the last delivered message.
	verified := false
	for range 60 {
		done := c.docker("exec", c.containers["redis"], "redis-cli", "--raw", "EVAL", `local n=0
 for i=0,9999 do
 local r=redis.call('HGET',KEYS[1],string.format('volume-%05d',i))
 if r then local m=cjson.decode(r)
 if m.state=='delivered' and m.attempts==1 and m.id==string.format('volume-%05d',i) then n=n+1 end end
 end return n`, "1", "notification:{audit}:receipts")
		if done == "10000" {
			verified = true
			break
		}
		if _, err := strconv.Atoi(done); err != nil || time.Since(start) > 4*time.Minute {
			c.t.Fatal("incomplete volume", done)
		}
		time.Sleep(time.Second)
	}
	if !verified {
		c.t.Fatal("not all receipts delivered")
	}
	duration := time.Since(start)
	after := c.sample()
	usage := map[string]cost.Effort{}
	for name, first := range before {
		last := after[name]
		usage[name] = cost.Effort{CPU: last.cpu - first.cpu, Running: last.at.Sub(first.at).Milliseconds()}
	}
	bill, err := tariff.Assess(c.builds[0], count, usage)
	check(c.t, err)
	c.t.Logf("confirmed=%d window=%s usage=%s actual_CNY=%.9f locked_CNY=%.2f gross_CNY=%.9f gross=%.4f%% floor_fen=%d", count, duration, raw(usage), float64(bill.CostNano)/1e9, float64(bill.RevenueNano)/1e9, float64(bill.GrossNano)/1e9, float64(bill.GrossNano)*100/float64(bill.RevenueNano), bill.Assessment.RecommendedMinimumMinor)
	if bill.Assessment.OverBudget || bill.Assessment.BelowTarget {
		c.t.Fatal("price protection")
	}
}
