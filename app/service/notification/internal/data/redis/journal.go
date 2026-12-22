// Package redis keeps the per-binding outbox and inbox in the same durable
// keyspace. AMQP delivery tags have no bearing on business idempotency.
package redis

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

type Journal struct{ Client *redis.Client }

func prefix(b string) string { return "notification:{" + b + "}:" }
func (j Journal) Check(ctx context.Context) error {
	// A cache with eviction or no append log must never acknowledge messages.
	m, err := j.Client.ConfigGet(ctx, "appendonly").Result()
	if err != nil {
		return err
	}
	policy, err := j.Client.ConfigGet(ctx, "maxmemory-policy").Result()
	if err != nil {
		return err
	}
	if m["appendonly"] != "yes" || policy["maxmemory-policy"] != "noeviction" {
		return domain.Invalid
	}
	return nil
}

const clock = `local t=redis.call('TIME')
local now=t[1]*1000+math.floor(t[2]/1000)
`

var admit = redis.NewScript(clock + `
local prior=redis.call('HGET',KEYS[1],ARGV[1])
if prior then return prior end
local window=math.floor(now/60000)
if tonumber(redis.call('HGET',KEYS[4],'window'))~=window then
 redis.call('HSET',KEYS[4],'window',window,'count',0)
end
if tonumber(redis.call('HGET',KEYS[4],'count'))>=tonumber(ARGV[3]) then return '' end
redis.call('HINCRBY',KEYS[4],'count',1)
redis.call('HSET',KEYS[1],ARGV[1],ARGV[2])
redis.call('ZADD',KEYS[2],now,ARGV[1])
redis.call('LPUSH',KEYS[3],ARGV[1])
redis.call('LTRIM',KEYS[3],0,49)
return ARGV[2]`)

func (j Journal) Accept(ctx context.Context, b string, r domain.Receipt, limit int64) (domain.Receipt, error) {
	p := prefix(b)
	raw, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	value, err := admit.Run(ctx, j.Client, []string{p + "receipts", p + "due", p + "recent", p + "quota"}, r.ID, raw, limit).Text()
	if err != nil {
		return r, err
	}
	if value == "" {
		return r, domain.Limited
	}
	var prior domain.Receipt
	if err = json.Unmarshal([]byte(value), &prior); err != nil {
		return r, err
	}
	if prior.Message != r.Message {
		return r, domain.Conflict
	}
	return prior, nil
}
func (j Journal) Get(ctx context.Context, b, id string) (r domain.Receipt, err error) {
	raw, e := j.Client.HGet(ctx, prefix(b)+"receipts", id).Bytes()
	if e == redis.Nil {
		return r, domain.Missing
	}
	if e != nil {
		return r, e
	}
	return r, json.Unmarshal(raw, &r)
}
func (j Journal) Recent(ctx context.Context, b string) (out []domain.Receipt, err error) {
	p := prefix(b)
	ids, err := j.Client.LRange(ctx, p+"recent", 0, 49).Result()
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	list, err := j.Client.HMGet(ctx, p+"receipts", ids...).Result()
	if err != nil {
		return nil, err
	}
	for _, raw := range list {
		var r domain.Receipt
		v, ok := raw.(string)
		if !ok || json.Unmarshal([]byte(v), &r) != nil {
			return nil, domain.Invalid
		}
		out = append(out, r)
	}
	return out, nil
}

// Lease each enqueue. Expiry repairs a lost publish or consumer crash.
// A new ticket invalidates stale deliveries, including pre-replay duplicates.
var lease = redis.NewScript(clock + `
local batch=redis.call('ZRANGEBYSCORE',KEYS[1],'-inf',now,'LIMIT',0,ARGV[2])
for _,id in ipairs(batch) do
 redis.call('ZADD',KEYS[1],now+20000,id)
 redis.call('HSET',KEYS[2],id,ARGV[1])
end
return batch`)

func (j Journal) Due(ctx context.Context, b string, capacity int) ([]string, error) {
	if capacity < 1 {
		return nil, domain.Invalid
	}
	p := prefix(b)
	ticket := rand.Text()
	ids, err := lease.Run(ctx, j.Client, []string{p + "due", p + "tickets"}, ticket, capacity).StringSlice()
	for k, id := range ids {
		ids[k] = id + ":" + ticket
	}
	return ids, err
}

var claim = redis.NewScript(`
if redis.call('HGET',KEYS[1],ARGV[1])~=ARGV[2] then return '' end
redis.call('HDEL',KEYS[1],ARGV[1])
return redis.call('HGET',KEYS[2],ARGV[1])`)

func (j Journal) Claim(ctx context.Context, b, job string) (r domain.Receipt, err error) {
	id, ticket, ok := strings.Cut(job, ":")
	if !ok || !domain.ValidKey(id) {
		return r, domain.Invalid
	}
	p := prefix(b)
	raw, err := claim.Run(ctx, j.Client, []string{p + "tickets", p + "receipts"}, id, ticket).Text()
	if err != nil || raw == "" {
		return r, err
	}
	return r, json.Unmarshal([]byte(raw), &r)
}

var save = redis.NewScript(clock + `
if redis.call('HGET',KEYS[1],ARGV[1])~=ARGV[2] then return 0 end
redis.call('HSET',KEYS[1],ARGV[1],ARGV[3])
redis.call('HDEL',KEYS[3],ARGV[1])
if ARGV[4]=='1' then redis.call('ZADD',KEYS[2],now+tonumber(ARGV[5]),ARGV[1])
else redis.call('ZREM',KEYS[2],ARGV[1]) end
return 1`)

func (j Journal) Save(ctx context.Context, b string, prior, next domain.Receipt, delay time.Duration) error {
	p := prefix(b)
	old, err := json.Marshal(prior)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	ok, err := save.Run(ctx, j.Client, []string{p + "receipts", p + "due", p + "tickets"}, prior.ID, old, raw, next.State == "retry" || next.State == "pending", delay.Milliseconds()).Int()
	if err != nil {
		return err
	}
	if ok != 1 {
		return domain.Conflict
	}
	return nil
}
