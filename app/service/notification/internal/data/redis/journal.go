// Package redis keeps the per-binding outbox and inbox in the same durable
// keyspace. AMQP delivery tags have no bearing on business idempotency.
package redis

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

type Journal struct {
	Client     *redis.Client
	Protection *Replica
}

func prefix(b string) string { return "notification:{" + b + "}:" }
func (j Journal) Check(ctx context.Context) error {
	// Dropping the protection block must not turn a committed projection
	// or a witness into a writable standalone journal.
	present, e := j.Client.Exists(ctx, logKey).Result()
	if e != nil {
		return e
	}
	if (present == 1) != (j.Protection != nil) {
		return domain.Invalid
	}
	return j.durable(ctx)
}
func (j Journal) durable(ctx context.Context) error {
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

const admit = `
if redis.call('EXISTS',KEYS[5])==1 then return 'sealed' end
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
return ARGV[2]`

func (j Journal) Accept(ctx context.Context, b string, r domain.Receipt, limit int64) (domain.Receipt, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	value, err := j.mutate(ctx, b, "accept", r.ID, string(raw), strconv.FormatInt(limit, 10)).Text()
	if err != nil {
		return r, err
	}
	if value == "sealed" {
		return r, domain.Denied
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
	if err = j.authorizeRead(ctx); err != nil {
		return r, err
	}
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
	if err = j.authorizeRead(ctx); err != nil {
		return nil, err
	}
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
const lease = `
local batch=redis.call('ZRANGEBYSCORE',KEYS[1],'-inf',now,'LIMIT',0,ARGV[2])
for _,id in ipairs(batch) do
 redis.call('ZADD',KEYS[1],now+20000,id)
 redis.call('HSET',KEYS[2],id,ARGV[1])
end
return batch`

func (j Journal) Due(ctx context.Context, b string, capacity int) ([]string, error) {
	if capacity < 1 {
		return nil, domain.Invalid
	}
	if j.Protection != nil {
		// An empty local projection can defer polling until the next tick,
		// but only a committed lease can actually publish work.
		if j.Protection.current.Load().Owner != j.Protection.site {
			return nil, nil
		}
		n, e := j.Client.ZCount(ctx, prefix(b)+"due", "-inf", strconv.FormatInt(time.Now().UnixMilli(), 10)).Result()
		if e != nil || n == 0 {
			return nil, e
		}
	}
	ticket := rand.Text()
	ids, err := j.mutate(ctx, b, "lease", ticket, strconv.Itoa(capacity)).StringSlice()
	for k, id := range ids {
		ids[k] = id + ":" + ticket
	}
	return ids, err
}

// Requeue only tickets that have not been claimed. Claim removes the
// ticket atomically. Never rewind a committed receipt or a retry delay.
var relinquish = redis.NewScript(clock + `
local page=redis.call('HSCAN',KEYS[2],ARGV[1],'COUNT',128)
for i=1,#page[2],2 do
 local id=page[2][i]
 redis.call('ZADD',KEYS[1],'XX',now,id)
 redis.call('HDEL',KEYS[2],id)
end
return page[1]`)

func (j Journal) RequeueUnclaimed(ctx context.Context, b string) error {
	if j.Protection != nil {
		return j.mutate(ctx, b, "requeue").Err()
	}
	p := prefix(b)
	cursor := "0"
	for {
		next, e := relinquish.Run(ctx, j.Client, []string{p + "due", p + "tickets"}, cursor).Text()
		if e != nil || next == "0" {
			return e
		}
		cursor = next
	}
}

const claim = `
if redis.call('HGET',KEYS[1],ARGV[1])~=ARGV[2] then return '' end
redis.call('HDEL',KEYS[1],ARGV[1])
local receipt=redis.call('HGET',KEYS[2],ARGV[1])
if receipt and redis.call('HSET',KEYS[3],ARGV[1],'1')==0 then return '?'..receipt end
return receipt`

func (j Journal) Claim(ctx context.Context, b, job string) (r domain.Receipt, err error) {
	id, ticket, ok := strings.Cut(job, ":")
	if !ok || !domain.ValidKey(id) {
		return r, domain.Invalid
	}
	raw, err := j.mutate(ctx, b, "claim", id, ticket).Text()
	if err != nil || raw == "" {
		return r, err
	}
	raw, r.Reclaimed = strings.CutPrefix(raw, "?")
	err = json.Unmarshal([]byte(raw), &r)
	return r, err
}

const save = `
if redis.call('HGET',KEYS[1],ARGV[1])~=ARGV[2] then return 0 end
redis.call('HSET',KEYS[1],ARGV[1],ARGV[3])
redis.call('HDEL',KEYS[3],ARGV[1])
if ARGV[4]=='1' then redis.call('ZADD',KEYS[2],now+tonumber(ARGV[5]),ARGV[1])
else redis.call('ZREM',KEYS[2],ARGV[1]); redis.call('HDEL',KEYS[4],ARGV[1]) end
return 1`

func (j Journal) Save(ctx context.Context, b string, prior, next domain.Receipt, delay time.Duration) error {
	old, err := json.Marshal(prior)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	ok, err := j.mutate(ctx, b, "save", prior.ID, string(old), string(raw), flag(next.State == "retry" || next.State == "pending"), strconv.FormatInt(delay.Milliseconds(), 10)).Int()
	if err != nil {
		return err
	}
	if ok != 1 {
		return domain.Conflict
	}
	return nil
}

// Backlog includes queued, leased, retrying and in-flight messages.
// Seal shares the admission key's hash slot, so an already authorized
// sender either precedes the fence and is counted, or is refused.
const backlog = `
if ARGV[1]=='1' then redis.call('SET',KEYS[2],'1') end
return {redis.call('ZCARD',KEYS[1]),redis.call('HLEN',KEYS[3])}`

func (j Journal) Backlog(ctx context.Context, b string, seal bool) (pending, accepted int64, err error) {
	v, e := j.mutate(ctx, b, "backlog", flag(seal)).Int64Slice()
	if e != nil {
		return 0, 0, e
	}
	if len(v) != 2 || v[0] > v[1] {
		return 0, 0, domain.Invalid
	}
	return v[0], v[1], nil
}

// Only on cancellation, verify terminal receipts, including dead letters
// from installations predating the scheduler. A replay can only move a
// nonterminal record toward delivery. The seal prevents new records.
func (j Journal) Drained(ctx context.Context, b string) (bool, error) {
	if e := j.authorizeRead(ctx); e != nil {
		return false, e
	}
	p := prefix(b)
	if ok, e := j.Client.Exists(ctx, p+"sealed").Result(); e != nil || ok != 1 {
		return false, e
	}
	var cursor uint64
	for {
		fields, next, e := j.Client.HScan(ctx, p+"receipts", cursor, "", 512).Result()
		if e != nil {
			return false, e
		}
		for i := 1; i < len(fields); i += 2 {
			var r domain.Receipt
			if json.Unmarshal([]byte(fields[i]), &r) != nil || r.ID != fields[i-1] || r.State != "delivered" || r.Delivered == nil {
				return false, nil
			}
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	n, _, e := j.Backlog(ctx, b, false)
	return n == 0, e
}
