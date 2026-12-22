package redis

import (
	"context"
	"github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"strings"
)

func flag(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// No script, Redis key, or caller-selected command travels on the wire.
// The legacy path and the committed projection execute the same operations.
type operation struct {
	Name    string
	Binding string
	Values  []string
}
type script struct {
	keys   []string
	count  int
	direct *redis.Script
}

const releaseTickets = `
for _,id in ipairs(redis.call('HKEYS',KEYS[2])) do
 redis.call('ZADD',KEYS[1],'XX',now,id)
end
redis.call('DEL',KEYS[2])
return 1`

var scripts = map[string]script{}
var project = projection()

func projection() *redis.Script {
	var body strings.Builder
	body.WriteString(`
local now=tonumber(ARGV[1])
local function run(op)
 local p='notification:{'..op.Binding..'}:'
 local ARGV=op.Values
`)
	add := func(name string, n int, code string, fields ...string) {
		scripts[name] = script{fields, n, redis.NewScript(clock + code)}
		body.WriteString(" if op.Name=='" + name + "' then\n local KEYS={")
		for _, field := range fields {
			body.WriteString("p..'" + field + "',")
		}
		body.WriteString("}\n" + code + "\n end\n")
	}
	add("accept", 3, admit, "receipts", "due", "recent", "quota", "sealed")
	add("lease", 2, lease, "due", "tickets")
	add("claim", 2, claim, "tickets", "receipts")
	add("save", 5, save, "receipts", "due", "tickets")
	add("backlog", 1, backlog, "due", "sealed", "receipts")
	add("requeue", 0, releaseTickets, "due", "tickets")
	body.WriteString(`
 error('unsupported operation')
end
if redis.call('HGET',KEYS[1],'applied')~=ARGV[3] or redis.call('HEXISTS',KEYS[1],'incomplete')==1 then
 return redis.error_reply('out of sequence')
end
local ops=cjson.decode(ARGV[2])
local out={}
redis.call('HSET',KEYS[1],'incomplete',ARGV[4])
if ARGV[7]=='1' then redis.call('DEL',KEYS[2]) end
for i,op in ipairs(ops) do
 if ARGV[6]=='1' and op.Name=='lease' then out[i]={}
 elseif ARGV[6]=='1' and op.Name=='claim' then out[i]=''
 else
  out[i]=run(op)
  if op.Name=='claim' and out[i]~='' then
   redis.call('SADD',KEYS[2],op.Binding..':'..op.Values[1])
  elseif op.Name=='save' and out[i]==1 then
   redis.call('SREM',KEYS[2],op.Binding..':'..op.Values[1])
  end
 end
end
redis.call('HSET',KEYS[1],'applied',ARGV[4],'ownership',ARGV[5])
redis.call('HDEL',KEYS[1],'incomplete')
return out`)
	return redis.NewScript(body.String())
}

func (j Journal) authorizeRead(ctx context.Context) error {
	if j.Protection == nil {
		return nil
	}
	return j.Protection.active(ctx)
}

func (j Journal) mutate(ctx context.Context, b, name string, vals ...string) *redis.Cmd {
	s, ok := scripts[name]
	if !ok || s.count != len(vals) || !domain.ValidKey(b) {
		return redis.NewCmdResult(nil, domain.Invalid)
	}
	if j.Protection != nil && !(name == "backlog" && vals[0] == "0") {
		return j.Protection.submit(ctx, operation{name, b, vals})
	}
	keys := make([]string, len(s.keys))
	for i, k := range s.keys {
		keys[i] = prefix(b) + k
	}
	args := make([]any, len(vals))
	for i, v := range vals {
		args[i] = v
	}
	return s.direct.Run(ctx, j.Client, keys, args...)
}
