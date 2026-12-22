package redis

import (
	"context"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

// Each voter owns one private Redis database. Never reset a vote or
// bootstrap over an installed, unreplicated outbox.
const logKey = "notification:votes:v1"

type Votes struct {
	client *redis.Client
	hard   *pb.HardState
	last   uint64
	commit atomic.Uint64
}

func OpenVotes(ctx context.Context, c *redis.Client, identity string, bootstrap bool) (*Votes, error) {
	if identity == "" {
		return nil, domain.Invalid
	}
	if err := (Journal{Client: c}).durable(ctx); err != nil {
		return nil, err
	}
	for name, want := range map[string]string{"appendfsync": "always", "no-appendfsync-on-rewrite": "no"} {
		cfg, e := c.ConfigGet(ctx, name).Result()
		if e != nil || cfg[name] != want {
			return nil, domain.Invalid
		}
	}
	if bootstrap {
		// A new group requires explicit provisioning. A restart can resume
		// the exact same identity, including after a crash during catch-up.
		if err := c.Eval(ctx, `if redis.call('DBSIZE')==0 then redis.call('HSET',KEYS[1],'identity',ARGV[1],'last',0,'applied',0,'state','') end return 1`, []string{logKey}, identity).Err(); err != nil {
			return nil, err
		}
	}
	a, e := c.HMGet(ctx, logKey, "identity", "last", "state", "applied").Result()
	if e != nil {
		return nil, e
	}
	if a[0] != identity || a[1] == nil || a[2] == nil || a[3] == nil {
		return nil, domain.Invalid
	}
	v := &Votes{client: c, hard: &pb.HardState{}}
	v.last, e = strconv.ParseUint(a[1].(string), 10, 64)
	if e != nil || proto.Unmarshal([]byte(a[2].(string)), v.hard) != nil || v.hard.GetCommit() > v.last {
		return nil, domain.Invalid
	}
	index, e := strconv.ParseUint(a[3].(string), 10, 64)
	if e != nil || index > v.hard.GetCommit() {
		return nil, domain.Invalid
	}
	if v.last > 0 {
		if _, e = v.Term(v.last); e != nil {
			return nil, e
		}
	}
	v.commit.Store(v.hard.GetCommit())
	return v, nil
}
func (v *Votes) InitialState() (*pb.HardState, *pb.ConfState, error) {
	return v.hard, &pb.ConfState{Voters: []uint64{1, 2, 3}}, nil
}
func (v *Votes) FirstIndex() (uint64, error)     { return 1, nil }
func (v *Votes) LastIndex() (uint64, error)      { return v.last, nil }
func (v *Votes) Snapshot() (*pb.Snapshot, error) { return nil, raft.ErrSnapshotTemporarilyUnavailable }
func field(i uint64) string                      { return strconv.FormatUint(i, 10) }
func (v *Votes) Term(i uint64) (uint64, error) {
	if i == 0 {
		return 0, nil
	}
	page, e := v.Entries(i, i+1, 0)
	if e != nil {
		return 0, e
	}
	return page[0].GetTerm(), nil
}
func (v *Votes) Entries(lo, hi, max uint64) ([]*pb.Entry, error) {
	if lo == 0 || hi > v.last+1 || hi < lo {
		return nil, raft.ErrUnavailable
	}
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	return v.entries(ctx, lo, hi, max)
}
func (v *Votes) entries(ctx context.Context, lo, hi, max uint64) ([]*pb.Entry, error) {
	var out []*pb.Entry
	var size uint64
	for lo < hi {
		keys := make([]string, min(hi-lo, 64))
		for i := range keys {
			keys[i] = field(lo + uint64(i))
		}
		raw, e := v.client.HMGet(ctx, logKey, keys...).Result()
		if e != nil {
			return nil, e
		}
		for _, r := range raw {
			s, ok := r.(string)
			if !ok {
				return nil, raft.ErrUnavailable
			}
			if len(out) > 0 && size+uint64(len(s)) > max {
				return out, nil
			}
			var x pb.Entry
			if proto.Unmarshal([]byte(s), &x) != nil || x.GetIndex() != lo || x.GetType() != pb.EntryNormal {
				return nil, domain.Invalid
			}
			out = append(out, &x)
			lo++
			size += uint64(len(s))
			if size >= max {
				return out, nil
			}
		}
	}
	return out, nil
}

// The consensus transport sends votes and AppendResponses only after
// this single fsynced HSET. A shorter replacement hides an uncommitted tail.
func (v *Votes) Save(ctx context.Context, h *pb.HardState, entries []*pb.Entry) error {
	if len(entries) == 0 && raft.IsEmptyHardState(h) {
		return nil
	}
	if raft.IsEmptyHardState(h) {
		h = v.hard
	}
	last := v.last
	if len(entries) > 0 {
		first := entries[0].GetIndex()
		if first > last+1 || first <= v.hard.GetCommit() {
			return domain.Invalid
		}
		last = first - 1
	}
	data, e := proto.Marshal(h)
	if e != nil {
		return e
	}
	args := []any{"state", data}
	for _, x := range entries {
		last++
		if x.GetIndex() != last || x.GetType() != pb.EntryNormal {
			return domain.Invalid
		}
		data, e = proto.Marshal(x)
		if e != nil {
			return e
		}
		args = append(args, field(last), data)
	}
	if h.GetCommit() > last || h.GetCommit() < v.hard.GetCommit() || h.GetTerm() < v.hard.GetTerm() {
		return domain.Invalid
	}
	args = append(args, "last", last)
	if e = v.client.HSet(ctx, logKey, args...).Err(); e != nil {
		return e
	}
	v.last, v.hard = last, h
	v.commit.Store(h.GetCommit())
	return nil
}
