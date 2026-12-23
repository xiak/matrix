package redis

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

type Consensus interface {
	Propose(context.Context, []byte) error
	Changes() <-chan uint64
	Barrier(context.Context) (uint64, error)
	WireBytes() int64
}

type proposal struct {
	Token       string
	At          int64
	Site, Epoch uint64
	Election    *domain.Election `json:",omitempty"`
	Operations  []operation      `json:",omitempty"`
}
type result struct {
	values []any
	err    error
}
type pending struct {
	operation
	epoch uint64
	reply chan *redis.Cmd
}
type view struct {
	domain.Ownership
	applied uint64
}

// Replica fronts the existing journal. Only the local proposer gets
// results and only after applying the committed entry, never on enqueue.
type Replica struct {
	log      *Votes
	peers    Consensus
	site     uint64
	bindings map[string]bool
	current  atomic.Pointer[view]
	waiting  sync.Map
	queue    chan pending
	reads    chan chan error
}

func NewReplica(ctx context.Context, v *Votes, peers Consensus, site uint64, bindings []string) (*Replica, error) {
	if v == nil || peers == nil || site < 1 || site > 2 || len(bindings) == 0 {
		return nil, domain.Invalid
	}
	r := &Replica{log: v, peers: peers, site: site, bindings: map[string]bool{}, queue: make(chan pending, 512), reads: make(chan chan error, 512)}
	for _, id := range bindings {
		if !domain.ValidKey(id) || r.bindings[id] {
			return nil, domain.Invalid
		}
		r.bindings[id] = true
	}
	pos, err := v.client.HGet(ctx, logKey, "applied").Uint64()
	if err != nil {
		return nil, err
	}
	if n, e := v.client.HExists(ctx, logKey, "incomplete").Result(); e != nil || n {
		return nil, domain.Invalid
	}
	state := view{domain.Ownership{Owner: 1, Epoch: 1}, pos}
	if pos != 0 {
		b, e := v.client.HGet(ctx, logKey, "ownership").Bytes()
		if e != nil || json.Unmarshal(b, &state.Ownership) != nil || !state.Allows(state.Owner, state.Epoch) || state.Pulse > pos {
			return nil, domain.Invalid
		}
	}
	r.current.Store(&state)
	return r, nil
}

// Stage a contiguous committed prefix. Redis still checks every predecessor
// and persists each script atomically. The process publishes no progress
// or successful response until the complete pipeline has been confirmed.
type projectionBatch struct {
	tail    view
	pipe    redis.Pipeliner
	results []func() error
}

func (r *Replica) stage(ctx context.Context, batch *projectionBatch, index uint64, raw []byte) error {
	prior := batch.tail
	if index != prior.applied+1 {
		return domain.Invalid
	}
	var p proposal
	if len(raw) > 0 && (json.Unmarshal(raw, &p) != nil || p.Token == "" || p.At <= 0 || p.Site == 0 || p.Site > 2) {
		return domain.Invalid
	}
	state := prior.Ownership
	ops := p.Operations
	var reject error
	if p.Election != nil {
		if len(ops) != 0 || p.Site != p.Election.Site {
			return domain.Invalid
		}
		state, reject = state.Apply(*p.Election, index)
		if state.Owner != prior.Owner {
			// In-flight claims retain their lease. Unclaimed broker tickets
			// can be invalidated immediately without resending a delivered item.
			for b := range r.bindings {
				ops = append(ops, operation{Name: "requeue", Binding: b})
			}
		}
	} else if len(raw) > 0 && !state.Allows(p.Site, p.Epoch) {
		ops = nil
		reject = errInactive
	}
	if len(ops) > 128 {
		return domain.Invalid
	}
	for _, op := range ops {
		s, ok := scripts[op.Name]
		if !ok || s.count != len(op.Values) || !r.bindings[op.Binding] {
			return domain.Invalid
		}
	}
	if ops == nil {
		ops = []operation{}
	}
	encoded, e := json.Marshal(ops)
	if e != nil {
		return e
	}
	snapshot, e := json.Marshal(state)
	if e != nil {
		return e
	}
	command := project.EvalSha(ctx, batch.pipe, []string{logKey}, p.At, encoded, index-1, index, snapshot, flag(state.Drain != 0))
	batch.tail = view{state, index}
	batch.results = append(batch.results, func() error {
		values, err := command.Slice()
		if err != nil {
			return err
		}
		if len(values) != len(ops) {
			return domain.Invalid
		}
		if ch, ok := r.waiting.LoadAndDelete(p.Token); ok {
			ch.(chan result) <- result{values, reject}
		}
		return nil
	})
	return nil
}

func (r *Replica) Run(ctx context.Context) error {
	if err := project.Load(ctx, r.log.client).Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Go(func() { r.writeLoop(ctx) })
	wg.Go(func() { r.readLoop(ctx) })
	for {
		for from, to := r.current.Load().applied+1, r.log.commit.Load(); from <= to; {
			rows, e := r.log.entries(ctx, from, min(from+64, to+1), 1<<20)
			if e != nil {
				return e
			}
			batch := projectionBatch{tail: *r.current.Load(), pipe: r.log.client.Pipeline()}
			for _, entry := range rows {
				if e = r.stage(ctx, &batch, from, entry.GetData()); e != nil {
					return e
				}
				from++
			}
			if _, e = batch.pipe.Exec(ctx); e != nil {
				return e
			}
			tail := batch.tail
			r.current.Store(&tail)
			for _, respond := range batch.results {
				if e = respond(); e != nil {
					return e
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-r.peers.Changes():
		}
	}
}

func (r *Replica) propose(ctx context.Context, p proposal) result {
	p.Token = rand.Text()
	p.At = time.Now().UnixMilli()
	p.Site = r.site
	data, e := json.Marshal(p)
	if e != nil || len(data) > 384<<10 {
		return result{err: domain.Invalid}
	}
	ch := make(chan result, 1)
	r.waiting.Store(p.Token, ch)
	defer r.waiting.Delete(p.Token)
	if e = r.peers.Propose(ctx, data); e != nil {
		return result{err: e}
	}
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		return result{err: ctx.Err()}
	}
}

func (r *Replica) submit(parent context.Context, op operation) *redis.Cmd {
	ctx, cancel := context.WithTimeout(parent, 2200*time.Millisecond)
	defer cancel()
	state := r.current.Load()
	if state.Owner != r.site || !r.bindings[op.Binding] {
		return redis.NewCmdResult(nil, errInactive)
	}
	q := pending{op, state.Epoch, make(chan *redis.Cmd, 1)}
	select {
	case r.queue <- q:
	case <-ctx.Done():
		return redis.NewCmdResult(nil, ctx.Err())
	}
	select {
	case v := <-q.reply:
		return v
	case <-ctx.Done():
		return redis.NewCmdResult(nil, ctx.Err())
	}
}

func (r *Replica) writeLoop(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	// Bounded pipelining keeps a WAN round trip off the next sender's path.
	slots := make(chan struct{}, 16)
	for {
		var q pending
		select {
		case <-ctx.Done():
			return
		case q = <-r.queue:
		}
		group := []pending{q}
		// Collect bursty claims and outcomes together. Keep the same
		// 128-operation limit and the original deadline for each sender.
		stop := time.NewTimer(8 * time.Millisecond)
	collect:
		for len(group) < 128 {
			select {
			case v := <-r.queue:
				if v.epoch != q.epoch {
					v.reply <- redis.NewCmdResult(nil, errInactive)
					continue
				}
				group = append(group, v)
			case <-stop.C:
				break collect
			case <-ctx.Done():
				stop.Stop()
				return
			}
		}
		stop.Stop()
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Go(func() {
			defer func() { <-slots }()
			p := proposal{Epoch: q.epoch}
			for _, w := range group {
				p.Operations = append(p.Operations, w.operation)
			}
			bounded, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
			defer cancel()
			res := r.propose(bounded, p)
			for i, w := range group {
				if res.err != nil {
					w.reply <- redis.NewCmdResult(nil, res.err)
				} else {
					w.reply <- redis.NewCmdResult(res.values[i], nil)
				}
			}
		})
	}
}

func (r *Replica) barrier(ctx context.Context) error {
	i, e := r.peers.Barrier(ctx)
	if e != nil {
		return e
	}
	for i > r.current.Load().applied {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Millisecond):
		}
	}
	if i == 0 {
		return errInactive
	}
	return nil
}

// Only readers already waiting when a ReadIndex begins can share its proof.
func (r *Replica) readLoop(ctx context.Context) {
	for {
		var first chan error
		select {
		case <-ctx.Done():
			return
		case first = <-r.reads:
		}
		group := []chan error{first}
		for range len(r.reads) {
			group = append(group, <-r.reads)
		}
		bounded, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		err := r.barrier(bounded)
		cancel()
		for _, reply := range group {
			reply <- err
		}
	}
}
func (r *Replica) Sync(ctx context.Context) error {
	reply := make(chan error, 1)
	select {
	case r.reads <- reply:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case e := <-reply:
		return e
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (r *Replica) active(ctx context.Context) error {
	if r.current.Load().Owner != r.site {
		return errInactive
	}
	if e := r.Sync(ctx); e != nil {
		return e
	}
	if r.current.Load().Owner != r.site {
		return errInactive
	}
	return nil
}
func (r *Replica) Elect(ctx context.Context, e domain.Election) error {
	return r.propose(ctx, proposal{Election: &e}).err
}
func (r *Replica) Position() (domain.Ownership, uint64, uint64, int64) {
	v := r.current.Load()
	return v.Ownership, v.applied, r.log.commit.Load(), r.peers.WireBytes()
}

var errInactive = errors.New("inactive site")
