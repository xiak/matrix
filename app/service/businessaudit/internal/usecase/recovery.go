package usecase

import (
	"context"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"log/slog"
	"sync"
	"time"
)

// Sites can only apply the single ordered journal. They have neither a
// public write credential nor authority to grant themselves a serving term.
type RecoveryJournal interface {
	Retention
	RecoveryState(context.Context) (domain.Recovery, error)
	Publish(context.Context, string, domain.Recovery, domain.Recovery) error
}

type SiteLink func(context.Context, int64, []domain.Record) (domain.ProjectionReply, error)

type Continuity struct {
	Journal       RecoveryJournal
	Policy        domain.RecoveryPolicy
	Space, Stream string
	Sites         [2]SiteLink
	mu            sync.Mutex
	state         domain.Recovery
	changed       chan struct{}
	healthy       time.Time
}

func (c *Continuity) notify(state domain.Recovery, last time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state, c.healthy = state, last
	if c.changed != nil {
		close(c.changed)
	}
	c.changed = make(chan struct{})
}

func (c *Continuity) Ready() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Term < 1 || time.Since(c.healthy) >= time.Duration(c.Policy.SilenceSeconds)*time.Second {
		return Pending
	}
	return nil
}

// The local journal is a proposal. Never expose an unreplicated receipt,
// including on an idempotent retry or a lookup after a lost HTTP response.
func (c *Continuity) Await(ctx context.Context, seq int64) error {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	for {
		c.mu.Lock()
		ok := c.state.Term > 0 && c.state.Through >= seq
		if c.changed == nil {
			c.changed = make(chan struct{})
		}
		changed := c.changed
		c.mu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return Pending
		case <-changed:
		}
	}
}

type observation struct {
	index int
	proof domain.ProjectionReply
	err   error
}

func (c *Continuity) follow(ctx context.Context, index int, results chan<- observation) {
	for ctx.Err() == nil {
		c.mu.Lock()
		state := c.state
		c.mu.Unlock()
		rows, e := c.Journal.Records(ctx, c.Stream)
		proof := domain.ProjectionReply{Epoch: state.Term}
		if e == nil {
			_, e = domain.Inspect(c.Space, c.Stream, rows, nil)
			if !state.Covers(rows) {
				e = domain.Corrupt
			}
		}
		if e == nil {
			// A recovering replica may have to reconstruct an entire index.
			limit := time.Duration(c.Policy.SilenceSeconds) * time.Second
			if index != state.Serving() && state.Through > 1024 {
				limit = 125 * time.Second
			}
			req, cancel := context.WithTimeout(ctx, limit)
			proof, e = c.Sites[index](req, state.Term, rows)
			cancel()
			if e == nil && (proof.Failed || proof.Epoch != state.Term || proof.Count != int64(len(rows)) || len(rows) > 0 && proof.Digest != rows[len(rows)-1].Receipt.Digest || len(rows) == 0 && proof.Digest != "") {
				e = domain.Corrupt
			}
		}
		if e != nil {
			proof = domain.ProjectionReply{Epoch: state.Term, Failed: true}
		}
		select {
		case results <- observation{index, proof, e}:
		case <-ctx.Done():
			return
		}
		delay := 400 * time.Millisecond
		if e != nil {
			delay = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (c *Continuity) Run(ctx context.Context) error {
	state, e := c.Journal.RecoveryState(ctx)
	if e != nil {
		return e
	}
	if !c.Policy.Valid() || state.Term < 1 {
		return domain.Invalid
	}
	rows, e := c.Journal.Records(ctx, c.Stream)
	if e != nil || !state.Covers(rows) {
		return domain.Corrupt
	}
	since := time.Now()
	var last time.Time
	c.notify(state, last)
	var sites [2]domain.Observation
	var workers sync.WaitGroup
	var retire context.CancelFunc
	// Each term has its own reply channel. A carrier can delay or lose a
	// batch. A takeover must not inherit a backfill deadline or stale proof.
	startTerm := func() <-chan observation {
		attempt, cancel := context.WithCancel(ctx)
		retire = cancel
		results := make(chan observation)
		for k := range c.Sites {
			workers.Go(func() { c.follow(attempt, k, results) })
		}
		return results
	}
	results := startTerm()
	defer func() { retire(); workers.Wait() }()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		next := state
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case r := <-results:
			p := r.proof
			if p.Epoch != state.Term {
				continue
			}
			prev := sites[r.index]
			if r.err != nil || p.Count < prev.Through {
				sites[r.index].Consecutive = 0
				continue
			}
			hits := 1
			if time.Since(prev.At) < time.Duration(c.Policy.SilenceSeconds)*time.Second {
				hits += prev.Consecutive
			}
			sites[r.index] = domain.Observation{At: time.Now(), Term: state.Term, Through: p.Count, Consecutive: hits}
			if r.index == state.Serving() && p.Count >= state.Through {
				next.Through, next.Digest = p.Count, p.Digest
				last = sites[r.index].At
				if next == state {
					c.notify(state, last)
				}
			}
		}
		now := time.Now()
		if c.Policy.Switch(next, sites, since, now) {
			next.Term++
			since = now
			sites = [2]domain.Observation{}
			last = time.Time{}
		}
		if next == state {
			continue
		}
		if err := c.Journal.Publish(ctx, c.Stream, state, next); err != nil {
			return err
		}
		changed := next.Term != state.Term
		if changed {
			retire()
			slog.Info("audit serving site changed", "term", next.Term, "through", next.Through)
		}
		state = next
		c.notify(state, last)
		if changed {
			results = startTerm()
		}
	}
}

type RecoverySite struct {
	Sink interface {
		Restore(context.Context, domain.Source, int64, []domain.Record) error
		ConfirmSite(context.Context, string, domain.ProjectionReply) error
	}
	Source  domain.Source
	Replica Replica
}

func (s RecoverySite) Apply(ctx context.Context, term int64, rows []domain.Record) (domain.ProjectionReply, error) {
	bad := domain.ProjectionReply{Epoch: term, Failed: true}
	if term <= 0 || len(rows) > 4096 {
		return bad, domain.Invalid
	}
	if _, err := domain.Inspect(s.Source.Space, s.Source.ID, rows, nil); err != nil {
		return bad, err
	}
	if err := s.Sink.Restore(ctx, s.Source, term, rows); err != nil {
		return bad, err
	}
	if len(rows) == 0 {
		if err := s.Replica.Check(ctx); err != nil {
			return bad, err
		}
		if err := s.Replica.Complete(ctx, 0); err != nil {
			return bad, err
		}
		return domain.ProjectionReply{Epoch: term}, nil
	}
	p, err := s.Replica.Apply(ctx, term, rows)
	if err != nil {
		return bad, err
	}
	if err := s.Sink.ConfirmSite(ctx, s.Source.ID, p); err != nil {
		return bad, err
	}
	return p, nil
}
