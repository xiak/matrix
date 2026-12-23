package usecase

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

type Replication interface {
	Sync(context.Context) error
	Elect(context.Context, domain.Election) error
	Position() (domain.Ownership, uint64, uint64, int64)
}

type Continuity struct {
	inFlight atomic.Int64
	Site     uint64
	Log      Replication
	Dispatch *Dispatcher
}
type SiteStatus struct {
	Site, Owner, Epoch, Applied, Committed uint64
	WireBytes                              int64
	Prepared                               bool
}

var unavailable = errors.New("site unavailable")

func (c *Continuity) status() SiteStatus {
	o, index, commit, sent := c.Log.Position()
	return SiteStatus{c.Site, o.Owner, o.Epoch, index, commit, sent, index >= commit && c.prepared()}
}
func (c *Continuity) prepared() bool {
	v := c.Dispatch.Status()
	for _, p := range v.Pools {
		if p.State != "ready" && p.State != "parked" {
			return false
		}
	}
	return v.Healthy
}

func (c *Continuity) Inspect(ctx context.Context) (SiteStatus, error) {
	if e := c.Log.Sync(ctx); e != nil {
		return SiteStatus{}, e
	}
	v := c.status()
	// ReadIndex proves catch-up through the barrier. A later commit
	// arriving while inspecting a busy site need not stop admission.
	return v, nil
}
func (c *Continuity) Ready(ctx context.Context) error {
	s, e := c.Inspect(ctx)
	if e != nil || s.Owner != c.Site || !c.Dispatch.Status().Healthy {
		return unavailable
	}
	return nil
}

// Register before observing the freeze. Once the owner acknowledges
// zero active jobs no earlier claim can still start an external call.
func (c *Continuity) beginDispatch() uint64 {
	c.inFlight.Add(1)
	o, _, _, _ := c.Log.Position()
	if o.Owner != c.Site || o.Drain != 0 {
		c.inFlight.Add(-1)
		return 0
	}
	return o.Epoch
}

func (c *Continuity) Term() uint64 {
	o, _, _, _ := c.Log.Position()
	if o.Owner != c.Site {
		return 0
	}
	return o.Epoch
}
func (c *Continuity) Confirm(ctx context.Context, epoch uint64) error {
	if epoch == 0 || c.Log.Sync(ctx) != nil || c.Term() != epoch {
		return unavailable
	}
	return nil
}

// Failback is requested at the restored site, never by a remote command
// that might cut over to an unavailable or still replaying node.
func (c *Continuity) Failback(ctx context.Context, epoch uint64) error {
	if c.Site != 1 {
		return domain.Conflict
	}
	// The applied epoch is a committed log index. A stale request can
	// never become valid again. This local check can only deny a return.
	if applied, _, _, _ := c.Log.Position(); epoch < applied.Epoch {
		return domain.Conflict
	}
	state, e := c.Inspect(ctx)
	if e != nil {
		return e
	}
	if !state.Prepared || state.Owner != 2 || state.Epoch != epoch {
		return domain.Conflict
	}
	move := domain.Election{Site: 1, Epoch: epoch, Return: true}
	if e = c.Log.Elect(ctx, move); e != nil {
		return e
	}
	now, _, _, _ := c.Log.Position()
	move.Drain = now.Drain
	if move.Drain == 0 {
		return domain.Conflict
	}
	poll := time.NewTicker(25 * time.Millisecond)
	defer poll.Stop()
	for {
		observed, _, _, _ := c.Log.Position()
		if observed.Drain != move.Drain {
			return domain.Conflict
		}
		if observed.Released {
			if e = c.Log.Sync(ctx); e != nil {
				return e
			}
			fresh, _, _, _ := c.Log.Position()
			if fresh.Drain != move.Drain || !c.prepared() {
				return domain.Conflict
			}
			// The final ordered command rechecks that exact drain and the
			// serving site's acknowledgement. Re-read after a lost reply.
			return c.Log.Elect(ctx, move)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

func (c *Continuity) Monitor(ctx context.Context) error {
	tick := time.NewTicker(350 * time.Millisecond)
	defer tick.Stop()
	var seen domain.Ownership
	since := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		round, stop := context.WithTimeout(ctx, 1300*time.Millisecond)
		current, _, _, _ := c.Log.Position()
		// A shared authority outage can prevent both sites from
		// refreshing their roster. Time spent unhealthy is not evidence
		// that a newly recovered contender should replace the owner.
		if current != seen || !c.Dispatch.Status().Healthy {
			seen = current
			since = time.Now()
		}
		// A timeout is a suspicion only. A delayed contender must still
		// compare the last committed pulse inside the majority log.
		active := current.Owner == c.Site
		if active || time.Since(since) > 2400*time.Millisecond {
			// An ordinary owner pulse already requires majority commit and
			// checks the epoch in the state machine. A redundant read round
			// can starve the heartbeat behind busy confirmation readers.
			if active && current.Drain == 0 || c.Log.Sync(round) == nil {
				state := c.status()
				if state.Epoch == current.Epoch && c.Dispatch.Status().Healthy && (active || state.Prepared) {
					e := domain.Election{Site: c.Site, Epoch: current.Epoch}
					if !active {
						e.LastPulse = current.Pulse
					} else if current.Drain != 0 && c.inFlight.Load() == 0 {
						e.Drain = current.Drain
					}
					_ = c.Log.Elect(round, e)
				}
			}
		}
		stop()
	}
}
