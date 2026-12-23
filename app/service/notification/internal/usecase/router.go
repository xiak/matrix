// Package usecase owns durable admission, delivery and recovery.
package usecase

import (
	"context"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"time"
)

type Journal interface {
	Accept(context.Context, string, domain.Receipt, int64) (domain.Receipt, error)
	Get(context.Context, string, string) (domain.Receipt, error)
	Recent(context.Context, string) ([]domain.Receipt, error)
	Save(context.Context, string, domain.Receipt, domain.Receipt, time.Duration) error
	Due(context.Context, string, int) ([]string, error)
	Claim(context.Context, string, string) (domain.Receipt, error)
}
type Authority interface {
	Limit(context.Context, string) (int64, error)
	DispatchLimit(context.Context, string) (int64, error)
	Permits(string, domain.Message) bool
}
type Channel interface {
	CloseIdleWebhooks()
	Deliver(context.Context, string, domain.Receipt) error
}
type Router struct {
	Recovery  *Continuity
	Wake      func(string)
	Store     Journal
	Authority Authority
	Channel   Channel
	Now       func() time.Time
	Usage     *Usage
}

func (s Router) Send(ctx context.Context, binding string, m domain.Message) (domain.Receipt, error) {
	r, e := m.Accept(s.Now())
	if e != nil {
		return r, e
	}
	if !s.Authority.Permits(binding, m) {
		return domain.Receipt{}, domain.Denied
	}
	limit, e := s.Authority.Limit(ctx, binding)
	if e != nil {
		return domain.Receipt{}, e
	}
	saved, e := s.Store.Accept(ctx, binding, r, limit)
	if e == nil && s.Wake != nil && saved.State == "pending" && saved.Accepted.Equal(r.Accepted) {
		s.Wake(binding)
	}
	return saved, e
}
func (s Router) Receipt(ctx context.Context, binding, id string, replay bool) (domain.Receipt, error) {
	if !domain.ValidKey(id) {
		return domain.Receipt{}, domain.Invalid
	}
	if _, e := s.Authority.DispatchLimit(ctx, binding); e != nil {
		return domain.Receipt{}, e
	}
	r, e := s.Store.Get(ctx, binding, id)
	if e != nil || !replay {
		return r, e
	}
	next, e := r.Replay()
	if e != nil {
		return r, e
	}
	e = s.Store.Save(ctx, binding, r, next, 0)
	if e == nil && s.Wake != nil {
		s.Wake(binding)
	}
	return next, e
}
func (s Router) Recent(ctx context.Context, binding string) ([]domain.Receipt, error) {
	if _, e := s.Authority.DispatchLimit(ctx, binding); e != nil {
		return nil, e
	}
	return s.Store.Recent(ctx, binding)
}
func (s Router) Ready(ctx context.Context, binding string, capacity int) ([]string, error) {
	if s.Recovery != nil && s.Recovery.Term() == 0 {
		return nil, nil
	}
	if _, e := s.Authority.DispatchLimit(ctx, binding); e != nil {
		return nil, e
	}
	return s.Store.Due(ctx, binding, capacity)
}

// Queue entries contain references only. Recheck the current subscription
// before each side effect. Authorization or storage failures consume no attempt.
func (s Router) Dispatch(ctx context.Context, binding, id string) error {
	var epoch uint64
	if s.Recovery != nil {
		epoch = s.Recovery.beginDispatch()
		if epoch == 0 {
			return unavailable
		}
		defer s.Recovery.inFlight.Add(-1)
	}
	r, err := s.Store.Claim(ctx, binding, id)
	if err != nil {
		return err
	}
	if r.State != "pending" && r.State != "retry" {
		return nil
	}
	if _, err = s.Authority.DispatchLimit(ctx, binding); err != nil {
		s.deferUnsent(ctx, binding, r, epoch)
		return err
	}
	if !s.Authority.Permits(binding, r.Message) {
		return domain.Denied
	}
	if s.Recovery != nil {
		if e := s.Recovery.Confirm(ctx, epoch); e != nil {
			s.deferUnsent(ctx, binding, r, epoch)
			return e
		}
	}
	finish := s.Usage.begin(binding, r.Channel)
	ok := r.Channel == "inbox" || s.Channel.Deliver(ctx, binding, r) == nil
	next, delay, err := r.Finish(s.Now(), ok)
	if err != nil {
		finish(ok, false)
		return err
	}
	err = s.Store.Save(ctx, binding, r, next, delay)
	finish(ok, err == nil)
	return err
}

// No external call started. Reoffer a claimed item on a short delay
// only through the original owner's compare-and-set and committed log.
// An unavailable quorum leaves the original lease intact.
func (s Router) deferUnsent(ctx context.Context, binding string, r domain.Receipt, epoch uint64) {
	if s.Recovery != nil && epoch != 0 && s.Recovery.Term() == epoch && ctx.Err() == nil {
		_ = s.Store.Save(ctx, binding, r, r, 350*time.Millisecond)
	}
}

// FlushWebhooks is an explicit collection barrier, never a side effect of
// reading a meter. Reject a concurrent handoff instead of cutting it in two.
func (s Router) FlushWebhooks() error {
	before := s.Usage.ReadPool("webhook")
	if before.Unresolved != 0 {
		return domain.Conflict
	}
	s.Channel.CloseIdleWebhooks()
	after := s.Usage.ReadPool("webhook")
	if after.Unresolved != 0 || before.Instance != after.Instance || before.Attempts != after.Attempts {
		return domain.Conflict
	}
	return nil
}
