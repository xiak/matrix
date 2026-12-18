// Package usecase owns the atomic receive, meter, retain and enqueue operation.
package usecase

import (
	"context"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"time"
)

type Ledger interface {
	Within(context.Context, func(Transaction) error) error
}
type Transaction interface {
	LockSpace(string) (domain.Plan, error)
	Prior(string, string) (*domain.Receipt, error)
	Head(string, time.Time) (domain.Head, error)
	Append(domain.Event, domain.Receipt) error
}

type Intake struct {
	Stream     *Stream
	Continuity *Continuity
	Store      Ledger
	Source     domain.Source
	Now        func() time.Time
}

func (i Intake) Receive(ctx context.Context, e domain.Event) (domain.Receipt, error) {
	if i.Stream != nil {
		return i.Stream.submit(ctx, e)
	}
	var receipt domain.Receipt
	err := i.Store.Within(ctx, func(tx Transaction) error {
		plan, err := tx.LockSpace(i.Source.Space)
		if err != nil {
			return err
		}
		prior, err := tx.Prior(i.Source.ID, e.ID)
		if err != nil {
			return err
		}
		// Determine the UTC bucket after admission to the critical section.
		now := i.Now().UTC()
		var head domain.Head
		if prior == nil {
			head, err = tx.Head(i.Source.ID, now)
			if err != nil {
				return err
			}
		}
		receipt, err = domain.Accept(i.Source, plan, head, prior, e, now)
		if err == domain.RateLimited {
			return &PeakLimit{RetryAt: now.Truncate(time.Second).Add(time.Second)}
		}
		if err == domain.Exhausted {
			return &DailyLimit{RetryAt: now.Truncate(24 * time.Hour).Add(24 * time.Hour)}
		}
		if err != nil {
			return err
		}
		if prior != nil {
			return nil
		}
		return tx.Append(e, receipt)
	})
	if err != nil {
		return domain.Receipt{}, err
	}
	if i.Continuity != nil {
		if err := i.Continuity.Await(ctx, receipt.Sequence); err != nil {
			return domain.Receipt{}, err
		}
	}
	return receipt, nil
}

func (i Intake) Lookup(ctx context.Context, eventID string) (domain.Receipt, error) {
	var result domain.Receipt
	if !domain.ValidID(eventID) {
		return result, domain.Invalid
	}
	// Snapshot before opening the local transaction. A missing event on a
	// catching-up entrance must not turn a previously signed receipt into
	// a definitive denial. Known immutable receipts need no extra round.
	var watermark uint64
	if i.Stream != nil {
		watermark = i.Stream.applied.Load()
	}
	missing := false
	err := i.Store.Within(ctx, func(tx Transaction) error {
		if _, err := tx.LockSpace(i.Source.Space); err != nil {
			return err
		}
		receipt, err := tx.Prior(i.Source.ID, eventID)
		if err != nil {
			return err
		}
		if receipt == nil {
			missing = true
			return domain.Denied
		}
		if receipt.Space != i.Source.Space || receipt.Source != i.Source.ID {
			return domain.Denied
		}
		result = *receipt
		return nil
	})
	if missing && i.Stream != nil && i.Stream.capacity > domain.SegmentLimit {
		target, _, probeErr := i.Stream.probe(ctx)
		if probeErr != nil || watermark < target {
			return domain.Receipt{}, Pending
		}
	}
	if err != nil {
		return domain.Receipt{}, err
	}
	if i.Stream != nil && !i.Stream.visible(result.Sequence) {
		return domain.Receipt{}, Pending
	}
	if i.Continuity != nil {
		if err := i.Continuity.Await(ctx, result.Sequence); err != nil {
			return domain.Receipt{}, err
		}
	}
	return result, nil
}

type PeakLimit struct{ RetryAt time.Time }

func (*PeakLimit) Error() string { return domain.RateLimited.Error() }
func (*PeakLimit) Unwrap() error { return domain.RateLimited }

type DailyLimit struct{ RetryAt time.Time }

func (*DailyLimit) Error() string { return domain.Exhausted.Error() }
func (*DailyLimit) Unwrap() error { return domain.Exhausted }

type Usage struct {
	ConfirmedThrough int64       `json:"confirmedThrough"`
	Space            string      `json:"workspace"`
	Plan             domain.Plan `json:"plan"`
	Day              string      `json:"utcDay"`
	Accepted         int64       `json:"accepted"`
	Bytes            int64       `json:"eventBytes"`
	Remaining        int64       `json:"remaining"`
	Pending          int64       `json:"pending"`
	LastSequence     int64       `json:"sourceSequence"`
}

func (i Intake) Usage(ctx context.Context) (Usage, error) {
	var u Usage
	err := i.Store.Within(ctx, func(tx Transaction) error {
		p, err := tx.LockSpace(i.Source.Space)
		if err != nil {
			return err
		}
		now := i.Now().UTC()
		h, err := tx.Head(i.Source.ID, now)
		if err != nil {
			return err
		}
		u = Usage{Space: i.Source.Space, Plan: p, Day: now.Format(time.DateOnly), Accepted: h.Used, Bytes: h.Bytes, Remaining: max(0, p.EventsPerDay-h.Used), Pending: h.Pending, LastSequence: h.Sequence, ConfirmedThrough: h.Confirmed}
		return nil
	})
	if err != nil {
		return Usage{}, err
	}
	if i.Stream != nil && !i.Stream.visible(u.LastSequence) {
		return Usage{}, Pending
	}
	if i.Continuity != nil {
		if err := i.Continuity.Await(ctx, u.LastSequence); err != nil {
			return Usage{}, err
		}
	}
	return u, nil
}
