package usecase

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

var Pending = errors.New("index has not confirmed delivery")

type Outbox interface {
	Next(context.Context, string) (domain.Record, bool, error)
	Confirm(context.Context, domain.Record) error
}

type Projection interface {
	Send(context.Context, domain.Record) error
	Read(context.Context, string) (domain.Record, bool, error)
}

// Delivery serializes one stream. Independent streams can progress when a
// destination is down. Concurrent replicas converge using the stable document ID.
type Delivery struct {
	Source domain.Source
	Store  Outbox
	Index  Projection
}

func (d Delivery) Advance(ctx context.Context) (bool, error) {
	record, found, err := d.Store.Next(ctx, d.Source.ID)
	if err != nil || !found {
		return false, err
	}
	r := record.Receipt
	if r.Space != d.Source.Space || r.Source != d.Source.ID || !r.Matches(record.Event) {
		return false, domain.Corrupt
	}
	// A response may have been lost after the previous write.
	actual, exists, err := d.Index.Read(ctx, record.DocumentID())
	if err != nil {
		return false, err
	}
	if !exists {
		if err := d.Index.Send(ctx, record); err != nil {
			return false, err
		}
		actual, exists, err = d.Index.Read(ctx, record.DocumentID())
		if err != nil {
			return false, err
		}
		if !exists {
			return false, Pending
		}
	}
	if record != actual {
		return false, domain.Corrupt
	}
	if err := d.Store.Confirm(ctx, record); err != nil {
		return false, err
	}
	return true, nil
}

func (d Delivery) Run(ctx context.Context) {
	delay := time.Duration(0)
	blocked := false
	for ctx.Err() == nil {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
		advanced, err := d.Advance(ctx)
		if ctx.Err() != nil {
			return
		}
		failed := err != nil && !errors.Is(err, Pending) && !errors.Is(err, domain.Conflict) && !errors.Is(err, domain.Denied)
		if failed != blocked {
			blocked = failed
			slog.Warn("audit delivery state changed", "workspace", d.Source.Space, "source", d.Source.ID, "blocked", failed, "corrupt", errors.Is(err, domain.Corrupt))
		}
		switch {
		case advanced:
			delay = 0
		case err == nil:
			delay = 250 * time.Millisecond
		default:
			delay = min(15*time.Second, max(time.Second, delay*2))
		}
	}
}
