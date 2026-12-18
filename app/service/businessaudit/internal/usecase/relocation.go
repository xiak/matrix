package usecase

import (
	"context"
	"errors"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type RouteLedger interface {
	Retention
	Route(context.Context) (domain.Route, error)
	Reply(context.Context, domain.Route, domain.ProjectionReply) error
}

// A route changes only the secondary projection. Receipts, quotas, exports
// and the evidence chain never move or pass through a second intake.
type Relocation struct {
	Regional         *Regional
	Complete         func(context.Context, int64) error
	Space            string
	Sources          []string
	Store            RouteLedger
	Origin, Target   Projection
	Primary, Replica IndexView
	Check            func(context.Context) error
}

func (m Relocation) Selected(ctx context.Context) (bool, error) {
	r, err := m.Store.Route(ctx)
	if err != nil {
		return false, err
	}
	switch r.State {
	case "", "copying", "aborted":
		return false, nil
	case "committed":
		return true, nil
	}
	return false, domain.Corrupt
}
func (m Relocation) Read(ctx context.Context, id string) (domain.Record, bool, error) {
	moved, err := m.Selected(ctx)
	if err != nil {
		return domain.Record{}, false, err
	}
	if moved {
		if m.Regional != nil {
			return domain.Record{}, false, Pending
		}
		return m.Target.Read(ctx, id)
	}
	return m.Origin.Read(ctx, id)
}
func (m Relocation) Send(ctx context.Context, r domain.Record) error {
	if r.Receipt.Space != m.Space {
		return domain.Denied
	}
	moved, err := m.Selected(ctx)
	if err != nil {
		return err
	}
	if moved {
		if m.Regional != nil {
			return Pending
		}
		return m.Target.Send(ctx, r)
	}
	return m.Origin.Send(ctx, r)
}
func (m Relocation) Visible(ctx context.Context, rows []domain.Record) (int, error) {
	moved, err := m.Selected(ctx)
	if err != nil {
		return 0, err
	}
	if moved {
		if m.Regional != nil {
			r, e := m.Store.Route(ctx)
			if e != nil {
				return 0, e
			}
			_, through, e := m.Regional.Store.Progress(ctx, r)
			if e != nil {
				return 0, e
			}
			for _, row := range rows {
				if row.Receipt.Space != m.Space || row.Receipt.Source != r.Stream {
					return 0, domain.Denied
				}
			}
			return min(len(rows), int(through)), nil
		}
		return m.Replica.Visible(ctx, rows)
	}
	return m.Primary.Visible(ctx, rows)
}

func wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(250 * time.Millisecond):
		return nil
	}
}

// Snapshot reads and the proof write are short transactions. No lock is
// held across network calls. Copy only a new suffix if intake wins the race.
func (m Relocation) catchUp(ctx context.Context, done map[string]int) (int64, error) {
	if err := m.Check(ctx); err != nil {
		return 0, err
	}
	var total int64
	for _, src := range m.Sources {
		rows, err := m.Store.Records(ctx, src)
		if err != nil {
			return 0, err
		}
		if _, err := domain.Inspect(m.Space, src, rows, nil); err != nil {
			return 0, err
		}
		if done[src] > len(rows) {
			return 0, domain.Corrupt
		}
		for _, r := range rows[done[src]:] {
			err := project(ctx, m.Target, r)
			if errors.Is(err, Pending) {
				for {
					if err = wait(ctx); err != nil {
						return 0, err
					}
					actual, found, e := m.Target.Read(ctx, r.DocumentID())
					if e != nil {
						return 0, e
					}
					if found {
						if actual != r {
							return 0, domain.Corrupt
						}
						break
					}
				}
			} else if err != nil {
				return 0, err
			}
			done[src]++
		}
		for {
			visible, err := m.Replica.Visible(ctx, rows)
			if err != nil {
				return 0, err
			}
			if visible == len(rows) {
				break
			}
			if err := wait(ctx); err != nil {
				return 0, err
			}
		}
		total += int64(len(rows))
	}
	if total == 0 {
		return 0, domain.Conflict
	}
	return total, m.Complete(ctx, total)
}

func (m Relocation) Run(ctx context.Context) {
	if m.Regional != nil {
		m.Regional.run(ctx, m.Space)
		return
	}
	var epoch, failed int64
	var done map[string]int
	for ctx.Err() == nil {
		r, err := m.Store.Route(ctx)
		if err == nil && r.State == "committed" {
			return
		}
		if err == nil && r.State == "copying" && failed != r.Epoch && time.Now().Before(r.Deadline) {
			if r.Epoch != epoch {
				done = map[string]int{}
				epoch = r.Epoch
			}
			copyCtx, cancel := context.WithDeadline(ctx, r.Deadline)
			count, e := m.catchUp(copyCtx, done)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err := m.Store.Reply(ctx, r, domain.ProjectionReply{Epoch: epoch, Count: count, Failed: e != nil}); err == nil && e != nil {
				failed = epoch
			}
		}
		delay := time.Second
		if r.State == "copying" {
			delay = 250 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
