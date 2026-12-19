package usecase

import (
	"context"
	"sync"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type RegionalStore interface {
	RouteLedger
	Progress(context.Context, domain.Route) (int64, int64, error)
	AdvanceReplica(context.Context, domain.Route, domain.ProjectionReply) error
}

type Regional struct {
	Store     RegionalStore
	Replicate func(context.Context, int64, []domain.Record) (domain.ProjectionReply, error)
}

func (p Regional) reconcile(ctx context.Context, space string) error {
	r, err := p.Store.Route(ctx)
	if err != nil || r.Stream == "" || r.State != "copying" && r.State != "committed" {
		return err
	}
	head, seen, err := p.Store.Progress(ctx, r)
	if err != nil || head <= seen {
		return err
	}
	// A signed acknowledgement for this epoch has already been submitted.
	// Leave the final decision to the owner of the admission lock.
	if r.State == "copying" && (seen > 0 || time.Now().After(r.Deadline)) {
		return nil
	}
	rows, err := p.Store.Records(ctx, r.Stream)
	if err != nil {
		return err
	}
	if _, err := domain.Inspect(space, r.Stream, rows, nil); err != nil || len(rows) == 0 {
		return domain.Corrupt
	}
	deadline := time.Now().Add(150 * time.Second)
	if r.State == "copying" && r.Deadline.Before(deadline) {
		deadline = r.Deadline
	}
	attempt, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	reply, err := p.Replicate(attempt, r.Epoch, rows)
	if err != nil {
		return err
	}
	if reply.Epoch != r.Epoch || !reply.Failed && (reply.Count != int64(len(rows)) || reply.Digest != rows[len(rows)-1].Receipt.Digest) {
		return domain.Corrupt
	}
	if r.State == "copying" {
		return p.Store.Reply(ctx, r, reply)
	}
	if reply.Failed {
		return domain.Conflict
	}
	return p.Store.AdvanceReplica(ctx, r, reply)
}

func (p Regional) run(ctx context.Context, space string) {
	for ctx.Err() == nil {
		delay := time.Second
		if p.reconcile(ctx, space) != nil {
			delay = 3 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// The receiver has no access to the source ledger or customer credentials.
// Validate the entire chain before sending any data to the local ELK.
type Replica struct {
	Space, Stream  string
	Index          Projection
	Search         IndexView
	ReportProgress func(uint64) uint64
	ProjectBatch   func(context.Context, []domain.Record) (verify func(context.Context) error, err error)
	Check          func(context.Context) error
	Complete       func(context.Context, int64) error
}

func (p Replica) Apply(ctx context.Context, epoch int64, rows []domain.Record) (domain.ProjectionReply, error) {
	failed := domain.ProjectionReply{Epoch: epoch, Failed: true}
	if epoch < 1 || len(rows) == 0 || len(rows) > 4096 {
		return failed, domain.Invalid
	}
	if _, err := domain.Inspect(p.Space, p.Stream, rows, nil); err != nil {
		return failed, err
	}
	if err := p.Check(ctx); err != nil {
		return failed, err
	}
	n, err := p.Search.Visible(ctx, rows)
	if err != nil {
		return failed, err
	}
	// Concurrent document creation is safe: IDs are stable and access is
	// create-only. Verify the ordered prefix again before issuing a proof.
	if err := p.project(ctx, rows[n:], 24); err != nil {
		return failed, err
	}
	for {
		n, err = p.Search.Visible(ctx, rows)
		if err != nil {
			return failed, err
		}
		if n == len(rows) {
			break
		}
		if err = wait(ctx); err != nil {
			return failed, err
		}
	}
	if err := p.Complete(ctx, int64(n)); err != nil {
		return failed, err
	}
	return domain.ProjectionReply{Epoch: epoch, Count: int64(n), Digest: rows[n-1].Receipt.Digest}, nil
}

func (p Replica) project(ctx context.Context, rows []domain.Record, parallel int) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errors := make(chan error, parallel)
	for i := 0; i < min(parallel, len(rows)); i++ {
		wg.Go(func() {
			for k := i; k < len(rows); k += parallel {
				if ctx.Err() != nil {
					return
				}
				r := rows[k]
				err := project(ctx, p.Index, r)
				for err == Pending {
					select {
					case <-ctx.Done():
						return
					case <-time.After(100 * time.Millisecond):
					}
					actual, found, e := p.Index.Read(ctx, r.DocumentID())
					if e != nil {
						err = e
					} else if found {
						if actual != r {
							err = domain.Corrupt
						} else {
							err = nil
						}
					}
				}
				if err != nil {
					errors <- err
					cancel()
					return
				}
			}
		})
	}
	wg.Wait()
	select {
	case err := <-errors:
		return err
	default:
		return ctx.Err()
	}
}
