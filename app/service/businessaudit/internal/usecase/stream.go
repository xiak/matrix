package usecase

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// The log orders conditional proposals. It cannot decide what constitutes
// an acceptable audit event, or whether an index is safe to serve.
type OrderedLog interface {
	Barrier(context.Context) (uint64, error)
	Propose(context.Context, []byte) error
}

type SegmentStore interface {
	Ledger
	Committed(context.Context, uint64) ([]byte, error)
	ApplySegment(context.Context, domain.Source, uint64, *domain.Segment) error
	Page(context.Context, string, int64) (uint64, domain.Recovery, []domain.Record, error)
	ConfirmSite(context.Context, string, domain.ProjectionReply) error
}

type request struct {
	event  domain.Event
	result chan answer
}
type answer struct {
	receipt domain.Receipt
	err     error
}

type Stream struct {
	source   domain.Source
	store    SegmentStore
	log      OrderedLog
	replica  *Replica
	standby  bool
	queue    chan request
	progress atomic.Int64
	healthy  atomic.Pointer[time.Time]
}

func NewStream(source domain.Source, store SegmentStore, log OrderedLog, replica *Replica, standby bool) *Stream {
	return &Stream{source: source, store: store, log: log, replica: replica, standby: standby, queue: make(chan request, domain.SegmentLimit*2)}
}

const readinessWindow = 3 * time.Second

func (s *Stream) Ready() error {
	t := s.healthy.Load()
	if t == nil || time.Since(*t) >= readinessWindow {
		return Pending
	}
	return nil
}
func (s *Stream) visible(n int64) bool {
	return n > 0 && n <= s.progress.Load() || n == 0 && s.Ready() == nil
}

func (s *Stream) submit(ctx context.Context, e domain.Event) (domain.Receipt, error) {
	if s.replica == nil || s.Ready() != nil {
		return domain.Receipt{}, Pending
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req := request{e, make(chan answer, 1)}
	select {
	case s.queue <- req:
	default:
		return domain.Receipt{}, Pending
	}
	select {
	case a := <-req.result:
		return a.receipt, a.err
	case <-ctx.Done():
		return domain.Receipt{}, Pending
	}
}

func encodeSegment(segment domain.Segment) ([]byte, error) {
	var buf bytes.Buffer
	zw, e := zlib.NewWriterLevel(&buf, zlib.BestSpeed)
	if e != nil {
		return nil, e
	}
	if e = json.NewEncoder(zw).Encode(segment); e != nil {
		return nil, e
	}
	if e = zw.Close(); e != nil {
		return nil, e
	}
	if buf.Len() > 512<<10 {
		return nil, domain.Invalid
	}
	return buf.Bytes(), nil
}
func decodeSegment(raw []byte) (*domain.Segment, error) {
	if len(raw) == 0 {
		return nil, nil
	} // Raft leadership marker.
	if len(raw) > 512<<10 {
		return nil, domain.Corrupt
	}
	in := bytes.NewReader(raw)
	zr, e := zlib.NewReader(in)
	if e != nil {
		return nil, domain.Corrupt
	}
	defer zr.Close()
	data, e := io.ReadAll(io.LimitReader(zr, 1<<20+1))
	var b domain.Segment
	if e != nil || in.Len() != 0 || contractjson.DecodeObjectBytes(data, 1<<20, &b) != nil {
		return nil, domain.Corrupt
	}
	return &b, nil
}

func (s *Stream) prepare(ctx context.Context, batch []request) (domain.Segment, []answer, error) {
	var b domain.Segment
	results := make([]answer, len(batch))
	err := s.store.Within(ctx, func(tx Transaction) error {
		plan, e := tx.LockSpace(s.source.Space)
		if e != nil {
			return e
		}
		if !plan.Segmented {
			return domain.Denied
		}
		b.At = time.Now().UTC().Truncate(time.Microsecond)
		h, e := tx.Head(s.source.ID, b.At)
		if e != nil {
			return e
		}
		if h.Pending != 0 || h.Sequence != s.progress.Load() {
			return Pending
		}
		b.Through, b.Previous = h.Sequence, h.Previous
		known := map[string]*domain.Receipt{}
		for i, req := range batch {
			ev := req.event
			if !domain.ValidID(ev.ID) {
				results[i].err = domain.Invalid
				continue
			}
			prior := known[ev.ID]
			if prior == nil {
				prior, e = tx.Prior(s.source.ID, ev.ID)
				if e != nil {
					return e
				}
			}
			r, e := domain.Accept(s.source, plan, h, prior, ev, b.At)
			switch e {
			case domain.Exhausted:
				e = &DailyLimit{RetryAt: b.At.Truncate(24 * time.Hour).Add(24 * time.Hour)}
			case domain.RateLimited:
				e = &PeakLimit{RetryAt: b.At.Truncate(time.Second).Add(time.Second)}
			}
			results[i] = answer{r, e}
			if e == nil && prior == nil {
				known[ev.ID] = &r
				b.Events = append(b.Events, ev)
				h.Include(r)
			}
		}
		b.Digest = h.Previous
		return nil
	})
	return b, results, err
}

// A successful proposal call only means the local voter accepted it for
// forwarding. Re-read the committed prefix, even on the original proposer.
func (s *Stream) write(ctx context.Context, batch []request) ([]answer, error) {
	b, results, e := s.prepare(ctx, batch)
	if e != nil || len(b.Events) == 0 {
		return results, e
	}
	raw, e := encodeSegment(b)
	if e != nil {
		return nil, e
	}
	if e = s.log.Propose(ctx, raw); e != nil {
		return nil, e
	}
	for s.progress.Load() == b.Through {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(110 * time.Millisecond):
		}
		if e = s.advance(ctx, s.Ready() != nil); e != nil {
			return nil, e
		}
	}
	// Another healthy entrance may have won the same prefix. Never return a
	// locally computed digest from the losing branch, even for duplicate IDs.
	return results, s.store.Within(ctx, func(tx Transaction) error {
		if _, err := tx.LockSpace(s.source.Space); err != nil {
			return err
		}
		for i, a := range results {
			if a.err != nil {
				continue
			}
			r, err := tx.Prior(s.source.ID, batch[i].event.ID)
			if err != nil {
				return err
			}
			if r == nil || !s.visible(r.Sequence) {
				results[i] = answer{err: Pending}
			} else if !r.Matches(batch[i].event) {
				results[i] = answer{err: domain.Conflict}
			} else {
				results[i].receipt = *r
			}
		}
		return nil
	})
}

func (s *Stream) Run(ctx context.Context) error {
	recovered := false
	var resume time.Time
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 40*time.Second)
		err := s.advance(work, !recovered || s.Ready() != nil)
		cancel()
		if err != nil {
			s.healthy.Store(nil)
			if errors.Is(err, domain.Corrupt) || errors.Is(err, domain.Denied) {
				return err
			}
			recovered = false
			if ctx.Err() == nil {
				slog.Warn("audit journal waiting for quorum or local recovery")
			}
			if wait(ctx) != nil {
				break
			}
			continue
		}
		recovered = true
		// Reserve catch-up capacity under sustained standby load. The first
		// failover write is never delayed. Continue majority probes while
		// queued writers coalesce and the preferred site replays the tail.
		if pause := time.Until(resume); pause > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(pause):
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
			continue
		case first := <-s.queue:
			batch := []request{first}
			delay := time.NewTimer(45 * time.Millisecond)
		gather:
			for len(batch) < domain.SegmentLimit {
				select {
				case r := <-s.queue:
					batch = append(batch, r)
				case <-delay.C:
					break gather
				case <-ctx.Done():
					delay.Stop()
					return nil
				}
			}
			delay.Stop()
			work, cancel = context.WithTimeout(ctx, 9*time.Second)
			started, before := time.Now(), s.progress.Load()
			results, e := s.write(work, batch)
			cancel()
			if s.standby && e == nil && s.progress.Load()-before >= domain.SegmentLimit/4 {
				resume = time.Now().Add(min(time.Since(started)/2, 1200*time.Millisecond))
			}
			for i, r := range batch {
				if e != nil {
					r.result <- answer{err: Pending}
				} else {
					r.result <- results[i]
				}
			}
			if e != nil {
				s.healthy.Store(nil)
				recovered = false
				if errors.Is(e, domain.Corrupt) {
					return e
				}
			}
		}
	}
	return nil
}

// Age a quorum proof from the request, never from the time it is
// consumed. A suspended voter may resume with a stale response.
func (s *Stream) probe(ctx context.Context) (uint64, *time.Time, error) {
	at := time.Now()
	read, cancel := context.WithTimeout(ctx, 1300*time.Millisecond)
	defer cancel()
	n, err := s.log.Barrier(read)
	if err == nil {
		err = read.Err()
	}
	return n, &at, err
}

func (s *Stream) advance(ctx context.Context, recovering bool) error {
	for {
		target, probe, e := s.probe(ctx)
		if e != nil {
			return e
		}
		if !recovering && s.healthy.Load() != nil {
			if s.Ready() != nil {
				recovering = true
			} else {
				// A new quorum round renews routing for the verified prefix.
				// Never advance a receipt watermark before search visibility.
				s.healthy.Store(probe)
			}
		}
		if recovering {
			s.healthy.Store(nil)
			if s.replica != nil {
				if e = s.replica.Check(ctx); e != nil {
					return e
				}
			}
		}
		position, e := s.drain(ctx, target)
		if e != nil {
			return e
		}
		if recovering {
			if e = s.verify(ctx, position); e != nil {
				return e
			}
			// Recheck the moving tail without re-reading all history if
			// the site is still catching up. Keep routing disabled.
			recovering = false
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if fresh := s.healthy.Load(); fresh != nil && fresh.After(*probe) {
			probe = fresh
		}
		if time.Since(*probe) >= readinessWindow {
			recovering = s.healthy.Load() != nil
			continue
		}
		s.progress.Store(position.Through)
		s.healthy.Store(probe)
		return nil
	}
}

// A recovering site must drain faster than sustained intake. Persist each
// committed segment independently, then wait for search once per bounded
// group. A crash leaves the entire unpublished suffix in the delivery queue.
func (s *Stream) drain(ctx context.Context, target uint64) (domain.Recovery, error) {
	for {
		n, position, rows, e := s.store.Page(ctx, s.source.ID, -1)
		if e != nil {
			return position, e
		}
		if n >= target && len(rows) == 0 {
			return position, nil
		}
		if n < target && len(rows) < domain.ProjectionLimit {
			// Do not block on a future commit after reaching the read barrier.
			for count := 0; n < target && count < 4; count++ {
				data, err := s.store.Committed(ctx, n)
				if err != nil {
					return position, err
				}
				b, err := decodeSegment(data)
				if err != nil {
					return position, err
				}
				err = s.store.ApplySegment(ctx, s.source, n+1, b)
				if errors.Is(err, domain.Backlog) {
					break
				}
				if err != nil {
					return position, err
				}
				n++
			}
			_, position, rows, e = s.store.Page(ctx, s.source.ID, -1)
			if e != nil {
				return position, e
			}
		}
		if len(rows) != 0 {
			if e = s.publish(ctx, target, position, rows); e != nil {
				return position, e
			}
		}
	}
}

// A slow search refresh alone must not evict both entrances. Only renew
// an already healthy route, at the exact same majority position, for two
// rounds. A suspended process, a newer commit or a stuck projector cannot
// extend this indefinitely. The receipt watermark advances only in advance.
func (s *Stream) publish(ctx context.Context, target uint64, pos domain.Recovery, rows []domain.Record) error {
	if s.replica == nil || s.Ready() != nil {
		return s.apply(ctx, pos, rows)
	}
	probes, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- s.apply(ctx, pos, rows)
		cancel()
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range 2 {
		select {
		case err := <-done:
			return err
		case <-tick.C:
			n, at, err := s.probe(probes)
			if err != nil || n != target || s.Ready() != nil {
				return <-done
			}
			s.healthy.Store(at)
		}
	}
	return <-done
}

func (s *Stream) apply(ctx context.Context, pos domain.Recovery, rows []domain.Record) error {
	for _, r := range rows {
		if !r.Follows(s.source.Space, s.source.ID, pos.Through+1, pos.Digest) {
			return domain.Corrupt
		}
		pos.Through++
		pos.Digest = r.Receipt.Digest
	}
	if s.replica != nil {
		if e := s.replica.project(ctx, rows, 80); e != nil {
			return e
		}
		for {
			n, e := s.replica.Search.Visible(ctx, rows)
			if e != nil {
				return e
			}
			if n == len(rows) {
				break
			}
			if e = wait(ctx); e != nil {
				return e
			}
		}
		if e := s.replica.Complete(ctx, pos.Through); e != nil {
			return e
		}
	}
	return s.store.ConfirmSite(ctx, s.source.ID, domain.ProjectionReply{Epoch: pos.Term, Count: pos.Through, Digest: pos.Digest})
}

// Recheck all retained links and tenant-scoped documents in bounded pages
// before rejoining. An intact last row alone cannot prove an intact history.
func (s *Stream) verify(ctx context.Context, pos domain.Recovery) error {
	var n int64
	digest := ""
	for n < pos.Through {
		_, state, rows, e := s.store.Page(ctx, s.source.ID, n)
		if e != nil {
			return e
		}
		if state != pos || len(rows) == 0 {
			return domain.Corrupt
		}
		for _, r := range rows {
			if !r.Follows(s.source.Space, s.source.ID, n+1, digest) {
				return domain.Corrupt
			}
			n++
			digest = r.Receipt.Digest
		}
		if s.replica != nil {
			count, e := s.replica.Search.Visible(ctx, rows)
			if e != nil {
				return e
			}
			if count != len(rows) {
				return domain.Corrupt
			}
		}
	}
	if n != pos.Through || digest != pos.Digest {
		return domain.Corrupt
	}
	if s.replica != nil {
		return s.replica.Complete(ctx, n)
	}
	return nil
}
