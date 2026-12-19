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
	Changes() <-chan uint64
	Barrier(context.Context) (uint64, error)
	Propose(context.Context, []byte) error
}

type SegmentStore interface {
	Admission(context.Context, domain.Source, time.Time, []string) (domain.Plan, domain.Head, map[string]domain.Receipt, error)
	Committed(context.Context, uint64) ([]byte, error)
	ApplySegment(context.Context, domain.Source, uint64, *domain.Segment) error
	Page(context.Context, string, int64) (uint64, domain.Recovery, []domain.Record, error)
	ConfirmSite(context.Context, string, domain.ProjectionReply) error
}

type request struct {
	ctx    context.Context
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
	capacity int
	verified domain.Recovery
	progress atomic.Int64
	applied  atomic.Uint64
	healthy  atomic.Pointer[time.Time]
}

func NewStream(source domain.Source, store SegmentStore, log OrderedLog, replica *Replica, standby bool, plan domain.Plan) *Stream {
	return &Stream{source: source, capacity: plan.SegmentCapacity(), store: store, log: log, replica: replica, standby: standby, queue: make(chan request, domain.ProjectionLimit*2)}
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
	req := request{ctx, e, make(chan answer, 1)}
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
	if e != nil || in.Len() != 0 || len(data) > 1<<20 {
		return nil, domain.Corrupt
	}
	// Locally encoded segments have a single canonical representation.
	// Equality covers every key, value and delimiter. Noncanonical frames
	// still need the closed-schema check, including duplicate member checks.
	var b domain.Segment
	if len(data) > 0 && data[len(data)-1] == '\n' && json.Unmarshal(data, &b) == nil {
		if canonical, err := json.Marshal(b); err == nil && bytes.Equal(canonical, data[:len(data)-1]) {
			return &b, nil
		}
	}
	b = domain.Segment{}
	if contractjson.DecodeObjectBytes(data, 1<<20, &b) != nil {
		return nil, domain.Corrupt
	}
	return &b, nil
}

// One conditional proposal protects the entire admission window. An earlier
// admitted ID in this window is also an idempotency candidate.
func (s *Stream) prepare(ctx context.Context, batch []request) (domain.Segment, []answer, error) {
	var b domain.Segment
	ids := make([]string, 0, len(batch))
	for _, req := range batch {
		if domain.ValidID(req.event.ID) {
			ids = append(ids, req.event.ID)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	plan, h, known, err := s.store.Admission(ctx, s.source, now, ids)
	if err != nil {
		return b, nil, err
	}
	if !plan.Segmented {
		return b, nil, domain.Denied
	}
	if h.Pending != 0 || h.Sequence != s.progress.Load() {
		return b, nil, Pending
	}
	b = domain.Segment{At: now, Through: h.Sequence, Previous: h.Previous}
	var size int
	results := make([]answer, len(batch))
	for i, req := range batch {
		ev := req.event
		var prior *domain.Receipt
		if old, ok := known[ev.ID]; ok {
			prior = &old
		}
		r, e := domain.Accept(s.source, plan, h, prior, ev, now)
		switch e {
		case domain.Exhausted:
			e = &DailyLimit{RetryAt: now.Truncate(24 * time.Hour).Add(24 * time.Hour)}
		case domain.RateLimited:
			e = &PeakLimit{RetryAt: now.Truncate(time.Second).Add(time.Second)}
		}
		results[i] = answer{r, e}
		if e != nil || prior != nil {
			continue
		}
		// Keep even incompressible inputs within the wire frame budget.
		if size+r.Bytes > 480<<10 {
			results[i] = answer{err: Pending}
			continue
		}
		size += r.Bytes
		b.Events = append(b.Events, ev)
		b.Digest = r.Digest
		known[ev.ID] = r
		h.Include(r)
	}
	return b, results, nil
}

func (s *Stream) write(ctx context.Context, batch []request) ([]answer, error) {
	b, results, e := s.prepare(ctx, batch)
	if e != nil || len(b.Events) == 0 {
		return results, e
	}
	raw, err := encodeSegment(b)
	if err != nil {
		return nil, err
	}
	proposedAt := s.applied.Load()
	resent := false
	if err = s.log.Propose(ctx, raw); err != nil {
		return nil, err
	}
	// A proposal can be forwarded without being committed. Wake on a
	// durable change and always obtain a fresh quorum proof. The timer
	// bounds missed notifications, including a discarded proposal.
	for s.progress.Load() == b.Through {
		var durable uint64
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case durable = <-s.log.Changes():
			if durable != 0 && durable <= s.applied.Load() {
				continue
			}
		case <-time.After(150 * time.Millisecond):
		}
		if e = s.advance(ctx, s.Ready() != nil, durable); e != nil {
			return nil, e
		}
		// An election marker can overtake a proposal forwarded to a lost
		// leader. Resend the same conditional append once, only after a
		// fresh majority proves the log moved without extending this chain.
		if !resent && s.progress.Load() == b.Through && s.applied.Load() > proposedAt && s.verified.Digest == b.Previous {
			if err = s.log.Propose(ctx, raw); err != nil {
				return nil, err
			}
			resent = true
		}
	}
	// drain read back the persisted rows, verified every linked receipt
	// and the tenant index, and persisted the confirmed publication.
	// Only that exact prefix can confirm these prepared receipts.
	if b.ConfirmedBy(s.verified) {
		return results, nil
	}
	// A competing proposal may have won, or another segment followed it.
	// Reconcile identities against the actual ledger in either case.
	ids := make([]string, 0, len(batch))
	for i, a := range results {
		if a.err == nil {
			ids = append(ids, batch[i].event.ID)
		}
	}
	_, _, confirmed, e := s.store.Admission(ctx, s.source, time.Now(), ids)
	if e != nil {
		return nil, e
	}
	for i, a := range results {
		if a.err != nil {
			continue
		}
		r, ok := confirmed[batch[i].event.ID]
		if !ok || !s.visible(r.Sequence) {
			results[i] = answer{err: Pending}
		} else if !r.Matches(batch[i].event) {
			results[i] = answer{err: domain.Conflict}
		} else {
			results[i].receipt = r
		}
	}
	return results, nil
}

func (s *Stream) Run(ctx context.Context) error {
	recovered := false
	var resume time.Time
	var localThrough int64
	var durable uint64
	// A successful write has already crossed a fresh barrier. Serve the
	// next queued batch from this verified prefix unless new work arrived.
	justPublished := false
	for ctx.Err() == nil {
		deadline := 40 * time.Second
		if !recovered && s.verified.Through == 0 {
			deadline = 30 * time.Minute
		}
		var err error
		if !justPublished || s.Ready() != nil {
			work, cancel := context.WithTimeout(ctx, deadline)
			err = s.advance(work, !recovered || s.Ready() != nil, durable)
			cancel()
		}
		durable = 0
		justPublished = false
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
		case n := <-s.log.Changes():
			// A read may already have covered this coalesced notification.
			justPublished = n != 0 && n <= s.applied.Load()
			// A follower with no local submissions must keep pace with
			// intake. Stage its next durable entry during the WAN proof too.
			if !justPublished {
				durable = n
			}
			continue
		case <-time.After(300 * time.Millisecond):
			continue
		case first := <-s.queue:
			// Never spend the first post-election batch on a queue of
			// abandoned attempts. Once proposed, an event is always
			// reconciled regardless of caller cancellation.
			var batch []request
			if first.ctx.Err() == nil {
				batch = append(batch, first)
			}
			// A new ingress should not wait for a full projection window
			// before confirming its first requests. Once it has advanced
			// the prefix itself, use the subscribed window again.
			limit := s.capacity
			if limit > domain.SegmentLimit && (localThrough == 0 || s.progress.Load() != localThrough) {
				limit = 64
			}
			// Under sustained load the queue is usually one partial window
			// short of capacity. Do not wait for a WAN round trip to fill it.
			coalesce := 45 * time.Millisecond
			if len(s.queue) >= limit*3/4 || limit > domain.SegmentLimit && len(s.queue) >= limit/2 {
				coalesce = 3 * time.Millisecond
			}
			delay := time.NewTimer(coalesce)
		gather:
			for len(batch) < limit {
				select {
				case r := <-s.queue:
					if r.ctx.Err() == nil {
						batch = append(batch, r)
					}
				case <-delay.C:
					break gather
				case <-ctx.Done():
					delay.Stop()
					return nil
				}
			}
			delay.Stop()
			if len(batch) == 0 {
				continue
			}
			work, cancel := context.WithTimeout(ctx, 9*time.Second)
			started, before := time.Now(), s.progress.Load()
			results, e := s.write(work, batch)
			cancel()
			if e == nil {
				localThrough = s.progress.Load()
				justPublished = localThrough > before
			}
			if s.standby && e == nil && s.progress.Load()-before >= domain.SegmentLimit/4 && (s.capacity == domain.SegmentLimit || len(batch) > 64) {
				pause := min(time.Since(started)/2, 1200*time.Millisecond)
				if s.capacity > domain.SegmentLimit {
					// A slow election consumes no replay capacity. Keep a
					// catch-up interval, without repeating the election delay.
					pause = min(time.Since(started)/4, 220*time.Millisecond)
				}
				resume = time.Now().Add(pause)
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

func (s *Stream) replayNext(ctx context.Context, after uint64) error {
	data, err := s.store.Committed(ctx, after)
	if err != nil {
		return err
	}
	b, err := decodeSegment(data)
	if err != nil {
		return err
	}
	return s.store.ApplySegment(ctx, s.source, after+1, b)
}

const segmentsPerPage = 4

// Fill a fresh projection page with adjacent committed segments. Each
// transaction enforces the workspace backlog and projection row limits.
// Never extend an old, possibly partially delivered, high-volume page.
func (s *Stream) replayRange(ctx context.Context, after, target uint64, slots int) error {
	for ; after < target && slots > 0; slots-- {
		err := s.replayNext(ctx, after)
		if errors.Is(err, domain.Backlog) {
			break
		}
		if err != nil {
			return err
		}
		after++
	}
	return nil
}

// A durable notification allows us to stage the next committed entry
// while ReadIndex is in flight. The journal enforces the applied cursor
// and committed bound in storage. No search publication, routing change
// or receipt release is allowed until the fresh proof covers that entry.
func (s *Stream) stageAndProbe(ctx context.Context, durable uint64) (uint64, *time.Time, error) {
	after := s.applied.Load()
	if durable <= after || s.capacity <= domain.SegmentLimit || s.Ready() != nil {
		return s.probe(ctx)
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.replayNext(work, after) }()
	target, proof, err := s.probe(ctx)
	if err != nil {
		cancel()
	}
	local := <-done
	if local != nil && !errors.Is(local, context.Canceled) {
		return 0, nil, local
	}
	if err != nil {
		return 0, nil, err
	}
	if local != nil || target <= after {
		return 0, nil, Pending
	}
	// Only this freshly staged entry has not yet been sent to search.
	// The proof can cover more than the coalesced notification.
	if err := s.replayRange(ctx, after+1, target, segmentsPerPage-1); err != nil {
		return 0, nil, err
	}
	return target, proof, nil
}

func (s *Stream) advance(ctx context.Context, recovering bool, durable uint64) error {
	for {
		target, probe, e := s.stageAndProbe(ctx, durable)
		durable = 0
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
		s.verified = position
		s.progress.Store(position.Through)
		s.applied.Store(target)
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
		if n > target {
			return position, Pending
		}
		if n == target && len(rows) == 0 {
			return position, nil
		}
		// A crash can leave an entire page awaiting confirmation.
		// Replay that exact relay membership before extending the suffix.
		if n < target && len(rows) < domain.ProjectionLimit && (s.capacity <= domain.SegmentLimit || len(rows) == 0) {
			if err := s.replayRange(ctx, n, target, segmentsPerPage); err != nil {
				return position, err
			}
			n, position, rows, e = s.store.Page(ctx, s.source.ID, -1)
			if e != nil {
				return position, e
			}
			if n > target {
				return position, Pending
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
		if s.replica.ProjectBatch != nil {
			if e := s.replica.ProjectBatch(ctx, rows); e != nil {
				return e
			}
		} else if e := s.replica.project(ctx, rows, 80); e != nil {
			return e
		}
		for round := 0; ; round++ {
			n, e := s.replica.Search.Visible(ctx, rows)
			if e != nil {
				return e
			}
			if n == len(rows) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(min(18+round*4, 45)) * time.Millisecond):
			}
		}
		if e := s.replica.Complete(ctx, pos.Through); e != nil {
			return e
		}
	}
	return s.store.ConfirmSite(ctx, s.source.ID, domain.ProjectionReply{Epoch: pos.Term, Count: pos.Through, Digest: pos.Digest})
}

// Check retained links and tenant-scoped documents in bounded pages.
func (s *Stream) verify(ctx context.Context, pos domain.Recovery) error {
	var n int64
	digest := ""
	// Only an uninterrupted process has a trusted local cursor. A cold
	// start always checks the entire retained chain. On warm return also
	// read the boundary record so a reset or fork cannot reuse the cursor.
	if s.capacity > domain.SegmentLimit && s.verified.Through > 0 {
		last := s.verified
		if last.Through > pos.Through || last.Binding != pos.Binding || last.Term != pos.Term {
			return domain.Corrupt
		}
		_, state, page, err := s.store.Page(ctx, s.source.ID, last.Through-1)
		if err != nil {
			return err
		}
		if state != pos || len(page) == 0 || page[0].Receipt.Digest != last.Digest {
			return domain.Corrupt
		}
		n, digest = last.Through-1, page[0].Receipt.Previous
	}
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
