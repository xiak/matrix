package usecase

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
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
	result chan AdmissionResult
}
type AdmissionResult struct {
	Receipt domain.Receipt
	Err     error
}

type Stream struct {
	source          domain.Source
	store           SegmentStore
	log             OrderedLog
	replica         *Replica
	standby         bool
	enqueue         sync.Mutex
	queue           chan request
	capacity        int
	segmentSize     int
	verified        domain.Recovery
	progress        atomic.Int64
	applied         atomic.Uint64
	peerPublication uint64
	healthy         atomic.Pointer[time.Time]
	reconciling     atomic.Pointer[chan struct{}]
}

func NewStream(source domain.Source, store SegmentStore, log OrderedLog, replica *Replica, standby bool, plan domain.Plan) *Stream {
	return &Stream{source: source, capacity: plan.AdmissionWindow(), segmentSize: plan.SegmentCapacity(), store: store, log: log, replica: replica, standby: standby, queue: make(chan request, domain.ProjectionLimit*2)}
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
	a := s.ReceiveWindow(ctx, []domain.Event{e})[0]
	return a.Receipt, a.Err
}

// ReceiveWindow shares transport overhead only. Every event still owns an
// independent admission decision, quota check, identity and receipt. Queue
// the whole input before waiting so a slow confirmation cannot serialize it.
func (s *Stream) ReceiveWindow(ctx context.Context, events []domain.Event) []AdmissionResult {
	out := make([]AdmissionResult, len(events))
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	waiting := make([]chan AdmissionResult, len(events))
	// Requests already crossing the WAN during a transient reconciliation
	// can join its outcome, but they may not enter an unready queue.
	if pending := s.reconciling.Load(); pending != nil {
		select {
		case <-*pending:
		case <-ctx.Done():
		}
	}
	// Keep each transport window contiguous in the queue. Interleaving
	// many windows during takeover could leave every response waiting
	// for a later page even after the first 64 events were confirmed.
	// No I/O or blocking channel operation is inside this critical section.
	s.enqueue.Lock()
	ready := s.replica != nil && s.Ready() == nil
	for i, e := range events {
		out[i].Err = Pending
		if !ready || ctx.Err() != nil {
			continue
		}
		result := make(chan AdmissionResult, 1)
		select {
		case s.queue <- request{ctx, e, result}:
			waiting[i] = result
		default:
		}
	}
	s.enqueue.Unlock()
	for i, result := range waiting {
		if result == nil {
			continue
		}
		select {
		case out[i] = <-result:
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// Each frame is still a complete independent stream. Reuse only the
// compressor workspace, never the output retained by the journal.
var compressors sync.Pool

func encodeSegment(segment domain.Segment) ([]byte, error) {
	var buf bytes.Buffer
	zw, _ := compressors.Get().(*zlib.Writer)
	if zw == nil {
		var err error
		zw, err = zlib.NewWriterLevel(&buf, zlib.BestSpeed)
		if err != nil {
			return nil, err
		}
	} else {
		zw.Reset(&buf)
	}
	if e := json.NewEncoder(zw).Encode(segment); e != nil {
		return nil, e
	}
	if e := zw.Close(); e != nil {
		return nil, e
	}
	zw.Reset(io.Discard)
	compressors.Put(zw)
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

// Both segments use the same locked head and UTC quota bucket. An earlier
// event in either part is also an idempotency candidate.
func (s *Stream) prepare(ctx context.Context, batch []request) ([]domain.Segment, []AdmissionResult, error) {
	ids := make([]string, 0, len(batch))
	for _, req := range batch {
		if domain.ValidID(req.event.ID) {
			ids = append(ids, req.event.ID)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	plan, h, known, err := s.store.Admission(ctx, s.source, now, ids)
	if err != nil {
		return nil, nil, err
	}
	if !plan.Segmented {
		return nil, nil, domain.Denied
	}
	if h.Pending != 0 || h.Sequence != s.progress.Load() {
		return nil, nil, Pending
	}
	if len(batch) > plan.AdmissionWindow() {
		return nil, nil, Pending
	}
	var parts []domain.Segment
	var size int
	results := make([]AdmissionResult, len(batch))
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
		results[i] = AdmissionResult{r, e}
		if e != nil || prior != nil {
			continue
		}
		// The wire frame bound applies to each independent log entry.
		if len(parts) == 0 || len(parts[len(parts)-1].Events) == plan.SegmentCapacity() {
			parts = append(parts, domain.Segment{At: now, Through: h.Sequence, Previous: h.Previous})
			size = 0
		}
		if size+r.Bytes > 480<<10 {
			results[i] = AdmissionResult{Err: Pending}
			continue
		}
		size += r.Bytes
		b := &parts[len(parts)-1]
		b.Events = append(b.Events, ev)
		b.Digest = r.Digest
		known[ev.ID] = r
		h.Include(r)
	}
	return parts, results, nil
}

// The next conditional proposal depends on the exact committed predecessor.
// A forwarded proposal, a wake-up, or a concurrent append at the same index
// is insufficient. Only the last publication releases receipts.
func (s *Stream) commitWindow(ctx context.Context, parts []domain.Segment) error {
	proposedAt := s.applied.Load()
	var prior *domain.Segment
	for i, part := range parts {
		raw, err := encodeSegment(part)
		if err != nil {
			return err
		}
		if err = s.log.Propose(ctx, raw); err != nil {
			return err
		}
		// Once the successor is in flight, replay its already durable
		// predecessor. The byte comparison below proves this is exactly
		// the persisted frame. Do not move either public watermark here.
		var staged uint64
		if prior != nil {
			if err := s.store.ApplySegment(ctx, s.source, proposedAt, prior); err != nil {
				return err
			}
			staged = proposedAt
			prior = nil
		}
		resent := false
		for s.progress.Load() <= part.Through {
			var durable uint64
			select {
			case <-ctx.Done():
				return ctx.Err()
			case durable = <-s.log.Changes():
				if durable != 0 && durable <= max(s.applied.Load(), staged) {
					continue
				}
			case <-time.After(150 * time.Millisecond):
			}
			if i+1 < len(parts) && durable == proposedAt+1 && s.Ready() == nil {
				stored, err := s.store.Committed(ctx, proposedAt)
				if err != nil {
					return err
				}
				if bytes.Equal(stored, raw) {
					proposedAt, prior = durable, &parts[i]
					break
				}
			}
			if err = s.advance(ctx, s.Ready() != nil, replayWindow{durable: durable, staged: staged, frame: raw, local: &parts[i]}); err != nil {
				return err
			}
			// A leadership marker can overtake a forwarded proposal.
			// Reissue it once only after a fresh proof of the same prefix.
			if !resent && s.progress.Load() == part.Through && s.applied.Load() > proposedAt && s.verified.Digest == part.Previous {
				if err = s.log.Propose(ctx, raw); err != nil {
					return err
				}
				resent = true
			}
		}
		if s.progress.Load() > part.Through {
			if !part.ConfirmedBy(s.verified) {
				return nil // Reconcile against the winning prefix.
			}
			proposedAt = s.applied.Load()
		}
	}
	return nil
}

func (s *Stream) write(ctx context.Context, batch []request) ([]AdmissionResult, error) {
	return s.writeWindow(ctx, batch, s.capacity > domain.SegmentLimit)
}

func (s *Stream) writeWindow(ctx context.Context, batch []request, retryMissing bool) ([]AdmissionResult, error) {
	parts, results, e := s.prepare(ctx, batch)
	if e != nil || len(parts) == 0 {
		return results, e
	}
	if e = s.commitWindow(ctx, parts); e != nil {
		// A lost reply or interrupted projection may leave the complete
		// batch durable. Resolve that ambiguity once inside the original
		// budget. Never resubmit a proposal on the basis of an error.
		if !retryMissing || s.replica == nil || ctx.Err() != nil || errors.Is(e, domain.Corrupt) ||
			errors.Is(e, domain.Denied) || errors.Is(e, domain.Invalid) || errors.Is(e, context.Canceled) {
			return nil, e
		}
		if err := s.reconcilePublication(ctx); err != nil {
			return nil, err
		}
		retryMissing = false
	}
	// drain read back the persisted rows, verified every linked receipt
	// and the tenant index, and persisted the confirmed publication.
	// Only that exact prefix can confirm these prepared receipts.
	if parts[len(parts)-1].ConfirmedBy(s.verified) {
		return results, nil
	}
	// A competing proposal may have won, or another segment followed it.
	// Reconcile identities against the actual ledger in either case.
	ids := make([]string, 0, len(batch))
	for i, a := range results {
		if a.Err == nil {
			ids = append(ids, batch[i].event.ID)
		}
	}
	_, _, confirmed, e := s.store.Admission(ctx, s.source, time.Now(), ids)
	if e != nil {
		return nil, e
	}
	var missing []request
	var positions []int
	for i, a := range results {
		if a.Err != nil {
			continue
		}
		r, ok := confirmed[batch[i].event.ID]
		if !ok || !s.visible(r.Sequence) {
			results[i] = AdmissionResult{Err: Pending}
			if !ok && retryMissing && batch[i].ctx.Err() == nil {
				missing = append(missing, batch[i])
				positions = append(positions, i)
			}
		} else if !r.Matches(batch[i].event) {
			results[i] = AdmissionResult{Err: domain.Conflict}
		} else {
			results[i].Receipt = r
		}
	}
	// On handover, a competing prefix can leave some proposals absent.
	// Re-admit only those live requests, once, using the new head, quotas
	// and original budget. Never retry a conflict or an invisible receipt.
	if len(missing) != 0 && s.Ready() == nil {
		recovered, err := s.writeWindow(ctx, missing, false)
		if err != nil {
			return nil, err
		}
		for i, pos := range positions {
			results[pos] = recovered[i]
		}
	}
	return results, nil
}

func (s *Stream) reconcilePublication(ctx context.Context) error {
	resolved := make(chan struct{})
	s.reconciling.Store(&resolved)
	s.healthy.Store(nil)
	defer func() {
		s.reconciling.Store(nil)
		close(resolved)
	}()
	check, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	return s.advance(check, true, replayWindow{})
}

// A warm return has to replay the tail and recheck the tenant index
// while the standby continues accepting writes. Reserve catch-up time
// after a substantial publication, never before the first acknowledgement.
// Bound the reservation even when the batch included a slow election.
func (s *Stream) replayReserve(submitted int, published int64, elapsed time.Duration) time.Duration {
	if published < domain.SegmentLimit/4 {
		return 0
	}
	if !s.standby {
		// While the next requests arrive, let the peer finish the page
		// just published. Waiting until multiple pages were outstanding
		// let a single slow refresh delay a whole succession of commits.
		// A late or missing report cannot extend the original deadline.
		index, peer := s.applied.Load(), s.peerPublication
		if s.capacity <= domain.SegmentLimit || submitted <= 64 || peer == 0 || index <= peer {
			return 0
		}
		// Spread catch-up across subsequent admissions. A single slow
		// publication must not add a second-long pause to every queued call.
		return time.Duration(min(index-peer, 4)) * 100 * time.Millisecond
	}
	if s.capacity <= domain.SegmentLimit {
		return min(elapsed/2, 1200*time.Millisecond)
	}
	if submitted <= 64 {
		return 0
	}
	// A restarted peer with a fresh, lagging cursor may need to
	// recheck the boundary and a full page before accepting traffic.
	// Do not penalize a disconnected peer or delay the first receipt.
	if peer, index := s.peerPublication, s.applied.Load(); peer != 0 && index > peer && index-peer >= 2 {
		return max(550*time.Millisecond, min(elapsed, 800*time.Millisecond))
	}
	return max(340*time.Millisecond, min(elapsed/2, 520*time.Millisecond))
}

const (
	primaryReplayBudget = 400 * time.Millisecond
	// One outstanding entry needs at most one heartbeat after its
	// initial 100 ms reservation. Count the quorum round against it.
	singleEntryReplayBudget = 250 * time.Millisecond
)

// After the first reservation, a fresh majority read may have brought
// a newer published cursor. If the same page is still outstanding, let
// the peer finish within the original budget. A new local publication
// supersedes the old reservation, even if the peer is further behind.
func (s *Stream) remainingReplay(index uint64, until time.Time) time.Duration {
	if index == 0 || s.applied.Load() != index || s.peerPublication == 0 || s.peerPublication >= index {
		return 0
	}
	if index-s.peerPublication == 1 {
		until = until.Add(singleEntryReplayBudget - primaryReplayBudget)
	}
	return max(0, time.Until(until))
}

// The local hint may move during a pause. Recheck the already received
// status without sending additional WAN requests. A recovering primary
// may be applying two log entries from one publication. Distinguish this
// page from an older backlog without inferring progress from entry counts.
func (s *Stream) waitForReplay(ctx context.Context, pause time.Duration, prior uint64) {
	started := time.Now()
	deadline := time.NewTimer(pause)
	defer deadline.Stop()
	silent := s.peerPublication == 0
	var changes <-chan time.Time
	if s.replica != nil && s.replica.ReportProgress != nil {
		recheck := time.NewTicker(40 * time.Millisecond)
		defer recheck.Stop()
		changes = recheck.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-changes:
			index := s.applied.Load()
			peer := s.replica.ReportProgress(index)
			if s.standby {
				silent = silent && peer == 0
				if index != 0 && peer == index {
					return
				}
				// An absent primary cannot use a full catch-up allowance.
				// After a single entry, give it one heartbeat to return.
				// A lagging or previously seen peer keeps its protection
				// even when its progress expires during this pause.
				if silent && s.capacity > domain.SegmentLimit && prior != 0 && index > prior &&
					index-prior == 1 && time.Since(started) >= 160*time.Millisecond {
					return
				}
				// With a single new entry, the next quorum check can
				// start on the first tick. A two-entry page gives the
				// peer a full heartbeat to catch up. A stalled peer falls
				// outside either bound on the very next admission.
				if s.capacity > domain.SegmentLimit && prior != 0 && index > prior && index-prior <= 2 &&
					peer >= prior && peer < index && (index-prior == 1 || time.Since(started) >= 160*time.Millisecond) {
					return
				}
			} else if peer == 0 || index <= peer {
				return
			}
		}
	}
}

// Prefer one segment unless two are already queued. During handover
// the standby can share a refresh for a substantial second segment:
// the producer may already be draining and never fill the rest.
func (s *Stream) admissionLimit(localThrough int64, queued int) int {
	if s.capacity <= domain.SegmentLimit {
		return s.capacity
	}
	if localThrough == 0 || s.progress.Load() != localThrough {
		// A warm switch with the same published prefix on both sites
		// can admit one segment without an extra search refresh for a
		// small first batch. Never wait for a second segment on takeover.
		index := s.applied.Load()
		if index > 0 && s.progress.Load() > 0 && s.peerPublication == index && s.segmentSize > domain.SegmentLimit {
			return min(s.segmentSize, domain.ProjectionLimit/2)
		}
		return 64
	}
	if s.segmentSize <= domain.SegmentLimit || queued >= s.capacity {
		return s.capacity
	}
	// Share the next refresh if at least a third of the trailing
	// segment is already waiting after the short takeover batch.
	if s.standby && queued >= s.segmentSize+(s.capacity-s.segmentSize+2)/3 {
		// A missing or lagging primary needs a bounded suffix to recover.
		// This hint affects batching only, never proof or visibility.
		index, peer := s.applied.Load(), s.peerPublication
		if peer > 0 && peer <= index && index-peer <= 1 {
			return s.capacity
		}
	}
	return s.segmentSize
}

// Collect the next bounded admission. A cold stream and a takeover
// keep the short deadline, independently of the configured segment size.
func (s *Stream) gather(ctx context.Context, first request, limit, previous int, carried bool) []request {
	// Never spend the first post-election batch on a queue of
	// abandoned attempts. Once proposed, an event is always
	// reconciled regardless of caller cancellation.
	queued := len(s.queue)
	batch := make([]request, 0, min(limit, 1+queued))
	if first.ctx.Err() == nil {
		batch = append(batch, first)
	}
	// After a large publication, allow its receipts to reach the
	// producer before closing a nearly empty successor window.
	coalesce := 45 * time.Millisecond
	// A busy producer sends the next wave as the previous receipts
	// arrive. Two alternating partial pages can each require their own
	// WAN vote and index refresh. On a sustained primary segment allow
	// the returning wave to finish, but never wait for a second segment.
	refill := !s.standby && limit == s.segmentSize && limit > domain.SegmentLimit &&
		carried && previous > domain.SegmentLimit && previous+queued+len(batch) >= limit+limit/4
	// An occupied standby may already be draining for failback.
	if (!refill && queued >= limit*3/4) || (s.standby && limit > domain.SegmentLimit && s.peerPublication > 0 && queued >= 64) {
		coalesce = 3 * time.Millisecond
	} else if (queued > 0 || carried) && limit > domain.SegmentLimit && previous > domain.SegmentLimit {
		// Under sustained load the rest of this window is still waiting
		// for the previous receipts to cross the WAN. A hard 45 ms cut
		// on a half-full queue can force another full index refresh.
		// Reserve one more round trip only for a demonstrated backlog.
		if previous+queued+len(batch) >= limit*3/4 {
			coalesce = 260 * time.Millisecond
		} else if queued < limit/2 {
			coalesce = 130 * time.Millisecond
		}
	}
	closeAt := time.Now().Add(coalesce)
	delay := time.NewTimer(coalesce)
gather:
	for len(batch) < limit {
		select {
		case r := <-s.queue:
			if r.ctx.Err() == nil {
				batch = append(batch, r)
				// Once a sustained burst arrives, stop waiting for an
				// impossible full window. Never extend its first deadline.
				if limit > domain.SegmentLimit && len(batch) == limit*3/4 {
					grace := 16 * time.Millisecond
					if refill {
						grace = 64 * time.Millisecond
					}
					if time.Until(closeAt) > grace {
						delay.Reset(grace)
					}
				}
			}
		case <-delay.C:
			break gather
		case <-ctx.Done():
			delay.Stop()
			return nil
		}
	}
	delay.Stop()
	// A route may have been withdrawn while the rest of the wave was
	// crossing the network. Only unproposed calls can still be discarded.
	live := batch[:0]
	for _, r := range batch {
		if r.ctx.Err() == nil {
			live = append(live, r)
		}
	}
	return live
}

func (s *Stream) Run(ctx context.Context) error {
	recovered := false
	var resume, until time.Time
	var priorPublication, paced uint64
	var localThrough int64
	var previous int
	var carried bool
	var pending replayWindow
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
			err = s.advance(work, !recovered || s.Ready() != nil, pending)
			cancel()
		}
		pending = replayWindow{}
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
		// Each pause ends with a fresh quorum check. Only the preferred
		// site can use the remainder of the same fixed budget, once.
		if pause := time.Until(resume); pause > 0 {
			if !s.standby && resume.Before(until) {
				paced = s.applied.Load()
			}
			s.waitForReplay(ctx, pause, priorPublication)
			resume = time.Time{}
			continue
		}
		if paced != 0 {
			pause := s.remainingReplay(paced, until)
			paced = 0
			if pause > 0 {
				s.waitForReplay(ctx, pause, priorPublication)
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case n := <-s.log.Changes():
			// A read may already have covered this coalesced notification.
			justPublished = n != 0 && n <= s.applied.Load()
			if !justPublished {
				pending = replayWindow{durable: n}
			}
			continue
		case <-time.After(300 * time.Millisecond):
			continue
		case first := <-s.queue:
			// Do not carry a previous producer wave across a handover.
			// Refresh only the advisory hint for the verified prefix.
			if localThrough == 0 || s.progress.Load() != localThrough {
				previous, carried = 0, false
				if s.replica != nil && s.replica.ReportProgress != nil {
					s.peerPublication = s.replica.ReportProgress(s.applied.Load())
				}
			}
			limit := s.admissionLimit(localThrough, 1+len(s.queue))
			batch := s.gather(ctx, first, limit, previous, carried)
			carried = false
			if len(batch) == 0 {
				continue
			}
			work, cancel := context.WithTimeout(ctx, 9*time.Second)
			started, before := time.Now(), s.progress.Load()
			priorPublication = s.applied.Load()
			results, e := s.write(work, batch)
			cancel()
			previous = 0
			if e == nil {
				previous = len(batch)
				// A single leftover is still a backlog. Check before
				// releasing any replies. After receiving that one call,
				// len(queue) alone cannot distinguish it from idle intake.
				carried = len(s.queue) > 0
				localThrough = s.progress.Load()
				justPublished = localThrough > before
				now := time.Now()
				resume = now.Add(s.replayReserve(len(batch), localThrough-before, now.Sub(started)))
				until = now.Add(primaryReplayBudget)
			}
			for i, r := range batch {
				if e != nil {
					r.result <- AdmissionResult{Err: Pending}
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

func (s *Stream) replayNext(ctx context.Context, after uint64, proposal *replayWindow) error {
	data, err := s.store.Committed(ctx, after)
	if err != nil {
		return err
	}
	// A local proposal is just a decoding shortcut. A different
	// winner, including a leadership marker, must replay its own bytes.
	if proposal != nil && proposal.local != nil && len(proposal.frame) > 0 && bytes.Equal(data, proposal.frame) {
		return s.store.ApplySegment(ctx, s.source, after+1, proposal.local)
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
		err := s.replayNext(ctx, after, nil)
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

// A wake-up can refer to two contiguous entries, the first of which
// may already be applied locally. Neither cursor is a publication proof.
type replayWindow struct {
	durable, staged uint64
	frame           []byte
	local           *domain.Segment
}

// A durable notification allows us to stage the next committed entry
// while ReadIndex is in flight. The journal enforces the applied cursor
// and committed bound in storage. No search publication, routing change
// or receipt release is allowed until the fresh proof covers that entry.
func (s *Stream) stageAndProbe(ctx context.Context, w replayWindow) (uint64, *time.Time, error) {
	after := s.applied.Load()
	if w.durable <= after || s.capacity <= domain.SegmentLimit || s.Ready() != nil {
		return s.probe(ctx)
	}
	staged := max(w.staged, after)
	// Start the proof as soon as the first durable entry arrives. If the
	// barrier already covers a successor, replayRange below folds it into
	// the same page. A later commit keeps its own wake-up and proof.
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	// The remaining stage overlaps the independent proof. Only locally
	// committed entries can pass the storage cursor.
	go func() {
		for staged < min(w.durable, after+2) {
			err := s.replayNext(work, staged, &w)
			if staged > after && errors.Is(err, domain.Backlog) {
				break
			}
			if err != nil {
				done <- err
				return
			}
			staged++
		}
		done <- nil
	}()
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
	if local != nil || target < staged {
		return 0, nil, Pending
	}
	// The proof can cover more than the coalesced notification. Never
	// extend the page beyond the original replay or delivery budget.
	if err := s.replayRange(ctx, staged, target, segmentsPerPage-int(staged-after)); err != nil {
		return 0, nil, err
	}
	return target, proof, nil
}

func (s *Stream) advance(ctx context.Context, recovering bool, pending replayWindow) error {
	for {
		target, probe, e := s.stageAndProbe(ctx, pending)
		pending = replayWindow{}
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
		if s.replica != nil && s.replica.ReportProgress != nil {
			s.peerPublication = s.replica.ReportProgress(target)
		}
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
		if err := s.projectAndVerify(ctx, rows, pos.Through); err != nil {
			return err
		}
	}
	return s.store.ConfirmSite(ctx, s.source.ID, domain.ProjectionReply{Epoch: pos.Term, Count: pos.Through, Digest: pos.Digest})
}

// A create response is never sufficient. Reconcile real-time documents
// and the relay while search catches up. Join both proofs before allowing
// publication, including on cancellation or partial projection failure.
func (s *Stream) projectAndVerify(ctx context.Context, rows []domain.Record, through int64) error {
	if s.replica.ProjectBatch == nil {
		if err := s.replica.project(ctx, rows, 80); err != nil {
			return err
		}
		return s.verifySearch(ctx, rows, through)
	}
	verify, err := s.replica.ProjectBatch(ctx, rows)
	if err != nil {
		return err
	}
	if verify == nil {
		return Pending
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := verify(work)
		if err != nil {
			cancel()
		}
		done <- err
	}()
	search := s.verifySearch(work, rows, through)
	if search != nil {
		cancel()
	}
	confirmed := <-done
	if errors.Is(search, domain.Corrupt) || errors.Is(confirmed, domain.Corrupt) {
		return domain.Corrupt
	}
	if search != nil && !errors.Is(search, context.Canceled) {
		return search
	}
	if confirmed != nil {
		return confirmed
	}
	return search
}

func (s *Stream) verifySearch(ctx context.Context, rows []domain.Record, through int64) error {
	// Until even the last document is searchable, a full multi-shard
	// page cannot be complete. This small probe is only a wait hint.
	// Always verify the entire page again, even on a successful hint.
	probe := rows
	if s.replica.ProjectBatch != nil && len(rows) > 64 {
		probe = rows[len(rows)-1:]
	}
	for round := 0; ; round++ {
		n, e := s.replica.Search.Visible(ctx, probe)
		if e != nil {
			return e
		}
		if n == len(probe) {
			if len(probe) == len(rows) {
				return s.replica.Complete(ctx, through)
			}
			probe = rows
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(min(12+round*3, 24)) * time.Millisecond):
		}
	}
}

// Check retained links and tenant-scoped documents in bounded pages.
func (s *Stream) verify(ctx context.Context, pos domain.Recovery) error {
	var n int64
	digest := ""
	warm := s.capacity > domain.SegmentLimit && s.verified.Through > 0
	// Only an uninterrupted process has a trusted local cursor. A cold
	// start always checks the entire retained chain. On warm return also
	// read the boundary record so a reset or fork cannot reuse the cursor.
	if warm {
		last := s.verified
		if last.Through > pos.Through || last.Binding != pos.Binding || last.Term != pos.Term {
			return domain.Corrupt
		}
		n = last.Through - 1
	}
	for n < pos.Through {
		_, state, rows, e := s.store.Page(ctx, s.source.ID, n)
		if e != nil {
			return e
		}
		if state != pos || len(rows) == 0 {
			return domain.Corrupt
		}
		if warm {
			// Validate the boundary and the first recovered suffix in
			// the same locked page. Do not fetch the boundary twice.
			if rows[0].Receipt.Digest != s.verified.Digest {
				return domain.Corrupt
			}
			digest = rows[0].Receipt.Previous
			warm = false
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
