package usecase

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type reviewFixture struct {
	records   []domain.Record
	trusted   *domain.Checkpoint
	visible   int
	checks    int
	denyAfter int
}

func (f *reviewFixture) Authorize(_ context.Context, token string, action domain.Permission) (domain.Principal, error) {
	f.checks++
	if (f.denyAfter > 0 && f.checks > f.denyAfter) || token == "" {
		return domain.Principal{}, domain.Denied
	}
	return domain.Principal{Issuer: "idp", Enterprise: "beta", Subject: token, Binding: "one"}, nil
}
func (f *reviewFixture) Active(context.Context) (domain.Subscription, error) {
	return domain.Subscription{Terms: domain.Plan{ConcurrentQueries: 2}}, nil
}
func (f *reviewFixture) Records(context.Context, string) ([]domain.Record, error) {
	return f.records, nil
}
func (f *reviewFixture) Visible(_ context.Context, records []domain.Record) (int, error) {
	return min(f.visible, len(records)), nil
}
func (f *reviewFixture) Read(string, string) (*domain.Checkpoint, error) { return f.trusted, nil }

func reviewExample(t *testing.T) (*reviewFixture, Reviewer, Query) {
	t.Helper()
	f := &reviewFixture{visible: 3}
	src := domain.Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "v1", EventsPerDay: 10, MaxPending: 10, MaxEventBytes: 1024}
	var h domain.Head
	for _, id := range []string{"one", "two", "three"} {
		e := domain.Event{ID: id, OccurredAt: "2026-12-17T00:00:00Z", Actor: "staff", Action: "contract.approved", Target: "policy", Outcome: "success", Correlation: "request"}
		r, err := domain.Accept(src, plan, h, nil, e, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h.Previous = r.Digest
		h.Sequence++
		f.records = append(f.records, domain.Record{Receipt: r, Event: e})
	}
	f.trusted = &domain.Checkpoint{Space: "beta", Source: "app", Through: 3, Digest: h.Previous, Issued: time.Now()}
	r := Reviewer{Slots: new(QuerySlots), Space: "beta", Sources: []string{"app"}, Store: f, Index: f, Identity: f, Witness: f, CursorKey: make([]byte, 32)}
	return f, r, Query{Filter: domain.Filter{Source: "app"}, Limit: 2}
}

func TestBoundSnapshotAndLiveAuthorization(t *testing.T) {
	f, r, q := reviewExample(t)
	ctx := t.Context()
	p, err := r.Search(ctx, "alice", q)
	if err != nil || p.Next == "" || p.Matched != 3 || p.Verified != 3 {
		t.Fatal("first page", err)
	}
	q.Cursor = p.Next
	if _, err := r.Search(ctx, "bob", q); !errors.Is(err, domain.Denied) {
		t.Fatal("cursor not bound to actor", err)
	}
	bad := q
	bad.Filter.Actor = "other"
	if _, err := r.Search(ctx, "alice", bad); err != domain.Denied {
		t.Fatal("query changed")
	}
	last, err := r.Search(ctx, "alice", q)
	if err != nil || last.Next != "" || len(last.Rows) != 1 || last.Rows[0].Event.ID != "three" {
		t.Fatal("cursor", err)
	}
	f.visible = 1
	q.Cursor = ""
	partial, err := r.Search(ctx, "alice", q)
	if err != nil || partial.Visible != 1 || partial.Through != 3 || partial.Matched != 1 || partial.Verified != 3 {
		t.Fatal("lag", err)
	}
	f.denyAfter = f.checks + 1
	if result, err := r.Search(ctx, "alice", q); err != domain.Denied || len(result.Rows) != 0 {
		t.Fatal("revoked while querying")
	}
}

func TestConcurrentReviewBudget(t *testing.T) {
	_, r, q := reviewExample(t)
	r.Slots.running.Store(2)
	if _, err := r.Search(t.Context(), "alice", q); err != QueryBusy {
		t.Fatal("oversubscribed", err)
	}
	r.Slots.running.Add(-1)
	if _, err := r.Search(t.Context(), "alice", q); err != nil {
		t.Fatal("capacity not released", err)
	}
}

type movingLedger struct {
	*reviewFixture
	state string
}

func (l *movingLedger) Route(context.Context) (domain.Route, error) {
	return domain.Route{State: l.state}, nil
}
func (l *movingLedger) Reply(context.Context, domain.Route, domain.ProjectionReply) error { return nil }

type copyIndex map[string]domain.Record

func (idx copyIndex) Read(_ context.Context, id string) (domain.Record, bool, error) {
	r, ok := idx[id]
	return r, ok, nil
}
func (idx copyIndex) Send(_ context.Context, r domain.Record) error {
	if _, ok := idx[r.DocumentID()]; ok {
		return domain.Conflict
	}
	idx[r.DocumentID()] = r
	return nil
}

func TestReviewDuringCopyAndCutover(t *testing.T) {
	f, reviewer, q := reviewExample(t)
	src, dst := copyIndex{}, copyIndex{}
	l := &movingLedger{f, "copying"}
	target := &reviewFixture{visible: 3}
	ctx := t.Context()
	m := Relocation{Space: "beta", Sources: []string{"app"}, Store: l, Origin: src, Target: dst, Primary: f, Replica: target, Complete: func(_ context.Context, total int64) error {
		if total != int64(len(dst)) {
			return domain.Corrupt
		}
		return nil
	}, Check: func(context.Context) error { return nil }}
	reviewer.Index = m
	first, err := reviewer.Search(ctx, "alice", q)
	if err != nil || first.Next == "" {
		t.Fatal("source unavailable", err)
	}
	done := map[string]int{}
	original := f.records
	f.records = original[:2]
	if n, e := m.catchUp(ctx, done); n != 2 || e != nil {
		t.Fatal("prefix", n, e)
	}
	f.records = original
	if n, e := m.catchUp(ctx, done); n != 3 || e != nil || len(dst) != 3 {
		t.Fatal("suffix", n, e)
	}
	l.state = "aborted"
	target.visible = 0
	if n, e := m.Visible(ctx, original); e != nil || n != 3 {
		t.Fatal("switched after abort")
	}
	l.state = "committed"
	f.visible = 0
	target.visible = 3
	q.Cursor = first.Next
	page, e := reviewer.Search(ctx, "alice", q)
	if e != nil || page.Visible != 3 || len(page.Rows) != 1 {
		t.Fatal("cursor not continuous", e)
	}
	for _, r := range original {
		got, ok, e := m.Read(ctx, r.DocumentID())
		if !ok || e != nil || got != r {
			t.Fatal("read route", e)
		}
	}
	dst[original[0].DocumentID()] = original[1]
	if _, e := m.catchUp(ctx, map[string]int{}); e != domain.Corrupt {
		t.Fatal("conflicting copy accepted", e)
	}
	m.Space = "other"
	if e := m.Send(ctx, original[0]); e != domain.Denied {
		t.Fatal("foreign document", e)
	}
	if _, e := m.catchUp(ctx, map[string]int{}); e != domain.Corrupt {
		t.Fatal("foreign workspace", e)
	}
}

func TestRemoteReplicaChecksChainAndFullSearchBeforeAcknowledging(t *testing.T) {
	f, _, _ := reviewExample(t)
	dst := copyIndex{}
	ctx := t.Context()
	p := Replica{Space: "beta", Stream: "app", Index: dst, Search: &reviewFixture{}, Check: func(context.Context) error { return nil }, Complete: func(context.Context, int64) error { return domain.Corrupt }}
	if reply, e := p.Apply(ctx, 1, f.records[1:]); e == nil || !reply.Failed || len(dst) != 0 {
		t.Fatal("bad origin chain")
	}
	// Advertise only a previously verified prefix. A mismatched count
	// still rejects the attempt even though those documents are visible.
	p.Search = f
	if reply, e := p.Apply(ctx, 2, f.records); e == nil || !reply.Failed {
		t.Fatal("partial index")
	}
	p.Complete = func(context.Context, int64) error { return nil }
	if reply, e := p.Apply(ctx, 3, f.records); e != nil || reply.Epoch != 3 || reply.Count != 3 || reply.Digest != f.records[2].Receipt.Digest {
		t.Fatal("incorrect visibility proof", e)
	}
}

type servingLedger struct {
	*reviewFixture
	state   domain.Recovery
	changes chan domain.Recovery
}

func (l *servingLedger) RecoveryState(context.Context) (domain.Recovery, error) { return l.state, nil }
func (l *servingLedger) Publish(_ context.Context, _ string, prev, next domain.Recovery) error {
	if prev != l.state {
		return domain.Conflict
	}
	l.state = next
	l.changes <- next
	return nil
}

func TestRecoveryHidesProposalsUntilServingSiteProof(t *testing.T) {
	f, _, _ := reviewExample(t)
	committed := domain.Recovery{Term: 1, Through: 1, Digest: f.records[0].Receipt.Digest}
	journal := &servingLedger{f, committed, make(chan domain.Recovery, 3)}
	approved := make(chan struct{})
	observed := make(chan struct{}, 1)
	site := func(primary bool) SiteLink {
		return func(ctx context.Context, term int64, rows []domain.Record) (domain.ProjectionReply, error) {
			proof := domain.ProjectionReply{Epoch: term, Count: int64(len(rows)), Digest: rows[len(rows)-1].Receipt.Digest}
			if primary {
				select {
				case <-approved:
				case <-ctx.Done():
					return proof, ctx.Err()
				}
			} else {
				select {
				case observed <- struct{}{}:
				default:
				}
			}
			return proof, nil
		}
	}
	c := Continuity{Journal: journal, Space: "beta", Stream: "app", Policy: domain.RecoveryPolicy{SilenceSeconds: 8, StabilitySeconds: 30}, Sites: [2]SiteLink{site(true), site(false)}}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	select {
	case <-observed:
	case <-ctx.Done():
		t.Fatal("no replica proof")
	}
	if err := c.Await(ctx, 1); err != nil {
		t.Fatal("lost confirmed receipt")
	}
	short, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	if c.Await(short, 2) != Pending || c.Ready() == nil {
		t.Fatal("published during primary partition")
	}
	close(approved)
	if c.Await(ctx, 3) != nil || c.Ready() != nil {
		t.Fatal("serving proof not published")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(journal.changes) != 1 || journal.state.Term != 1 || journal.state.Through != 3 {
		t.Fatal("double release")
	}
}

func TestTakeoverCancelsBackfillAndIgnoresLateReply(t *testing.T) {
	f, _, _ := reviewExample(t)
	s := domain.Recovery{Term: 1, Through: 1, Digest: f.records[0].Receipt.Digest}
	j := &servingLedger{f, s, make(chan domain.Recovery, 4)}
	denied := make(chan struct{})
	offline := func(ctx context.Context, _ int64, _ []domain.Record) (domain.ProjectionReply, error) {
		<-ctx.Done()
		return domain.ProjectionReply{}, ctx.Err()
	}
	first := true
	standby := func(ctx context.Context, term int64, rows []domain.Record) (domain.ProjectionReply, error) {
		proof := domain.ProjectionReply{Epoch: term, Count: 3, Digest: rows[2].Receipt.Digest}
		if term == 1 {
			if first {
				first = false
				select {
				case <-ctx.Done():
					return proof, ctx.Err()
				case <-time.After(time.Second):
				}
				return proof, nil
			}
			<-ctx.Done()
			close(denied)
			// Transport delivers the old response even after cancellation.
			return proof, nil
		}
		return proof, nil
	}
	c := Continuity{Journal: j, Space: "beta", Stream: "app", Policy: domain.RecoveryPolicy{SilenceSeconds: 3, StabilitySeconds: 6}, Sites: [2]SiteLink{offline, standby}}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	if c.Await(ctx, 3) != nil {
		t.Fatal("old backfill blocked takeover")
	}
	select {
	case <-denied:
	case <-ctx.Done():
		t.Fatal("old term not stopped")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(j.changes) != 2 {
		t.Fatal("stale renewal or lost decision")
	}
	takeover, published := <-j.changes, <-j.changes
	if takeover.Term != 2 || takeover.Through != 1 || published.Term != 2 || published.Through != 3 {
		t.Fatal("passive or stale proof released proposals")
	}
}

func TestSegmentRejectsTruncatedOrConcatenatedData(t *testing.T) {
	b := domain.Segment{At: time.Now().UTC(), Events: []domain.Event{{ID: "e"}}}
	raw, e := encodeSegment(b)
	if e != nil {
		t.Fatal(e)
	}
	got, e := decodeSegment(raw)
	if e != nil || len(got.Events) != 1 || !got.At.Equal(b.At) {
		t.Fatal("round trip", e)
	}
	compress := func(data []byte) []byte {
		var out bytes.Buffer
		zw := zlib.NewWriter(&out)
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	formatted, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeSegment(compress(formatted)); err != nil || !got.At.Equal(b.At) || len(got.Events) != 1 || got.Events[0] != b.Events[0] {
		t.Fatal("existing log unreadable", err)
	}
	inject := func(fields string) []byte {
		return compress(append(append([]byte("{"+fields+","), formatted[1:]...), '\n'))
	}
	for _, v := range [][]byte{raw[:len(raw)-1], append(append([]byte{}, raw...), raw...), inject(`"through":1`), inject(`"forged":true`)} {
		if _, e := decodeSegment(v); e != domain.Corrupt {
			t.Fatal("invalid payload")
		}
	}
}

type observedCommit uint64

func (c observedCommit) Barrier(context.Context) (uint64, error) {
	if c == 0 {
		return 0, Pending
	}
	return uint64(c), nil
}
func (c observedCommit) Changes() <-chan uint64                { return nil }
func (c observedCommit) Propose(context.Context, []byte) error { return domain.Denied }

func TestSearchDelayCannotKeepAnIsolatedOrLaggingEntranceReady(t *testing.T) {
	for _, tc := range []struct {
		name    string
		commit  observedCommit
		delay   time.Duration
		healthy bool
	}{
		{"current", 5, 3800 * time.Millisecond, true},
		{"newer majority", 6, 3800 * time.Millisecond, false},
		{"lost majority", 0, 3800 * time.Millisecond, false},
		{"stalled index", 5, 7 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, _, _ := reviewExample(t)
				row := f.records[0]
				r := &Replica{Index: copyIndex{row.DocumentID(): row}, Search: f, Complete: func(context.Context, int64) error { time.Sleep(tc.delay); return Pending }}
				s := NewStream(domain.Source{Space: "beta", ID: "app"}, nil, tc.commit, r, false, domain.Plan{})
				at := time.Now()
				s.healthy.Store(&at)
				err := s.publish(t.Context(), 5, domain.Recovery{}, f.records[:1])
				if err != Pending || s.visible(1) || (s.Ready() == nil) != tc.healthy {
					t.Fatal("incorrect visibility or quorum readiness", err, s.Ready())
				}
			})
		})
	}
}

type committedEntry struct {
	SegmentStore
	observedCommit
	staged    chan struct{}
	allowRead chan struct{}
}

func (p *committedEntry) Committed(context.Context, uint64) ([]byte, error) {
	return nil, nil // election marker
}
func (p *committedEntry) ApplySegment(context.Context, domain.Source, uint64, *domain.Segment) error {
	close(p.staged)
	return nil
}
func (p *committedEntry) Barrier(ctx context.Context) (uint64, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-p.allowRead:
		return p.observedCommit.Barrier(ctx)
	}
}
func TestDurableReplayCannotAdvanceReceiptsBeforeFreshMajority(t *testing.T) {
	for _, through := range []observedCommit{0, 1, 2} {
		synctest.Test(t, func(t *testing.T) {
			entry := &committedEntry{observedCommit: through, staged: make(chan struct{}), allowRead: make(chan struct{})}
			stream := NewStream(domain.Source{ID: "app", Space: "team"}, entry, entry, nil, false, domain.Plan{EventsPerSegment: 512})
			now := time.Now()
			stream.applied.Store(1)
			stream.healthy.Store(&now)
			reply := make(chan error, 1)
			go func() {
				_, _, err := stream.stageAndProbe(t.Context(), replayWindow{durable: 2})
				reply <- err
			}()
			synctest.Wait()
			select {
			case <-entry.staged:
			default:
				t.Fatal("committed replay blocked on the network")
			}
			if len(reply) != 0 || stream.applied.Load() != 1 || stream.visible(1) {
				t.Fatal("published without a proof")
			}
			close(entry.allowRead)
			if err := <-reply; (through == 2) != (err == nil) {
				t.Fatal("incorrect quorum coverage", through, err)
			}
		})
	}
}

type followingLog struct {
	*committedEntry
	changes chan uint64
	probing chan struct{}
}

func (p *followingLog) Barrier(ctx context.Context) (uint64, error) {
	if p.probing != nil {
		select {
		case p.probing <- struct{}{}:
		default:
		}
	}
	return p.committedEntry.Barrier(ctx)
}

func (p *followingLog) Changes() <-chan uint64 { return p.changes }
func (p *followingLog) Page(context.Context, string, int64) (uint64, domain.Recovery, []domain.Record, error) {
	select {
	case <-p.staged:
		return 2, domain.Recovery{}, nil, nil
	default:
		return 1, domain.Recovery{}, nil, nil
	}
}

func TestAdmissionReservesASecondVoteForAnAlreadyFullWindow(t *testing.T) {
	for _, c := range []struct {
		size         int
		pending      int64
		queued, want int
	}{
		{256, 1024, 2048, 256}, {512, 1024, 832, 512}, {512, 1024, 1024, 1024}, {512, 800, 800, 800}, {768, 1024, 832, 768}, {1024, 1024, 832, 1024},
	} {
		s := NewStream(domain.Source{}, nil, nil, nil, false, domain.Plan{EventsPerSegment: c.size, MaxPending: c.pending})
		s.progress.Store(81)
		if got := s.admissionLimit(81, c.queued); got != c.want {
			t.Fatal("incorrect admission window", c, got)
		}
		if c.size > domain.SegmentLimit && (s.admissionLimit(0, c.queued) != 64 || s.admissionLimit(80, c.queued) != 64) {
			t.Fatal("takeover delayed")
		}
	}
}

func TestStandbySharesPublicationOnlyForBackloggedHealthyPeer(t *testing.T) {
	s := NewStream(domain.Source{}, nil, nil, nil, true, domain.Plan{EventsPerSegment: 512, MaxPending: 1024})
	s.applied.Store(20)
	s.progress.Store(81)
	for _, tc := range []struct {
		peer         uint64
		queued, want int
	}{
		{0, 832, 512}, {18, 832, 512}, {21, 832, 512}, {19, 682, 512},
		{19, 683, 1024}, {20, 704, 1024}, {20, 832, 1024}, {0, 1024, 1024},
	} {
		s.peerPublication = tc.peer
		if got := s.admissionLimit(81, tc.queued); got != tc.want {
			t.Fatal("unbounded handover admission", tc, got)
		}
	}
}

func TestOnlyAnAlignedWarmPrefixCanTakeOverWithOneSegment(t *testing.T) {
	for _, standby := range []bool{false, true} {
		for _, tc := range []struct {
			segment     int
			index, peer uint64
			through     int64
			want        int
		}{
			{256, 20, 20, 81, 256}, // ordinary plan
			{512, 0, 0, 0, 64}, {512, 20, 20, 0, 64},
			{512, 20, 0, 81, 64}, {512, 20, 19, 81, 64}, {512, 20, 21, 81, 64},
			{384, 20, 20, 81, 384}, {512, 20, 20, 81, 512}, {1024, 20, 20, 81, 512},
		} {
			s := NewStream(domain.Source{}, nil, nil, nil, standby, domain.Plan{EventsPerSegment: tc.segment, MaxPending: 1024})
			s.applied.Store(tc.index)
			s.progress.Store(tc.through)
			s.peerPublication = tc.peer
			for _, prior := range []int64{0, 80} {
				if got := s.admissionLimit(prior, 1024); got != tc.want || s.visible(tc.through+1) || s.Ready() == nil {
					t.Fatal("warm admission changed authority or exceeded one segment", standby, tc, prior, got)
				}
			}
		}
	}
}

func TestGatherBoundsTheRoundTripAndDropsAbandonedCalls(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		limit, previous, ready int
		delay                  time.Duration
		want                   int
	}{
		{"sustained", 1024, 432, 400, 140 * time.Millisecond, 832},
		{"slow producer", 1024, 432, 400, 300 * time.Millisecond, 400},
		{"isolated", 1024, 832, 1, 70 * time.Millisecond, 1},
		{"carried", 1024, 831, 1, 154 * time.Millisecond, 433},
		{"takeover", 64, 832, 1, 70 * time.Millisecond, 1},
		{"small subscription", 256, 0, 128, 70 * time.Millisecond, 128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				call := request{ctx: ctx}
				s := &Stream{queue: make(chan request, 1024)}
				for i := 1; i < tc.ready; i++ {
					s.queue <- call
				}
				if tc.ready > 1 {
					expired, cancel := context.WithCancel(ctx)
					s.queue <- request{ctx: expired}
					time.AfterFunc(time.Millisecond, cancel)
				}
				at := time.Now()
				time.AfterFunc(tc.delay, func() {
					for range 432 {
						s.queue <- call
					}
				})
				batch := s.gather(ctx, call, tc.limit, tc.previous, tc.name == "carried")
				if len(batch) != tc.want || time.Since(at) > 260*time.Millisecond || tc.name == "sustained" && time.Since(at) > 180*time.Millisecond {
					t.Fatal("fragmented or delayed batch", len(batch), time.Since(at))
				}
				for _, v := range batch {
					if v.ctx.Err() != nil {
						t.Fatal("abandoned call was admitted")
					}
				}
			})
		})
	}
}

func TestPrimaryWaitsOnlyForAnImminentSingleSegmentRefill(t *testing.T) {
	for _, tc := range []struct {
		name             string
		previous         int
		carried, standby bool
		arrival          time.Duration
		want             int
	}{
		{"returning wave", 384, true, false, 48 * time.Millisecond, 512},
		{"late producer", 384, true, false, 80 * time.Millisecond, 384},
		{"new burst", 384, false, false, 48 * time.Millisecond, 384},
		{"small previous batch", 240, true, false, 48 * time.Millisecond, 384},
		{"standby draining", 384, true, true, 48 * time.Millisecond, 384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &Stream{standby: tc.standby, segmentSize: 512, queue: make(chan request, 512)}
				call := request{ctx: t.Context()}
				for range 383 {
					s.queue <- call
				}
				time.AfterFunc(tc.arrival, func() {
					for range 128 {
						s.queue <- call
					}
				})
				at := time.Now()
				batch := s.gather(t.Context(), call, 512, tc.previous, tc.carried)
				if len(batch) != tc.want || time.Since(at) > 64*time.Millisecond {
					t.Fatal("fragmented or delayed refill", len(batch), time.Since(at))
				}
			})
		})
	}
}

func TestStandbyFlushesAnOccupiedHandoverQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Stream{standby: true, peerPublication: 18, queue: make(chan request, 128)}
		for range 128 {
			s.queue <- request{ctx: t.Context()}
		}
		at := time.Now()
		batch := s.gather(t.Context(), request{ctx: t.Context()}, 512, 512, true)
		if len(batch) != 129 || time.Since(at) > 45*time.Millisecond {
			t.Fatal("waiting for more traffic during return", len(batch), time.Since(at))
		}
	})
}

func TestStandbyReplayReserveRequiresPublishedProgress(t *testing.T) {
	s := &Stream{capacity: domain.ProjectionLimit}
	if s.replayReserve(830, 830, time.Second) != 0 {
		t.Fatal("preferred site throttled")
	}
	s.applied.Store(18)
	for _, tick := range []struct {
		peer uint64
		want time.Duration
	}{
		{0, 0}, {20, 0}, {18, 0}, {17, 100 * time.Millisecond}, {16, 200 * time.Millisecond},
		{15, 300 * time.Millisecond}, {14, 400 * time.Millisecond}, {1, 400 * time.Millisecond},
	} {
		s.peerPublication = tick.peer
		if reserve := s.replayReserve(864, 864, time.Second); reserve != tick.want || s.replayReserve(64, 64, time.Second) != 0 || s.replayReserve(864, 0, time.Second) != 0 {
			t.Fatal("unsafe pacing", tick, reserve)
		}
	}
	s.standby = true
	for _, tc := range []struct {
		peer uint64
		want time.Duration
	}{
		{0, 500 * time.Millisecond}, {18, 500 * time.Millisecond}, {17, 500 * time.Millisecond},
		{16, 800 * time.Millisecond}, {1, 800 * time.Millisecond}, {20, 500 * time.Millisecond},
	} {
		s.peerPublication = tc.peer
		if got := s.replayReserve(832, 832, time.Second); got != tc.want {
			t.Fatal("unexpected recovery reserve", tc, got)
		}
	}
	s.peerPublication = 0
	for _, tc := range []struct {
		calls         int
		advanced      int64
		elapsed, want time.Duration
	}{
		{64, 64, 2 * time.Second, 0}, {830, 0, time.Second, 0}, {830, 40, time.Second, 0},
		{830, 820, 300 * time.Millisecond, 340 * time.Millisecond},
		{830, 820, 900 * time.Millisecond, 450 * time.Millisecond},
		{830, 820, 4 * time.Second, 520 * time.Millisecond},
	} {
		if got := s.replayReserve(tc.calls, tc.advanced, tc.elapsed); got != tc.want {
			t.Fatal("unsafe reserve", tc, got)
		}
	}
	s.capacity = domain.SegmentLimit
	if s.replayReserve(128, 128, 300*time.Millisecond) != 150*time.Millisecond {
		t.Fatal("existing segment contract changed")
	}
}

func TestReplayReserveEndsOnProgressLossOrDeadline(t *testing.T) {
	for _, peer := range []uint64{0, 4, 17, 18, 19, 20, 21} {
		synctest.Test(t, func(t *testing.T) {
			s := &Stream{capacity: domain.ProjectionLimit, peerPublication: 4}
			s.applied.Store(20)
			start := time.Now()
			s.replica = &Replica{ReportProgress: func(position uint64) uint64 {
				if position != 20 {
					t.Fatal("pacing changed publication")
				}
				if time.Since(start) < 100*time.Millisecond {
					return 4
				}
				return peer
			}}
			pause := s.replayReserve(864, 864, time.Second)
			s.waitForReplay(t.Context(), pause, 0)
			elapsed := time.Since(start)
			if peer > 0 && peer < 20 && elapsed != pause || (peer == 0 || peer >= 20) && (elapsed < 100*time.Millisecond || elapsed > 140*time.Millisecond) {
				t.Fatal("unbounded or unnecessary delay", peer, elapsed)
			}
		})
	}
}

func TestPrimaryRechecksTheSamePageWithinOneBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Stream{capacity: domain.ProjectionLimit, peerPublication: 19}
		s.applied.Store(20)
		deadline := time.Now().Add(primaryReplayBudget)
		s.waitForReplay(t.Context(), s.replayReserve(512, 512, time.Second), 19)
		// The independent quorum round consumes the same catch-up budget.
		time.Sleep(72 * time.Millisecond)
		for _, tc := range []struct {
			published, peer uint64
			want            time.Duration
		}{
			{20, 20, 0}, {20, 0, 0}, {20, 21, 0}, {21, 19, 0},
			{20, 18, 228 * time.Millisecond}, {20, 19, 78 * time.Millisecond},
		} {
			s.applied.Store(tc.published)
			s.peerPublication = tc.peer
			if got := s.remainingReplay(20, deadline); got != tc.want {
				t.Fatal("stale or extended primary reservation", tc, got)
			}
		}
		s.waitForReplay(t.Context(), s.remainingReplay(20, deadline), 19)
		if time.Until(deadline) != 150*time.Millisecond || s.remainingReplay(20, deadline) != 0 || s.visible(1) || s.Ready() == nil {
			t.Fatal("lag changed proof or extended reservation")
		}
	})
}

func TestStandbyReserveNeedsExactReturnProgress(t *testing.T) {
	for _, peer := range []uint64{0, 18, 19, 20, 21} {
		synctest.Test(t, func(t *testing.T) {
			s := &Stream{standby: true, capacity: 1024, replica: &Replica{ReportProgress: func(uint64) uint64 { return peer }}}
			s.applied.Store(20)
			start := time.Now()
			pause := s.replayReserve(832, 832, time.Second)
			s.waitForReplay(t.Context(), pause, 0)
			if elapsed := time.Since(start); peer != 20 && elapsed != pause || peer == 20 && elapsed >= pause || s.visible(1) || s.Ready() == nil {
				t.Fatal("peer hint changed proof or recovery budget", peer, elapsed)
			}
		})
	}
}

func TestWarmReturnPacesOneActualPublication(t *testing.T) {
	for _, tc := range []struct {
		prior, peer uint64
		want        time.Duration
	}{
		{19, 19, 40 * time.Millisecond},  // one segment
		{18, 18, 160 * time.Millisecond}, // two segments in the same page
		{18, 19, 160 * time.Millisecond},
		{19, 18, 800 * time.Millisecond}, // more than the latest page
		{17, 19, 800 * time.Millisecond}, // a catch-up spanning extra log entries
		{19, 0, 160 * time.Millisecond},  // one entry with no peer
		{18, 0, 800 * time.Millisecond},
		{18, 21, 800 * time.Millisecond},
		{18, 20, 40 * time.Millisecond},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &Stream{standby: true, capacity: domain.ProjectionLimit, replica: &Replica{ReportProgress: func(index uint64) uint64 {
				if index != 20 {
					t.Fatal("pacing advanced publication")
				}
				return tc.peer
			}}}
			s.applied.Store(20)
			start := time.Now()
			s.waitForReplay(t.Context(), 800*time.Millisecond, tc.prior)
			if elapsed := time.Since(start); elapsed != tc.want || s.visible(1) || s.Ready() == nil {
				t.Fatal("unexpected return allowance or readiness", tc, elapsed)
			}
		})
	}
}

func TestStandbyDoesNotMistakeExpiredRecoveryForAnAbsentPeer(t *testing.T) {
	for _, initial := range []uint64{0, 15} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			s := &Stream{standby: true, capacity: domain.ProjectionLimit, peerPublication: initial, replica: &Replica{
				ReportProgress: func(uint64) uint64 {
					if initial == 0 && time.Since(start) <= 80*time.Millisecond {
						return 15
					}
					return 0
				},
			}}
			s.applied.Store(20)
			pause := s.replayReserve(512, 512, time.Second)
			s.waitForReplay(t.Context(), pause, 19)
			if time.Since(start) != pause || s.visible(1) || s.Ready() == nil {
				t.Fatal("lost recovery allowance after a stale report")
			}
		})
	}
}

func TestDurableReplayKeepsIdleStandbyCurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ready := make(chan struct{})
		close(ready)
		log := &followingLog{
			committedEntry: &committedEntry{observedCommit: 1, staged: make(chan struct{}), allowRead: ready},
			changes:        make(chan uint64, 1),
		}
		replica := &Replica{Check: func(context.Context) error { return nil }, Complete: func(context.Context, int64) error { return nil }}
		stream := NewStream(domain.Source{ID: "app", Space: "team"}, log, log, replica, true, domain.Plan{EventsPerSegment: 512})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- stream.Run(ctx) }()
		synctest.Wait()
		if stream.applied.Load() != 1 || stream.Ready() != nil {
			t.Fatal("standby not ready")
		}
		log.allowRead = make(chan struct{})
		log.probing = make(chan struct{}, 1)
		log.observedCommit = 2
		log.changes <- 2
		synctest.Wait()
		select {
		case <-log.staged:
		default:
			t.Fatal("standby did not stage a durable entry while waiting for quorum")
		}
		if len(log.probing) != 1 {
			t.Fatal("a lone durable entry must start its quorum read without waiting for another commit")
		}
		if stream.applied.Load() != 1 || stream.visible(1) {
			t.Fatal("unverified advance")
		}
		close(log.allowRead)
		synctest.Wait()
		if stream.applied.Load() != 2 || stream.Ready() != nil {
			t.Fatal("standby did not catch up")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

type pendingProjection struct {
	SegmentStore
	capacity  int64
	rows      []domain.Record
	applied   uint64
	published domain.Recovery
}

func (p *pendingProjection) Committed(_ context.Context, after uint64) ([]byte, error) {
	if p.applied != after || after >= uint64(len(p.rows)) {
		return nil, domain.Corrupt
	}
	r := p.rows[after]
	return encodeSegment(domain.Segment{Through: int64(after), Previous: r.Receipt.Previous, At: r.Receipt.Received, Events: []domain.Event{r.Event}, Digest: r.Receipt.Digest})
}
func (p *pendingProjection) ApplySegment(_ context.Context, _ domain.Source, n uint64, segment *domain.Segment) error {
	if n != p.applied+1 || !segment.ConfirmedBy(domain.Recovery{Through: int64(n), Digest: p.rows[n-1].Receipt.Digest}) {
		return domain.Corrupt
	}
	if int64(n)-p.published.Through > p.capacity {
		return domain.Backlog
	}
	p.applied = n
	return nil
}
func (p *pendingProjection) Page(context.Context, string, int64) (uint64, domain.Recovery, []domain.Record, error) {
	return p.applied, p.published, p.rows[p.published.Through:p.applied], nil
}
func (p *pendingProjection) ConfirmSite(_ context.Context, _ string, proof domain.ProjectionReply) error {
	if proof.Count != int64(p.applied) || proof.Digest != p.rows[p.applied-1].Receipt.Digest {
		return domain.Corrupt
	}
	p.published.Through, p.published.Digest = proof.Count, proof.Digest
	return nil
}

func TestDurableReplayRequiresProofForBothStagedEntries(t *testing.T) {
	for _, tc := range []struct {
		committed        observedCommit
		capacity, staged int64
		want             error
	}{{1, 3, 2, Pending}, {2, 3, 2, nil}, {2, 1, 1, nil}, {3, 3, 3, nil}} {
		f, _, _ := reviewExample(t)
		store := &pendingProjection{rows: f.records, capacity: tc.capacity}
		stream := NewStream(domain.Source{Space: "beta", ID: "app"}, store, tc.committed, nil, true, domain.Plan{EventsPerSegment: 512})
		now := time.Now()
		stream.healthy.Store(&now)
		target, _, err := stream.stageAndProbe(t.Context(), replayWindow{durable: 2})
		if err != tc.want || err == nil && target != uint64(tc.committed) || int64(store.applied) != tc.staged || store.published.Through != 0 || stream.applied.Load() != 0 {
			t.Fatal("staged prefix escaped its proof or projection budget", tc, target, err, store.applied, store.published)
		}
	}
}

func TestPublicationJoinsSearchAndRealtimeVerification(t *testing.T) {
	for _, tc := range []struct {
		realtime, search, want error
	}{{nil, nil, nil}, {domain.Corrupt, nil, domain.Corrupt}, {Pending, nil, Pending}, {nil, Pending, Pending}, {Pending, domain.Corrupt, domain.Corrupt}} {
		synctest.Test(t, func(t *testing.T) {
			f, _, _ := reviewExample(t)
			store := &pendingProjection{rows: f.records, applied: 1}
			realtime, search := make(chan struct{}), make(chan struct{})
			r := &Replica{Search: f,
				ProjectBatch: func(context.Context, []domain.Record) (func(context.Context) error, error) {
					return func(context.Context) error {
						close(realtime)
						<-search
						if store.published.Through != 0 {
							t.Error("premature confirmation")
						}
						return tc.realtime
					}, nil
				},
				Complete: func(context.Context, int64) error {
					<-realtime
					close(search)
					return tc.search
				},
			}
			stream := NewStream(domain.Source{Space: "beta", ID: "app"}, store, observedCommit(1), r, false, domain.Plan{EventsPerSegment: 512})
			if err := stream.apply(t.Context(), domain.Recovery{}, f.records[:1]); err != tc.want || (store.published.Through == 1) != (tc.want == nil) {
				t.Fatal("incorrect publication", err, store.published)
			}
		})
	}
}

func TestDurableReplayPreservesInterruptedProjectionMembership(t *testing.T) {
	for _, hint := range []uint64{0, 1} {
		f, _, _ := reviewExample(t)
		// Cover both a shorter proof and a quota-limited page. Only
		// the former could accidentally admit the next row on retry.
		store := &pendingProjection{rows: f.records, capacity: 3 - int64(hint)}
		interrupted := true
		var pages [][]domain.Record
		replica := &Replica{Search: f, Complete: func(context.Context, int64) error { return nil },
			ProjectBatch: func(_ context.Context, rows []domain.Record) (func(context.Context) error, error) {
				pages = append(pages, rows)
				if interrupted {
					return nil, Pending
				}
				return func(context.Context) error { return nil }, nil
			},
		}
		open := func() *Stream {
			return NewStream(domain.Source{Space: "beta", ID: "app"}, store, observedCommit(2+hint), replica, true, domain.Plan{EventsPerSegment: 512})
		}
		ctx := t.Context()
		stream := open()
		now := time.Now()
		stream.healthy.Store(&now)
		if err := stream.advance(ctx, false, replayWindow{durable: hint}); err != Pending || stream.visible(1) || store.published.Through != 0 || len(pages) != 1 || len(pages[0]) != 2 {
			t.Fatal("premature receipt or unbounded page", err, store.applied)
		}
		stream = open()
		interrupted = false
		if _, err := stream.drain(ctx, 1); err != Pending || len(pages) != 1 {
			t.Fatal("partial quorum proof authorized a larger page", err)
		}
		if _, err := stream.drain(ctx, 3); err != nil || len(pages) != 3 || len(pages[1]) != 2 || pages[1][0] != pages[0][0] || pages[1][1] != pages[0][1] || len(pages[2]) != 1 || pages[2][0] != f.records[2] || store.published.Through != 3 {
			t.Fatal("changed the interrupted page or lost its successor", err)
		}
	}
}

type receiptLookup struct {
	Transaction
	receipt *domain.Receipt
}

func (l receiptLookup) Within(_ context.Context, f func(Transaction) error) error { return f(l) }
func (l receiptLookup) LockSpace(string) (domain.Plan, error)                     { return domain.Plan{}, nil }
func (l receiptLookup) Prior(string, string) (*domain.Receipt, error)             { return l.receipt, nil }

func TestLaggingReplicaCannotDenyAnAcknowledgedReceipt(t *testing.T) {
	s := &Stream{capacity: 1024, log: observedCommit(7)}
	s.applied.Store(6)
	s.progress.Store(8)
	i := Intake{Stream: s, Source: domain.Source{Space: "shop", ID: "orders"}, Store: receiptLookup{}}
	if _, err := i.Lookup(t.Context(), "confirmation"); err != Pending {
		t.Fatal("stale denial", err)
	}
	s.applied.Store(7)
	if _, err := i.Lookup(t.Context(), "unknown"); err != domain.Denied {
		t.Fatal("real absence", err)
	}
	s.log = observedCommit(0)
	if _, err := i.Lookup(t.Context(), "confirmation"); err != Pending {
		t.Fatal("minority denial", err)
	}
	r := domain.Receipt{Space: "shop", Source: "orders", Sequence: 8, EventID: "confirmation"}
	i.Store = receiptLookup{receipt: &r}
	if current, err := i.Lookup(t.Context(), "confirmation"); err != nil || current != r {
		t.Fatal("lost immutable proof", err)
	}
	s.progress.Store(7)
	if _, err := i.Lookup(t.Context(), "confirmation"); err != Pending {
		t.Fatal("unconfirmed proof", err)
	}
}

type retainedPage struct {
	SegmentStore
	rows []domain.Record
	head domain.Recovery
}

func (p retainedPage) Page(_ context.Context, _ string, after int64) (uint64, domain.Recovery, []domain.Record, error) {
	return 7, p.head, p.rows[after:], nil
}

func TestRejoinValidatesBoundaryTailAndSearch(t *testing.T) {
	f, _, _ := reviewExample(t)
	head := domain.Recovery{Binding: "site", Term: 1, Through: 3, Digest: f.records[2].Receipt.Digest}
	store := retainedPage{rows: f.records, head: head}
	s := &Stream{capacity: 1024, store: store, source: domain.Source{Space: "beta", ID: "app"}, replica: &Replica{Search: f, Complete: func(_ context.Context, n int64) error {
		if n != 3 {
			return domain.Corrupt
		}
		return nil
	}}}
	proof := domain.Recovery{Binding: "site", Term: 1, Through: 2, Digest: f.records[1].Receipt.Digest}
	s.verified = proof
	if err := s.verify(t.Context(), head); err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*domain.Recovery){
		func(r *domain.Recovery) { r.Through = 4 },
		func(r *domain.Recovery) { r.Digest = f.records[0].Receipt.Digest },
		func(r *domain.Recovery) { r.Binding = "other" },
		func(r *domain.Recovery) { r.Term = 2 },
	} {
		s.verified = proof
		alter(&s.verified)
		if err := s.verify(t.Context(), head); err != domain.Corrupt {
			t.Fatal("accepted different history", err)
		}
	}
	s.verified = proof
	f.visible = 1
	if err := s.verify(t.Context(), head); err != domain.Corrupt {
		t.Fatal("incomplete search", err)
	}
	f.visible = 3
	f.records[2].Event.Target = "changed"
	if err := s.verify(t.Context(), head); err != domain.Corrupt {
		t.Fatal("altered tail", err)
	}
	f.records[2].Event.Target = "policy"
	s.verified = domain.Recovery{}
	f.records[0].Event.Actor = "changed"
	if err := s.verify(t.Context(), head); err != domain.Corrupt {
		t.Fatal("cold restart skipped old records", err)
	}
}

type competingJournal struct {
	rows      []domain.Record
	applied   uint64
	published domain.Recovery
	plan      domain.Plan
	entries   [][]byte
	changes   chan uint64
	head      domain.Head
	competeAt int
}

func (j *competingJournal) Page(_ context.Context, _ string, after int64) (uint64, domain.Recovery, []domain.Record, error) {
	if after < 0 {
		after = j.published.Through
	}
	return j.applied, j.published, j.rows[after:], nil
}
func (j *competingJournal) ConfirmSite(_ context.Context, _ string, proof domain.ProjectionReply) error {
	if proof.Count != j.head.Sequence || proof.Digest != j.head.Previous {
		return domain.Corrupt
	}
	j.published.Through, j.published.Digest = proof.Count, proof.Digest
	return nil
}
func (j *competingJournal) Changes() <-chan uint64 { return j.changes }
func (j *competingJournal) Barrier(context.Context) (uint64, error) {
	return uint64(len(j.entries)), nil
}
func (j *competingJournal) Admission(context.Context, domain.Source, time.Time, []string) (domain.Plan, domain.Head, map[string]domain.Receipt, error) {
	prior := map[string]domain.Receipt{}
	for _, r := range j.rows {
		prior[r.Event.ID] = r.Receipt
	}
	j.head.Pending = j.head.Sequence - j.published.Through
	return j.plan, j.head, prior, nil
}
func (j *competingJournal) Propose(_ context.Context, raw []byte) error {
	b, e := decodeSegment(raw)
	if e != nil {
		return e
	}
	if len(j.entries)+1 == j.competeAt {
		// A shorter committed prefix can win either conditional append.
		b.Events = b.Events[:1]
		r, err := domain.Accept(domain.Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}, j.plan, domain.Head{Sequence: b.Through, Previous: b.Previous}, nil, b.Events[0], b.At)
		if err != nil {
			return err
		}
		b.Digest = r.Digest
		raw, e = encodeSegment(*b)
		if e != nil {
			return e
		}
	}
	j.entries = append(j.entries, raw)
	j.changes <- uint64(len(j.entries))
	return nil
}
func (j *competingJournal) Committed(_ context.Context, after uint64) ([]byte, error) {
	if after != j.applied || after >= uint64(len(j.entries)) {
		return nil, domain.Corrupt
	}
	return j.entries[after], nil
}
func (j *competingJournal) ApplySegment(_ context.Context, source domain.Source, n uint64, part *domain.Segment) error {
	if n != j.applied+1 {
		return domain.Corrupt
	}
	rows, err := part.Replay(source, j.plan, j.head)
	if err != nil {
		return err
	}
	for _, r := range rows {
		j.head.Include(r.Receipt)
	}
	j.rows = append(j.rows, rows...)
	j.applied = n
	return nil
}

func TestPublicationRecoveryDoesNotResubmitOrBypassProof(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		interruption, check, want error
	}{{"committed before interruption", Pending, nil, nil}, {"access revoked", Pending, domain.Denied, domain.Denied}, {"integrity failure", domain.Corrupt, nil, domain.Corrupt}, {"proof timed out", Pending, context.DeadlineExceeded, context.DeadlineExceeded}} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _ := reviewExample(t)
			src := domain.Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}
			p := domain.Plan{Tier: "professional", Revision: "batch", EventsPerDay: 900, EventsPerSecond: 1024, ConcurrentQueries: 1, RetentionDays: 30, MaxEventBytes: 1024, MaxPending: 1024, Segmented: true, EventsPerSegment: 512}
			j := &competingJournal{plan: p, changes: make(chan uint64, 1)}
			interrupted := false
			r := &Replica{Search: f, Check: func(context.Context) error { return tc.check }, Complete: func(context.Context, int64) error { return nil },
				ProjectBatch: func(context.Context, []domain.Record) (func(context.Context) error, error) {
					if !interrupted {
						interrupted = true
						return nil, tc.interruption
					}
					return func(context.Context) error { return nil }, nil
				}}
			s := NewStream(src, j, j, r, false, p)
			now := time.Now()
			s.healthy.Store(&now)
			a := request{ctx: t.Context(), event: f.records[0].Event}
			got, err := s.write(t.Context(), []request{a, a})
			if !interrupted || len(j.entries) != 1 || len(j.rows) != 1 || err != tc.want || s.reconciling.Load() != nil {
				t.Fatal("incorrect resolution", err, len(j.entries), len(j.rows))
			}
			if tc.want != nil {
				if len(got) != 0 || s.visible(1) {
					t.Fatal("unverified receipt")
				}
			} else if len(got) != 2 || got[0].Receipt != j.rows[0].Receipt || got[0] != got[1] || got[0].Err != nil || !s.visible(1) {
				t.Fatal("durable receipt lost", got)
			}
		})
	}
}

func TestTwoSegmentAdmissionRequiresCommittedPredecessorAndExactReceipts(t *testing.T) {
	for _, race := range []int{0, 1, 2} {
		f, _, _ := reviewExample(t)
		src := domain.Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}
		p := domain.Plan{Tier: "professional", Revision: "batch", EventsPerDay: 900, EventsPerSecond: 1024, ConcurrentQueries: 1, RetentionDays: 30, MaxEventBytes: 1024, MaxPending: 1024, Segmented: true, EventsPerSegment: 512}
		j := &competingJournal{plan: p, changes: make(chan uint64, 1), competeAt: race}
		f.visible = 1024
		var pages []int
		rep := &Replica{Search: f, ProjectBatch: func(_ context.Context, rows []domain.Record) (func(context.Context) error, error) {
			pages = append(pages, len(rows))
			return func(context.Context) error { return nil }, nil
		}, Complete: func(context.Context, int64) error { return nil }}
		s := NewStream(src, j, j, rep, false, p)
		now := time.Now()
		s.healthy.Store(&now)
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		batch := make([]request, 903)
		for i := range batch {
			ev := f.records[0].Event
			ev.ID = "event-" + strconv.Itoa(i)
			batch[i] = request{ctx: ctx, event: ev}
		}
		batch[900], batch[901] = batch[0], batch[0]
		batch[901].event.Target = "changed"
		got, err := s.write(ctx, batch)
		stop()
		if err != nil || len(got) != len(batch) || len(j.rows) != 900 || j.published.Through != 900 || !s.visible(900) || s.visible(901) {
			t.Fatal("incomplete admission", race, err, len(j.rows), len(j.entries), j.applied, j.published.Through, s.progress.Load(), pages)
		}
		if race == 0 && (len(pages) != 1 || pages[0] != 900 || len(j.entries) != 2) {
			t.Fatal("expected a single verified page spanning two committed segments", pages)
		}
		for i, a := range got[:900] {
			if a.Err != nil || a.Receipt != j.rows[i].Receipt || !a.Receipt.Matches(batch[i].event) || a.Receipt.Sequence != int64(i+1) {
				t.Fatal("receipt diverged on conditional append", race, i, a.Err)
			}
		}
		if got[900] != got[0] || got[901].Err != domain.Conflict || !errors.Is(got[902].Err, domain.Exhausted) {
			t.Fatal("duplicate, conflict or quota crossed the segment boundary")
		}
	}
}

// The second append is accepted for replication but has no local
// commitment until the test releases it. A lost proof must strand only
// unpublished rows and leave the same page recoverable.
type delayedCommit struct {
	*competingJournal
	next  []byte
	proof uint64
}

func (d *delayedCommit) Propose(ctx context.Context, raw []byte) error {
	if len(d.entries) == 0 {
		return d.competingJournal.Propose(ctx, raw)
	}
	d.next = raw
	return nil
}

func (d *delayedCommit) Barrier(context.Context) (uint64, error) { return d.proof, nil }

func TestCommittedPredecessorCanBeStagedButNotPublished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, _, _ := reviewExample(t)
		f.visible = 1024
		src := domain.Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}
		p := domain.Plan{Tier: "professional", Revision: "batch", EventsPerDay: 900, EventsPerSecond: 1024, ConcurrentQueries: 1, RetentionDays: 30, MaxEventBytes: 1024, MaxPending: 1024, Segmented: true, EventsPerSegment: 512}
		log := &delayedCommit{competingJournal: &competingJournal{plan: p, changes: make(chan uint64, 1)}, proof: 1}
		checked := 0
		rep := &Replica{Search: f, ProjectBatch: func(_ context.Context, rs []domain.Record) (func(context.Context) error, error) {
			checked += len(rs)
			return func(context.Context) error { return nil }, nil
		}, Complete: func(context.Context, int64) error { return nil }}
		s := NewStream(src, log, log, rep, false, p)
		now := time.Now()
		s.healthy.Store(&now)
		batch := make([]request, 544)
		for i := range batch {
			ev := f.records[0].Event
			ev.ID = "arrival-" + strconv.Itoa(i)
			batch[i] = request{ctx: t.Context(), event: ev}
		}
		parts, _, e := s.prepare(t.Context(), batch)
		if e != nil || len(parts) != 2 {
			t.Fatal("invalid admission", e)
		}
		done := make(chan error, 1)
		go func() { done <- s.commitWindow(t.Context(), parts) }()
		synctest.Wait()
		if len(log.next) == 0 || log.applied != 1 || len(log.rows) != 512 || s.visible(1) || checked != 0 || len(done) != 0 {
			t.Fatal("predecessor was delayed or escaped its commitment")
		}
		if err := log.competingJournal.Propose(t.Context(), log.next); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != Pending || log.applied != 2 || s.visible(1) || checked != 0 || log.published.Through != 0 {
			t.Fatal("incomplete majority authorized the page", err)
		}
		log.proof = 2
		if err := s.advance(t.Context(), false, replayWindow{}); err != nil || checked != len(batch) || !s.visible(int64(len(batch))) || len(log.entries) != 2 {
			t.Fatal("unable to recover the original page", err)
		}
	})
}

type partialSearch struct{ verified bool }

func (p *partialSearch) Visible(_ context.Context, rows []domain.Record) (int, error) {
	if len(rows) == 1 {
		return 1, nil
	}
	if !p.verified {
		return 0, domain.Corrupt
	}
	return len(rows), nil
}

func TestSearchableTailCannotConfirmAnIncompletePage(t *testing.T) {
	view := new(partialSearch)
	r := &Replica{Search: view, ProjectBatch: func(context.Context, []domain.Record) (func(context.Context) error, error) {
		return func(context.Context) error { return nil }, nil
	},
		Complete: func(context.Context, int64) error { return nil }}
	s := &Stream{replica: r}
	page := make([]domain.Record, 96)
	if err := s.projectAndVerify(t.Context(), page, 96); err != domain.Corrupt {
		t.Fatal("unchecked prefix", err)
	}
	view.verified = true
	r.Complete = func(context.Context, int64) error { return domain.Corrupt }
	if err := s.projectAndVerify(t.Context(), page, 96); err != domain.Corrupt {
		t.Fatal("unchecked count", err)
	}
}

type raceForPrefix struct {
	SegmentStore
	proposals []string
	changes   chan uint64
	winner    domain.Record
	committed atomic.Bool
	plan      domain.Plan
	source    domain.Source
}

func (p *raceForPrefix) Admission(context.Context, domain.Source, time.Time, []string) (domain.Plan, domain.Head, map[string]domain.Receipt, error) {
	known := map[string]domain.Receipt{}
	if p.committed.Load() {
		known[p.winner.Event.ID] = p.winner.Receipt
	}
	return p.plan, domain.Head{}, known, nil
}
func (p *raceForPrefix) Changes() <-chan uint64 { return p.changes }
func (p *raceForPrefix) Propose(_ context.Context, raw []byte) error {
	p.proposals = append(p.proposals, string(raw))
	b, err := decodeSegment(raw)
	if err != nil {
		return err
	}
	if p.winner.Receipt.Sequence == 0 {
		rows, err := b.Replay(p.source, p.plan, domain.Head{})
		if err != nil {
			return err
		}
		p.winner = rows[0]
	}
	p.changes <- 0 // An unrelated notification before majority commitment.
	return nil
}
func (p *raceForPrefix) Barrier(context.Context) (uint64, error) {
	if p.committed.Load() {
		return 2, nil
	}
	return 1, nil
}
func (p *raceForPrefix) Page(context.Context, string, int64) (uint64, domain.Recovery, []domain.Record, error) {
	if !p.committed.Load() {
		return 1, domain.Recovery{}, nil, nil
	}
	return 2, domain.Recovery{Through: 1, Digest: p.winner.Receipt.Digest}, nil, nil
}

func TestWriteRequiresConfirmedPrefixEvenAfterWakeup(t *testing.T) {
	for _, scenario := range []string{"own", "election", "lost hint", "competing content", "competing event"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, _, _ := reviewExample(t)
				e := f.records[0].Event
				p := &raceForPrefix{
					changes: make(chan uint64, 1),
					source:  domain.Source{Space: "beta", ID: "app", Actions: []string{e.Action}},
					plan:    domain.Plan{Tier: "professional", RetentionDays: 30, EventsPerSecond: 1000, ConcurrentQueries: 1, Revision: "stream", EventsPerDay: 10000, MaxEventBytes: 1024, MaxPending: 256, Segmented: true},
				}
				var want error
				switch scenario {
				case "competing content":
					p.winner = f.records[0]
					e.Target = "changed"
					want = domain.Conflict
				case "competing event":
					p.winner = f.records[0]
					e.ID = "other"
					want = Pending
				}
				s := NewStream(p.source, p, p, nil, false, p.plan)
				if scenario != "election" {
					s.applied.Store(1)
				}
				now := time.Now()
				s.healthy.Store(&now)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				done := make(chan []AdmissionResult, 1)
				go func() {
					got, err := s.write(ctx, []request{{event: e}, {event: e}})
					if err != nil {
						t.Error(err)
					}
					done <- got
				}()
				synctest.Wait()
				if len(done) != 0 || s.visible(1) {
					t.Fatal("hint published an uncommitted receipt")
				}
				// Only an advanced log with the same chain prefix can
				// justify replay. The conditional bytes must stay identical.
				if scenario == "election" {
					if len(p.proposals) != 2 || p.proposals[0] != p.proposals[1] {
						t.Fatal("changed or lost proposal during election")
					}
				} else if len(p.proposals) != 1 {
					t.Fatal("resent without a new log position")
				}
				p.committed.Store(true)
				if scenario != "lost hint" {
					p.changes <- 0
					synctest.Wait()
					if len(done) == 0 {
						t.Fatal("durable progress did not wake the writer")
					}
				}
				got := <-done
				if len(got) != 2 {
					t.Fatal("incomplete reply")
				}
				for _, a := range got {
					if a.Err != want || want == nil && a.Receipt != p.winner.Receipt || want != nil && a.Receipt.Sequence != 0 {
						t.Fatal("returned an unverified receipt", a)
					}
				}
			})
		})
	}
}
