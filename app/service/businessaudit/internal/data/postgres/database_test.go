package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
	"os"
	"testing"
	"time"
)

func openWorkspace(t *testing.T, plan domain.Plan) (Ledger, *pgxpool.Pool) {
	t.Helper()
	return openRecoveryWorkspace(t, plan, "")
}

func openRecoveryWorkspace(t *testing.T, plan domain.Plan, binding string) (Ledger, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("MATRIX_BUSINESS_AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL database")
	}
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	id := fmt.Sprintf("w%d", time.Now().UnixNano())
	login := "svc" + id
	password := rand.Text()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+login+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+namespace(id)+" CASCADE; DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	})
	control := Authority{Directory: t.TempDir(), Recovery: binding}
	for range 2 {
		if err := Provision(ctx, admin, id, login, plan, control); err != nil {
			t.Fatal(err)
		}
	}
	if err := Provision(ctx, admin, id+"other", login, plan, control); !errors.Is(err, domain.Denied) {
		t.Fatalf("reused role %v", err)
	}
	changed := plan
	if changed.EventsPerDay == 4096 {
		changed.EventsPerDay--
	} else {
		changed.EventsPerDay++
	}
	if err := Provision(ctx, admin, id, login, changed, control); !errors.Is(err, domain.Conflict) {
		t.Fatalf("silent plan drift %v", err)
	}
	cfg := admin.Config()
	cfg.ConnConfig.User = login
	cfg.ConnConfig.Password = password
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	l := Ledger{Pool: pool, Space: id, Authority: control}
	if err := l.Check(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if err := l.Check(ctx, changed); !errors.Is(err, domain.Denied) {
		t.Fatal("unexpected runtime plan drift", err)
	}
	return l, admin
}

func TestLedger(t *testing.T) {
	ctx := t.Context()
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "trial", EventsPerDay: 1, MaxEventBytes: 1024, MaxPending: 2}
	left, _ := openWorkspace(t, plan)
	right, _ := openWorkspace(t, plan)
	now := time.Date(2026, 12, 17, 23, 59, 59, 0, time.UTC)
	app := func(l Ledger) usecase.Intake {
		return usecase.Intake{Store: l, Source: domain.Source{Space: l.Space, ID: "contracts", Actions: []string{"contract.approved"}}, Now: func() time.Time { return now }}
	}
	a, b := app(left), app(right)
	e := domain.Event{ID: "evt-42", OccurredAt: "2026-12-17T01:02:03Z", Actor: "staff-07", Action: "contract.approved", Target: "contract-31", Outcome: "success", Correlation: "approval-8"}

	// Aborting after the final statement must roll back evidence, usage and queue together.
	abort := errors.New("abort")
	err := left.Within(ctx, func(tx usecase.Transaction) error {
		p, err := tx.LockSpace(left.Space)
		if err != nil {
			return err
		}
		bad := e
		bad.ID = "aborted"
		r, err := domain.Accept(a.Source, p, domain.Head{}, nil, bad, now)
		if err != nil {
			return err
		}
		if err := tx.Append(bad, r); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if _, err = a.Lookup(ctx, "aborted"); !errors.Is(err, domain.Denied) {
		t.Fatal(err)
	}
	type result struct {
		r   domain.Receipt
		err error
	}
	results := make(chan result, 16)
	for range cap(results) {
		go func() { r, err := a.Receive(ctx, e); results <- result{r, err} }()
	}
	var first domain.Receipt
	for i := range cap(results) {
		v := <-results
		if v.err != nil {
			t.Fatal(v.err)
		}
		if i == 0 {
			first = v.r
		}
		if v.r != first || v.r.Sequence != 1 || !v.r.Matches(e) {
			t.Fatal("duplicate or invalid receipt")
		}
	}
	if _, err = b.Lookup(ctx, e.ID); !errors.Is(err, domain.Denied) {
		t.Fatal("foreign read", err)
	}
	other, err := b.Receive(ctx, e)
	if err != nil || other.Sequence != 1 || other.Digest == first.Digest {
		t.Fatal("independent space", err)
	}
	conflict := e
	conflict.Actor = "staff-2"
	if _, err = a.Receive(ctx, conflict); !errors.Is(err, domain.Conflict) {
		t.Fatal(err)
	}
	next := e
	next.ID = "new"
	if _, err = a.Receive(ctx, next); !errors.Is(err, domain.Exhausted) {
		t.Fatal(err)
	}
	if _, err = b.Receive(ctx, next); !errors.Is(err, domain.Exhausted) {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	for _, id := range []string{"next-one", "next-two"} {
		go func() { input := e; input.ID = id; r, err := a.Receive(ctx, input); results <- result{r, err} }()
	}
	var wins, losses int
	for range 2 {
		v := <-results
		switch {
		case errors.Is(v.err, domain.Exhausted):
			losses++
		case v.err == nil && v.r.Sequence == 2 && v.r.Previous == first.Digest:
			wins++
		default:
			t.Fatal(v.err)
		}
	}
	if wins != 1 || losses != 1 {
		t.Fatal("overspent daily budget")
	}
	now = now.AddDate(0, 0, 1)
	if _, err = a.Receive(ctx, next); !errors.Is(err, domain.Backlog) {
		t.Fatal("backpressure", err)
	}
	r, err := a.Receive(ctx, e)
	if err != nil || r != first {
		t.Fatal("replay at capacity", err)
	}
	if _, err = b.Receive(ctx, next); err != nil {
		t.Fatal("retry after rejected day", err)
	}
	for _, sql := range []string{
		"UPDATE " + namespace(left.Space) + ".evidence SET digest='x'",
		"DELETE FROM " + namespace(left.Space) + ".evidence",
		"TRUNCATE " + namespace(left.Space) + ".evidence CASCADE",
		"UPDATE " + namespace(left.Space) + ".workspace SET daily_limit=9999",
		"SELECT * FROM " + namespace(right.Space) + ".evidence",
	} {
		_, err := left.Pool.Exec(ctx, sql)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatal("expected insufficient privilege", sql, err)
		}
	}
}

type testProjection struct {
	docs                    map[string]domain.Record
	writes                  int
	failAfterWrite, offline bool
}

func (p *testProjection) Read(ctx context.Context, id string) (domain.Record, bool, error) {
	if p.offline {
		return domain.Record{}, false, errors.New("offline")
	}
	r, ok := p.docs[id]
	return r, ok, nil
}
func (p *testProjection) Send(ctx context.Context, r domain.Record) error {
	p.writes++
	p.docs[r.DocumentID()] = r
	if p.failAfterWrite {
		return errors.New("response lost")
	}
	return nil
}

func TestConfirmOnlyConsecutiveVerifiedRecords(t *testing.T) {
	ctx := t.Context()
	l, _ := openWorkspace(t, domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "p", EventsPerDay: 10, MaxEventBytes: 1024, MaxPending: 2})
	i := usecase.Intake{Source: domain.Source{Space: l.Space, ID: "app", Actions: []string{"approval"}}, Store: l, Now: time.Now}
	records := make([]domain.Record, 2)
	for n := range records {
		e := domain.Event{ID: fmt.Sprintf("evt-%d", n), OccurredAt: time.Now().UTC().Format(time.RFC3339), Actor: "a", Action: "approval", Target: "t", Outcome: "success", Correlation: "trace"}
		r, err := i.Receive(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		records[n] = domain.Record{Receipt: r, Event: e}
	}
	if err := l.Confirm(ctx, records[1]); !errors.Is(err, domain.Conflict) {
		t.Fatal("skipped gap", err)
	}
	projection := &testProjection{offline: true, docs: map[string]domain.Record{}}
	d := usecase.Delivery{Source: i.Source, Store: l, Index: projection}
	check := func(confirmed int64) {
		t.Helper()
		u, err := i.Usage(ctx)
		if err != nil || u.ConfirmedThrough != confirmed || u.Accepted != 2 || u.LastSequence != 2 || u.Pending != 2-confirmed {
			t.Fatal("wrong frontier", u, err)
		}
	}
	if ok, err := d.Advance(ctx); ok || err == nil {
		t.Fatal("offline index accepted")
	}
	check(0)
	projection.offline = false
	projection.failAfterWrite = true
	if ok, err := d.Advance(ctx); ok || err == nil {
		t.Fatal("lost result accepted")
	}
	check(0)
	projection.failAfterWrite = false
	if ok, err := d.Advance(ctx); !ok || err != nil || projection.writes != 1 {
		t.Fatal("lost response duplicated", err)
	}
	check(1)
	projection.docs[records[1].DocumentID()] = records[0]
	if ok, err := d.Advance(ctx); ok || !errors.Is(err, domain.Corrupt) {
		t.Fatal("substitution accepted", err)
	}
	check(1)
	delete(projection.docs, records[1].DocumentID())
	if ok, err := d.Advance(ctx); !ok || err != nil {
		t.Fatal(err)
	}
	check(2)
	if ok, err := d.Advance(ctx); ok || err != nil || projection.writes != 2 {
		t.Fatal("duplicate delivery", err)
	}
	if err := l.Rebuild(ctx, i.Source.ID); err != nil {
		t.Fatal(err)
	}
	projection.docs = map[string]domain.Record{}
	verify := func(confirmed int64) {
		t.Helper()
		u, err := i.Usage(ctx)
		if err != nil || u.Accepted != 2 || u.Pending != 0 || u.ConfirmedThrough != confirmed {
			t.Fatal("rebuild changed quota or skipped", u, err)
		}
	}
	verify(0)
	if ok, err := d.Advance(ctx); !ok || err != nil {
		t.Fatal("rebuild", err)
	}
	if err := l.Rebuild(ctx, i.Source.ID); err != nil {
		t.Fatal(err)
	}
	verify(1)
	if ok, err := d.Advance(ctx); !ok || err != nil {
		t.Fatal("resume rebuild", err)
	}
	verify(2)
	if len(projection.docs) != 2 || projection.writes != 4 {
		t.Fatal("unexpected repair writes")
	}
}

type exportScope struct {
	visible    int
	checkpoint *domain.Checkpoint
}

func (s *exportScope) Authorize(ctx context.Context, token string, p domain.Permission) (domain.Principal, error) {
	if token == "revoked" {
		return domain.Principal{}, domain.Denied
	}
	return domain.Principal{Subject: token, Issuer: "contract", Enterprise: "beta", Binding: "one"}, nil
}
func (s *exportScope) Read(space, src string) (*domain.Checkpoint, error) { return s.checkpoint, nil }
func (s *exportScope) Visible(ctx context.Context, rows []domain.Record) (int, error) {
	return min(len(rows), s.visible), nil
}

func TestIndependentExportApproval(t *testing.T) {
	ctx := t.Context()
	ledger, _ := openWorkspace(t, domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "p", EventsPerDay: 10, MaxEventBytes: 1024, MaxPending: 10})
	now := time.Now().UTC().Truncate(time.Microsecond)
	intake := usecase.Intake{Source: domain.Source{Space: ledger.Space, ID: "client", Actions: []string{"approve"}}, Store: ledger, Now: func() time.Time { return now }}
	e := domain.Event{ID: "evt-42", Actor: "director", OccurredAt: "2026-01-05T14:15:01Z", Target: "agreement", Outcome: "success", Action: "approve", Correlation: "r"}
	receipt, err := intake.Receive(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	state := &exportScope{visible: 1}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := usecase.Exporter{Review: usecase.Reviewer{Slots: new(usecase.QuerySlots), Store: ledger, Space: ledger.Space, Sources: []string{"client"}, Identity: state, Index: state, Witness: state}, Jobs: ledger, SigningKey: priv, MaxRecords: 5, Now: intake.Now}
	f := domain.Filter{Source: "client"}
	if _, err := x.Request(ctx, "owner", f); err != usecase.Pending {
		t.Fatal("unsigned export", err)
	}
	state.checkpoint = &domain.Checkpoint{Space: ledger.Space, Source: "client", Through: 1, Digest: receipt.Digest, Issued: now}
	state.visible = 0
	if _, err := x.Request(ctx, "owner", f); err != usecase.Pending {
		t.Fatal("missing index", err)
	}
	state.visible = 1
	request, err := x.Request(ctx, "owner", f)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Approve(ctx, "owner", request.ID); err != domain.Denied {
		t.Fatal("self approval", err)
	}
	if _, err := x.Download(ctx, "owner", request.ID); err != domain.Denied {
		t.Fatal("download before approval", err)
	}
	expired, err := x.Request(ctx, "owner", f)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Approve(ctx, "supervisor", expired.ID); err != nil {
		t.Fatal(err)
	}
	if err := x.Approve(ctx, "supervisor", request.ID); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"supervisor", "revoked", "other"} {
		if _, err := x.Download(ctx, token, request.ID); err != domain.Denied {
			t.Fatal("unauthorized download", err)
		}
	}
	state.visible = 0
	if _, err := x.Download(ctx, "owner", request.ID); err != usecase.Pending {
		t.Fatal("download incomplete", err)
	}
	state.visible = 2
	e.ID = "evt-43"
	if _, err := intake.Receive(ctx, e); err != nil {
		t.Fatal(err)
	}
	type result struct {
		item usecase.Bundle
		err  error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() { b, err := x.Download(ctx, "owner", request.ID); results <- result{b, err} }()
	}
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || b.err != domain.Denied || len(a.item.Records) != 1 || a.item.Records[0].Receipt != receipt || a.item.Manifest.Order.ApprovedBy.Subject != "supervisor" {
		t.Fatal("non-exclusive or shifted download", a.err, b.err)
	}
	manifest, _ := json.Marshal(a.item.Manifest)
	body, _ := json.Marshal(a.item.Records)
	digest := sha256.Sum256(body)
	if a.item.Manifest.Content != hex.EncodeToString(digest[:]) || !ed25519.Verify(pub, append([]byte("matrix/audit/export/v1\x00"), manifest...), a.item.Signature) {
		t.Fatal("bad signature")
	}
	now = now.Add(10 * time.Minute)
	if _, err := x.Download(ctx, "owner", expired.ID); err != domain.Denied {
		t.Fatal("expired download")
	}
}

func TestProjectionCutoverOnlyAfterCurrentVisiblePrefix(t *testing.T) {
	ctx := t.Context()
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 10, ConcurrentQueries: 2, MaxExport: 10, Revision: "trial", EventsPerDay: 10, MaxEventBytes: 1024, MaxPending: 8}
	l, admin := openWorkspace(t, plan)
	l.Authority.Route = "approved-route"
	if err := Provision(ctx, admin, l.Space, l.Pool.Config().ConnConfig.User, plan, l.Authority); err != nil {
		t.Fatal(err)
	}
	op := Operator{Admin: admin, Authority: l.Authority}
	decide := func(epoch int64, want string) {
		t.Helper()
		state, err := op.Relocate(ctx, l.Space, plan.Revision, epoch)
		if state != want || err != nil {
			t.Fatalf("route state=%s want=%s err=%v", state, want, err)
		}
	}
	read := func() domain.Route {
		r, err := l.Route(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	app := usecase.Intake{Store: l, Source: domain.Source{Space: l.Space, ID: "contracts", Actions: []string{"contract.approved"}}, Now: func() time.Time { return now }}
	write := func(id string) {
		if _, err := app.Receive(ctx, domain.Event{ID: id, OccurredAt: now.Format(time.RFC3339), Actor: "staff", Action: "contract.approved", Target: "contract", Outcome: "success", Correlation: "approval"}); err != nil {
			t.Fatal(err)
		}
	}
	write("evt-1")
	decide(3, "copying")
	first := read()
	if err := l.Reply(ctx, first, domain.ProjectionReply{Epoch: 3, Failed: true}); err != nil {
		t.Fatal(err)
	}
	decide(3, "aborted")
	decide(3, "aborted")
	decide(5, "copying")
	if err := l.Reply(ctx, first, domain.ProjectionReply{Epoch: 3, Count: 1}); err != domain.Conflict {
		t.Fatal("stale proof", err)
	}
	if _, err := l.Pool.Exec(ctx, "UPDATE "+namespace(l.Space)+".workspace SET projection_move=NULL"); err == nil {
		t.Fatal("runtime can reroute")
	}
	second := read()
	if err := l.Reply(ctx, second, domain.ProjectionReply{Epoch: 5, Count: 1}); err != nil {
		t.Fatal(err)
	}
	write("evt-2")
	decide(5, "copying")
	if err := l.Reply(ctx, second, domain.ProjectionReply{Epoch: 5, Count: 2}); err != nil {
		t.Fatal(err)
	}
	decide(5, "committed")
	write("evt-3")
	decide(5, "committed")
	stale := l
	stale.Authority.Route = ""
	if err := stale.Check(ctx, plan); err != domain.Denied {
		t.Fatal("old route reactivated", err)
	}
	if _, err := op.Relocate(ctx, l.Space, plan.Revision, 3); err == nil {
		t.Fatal("replayed old command")
	}
	if _, err := op.Relocate(ctx, l.Space, plan.Revision, 6); err == nil {
		t.Fatal("replaced committed route")
	}
	if rows, err := l.Records(ctx, "contracts"); err != nil || len(rows) != 3 {
		t.Fatal("lost evidence", err)
	}
}

func TestRegionalCutoverRequeuesTailEvenWhenSourceDeliveredIt(t *testing.T) {
	ctx := t.Context()
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 100, ConcurrentQueries: 2, Revision: "trial", EventsPerDay: 30, MaxEventBytes: 1024, MaxPending: 8}
	l, admin := openWorkspace(t, plan)
	l.Authority.Route, l.Authority.Stream = "regional-proof", "contracts"
	if err := Provision(ctx, admin, l.Space, l.Pool.Config().ConnConfig.User, plan, l.Authority); err != nil {
		t.Fatal(err)
	}
	op := Operator{Admin: admin, Authority: l.Authority}
	step := func(epoch int64, want string) domain.Route {
		t.Helper()
		if state, e := op.Relocate(ctx, l.Space, plan.Revision, epoch); e != nil || state != want {
			t.Fatalf("want %s got %s error %v", want, state, e)
		}
		route, e := l.Route(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return route
	}
	app := usecase.Intake{Store: l, Source: domain.Source{Space: l.Space, ID: "contracts", Actions: []string{"contract.approved"}}, Now: time.Now}
	write := func(id string) domain.Record {
		t.Helper()
		ev := domain.Event{ID: id, OccurredAt: time.Now().UTC().Format(time.RFC3339), Actor: "staff", Action: "contract.approved", Target: "circle", Outcome: "success", Correlation: "purchase"}
		receipt, e := app.Receive(ctx, ev)
		if e != nil {
			t.Fatal(e)
		}
		return domain.Record{Event: ev, Receipt: receipt}
	}
	op.Authority.Basis = fmt.Sprintf("%064d", 1)
	a := write("first")
	old := step(2, "copying")
	other := op
	other.Authority.Basis = fmt.Sprintf("%064d", 2)
	if _, err := other.Relocate(ctx, l.Space, plan.Revision, 2); err != domain.Denied {
		t.Fatal("changed price basis accepted on replay", err)
	}
	if err := l.Reply(ctx, old, domain.ProjectionReply{Epoch: 2, Count: 1, Digest: fmt.Sprintf("%064d", 0)}); err != nil {
		t.Fatal(err)
	}
	step(2, "aborted")
	r := step(3, "copying")
	if r.Barrier != 1 {
		t.Fatal("missing stable prefix")
	}
	b := write("second")
	for _, v := range []domain.Record{a, b} {
		if err := l.Confirm(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Reply(ctx, r, domain.ProjectionReply{Epoch: 3, Count: 1, Digest: a.Receipt.Digest}); err != nil {
		t.Fatal(err)
	}
	moved := step(3, "committed")
	if head, through, e := l.Progress(ctx, moved); head != 2 || through != 1 || e != nil {
		t.Fatal("cut not preserved", head, through, e)
	}
	if e := l.Confirm(ctx, b); e != domain.Conflict {
		t.Fatal("old delivery still active", e)
	}
	stale := l
	stale.Authority.Stream, stale.Authority.Route = "", ""
	if e := stale.Confirm(ctx, b); e != domain.Denied {
		t.Fatal("stale process acknowledged the tail", e)
	}
	if u, e := app.Usage(ctx); e != nil || u.ConfirmedThrough != 1 || u.Pending != 1 {
		t.Fatal("missing tail", u, e)
	}
	c := write("third")
	if e := l.AdvanceReplica(ctx, moved, domain.ProjectionReply{Epoch: 3, Count: 3, Digest: a.Receipt.Digest}); e != domain.Corrupt {
		t.Fatal("accepted wrong digest", e)
	}
	proof := domain.ProjectionReply{Epoch: 3, Count: 3, Digest: c.Receipt.Digest}
	for range 2 {
		if e := l.AdvanceReplica(ctx, moved, proof); e != nil {
			t.Fatal(e)
		}
	}
	if e := l.AdvanceReplica(ctx, moved, domain.ProjectionReply{Epoch: 3, Count: 2, Digest: b.Receipt.Digest}); e != domain.Conflict {
		t.Fatal("watermark reversed", e)
	}
	if u, e := app.Usage(ctx); e != nil || u.ConfirmedThrough != 3 || u.Pending != 0 || u.Accepted != 3 {
		t.Fatal("duplicate evidence or lag", u, e)
	}
	step(3, "committed")
}

func TestRecoveryPreservesOneCommittedPrefixAcrossSiteTerms(t *testing.T) {
	ctx := t.Context()
	plan := domain.Plan{RetentionDays: 30, Tier: "professional", Revision: "keep", EventsPerSecond: 512, EventsPerDay: 4096, ConcurrentQueries: 2, MaxEventBytes: 1024, MaxPending: 4096}
	l, _ := openRecoveryWorkspace(t, plan, fmt.Sprintf("%064d", 1))
	stale := l
	stale.Authority.Recovery = ""
	if stale.Check(ctx, plan) == nil {
		t.Fatal("unprotected runtime attached")
	}
	if _, err := stale.Active(ctx); err != domain.Denied {
		t.Fatal("legacy writer attached", err)
	}
	site := domain.Source{Space: l.Space, ID: "contracts", Actions: []string{"contract.approved"}}
	state, e := l.RecoveryState(ctx)
	if e != nil || state.Term != 1 || state.Through != 0 {
		t.Fatal("initial", e, state)
	}
	if e = l.Restore(ctx, site, 1, nil); e != nil {
		t.Fatal("readiness", e)
	}
	var prefix []domain.Record
	var head domain.Head
	for n := 1; n <= 3; n++ {
		ev := domain.Event{ID: fmt.Sprintf("signed-%d", n), OccurredAt: "2026-12-18T00:00:00Z", Actor: "clerk", Action: "contract.approved", Target: "invoice", Outcome: "success", Correlation: "invoice"}
		receipt, err := domain.Accept(site, plan, head, nil, ev, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		head.Sequence, head.Previous = receipt.Sequence, receipt.Digest
		prefix = append(prefix, domain.Record{Event: ev, Receipt: receipt})
	}
	wrong := site
	wrong.Space = "foreign"
	if e = l.Restore(ctx, wrong, 1, prefix); e != domain.Denied {
		t.Fatal("foreign stream")
	}
	tampered := append([]domain.Record{}, prefix...)
	tampered[1].Event.Actor = "other"
	if e = l.Restore(ctx, site, 1, tampered); e != domain.Corrupt {
		t.Fatal("broken chain", e)
	}
	if e = l.Restore(ctx, site, 1, prefix[:1]); e != nil {
		t.Fatal("replicate", e)
	}
	// PG committed, projection interrupted. Restart and repeat with the same queue.
	if e = l.Restore(ctx, site, 1, prefix[:1]); e != nil {
		t.Fatal("resume", e)
	}
	next := state
	next.Through = 1
	next.Digest = prefix[1].Receipt.Digest
	if e = l.Publish(ctx, site.ID, state, next); e != domain.Corrupt {
		t.Fatal("forged proof", e)
	}
	next.Digest = prefix[0].Receipt.Digest
	if e = l.Publish(ctx, site.ID, state, next); e != nil {
		t.Fatal("publish", e)
	}
	if e = l.Publish(ctx, site.ID, state, next); e != domain.Conflict {
		t.Fatal("lost fencing")
	}
	if e = l.Restore(ctx, site, 2, prefix); e != nil {
		t.Fatal("resume at survivor", e)
	}
	if e = l.Restore(ctx, site, 1, prefix); e != domain.Conflict {
		t.Fatal("stale receiver accepted")
	}
	if e = l.Restore(ctx, site, 2, prefix[:2]); e == nil {
		t.Fatal("erased unconfirmed tail")
	}
	proof := domain.ProjectionReply{Epoch: 1, Count: 3, Digest: head.Previous}
	if e = l.ConfirmSite(ctx, site.ID, proof); e != domain.Conflict {
		t.Fatal("stale ack")
	}
	proof.Epoch = 2
	if e = l.ConfirmSite(ctx, site.ID, proof); e != nil {
		t.Fatal("survivor ack", e)
	}
	if e = l.Restore(ctx, site, 3, prefix); e != nil {
		t.Fatal("return", e)
	}
	receipts, e := l.Records(ctx, site.ID)
	if e != nil || len(receipts) != len(prefix) {
		t.Fatal("retention", e)
	}
	u, e := (usecase.Intake{Store: l, Source: site, Now: time.Now}).Usage(ctx)
	if e != nil || u.Accepted != 3 || u.ConfirmedThrough != 3 || u.Pending != 0 {
		t.Fatal("replay charged twice", u, e)
	}
}

func TestDurableVoteReplayAndCommittedPrefix(t *testing.T) {
	ctx := t.Context()
	plan := domain.Plan{Segmented: true, RetentionDays: 30, Tier: "professional", Revision: "fixed", EventsPerSecond: 512, EventsPerDay: 32768, ConcurrentQueries: 2, MaxEventBytes: 1024, MaxPending: 4096}
	l, _ := openRecoveryWorkspace(t, plan, fmt.Sprintf("%064d", 3))
	a, e := l.OpenJournal(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if a != nil {
			a.Close()
		}
	}()
	if other, e := l.OpenJournal(ctx); e == nil {
		other.Close()
		t.Fatal("duplicate voter")
	}
	h := &pb.HardState{Commit: proto.Uint64(1), Term: proto.Uint64(2), Vote: proto.Uint64(2)}
	entry := func(n, term uint64) *pb.Entry { return &pb.Entry{Index: &n, Term: &term, Data: []byte{byte(term)}} }
	if e = a.Save(ctx, h, []*pb.Entry{entry(1, 1), entry(2, 2)}); e != nil {
		t.Fatal(e)
	}
	a.Close()
	a = nil
	session, stop := context.WithCancel(ctx)
	defer stop()
	b, e := l.OpenJournal(session)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	before, _, e := b.InitialState()
	if e != nil || !proto.Equal(h, before) {
		t.Fatal("vote lost", e)
	}
	next := &pb.HardState{Commit: proto.Uint64(2), Term: proto.Uint64(3), Vote: proto.Uint64(1)}
	if e = b.Save(ctx, next, []*pb.Entry{entry(1, 3)}); e != domain.Corrupt {
		t.Fatal("replaced committed entry", e)
	}
	if e = b.Save(ctx, next, []*pb.Entry{entry(2, 3)}); e != nil {
		t.Fatal(e)
	}
	page, e := b.Entries(1, 3, 1)
	if e != nil || len(page) != 1 || page[0].GetTerm() != 1 {
		t.Fatal("entry budget", e)
	}
	data, e := l.Committed(ctx, 0)
	if e != nil || len(data) != 1 || data[0] != 1 {
		t.Fatal("committed inbox", e)
	}
	src := domain.Source{Space: l.Space, ID: "src", Actions: []string{"approved"}}
	if e = l.ApplySegment(ctx, src, 1, nil); e != nil {
		t.Fatal(e)
	}
	if e = l.ApplySegment(ctx, src, 1, nil); e != domain.Conflict {
		t.Fatal("double apply", e)
	}

	// A restart between local commits and projection must leave the entire
	// suffix pending, without prematurely acknowledging either segment.
	next.Commit = proto.Uint64(3)
	if e = b.Save(ctx, next, []*pb.Entry{entry(3, 3)}); e != nil {
		t.Fatal(e)
	}
	var head domain.Head
	for i := 2; i <= 3; i++ {
		at := time.Now().UTC().Truncate(time.Microsecond)
		event := domain.Event{ID: fmt.Sprintf("approved-%d", i), OccurredAt: "2026-12-18T00:00:00Z", Actor: "clerk", Action: "approved", Target: "order", Outcome: "success", Correlation: "order"}
		receipt, err := domain.Accept(src, plan, head, nil, event, at)
		if err != nil {
			t.Fatal(err)
		}
		segment := &domain.Segment{At: at, Through: head.Sequence, Previous: head.Previous, Digest: receipt.Digest, Events: []domain.Event{event}}
		if e = l.ApplySegment(ctx, src, uint64(i), segment); e != nil {
			t.Fatal(e)
		}
		head.Include(receipt)
	}
	index, state, rows, e := l.Page(ctx, src.ID, -1)
	if e != nil || index != 3 || state.Through != 0 || len(rows) != 2 || rows[1].Receipt.Digest != head.Previous {
		t.Fatal("unpublished suffix", e)
	}
	proof := domain.ProjectionReply{Epoch: state.Term, Count: head.Sequence, Digest: head.Previous}
	if e = l.ConfirmSite(ctx, src.ID, proof); e != nil {
		t.Fatal(e)
	}
	_, state, rows, e = l.Page(ctx, src.ID, -1)
	if e != nil || state.Through != 2 || len(rows) != 0 {
		t.Fatal("group proof", e)
	}
	stop()
	if term, err := b.Term(3); err != nil || term != 3 {
		t.Fatal("interrupted term read during shutdown", term, err)
	}
	if items, err := b.Entries(1, 4, 4096); err != nil || len(items) != 3 {
		t.Fatal("interrupted entry read during shutdown", err)
	}
}
