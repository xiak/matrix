package authorityprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"

	auditmigration "github.com/xiak/matrix/app/service/audit/migration"
)

const (
	archiveBursts    = 3
	archiveBurstSize = 40
	archiveOrders    = archiveBursts * archiveBurstSize
)

type archiveLatency struct{ Median, P95, P99, Max time.Duration }

func archiveBudget(samples []time.Duration, expected int) (archiveLatency, error) {
	if len(samples) != expected || expected < 100 {
		return archiveLatency{}, errors.New("incomplete archive samples")
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	rank := func(p int) time.Duration { return sorted[(len(sorted)*p+99)/100-1] }
	q := archiveLatency{rank(50), rank(95), rank(99), rank(100)}
	if sorted[0] <= 0 || q.P95 > 130*time.Millisecond || q.P99 > 250*time.Millisecond || q.Max > time.Second {
		return q, errors.New("archive latency outside budget")
	}
	return q, nil
}

func TestArchiveLatencyBudget(t *testing.T) {
	base := make([]time.Duration, archiveOrders)
	for i := range base {
		base[i] = time.Duration(i+1) * time.Millisecond
	}
	if q, e := archiveBudget(base, archiveOrders); e != nil || q.P99 != 119*time.Millisecond || q.P95 != 114*time.Millisecond {
		t.Fatal(q, e)
	}
	for _, test := range []struct {
		count int
		ms    int
	}{{7, 131}, {2, 251}, {1, 1001}, {1, 0}} {
		sample := slices.Clone(base)
		for i := range test.count {
			sample[i] = time.Duration(test.ms) * time.Millisecond
		}
		if _, e := archiveBudget(sample, archiveOrders); e == nil {
			t.Fatal("accepted regression", test)
		}
	}
	if _, e := archiveBudget(base[1:], archiveOrders); e == nil {
		t.Fatal("accepted missing order")
	}
}

// PostgreSQL reports cumulative counters asynchronously. Sample only outside
// the timed bursts and reject any change to the synchronous replica or resets.
type archiveIO struct {
	peer  int
	since time.Time
	syncs int64
}

func (baseline archiveIO) sameStream(next archiveIO) bool {
	return baseline.peer == next.peer && baseline.since.Equal(next.since) && next.syncs >= baseline.syncs
}

func (baseline archiveIO) cost(after archiveIO, orders int) (float64, bool) {
	if orders <= 0 || !baseline.sameStream(after) {
		return 0, false
	}
	perOrder := float64(after.syncs-baseline.syncs) / float64(orders)
	return perOrder, perOrder > 0 && perOrder <= 5.5
}

func TestArchiveLatencyBudgetRequiresStableWALCounters(t *testing.T) {
	before := archiveIO{peer: 7, since: time.Unix(10, 0), syncs: 100}
	edge := before
	edge.syncs += 1320
	if cost, ok := before.cost(edge, 240); !ok || cost != 5.5 {
		t.Fatal(cost, ok)
	}
	for _, v := range []archiveIO{before, {7, before.since, 1421}, {7, before.since, 90}, {8, before.since, 1300}, {7, time.Unix(11, 0), 1300}} {
		if _, ok := before.cost(v, 240); ok {
			t.Fatal("accepted missing, reset or excessive WAL cost", v)
		}
	}
}

func archiveCounters(t *testing.T, ctx context.Context, c *pgx.Conn) archiveIO {
	t.Helper()
	var v archiveIO
	err := c.QueryRow(ctx, `SELECT r.pid, i.stats_reset, i.fsyncs
 FROM pg_stat_replication r CROSS JOIN pg_stat_io i
 WHERE r.application_name='peer' AND r.state='streaming' AND r.sync_state='sync'
 AND current_setting('synchronous_standby_names')='peer'
 AND current_setting('synchronous_commit')='remote_apply'
 AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
 AND i.backend_type='client backend' AND i.object='wal' AND i.context='normal'`).Scan(&v.peer, &v.since, &v.syncs)
	if err != nil {
		t.Fatalf("strict remote_apply stream or WAL stats unavailable: %v", err)
	}
	return v
}

// A failed attempt, a missing frame or a drop makes the tail unknowable.
// There is one private diagnostic pipe per signer. Exclude only its warm-up.
func archiveSigningSamples(log *bytes.Buffer, count int) (map[string][]time.Duration, error) {
	dec := json.NewDecoder(log)
	samples := map[string][]time.Duration{"sign": nil, "claim_commit": nil, "intent": nil, "checkpoint": nil, "publication_wait": nil, "discovery_and_proof": nil}
	for {
		var event struct {
			Role    string
			Success bool
			Dropped *uint64
			US      int64            `json:"elapsed_us"`
			Stages  map[string]int64 `json:"stages_us"`
		}
		err := dec.Decode(&event)
		if err == io.EOF {
			break
		}
		if err != nil || event.Role != "sign" || !event.Success || event.Dropped == nil || *event.Dropped != 0 || event.US <= 0 || event.US > int64(time.Hour/time.Microsecond) {
			return nil, errors.New("invalid or incomplete archive signing measurement")
		}
		for name := range samples {
			us, present := event.Stages[name]
			switch name {
			case "sign":
				us, present = event.US, true
			case "discovery_and_proof":
				// The pipelined join is charged to proof. Include the
				// non-overlapped discovery time for a comparable total.
				find, listed := event.Stages["discovery"]
				read, proved := event.Stages["proof"]
				present = listed && proved && find >= 0 && read >= 0 && find <= event.US && read <= event.US
				us = find + read
			}
			if !present || us < 0 || us > event.US {
				return nil, fmt.Errorf("invalid signing stage %s", name)
			}
			samples[name] = append(samples[name], time.Duration(us)*time.Microsecond)
		}
	}
	if count < 1 || len(samples["sign"]) != count+1 {
		return nil, errors.New("unexpected archive signing sample count")
	}
	for name, values := range samples {
		samples[name] = values[1:]
	}
	return samples, nil
}

func TestArchiveSigningSamplesRequireCompleteSuccessfulAttempts(t *testing.T) {
	const valid = `{"role":"sign","success":true,"dropped":0,"elapsed_us":%d,"stages_us":{"claim_commit":2,"intent":6,"checkpoint":7,"publication_wait":%d,"discovery":3,"proof":8}}`
	warm, good := fmt.Sprintf(valid, 987, 20), fmt.Sprintf(valid, 321, 54)
	if got, e := archiveSigningSamples(bytes.NewBufferString(warm+good), 1); e != nil || !slices.Equal(got["sign"], []time.Duration{321 * time.Microsecond}) || !slices.Equal(got["publication_wait"], []time.Duration{54 * time.Microsecond}) || !slices.Equal(got["discovery_and_proof"], []time.Duration{11 * time.Microsecond}) {
		t.Fatal(got, e)
	}
	for _, bad := range []string{"", good + good, good + "{", fmt.Sprintf(valid, 0, 1), fmt.Sprintf(valid, 321, 322), fmt.Sprintf(valid, 321, -1),
		strings.Replace(good, "sign", "publish", 1), strings.Replace(good, "true", "false", 1),
		strings.Replace(good, `"dropped":0`, `"dropped":1`, 1), strings.Replace(good, `"dropped":0,`, "", 1),
		strings.Replace(good, `"checkpoint":7,`, "", 1),
		strings.Replace(good, `"discovery":3,`, "", 1), strings.Replace(good, `"proof":8`, `"proof":320`, 1),
	} {
		if _, e := archiveSigningSamples(bytes.NewBufferString(warm+bad), 1); e == nil {
			t.Fatal("accepted incomplete trace", bad)
		}
	}
}

type archiveRun struct {
	scope   archiveScope
	proofs  []json.RawMessage
	samples []time.Duration
}

func (r *archiveRun) order(ctx context.Context, id string, n int) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	began := time.Now()
	if err := r.approve(ctx, id, n); err != nil {
		return err
	}
	return r.observe(ctx, id, began)
}

func (r *archiveRun) approve(ctx context.Context, id string, n int) error {
	s := r.scope
	if _, err := s.maker.Exec(ctx, "SELECT archive.propose($1,'normal','periodic',$2,'{}',0)", id, n); err != nil {
		return err
	}
	_, err := s.reviewer.Exec(ctx, "SELECT archive.approve($1)", id)
	return err
}

func (r *archiveRun) observe(ctx context.Context, id string, began time.Time) error {
	s := r.scope
	for {
		var raw []byte
		var seq int
		err := s.agent.QueryRow(ctx, "SELECT sequence,receipt FROM archive.checkpoints WHERE id=$1", id).Scan(&seq, &raw)
		if err == pgx.ErrNoRows {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err != nil {
			return err
		}
		if seq != len(r.proofs)+1 {
			return errors.New("lost, repeated or foreign checkpoint")
		}
		if id != "warm" {
			r.samples = append(r.samples, time.Since(began))
		}
		r.proofs = append(r.proofs, raw)
		return nil
	}
}

func (r *archiveRun) burst(ctx context.Context, index int) error {
	for i := range archiveBurstSize {
		if err := r.order(ctx, fmt.Sprintf("burst%dorder%d", index, i), 4); err != nil {
			return err
		}
	}
	return nil
}

type archiveTrial struct {
	ctx           context.Context
	admin         *pgx.Conn
	first, second archiveSite
	runs          [2]archiveRun
	begin         time.Time
}

func archivePairBurst(ctx context.Context, runs *[2]archiveRun, index int) error {
	ready := make(chan struct{})
	done := make(chan error, len(runs))
	for i := range runs {
		go func() {
			<-ready
			done <- runs[i].burst(ctx, index)
		}()
	}
	close(ready)
	return errors.Join(<-done, <-done)
}

func openArchiveTrial(t *testing.T) archiveTrial {
	t.Helper()
	port := os.Getenv("MATRIX_ARCHIVE_TRIAL_PORT")
	if port == "" {
		t.Skip("requires the disposable archive performance pair")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		t.Fatal("invalid trial port")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	t.Cleanup(cancel)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://postgres@127.0.0.1:%d/matrix_authority_archive_trial?sslmode=disable", n))
	check(err)
	cfg.Password = os.Getenv("MATRIX_ARCHIVE_TRIAL_PASSWORD")
	admin, err := pgx.ConnectConfig(ctx, cfg)
	check(err)
	t.Cleanup(func() { admin.Close(context.Background()) })
	assertPostgres18(t, ctx, admin)
	check(auditmigration.Verify(ctx, admin))
	root, dir := repositoryRoot(t), t.TempDir()
	schema, err := os.ReadFile(filepath.Join(root, "app/service/audit/internal/data/postgres/archive.sql"))
	check(err)
	_, err = admin.Exec(ctx, string(schema))
	check(err)
	begin := time.Now()
	left := launchArchiveSite(t, ctx, root, dir, nil)
	right := launchArchiveSite(t, ctx, root, t.TempDir(), nil)
	first, second := left(), right()
	t.Logf("archive paired provisioning elapsed=%v", time.Since(begin))
	a, b := bindArchiveTenants(t, ctx, admin, dir, "east", "west", first, second, nil)
	return archiveTrial{ctx, admin, first, second, [2]archiveRun{{scope: a}, {scope: b}}, begin}
}

// TestArchivePerformance times the public operator transaction through the
// first committed checkpoint observed by a separate login, including both
// storage sites. Database startup, compilation and restore are not samples.
func TestArchivePerformance(t *testing.T) {
	trial := openArchiveTrial(t)
	ctx, admin, runs := trial.ctx, trial.admin, trial.runs
	first, second, begin := trial.first, trial.second, trial.begin
	check := first.check
	signing := map[string]*bytes.Buffer{}
	var stopSigners []func()
	start := archiveCandidate(t, ctx, first, signing)
	listings := func() uint64 { return first.listings.Load() + second.listings.Load() }
	for i := range runs {
		start(runs[i].scope, "publish")
		stopSigners = append(stopSigners, start(runs[i].scope, "follow"))
		initial, cold := listings(), time.Now()
		check(runs[i].order(ctx, "warm", 10))
		elapsed, requests := time.Since(cold), listings()-initial
		t.Logf("archive cold %s elapsed=%v listings=%d since_launch=%v", runs[i].scope.chain, elapsed, requests, time.Since(begin))
		// A cold order must finish within the first site attempt. Do not
		// let excluded warm-up hide a timeout or a version-listing storm.
		if elapsed >= 8*time.Second || requests == 0 || requests > 64 {
			t.Error("cold archive outside publication budget")
		}
	}
	time.Sleep(1200 * time.Millisecond)
	initial := listings()
	before := archiveCounters(t, ctx, admin)
	last := before
	for k := range archiveBursts {
		if k > 0 {
			time.Sleep(time.Second)
		}
		check(archivePairBurst(ctx, &runs, k))
		current := archiveCounters(t, ctx, admin)
		if !last.sameStream(current) {
			t.Fatal("lost synchronous stream or reset WAL counters during burst", k)
		}
		last = current
	}
	time.Sleep(1200 * time.Millisecond)
	after := archiveCounters(t, ctx, admin)
	queries := listings() - initial
	t.Logf("archive steady listings=%d", queries)
	// Two objects, two sites, independent publisher and signer. Allow
	// one additional lookup per order on average for delayed visibility.
	if queries == 0 || queries > uint64(9*len(runs)*archiveOrders) {
		t.Error("unbounded or missing version discovery")
	}
	perOrder, within := before.cost(after, len(runs)*archiveOrders)
	t.Logf("archive WAL client fsyncs=%d per order=%.3f", after.syncs-before.syncs, perOrder)
	if !last.sameStream(after) || !within {
		t.Error("replica or statistics changed, or WAL client fsyncs exceeded 5.5 per order")
	}
	report := func(label string, samples []time.Duration, expected int) {
		q, e := archiveBudget(samples, expected)
		t.Logf("archive %s n=%d p50=%v p95=%v p99=%v max=%v", label, len(samples), q.Median, q.P95, q.P99, q.Max)
		if e != nil {
			t.Error(label, e)
		}
	}

	// Drain each pipe before inspecting it. No diagnostics enter the order loop.
	for _, stop := range stopSigners {
		stop()
	}
	combined := map[string][]time.Duration{}
	for i := range runs {
		s := runs[i].scope
		samples, err := archiveSigningSamples(signing[s.alias], archiveOrders)
		check(err)
		report("sign "+s.chain, samples["sign"], archiveOrders)
		for name, values := range samples {
			combined[name] = append(combined[name], values...)
		}
	}
	for _, name := range []string{"sign", "claim_commit", "intent", "checkpoint", "publication_wait", "discovery_and_proof"} {
		report(name+" both", combined[name], 2*archiveOrders)
	}
	report("both", slices.Concat(runs[0].samples, runs[1].samples), 2*archiveOrders)
	for i, r := range runs {
		s := r.scope
		report(s.chain, r.samples, archiveOrders)
		trial.verify(t, r, runs[1-i].scope)
		for _, site := range []archiveSite{first, second} {
			if len(archiveVersions(t, ctx, site, i)) != 2*len(r.proofs) {
				t.Fatal("incomplete or unexpected object history")
			}
		}
	}
}

func (trial archiveTrial) verify(t *testing.T, r archiveRun, other archiveScope) {
	t.Helper()
	first, ctx, admin, s := trial.first, trial.ctx, trial.admin, r.scope
	check := first.check
	var rows int
	check(s.agent.QueryRow(ctx, "SELECT count(*) FROM archive.checkpoints WHERE scope<>$1", s.alias).Scan(&rows))
	if rows != 0 {
		t.Fatal("foreign checkpoint visible")
	}
	check(s.agent.QueryRow(ctx, "SELECT count(*) FROM archive.checkpoints WHERE scope=$1", s.alias).Scan(&rows))
	if rows != len(r.proofs) {
		t.Fatal("lost or duplicate checkpoint")
	}
	out := filepath.Join(t.TempDir(), s.alias+".jsonl")
	anchor := first.digest(r.proofs[len(r.proofs)-1])
	first.invoke(false, other.reader, first.doc(r.proofs), "-anchor", anchor)
	first.invoke(true, s.reader, first.doc(r.proofs), "-anchor", anchor, "-out", out)
	data, err := os.ReadFile(out)
	check(err)
	if verifyArchiveRecords(t, ctx, admin, s, data) != 10+4*archiveOrders {
		t.Fatal("short archive")
	}

}

func archiveVersions(t *testing.T, ctx context.Context, site archiveSite, index int) map[string]string {
	t.Helper()
	versions, err := site.clients[0].ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &site.buckets[index]})
	site.check(err)
	if aws.ToBool(versions.IsTruncated) || len(versions.DeleteMarkers) != 0 {
		t.Fatal("ambiguous archive history")
	}
	seen := map[string]string{}
	for _, v := range versions.Versions {
		key, id := aws.ToString(v.Key), aws.ToString(v.VersionId)
		if key == "" || id == "" || id == "null" || seen[key] != "" {
			t.Fatal("duplicate or unnamed version")
		}
		seen[key] = id
	}
	return seen
}

// Both S3 PUTs have succeeded but the publisher has not received either
// reply. Resume from only the durable intent and a single surviving site.
func TestArchivePublicationRecovery(t *testing.T) {
	trial := openArchiveTrial(t)
	ctx, first, second := trial.ctx, trial.first, trial.second
	check := first.check
	before := archiveCounters(t, ctx, trial.admin)
	start := archiveCandidate(t, ctx, first, nil)
	a, b := &trial.runs[0], &trial.runs[1]
	publish, sign := start(a.scope, "publish"), start(a.scope, "follow")
	check(a.order(ctx, "warm", 10))
	publish()
	const interrupted = "interrupted"
	check(a.approve(ctx, interrupted, 4*archiveOrders))
	// Stop the signer only after the exact random ciphertext is durable.
	for deadline := time.Now().Add(10 * time.Second); ; {
		var pending bool
		check(trial.admin.QueryRow(ctx, "SELECT job IS NOT DISTINCT FROM $2 AND pending IS NOT NULL FROM archive.progress WHERE scope=$1", a.scope.alias, interrupted).Scan(&pending))
		if pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing interrupted intent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sign()
	sites := [2]archiveSite{first, second}
	for _, site := range sites {
		site.block.Store(true)
		t.Cleanup(func() { close(site.release) })
	}
	publish = start(a.scope, "publish")
	for _, site := range sites {
		select {
		case <-site.writing:
		case <-time.After(10 * time.Second):
			t.Fatal("missed acknowledged PUT")
		}
	}
	publish()
	var existing [2]map[string]string
	for i, site := range sites {
		site.release <- struct{}{}
		existing[i] = archiveVersions(t, ctx, site, 0)
		if len(existing[i]) != 3 {
			t.Fatal("expected exactly one unconfirmed data version per site")
		}
	}
	second.compose("stop", "-t", "2", "retention", "seaweed")
	began := time.Now()
	start(a.scope, "publish")
	start(a.scope, "follow")
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	check(a.observe(wait, interrupted, began))
	t.Logf("archive recovery interrupted to checkpoint=%v", time.Since(began))
	start(b.scope, "publish")
	start(b.scope, "follow")
	check(b.order(ctx, "offline", 10+4*archiveOrders))
	trial.verify(t, *a, b.scope)
	trial.verify(t, *b, a.scope)

	began = time.Now()
	second.start()
	ready := time.Since(began)
	for len(archiveVersions(t, ctx, second, 0)) != 4 || len(archiveVersions(t, ctx, second, 1)) != 2 {
		if time.Since(began) > 90*time.Second {
			t.Fatal("repair did not converge")
		}
		time.Sleep(100 * time.Millisecond)
	}
	caught := time.Since(began)
	if caught > 90*time.Second {
		t.Fatal("recovery exceeded catch-up budget")
	}
	t.Logf("archive recovery restart=%v through_catchup=%v", ready, caught)
	for i, site := range sites {
		versions := archiveVersions(t, ctx, site, 0)
		if len(versions) != 4 || len(archiveVersions(t, ctx, site, 1)) != 2 {
			t.Fatal("lost or repeated publication")
		}
		for key, id := range existing[i] {
			if versions[key] != id {
				t.Fatal("rewrote a committed or interrupted version")
			}
		}
	}
	// A repaired copy must stand alone, including the newly sealed manifest.
	first.compose("stop", "-t", "2", "retention", "seaweed")
	trial.verify(t, *a, b.scope)
	trial.verify(t, *b, a.scope)
	if !before.sameStream(archiveCounters(t, ctx, trial.admin)) {
		t.Fatal("lost synchronous stream during recovery")
	}
}

// A complete prefix must remain unchanged while only the missing suffix
// is copied. Time the first real conditional creation separately from
// Compose readiness and full visibility, then restore without the source.
func TestArchiveIncrementalCatchUp(t *testing.T) {
	trial := openArchiveTrial(t)
	ctx, first, second := trial.ctx, trial.first, trial.second
	check := first.check
	before := archiveCounters(t, ctx, trial.admin)
	start := archiveCandidate(t, ctx, first, nil)
	for i := range trial.runs {
		r := &trial.runs[i]
		start(r.scope, "publish")
		start(r.scope, "follow")
		check(r.order(ctx, "warm", 10))
	}
	check(archivePairBurst(ctx, &trial.runs, 0))
	var original [2][2]map[string]string
	for i := range trial.runs {
		original[1][i] = archiveVersions(t, ctx, second, i)
		if len(original[1][i]) != 2*(1+archiveBurstSize) {
			t.Fatal("incomplete initial prefix")
		}
	}
	second.compose("stop", "-t", "2", "retention", "seaweed")
	for k := 1; k < archiveBursts; k++ {
		check(archivePairBurst(ctx, &trial.runs, k))
	}
	const total = 2 * (1 + archiveOrders)
	for i := range trial.runs {
		original[0][i] = archiveVersions(t, ctx, first, i)
		if len(original[0][i]) != total {
			t.Fatal("incomplete survivor")
		}
	}
	second.firstPut.Store(nil)
	began := time.Now()
	second.start()
	ready := time.Since(began)
	for len(archiveVersions(t, ctx, second, 0)) != total || len(archiveVersions(t, ctx, second, 1)) != total {
		if time.Since(began) >= 90*time.Second {
			t.Fatal("incremental catch-up exceeded recovery budget")
		}
		time.Sleep(100 * time.Millisecond)
	}
	elapsed, put := time.Since(began), second.firstPut.Load()
	if put == nil || put.Before(began) || elapsed > 90*time.Second {
		t.Fatal("missing successful repair PUT or late recovery")
	}
	t.Logf("archive incremental versions=%d ready=%v first_put=%v drain=%v through_catchup=%v", 4*(archiveOrders-archiveBurstSize), ready, put.Sub(began), elapsed-put.Sub(began), elapsed)
	for j, site := range []archiveSite{first, second} {
		for i := range trial.runs {
			got := archiveVersions(t, ctx, site, i)
			if len(got) != total {
				t.Fatal("unexpected repaired object history")
			}
			for key, id := range original[j][i] {
				if got[key] != id {
					t.Fatal("rewrote an existing version")
				}
			}
		}
	}
	first.compose("stop", "-t", "2", "retention", "seaweed")
	for i, r := range trial.runs {
		trial.verify(t, r, trial.runs[1-i].scope)
	}
	if !before.sameStream(archiveCounters(t, ctx, trial.admin)) {
		t.Fatal("lost synchronous stream during incremental catch-up")
	}
}
