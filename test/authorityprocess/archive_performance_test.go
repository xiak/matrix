package authorityprocess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

type archiveRun struct {
	scope   archiveScope
	proofs  []json.RawMessage
	samples []time.Duration
}

func (r *archiveRun) order(ctx context.Context, id string, n int) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s := r.scope
	began := time.Now()
	if _, err := s.maker.Exec(ctx, "SELECT archive.propose($1,'normal','periodic',$2,'{}',0)", id, n); err != nil {
		return err
	}
	if _, err := s.reviewer.Exec(ctx, "SELECT archive.approve($1)", id); err != nil {
		return err
	}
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

// TestArchivePerformance times the public operator transaction through the
// first committed checkpoint observed by a separate login, including both
// storage sites. Database startup, compilation and restore are not samples.
func TestArchivePerformance(t *testing.T) {
	port := os.Getenv("MATRIX_ARCHIVE_TRIAL_PORT")
	if port == "" {
		t.Skip("requires the disposable archive performance pair")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		t.Fatal("invalid trial port")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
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
	defer admin.Close(ctx)
	assertPostgres18(t, ctx, admin)
	check(auditmigration.Verify(ctx, admin))
	root, dir := repositoryRoot(t), t.TempDir()
	schema, err := os.ReadFile(filepath.Join(root, "app/service/audit/internal/data/postgres/archive.sql"))
	check(err)
	_, err = admin.Exec(ctx, string(schema))
	check(err)
	first := openArchiveSite(t, ctx, root, dir, nil)
	second := openArchiveSite(t, ctx, root, t.TempDir(), nil)
	a, b := bindArchiveTenants(t, ctx, admin, dir, "east", "west", first, second, nil)
	start := archiveCandidate(t, ctx, first)
	runs := [2]archiveRun{{scope: a}, {scope: b}}
	for i := range runs {
		start(runs[i].scope, "publish")
		start(runs[i].scope, "follow")
		check(runs[i].order(ctx, "warm", 10))
	}
	time.Sleep(1200 * time.Millisecond)
	before := archiveCounters(t, ctx, admin)
	last := before
	for k := range archiveBursts {
		if k > 0 {
			time.Sleep(time.Second)
		}
		ready := make(chan struct{})
		done := make(chan error, len(runs))
		for i := range runs {
			go func() {
				<-ready
				done <- runs[i].burst(ctx, k)
			}()
		}
		close(ready)
		one, two := <-done, <-done
		check(errors.Join(one, two))
		current := archiveCounters(t, ctx, admin)
		if !last.sameStream(current) {
			t.Fatal("lost synchronous stream or reset WAL counters during burst", k)
		}
		last = current
	}
	time.Sleep(1200 * time.Millisecond)
	after := archiveCounters(t, ctx, admin)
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
	report("both", slices.Concat(runs[0].samples, runs[1].samples), 2*archiveOrders)
	for i, r := range runs {
		s := r.scope
		report(s.chain, r.samples, archiveOrders)
		var rows int
		check(s.agent.QueryRow(ctx, "SELECT count(*) FROM archive.checkpoints WHERE scope<>$1", s.alias).Scan(&rows))
		if rows != 0 {
			t.Fatal("foreign checkpoint visible")
		}
		out := filepath.Join(dir, s.alias+".jsonl")
		anchor := first.digest(r.proofs[len(r.proofs)-1])
		first.invoke(false, runs[1-i].scope.reader, first.doc(r.proofs), "-anchor", anchor)
		first.invoke(true, s.reader, first.doc(r.proofs), "-anchor", anchor, "-out", out)
		data, err := os.ReadFile(out)
		check(err)
		if verifyArchiveRecords(t, ctx, admin, s, data) != 10+4*archiveOrders {
			t.Fatal("short archive")
		}
		for _, site := range []archiveSite{first, second} {
			versions, err := site.clients[0].ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &site.buckets[i]})
			check(err)
			if aws.ToBool(versions.IsTruncated) || len(versions.DeleteMarkers) != 0 || len(versions.Versions) != 2*len(r.proofs) {
				t.Fatal("incomplete or unexpected object history")
			}
			seen := map[string]bool{}
			for _, v := range versions.Versions {
				key := aws.ToString(v.Key)
				if key == "" || seen[key] {
					t.Fatal("duplicate or unnamed version")
				}
				seen[key] = true
			}
		}
	}
}
