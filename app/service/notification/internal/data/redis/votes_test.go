package redis

import (
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	pb "go.etcd.io/raft/v3/raftpb"
)

// Only an isolated container created here is ever provisioned or restarted.
func TestRecoveryNeverRepurposesAnInstalledJournal(t *testing.T) {
	if os.Getenv("MATRIX_TEST_VOTES") != "1" {
		t.Skip("isolated Redis AOF trial")
	}
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	docker := func(args ...string) string {
		t.Helper()
		raw, e := exec.CommandContext(ctx, "docker", args...).Output()
		if e != nil {
			t.Fatal(args[0], e)
		}
		return strings.TrimSpace(string(raw))
	}
	key := rand.Text()
	id := docker("run", "--pull=never", "-d", "-p", "127.0.0.1::6379", "redis:7-alpine", "redis-server", "--appendonly", "yes", "--appendfsync", "always", "--requirepass", key)
	defer docker("rm", "-fv", id)
	open := func(db int) *redis.Client {
		c := redis.NewClient(&redis.Options{Addr: docker("port", id, "6379"), Password: key, DB: db})
		t.Cleanup(func() { c.Close() })
		for tries := 0; tries < 100; tries++ {
			if c.Ping(ctx).Err() == nil {
				return c
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("Redis unavailable")
		return nil
	}
	old := Journal{Client: open(0)}
	event := domain.Message{ID: "keep", Channel: "inbox", Kind: "audit.failure"}
	r, e := event.Accept(time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = old.Accept(ctx, "audit", r, 1); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenVotes(ctx, old.Client, "fresh/1", true); e != domain.Invalid {
		t.Fatal("overwrote installed outbox", e)
	}
	firstLease, e := old.Due(ctx, "audit", 1)
	if e != nil || len(firstLease) != 1 {
		t.Fatal("missing first lease", e)
	}
	firstClaim, e := old.Claim(ctx, "audit", firstLease[0])
	if e != nil || firstClaim.Reclaimed || firstClaim.Message != event {
		t.Fatal("invalid initial handoff", e)
	}
	c := open(1)
	if _, e = OpenVotes(ctx, c, "fresh/1", false); e != domain.Invalid {
		t.Fatal("silently created unknown voter")
	}
	v, e := OpenVotes(ctx, c, "fresh/1", true)
	if e != nil {
		t.Fatal(e)
	}
	if e = (Journal{Client: c}).Check(ctx); e != domain.Invalid {
		t.Fatal("silent downgrade")
	}
	if _, e = OpenVotes(ctx, c, "fresh/2", true); e != domain.Invalid {
		t.Fatal("voter identity reuse")
	}
	term, first, second := uint64(7), uint64(1), uint64(2)
	h := &pb.HardState{Term: &term, Vote: &first, Commit: &first}
	entry := &pb.Entry{Index: &first, Term: &term, Type: pb.EntryNormal.Enum(), Data: []byte("committed")}
	if e = v.Save(ctx, h, []*pb.Entry{entry, {Index: &second, Term: &term, Type: pb.EntryNormal.Enum(), Data: []byte("uncommitted")}}); e != nil {
		t.Fatal(e)
	}
	if e = v.Save(ctx, h, []*pb.Entry{entry}); e != domain.Invalid {
		t.Fatal("overwrote committed history")
	}
	docker("kill", id)
	docker("start", id)
	v, e = OpenVotes(ctx, open(1), "fresh/1", false)
	if e != nil {
		t.Fatal(e)
	}
	state, _, e := v.InitialState()
	if e != nil || state.GetTerm() != 7 || state.GetVote() != 1 || state.GetCommit() != 1 {
		t.Fatal("lost vote")
	}
	entries, e := v.Entries(1, 3, 0)
	if e != nil || len(entries) != 1 || string(entries[0].GetData()) != "committed" {
		t.Fatal("missing committed prefix")
	}
	old.Client = open(0)
	if e = old.Check(ctx); e != nil {
		t.Fatal(e)
	}
	saved, e := old.Get(ctx, "audit", event.ID)
	if e != nil || saved.Message != event || !saved.Accepted.Equal(r.Accepted) {
		t.Fatal("installed receipt changed")
	}
	// The channel may have committed just before the crash. Move only
	// this isolated lease's deadline instead of sleeping twenty seconds.
	if e = old.Client.Do(ctx, "ZADD", prefix("audit")+"due", "XX", 0, event.ID).Err(); e != nil {
		t.Fatal(e)
	}
	renewed, e := old.Due(ctx, "audit", 1)
	if e != nil || len(renewed) != 1 {
		t.Fatal("lease not recovered", e)
	}
	reclaimed, e := old.Claim(ctx, "audit", renewed[0])
	if e != nil || !reclaimed.Reclaimed || reclaimed.Message != event {
		t.Fatal("missing handoff uncertainty", e)
	}
	finished, _, e := reclaimed.Finish(time.Now(), true)
	if e != nil || old.Save(ctx, "audit", reclaimed, finished, 0) != nil {
		t.Fatal("failed to finalize reclaimed handoff")
	}
	if pending, e := old.Due(ctx, "audit", 1); e != nil || len(pending) != 0 {
		t.Fatal("reissued terminal receipt")
	}
}
