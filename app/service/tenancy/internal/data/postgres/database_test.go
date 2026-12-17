package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/tenancy/internal/data/postgres"
	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
	"os"
	"testing"
	"time"
)

func TestPostgresEnterpriseLifecycle(t *testing.T) {
	ctx := t.Context()
	if os.Getenv("MATRIX_TENANCY_TEST_ADMIN_DSN") == "" {
		t.Skip("requires a disposable tenancy database")
	}
	admin := pool(t, ctx, "MATRIX_TENANCY_TEST_ADMIN_DSN")
	runtime := pool(t, ctx, "MATRIX_TENANCY_TEST_RUNTIME_DSN")
	for range 2 {
		if err := postgres.Provision(ctx, admin, "contract-co", "contract"); err != nil {
			t.Fatal(err)
		}
	}
	if err := postgres.Provision(ctx, admin, "alien", "contract"); !errors.Is(err, domain.Conflict) {
		t.Fatal("database rebound")
	}
	db := postgres.Database{Pool: runtime, Instance: "contract-co", Audience: "contract"}
	if err := db.Check(ctx); err != nil {
		t.Fatal(err)
	}
	foreign := db
	foreign.Audience = "other"
	if foreign.Check(ctx) == nil {
		t.Fatal("wrong application")
	}
	if _, err := runtime.Exec(ctx, "UPDATE tenancy.installation SET instance=instance"); err == nil {
		t.Fatal("runtime can change owner")
	}
	now := time.Now()
	svc := usecase.Service{DB: db, Instance: db.Instance, Audience: db.Audience, Now: func() time.Time { return now }, Retention: 24 * time.Hour}
	var tag [8]byte
	rand.Read(tag[:])
	a, b := "a"+hex.EncodeToString(tag[:]), "b"+hex.EncodeToString(tag[:])
	const password = "test-only-long-credential"
	sessions := map[string]string{}
	for _, id := range []string{a, b} {
		for range 2 {
			e, err := svc.Open(ctx, id, "企业")
			if err != nil || e.Version != 1 {
				t.Fatal("open", err)
			}
		}
		if _, err := svc.Open(ctx, id, "other"); !errors.Is(err, domain.Conflict) {
			t.Fatal("conflicting replay")
		}
		old, err := svc.Invite(ctx, id, "member")
		if err != nil {
			t.Fatal(err)
		}
		token, err := svc.Invite(ctx, id, "member")
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Accept(ctx, old, password); !errors.Is(err, domain.Denied) {
			t.Fatal("stale invitation", err)
		}
		joined := make(chan error, 2)
		for range 2 {
			go func() { joined <- svc.Accept(ctx, token, password) }()
		}
		success := 0
		for range 2 {
			if err := <-joined; err == nil {
				success++
			} else if !errors.Is(err, domain.Denied) {
				t.Fatal(err)
			}
		}
		if success != 1 {
			t.Fatal("invitation redeemed", success)
		}
		if _, err = svc.Invite(ctx, id, "member"); !errors.Is(err, domain.Conflict) {
			t.Fatal("re-enrolled")
		}
		session, err := svc.Login(ctx, id, "member", password)
		if err != nil {
			t.Fatal(err)
		}
		current, err := svc.Resolve(ctx, session)
		if err != nil || current.Enterprise != id || current.Audience != "contract" {
			t.Fatal("scope", err)
		}
		sessions[id] = session
	}
	if _, err := svc.Transition(ctx, a, domain.Pause, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Resolve(ctx, sessions[a]); !errors.Is(err, domain.Denied) {
		t.Fatal("paused session", err)
	}
	if _, err := svc.Resolve(ctx, sessions[b]); err != nil {
		t.Fatal("unrelated tenant blocked", err)
	}
	if _, err := svc.Transition(ctx, a, domain.Resume, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Resolve(ctx, sessions[a]); !errors.Is(err, domain.Denied) {
		t.Fatal("revived session", err)
	}
	for range 5 {
		if _, err := svc.Login(ctx, a, "member", "incorrect-password"); !errors.Is(err, domain.Denied) {
			t.Fatal("wrong password", err)
		}
	}
	if _, err := svc.Login(ctx, a, "member", password); !errors.Is(err, domain.Denied) {
		t.Fatal("attempts not persisted", err)
	}
	now = now.Add(2 * time.Minute)
	key, err := svc.Login(ctx, a, "member", password)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Revoke(ctx, a, "member"); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Resolve(ctx, key); !errors.Is(err, domain.Denied) {
		t.Fatal("revoked session", err)
	}
	if _, err = svc.Login(ctx, a, "member", password); !errors.Is(err, domain.Denied) {
		t.Fatal("revoked login", err)
	}
	if err = svc.Logout(ctx, sessions[b]); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Resolve(ctx, sessions[b]); !errors.Is(err, domain.Denied) {
		t.Fatal("logged out", err)
	}
	if _, err = svc.Transition(ctx, a, domain.Pause, 3); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Transition(ctx, a, domain.Exit, 4); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Transition(ctx, a, domain.Purge, 5); !errors.Is(err, domain.Conflict) {
		t.Fatal("early deletion")
	}
	now = now.Add(25 * time.Hour)
	if _, err = svc.Transition(ctx, a, domain.Purge, 5); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Open(ctx, a, "企业"); !errors.Is(err, domain.Conflict) {
		t.Fatal("resurrected enterprise")
	}
	var count int
	if err = runtime.QueryRow(ctx, "SELECT count(*) FROM tenancy.members WHERE enterprise=$1", a).Scan(&count); err != nil || count != 0 {
		t.Fatal("member retained", err)
	}
}

func pool(t *testing.T, ctx context.Context, key string) *pgxpool.Pool {
	t.Helper()
	if os.Getenv(key) == "" {
		t.Fatal("test database not configured")
	}
	p, err := pgxpool.New(ctx, os.Getenv(key))
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	t.Cleanup(p.Close)
	return p
}
