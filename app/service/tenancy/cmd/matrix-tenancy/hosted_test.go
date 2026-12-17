package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
	"github.com/xiak/matrix/test/saashosting"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedv1 "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localpostgres"
	"github.com/xiak/matrix/app/service/tenancy/internal/data/postgres"
)

func uniqueValue(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// TestHostedTenancy exercises the real managed PostgreSQL and application
// hosting execution adapters on Docker Desktop. No control-plane identity or
// pre-existing database is used by the fixture.
func TestHostedTenancy(t *testing.T) {
	image := os.Getenv("MATRIX_TENANCY_HOSTED_IMAGE_ID")
	if image == "" {
		t.Skip("requires disposable Docker Desktop and an offline tenancy image")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	team := "tenancy-team-" + uniqueValue(6)
	root := t.TempDir()
	executor := compose.NewLocalRuntime()
	adminPassword := uniqueValue(32)
	provider, err := localpostgres.New(localpostgres.Config{Root: root, ImageID: "sha256:3a82e1f56c8f0f5616a11103ac3d47e632c3938698946a7ad26da0df1334744a", Runtime: executor, NewSecret: func() ([]byte, error) { return []byte(adminPassword), nil }})
	if err != nil {
		t.Fatal(err)
	}
	create := adapterv1.ProvisionRequest{TenantID: team, InstallationID: "db-" + uniqueValue(6), OperationID: "operation-open", OfferingID: managedv1.PostgreSQLOfferingID, EngineVersion: "18", RegionID: "local-primary",
		QuotaShape: managedv1.QuotaShape{ID: "pg-small", DisplayName: "开发型", CPUMillicores: 500, MemoryMiB: 1024, StorageGiB: 10}}
	pg, err := provider.Ensure(ctx, create)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := provider.Delete(ctx, adapterv1.DeprovisionRequest{TenantID: team, InstallationID: create.InstallationID, OperationID: "operation-stop-pg", OfferingID: create.OfferingID, EngineVersion: create.EngineVersion, RegionID: create.RegionID}); err != nil {
			t.Errorf("drop disposable database: %v", err)
		}
	}()
	dsn := url.URL{Scheme: "postgresql", Host: pg.Endpoint, Path: "/service", User: url.UserPassword("matrix_service", adminPassword), RawQuery: "sslmode=disable"}
	admin, err := pgxpool.New(ctx, dsn.String())
	if err != nil {
		t.Fatal("cannot connect managed PostgreSQL")
	}
	defer admin.Close()
	userPassword := uniqueValue(32)
	if _, err = admin.Exec(ctx, "CREATE ROLE tenancy_runtime LOGIN PASSWORD '"+userPassword+"'"); err != nil {
		t.Fatal("create product login failed")
	}
	if err = postgres.Provision(ctx, admin, "acceptance-hosted", "contract", domain.Plan{}); err != nil {
		t.Fatal(err)
	}
	t.Log("PG 18 provisioned, deployment and runtime roles separated")
	_, port, err := net.SplitHostPort(pg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	dsn.User = url.UserPassword("tenancy_runtime", userPassword)
	verifyRecovery(t, ctx, admin, dsn.String(), create.InstallationID)
	dsn.Host = net.JoinHostPort("host.docker.internal", port)
	creds, _ := json.Marshal(map[string]string{"operator": uniqueValue(32), "application": uniqueValue(32)})
	files := map[string][]byte{"db": []byte(dsn.String()), "auth": creds}
	for name, key := range map[string]string{"cert": "MATRIX_TENANCY_TLS_CERT_FILE", "private": "MATRIX_TENANCY_TLS_KEY_FILE"} {
		files[name], err = os.ReadFile(os.Getenv(key))
		if err != nil {
			t.Fatal(err)
		}
	}
	saashosting.Exercise(t, ctx, team, image, map[string]string{"MATRIX_TENANCY_INSTANCE": "acceptance-hosted", "MATRIX_TENANCY_AUDIENCE": "contract", "MATRIX_TENANCY_RETENTION_HOURS": "24", "MATRIX_TENANCY_LISTEN_ADDRESS": ":8443"}, files, func(base, secrets string) {
		browser := exec.CommandContext(ctx, "node", "browser.mjs", base, filepath.Join(secrets, "secret-auth", "version-0001"), os.Getenv("MATRIX_PLAYWRIGHT"))
		browser.Env = append(os.Environ(), "CLOSE_DISPOSABLE_TENANCY=acceptance-hosted")
		browser.Stdout = os.Stdout
		browser.Stderr = os.Stderr
		if err := browser.Run(); err != nil {
			t.Fatal(err)
		}

	})
	var retained bool
	if err := admin.QueryRow(ctx, `SELECT closed_at IS NOT NULL AND (SELECT count(*) FROM tenancy.enterprises)=3 AND (SELECT count(*) FROM tenancy.members)=3 AND NOT EXISTS (SELECT FROM tenancy.sessions) FROM tenancy.installation`).Scan(&retained); err != nil || !retained {
		t.Fatal("stopping application failed to preserve retained records or revoke sessions")
	}
	if _, err := provider.Ensure(ctx, create); err != nil {
		t.Fatal("database lifecycle affected by application exit")
	}
	t.Log("application stopped, independent managed PostgreSQL remains usable and data retained")
}

// Restore a real pre-revocation base backup into a separate PostgreSQL
// process. Never admit traffic on a stale snapshot. Wait for the latest
// trusted WAL position before verifying the recovered authorization state.
func verifyRecovery(t *testing.T, ctx context.Context, admin *pgxpool.Pool, dsn, id string) {
	t.Helper()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("runtime connection")
	}
	defer pool.Close()
	db := postgres.Database{Pool: pool, Instance: "acceptance-hosted", Audience: "contract"}
	s := usecase.Service{DB: db, Instance: db.Instance, Audience: db.Audience, Now: time.Now, Retention: time.Hour}
	if _, err = s.Open(ctx, "recovery", "Recovery"); err != nil {
		t.Fatal(err)
	}
	invite, err := s.Invite(ctx, "recovery", "member")
	if err != nil {
		t.Fatal(err)
	}
	password := uniqueValue(16)
	if err = s.Accept(ctx, invite, password); err != nil {
		t.Fatal(err)
	}
	old, err := s.Login(ctx, "recovery", "member", password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Resolve(ctx, old); err != nil {
		t.Fatal(err)
	}
	source := saashosting.Docker(t, "ps", "--filter", "label=com.xiak.matrix.managedservice.installation="+id, "--filter", "label=com.xiak.matrix.role=managed-postgresql", "-q")
	if !regexp.MustCompile("^[a-f0-9]{12}$").MatchString(source) {
		t.Fatal("expected one test database")
	}
	image := saashosting.Docker(t, "inspect", "--format", "{{.Image}}", source)
	peer := saashosting.Docker(t, "run", "--rm", "--detach", "--network", "container:"+source, "--user", "postgres", "--tmpfs", "/restore:rw,mode=0700,uid=999,gid=999,size=256m", "--entrypoint", "sleep", image, "360")
	defer saashosting.Docker(t, "stop", "--time", "1", peer)
	run := func(args ...string) string { return saashosting.Docker(t, append([]string{"exec", peer}, args...)...) }
	run("pg_basebackup", "-h", "127.0.0.1", "-U", "matrix_service", "-p", "5432", "-D", "/restore/base", "-X", "stream", "-R", "--checkpoint=fast", "--no-password")
	t.Log("base backup captured with an active session")
	if err = s.Revoke(ctx, "recovery", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Resolve(ctx, old); err != domain.Denied {
		t.Fatal("revoked credential still usable")
	}
	var lsn string
	if err = admin.QueryRow(ctx, "SELECT pg_current_wal_flush_lsn()::text").Scan(&lsn); err != nil || !regexp.MustCompile("^[A-F0-9]+/[A-F0-9]+$").MatchString(lsn) {
		t.Fatal("missing trusted recovery position")
	}
	run("pg_ctl", "-D", "/restore/base", "-l", "/restore/log", "-o", "-p 55432 -k /tmp -c listen_addresses='' -c hot_standby=on", "-w", "start")
	query := func(statement string) string {
		return run("psql", "--no-password", "-U", "matrix_service", "-d", "service", "-h", "/tmp", "-p", "55432", "-XAtqc", statement)
	}
	deadline := time.Now().Add(25 * time.Second)
	for query("SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn()>='"+lsn+"'::pg_lsn") != "t" {
		if time.Now().After(deadline) {
			t.Fatal("missing WAL, restored database must stay isolated")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if query("SELECT NOT enabled AND octet_length(password_hash)=0 AND NOT EXISTS (SELECT FROM tenancy.sessions WHERE enterprise='recovery') FROM tenancy.members WHERE enterprise='recovery' AND subject='member'") != "t" {
		t.Fatal("backup revived access")
	}
	run("pg_ctl", "-D", "/restore/base", "-m", "fast", "-w", "stop")
	t.Log("isolated standby caught up to the post-revocation WAL position, member remains disabled and no session was restored")
}
