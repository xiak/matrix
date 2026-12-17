package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedv1 "github.com/xiak/matrix/api/managedservice/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localpostgres"
	"github.com/xiak/matrix/app/service/tenancy/internal/data/postgres"
)

func uniqueValue(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type acceptedArtifact string

func (a acceptedArtifact) ResolveVerifiedImage(_ context.Context, ref paasv1.ArtifactRef) (compose.VerifiedImage, error) {
	if ref.Digest != string(a) {
		return compose.VerifiedImage{}, fmt.Errorf("artifact changed")
	}
	return compose.VerifiedImage{ArtifactDigest: ref.Digest, LocalReference: string(a)}, nil
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	env, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(env, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v", args[0], err)
	}
	return strings.TrimSpace(string(out))
}

// TestHostedTenancy exercises the real managed PostgreSQL and application
// hosting execution adapters on Docker Desktop. No control-plane identity or
// pre-existing database is used by the fixture.
func TestHostedTenancy(t *testing.T) {
	image := os.Getenv("MATRIX_TENANCY_HOSTED_IMAGE_ID")
	if image == "" {
		t.Skip("requires disposable Docker Desktop and an offline tenancy image")
	}
	if !strings.HasPrefix(image, "sha256:") || len(image) != 71 || docker(t, "image", "inspect", "--format", "{{.Id}}", image) != image {
		t.Fatal("unverified image")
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
	if err = postgres.Provision(ctx, admin, "acceptance-hosted", "contract"); err != nil {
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
	secrets := t.TempDir()
	files := map[string][]byte{"db": []byte(dsn.String()), "auth": creds}
	for name, key := range map[string]string{"cert": "MATRIX_TENANCY_TLS_CERT_FILE", "private": "MATRIX_TENANCY_TLS_KEY_FILE"} {
		files[name], err = os.ReadFile(os.Getenv(key))
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, contents := range files {
		path := filepath.Join(secrets, "secret-"+name)
		if err = os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(path, "version-0001"), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := compose.NewFileSecretResolver(secrets)
	if err != nil {
		t.Fatal(err)
	}
	request := hostedRequest(t, team, image, false)
	app, err := compose.New(compose.Config{BindingRef: request.Command.BindingRef, BindingRoot: t.TempDir(), Artifacts: acceptedArtifact(image), Secrets: resolver, Runtime: executor})
	if err != nil {
		t.Fatal(err)
	}
	result, err := app.ApplyDeployment(ctx, request)
	if err != nil || result.State != paasv1.AdapterResultSucceeded {
		t.Fatalf("apply state %v: %v", result.State, err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		result, err := app.StopDeployment(ctx, hostedRequest(t, team, image, true))
		if err != nil || result.State != paasv1.AdapterResultSucceeded {
			t.Errorf("stop state %v: %v", result.State, err)
			return
		}
		stopped = true
	}
	defer stop()
	t.Log("trusted image deployed on the application project network")
	container := docker(t, "ps", "--filter", "label=com.xiak.matrix.tenant-id="+team, "--filter", "label=com.xiak.matrix.component=web", "-q")
	if container == "" || strings.Contains(container, "\n") {
		t.Fatal("expected one application instance")
	}
	if docker(t, "port", container) != "" {
		t.Fatal("workload must not publish a host port")
	}
	network := docker(t, "inspect", "--format", "{{range $net, $c := .NetworkSettings.Networks}}{{$net}}{{end}}", container)
	// The test-only endpoint is an external client on the workload network.
	// It is unable to choose an arbitrary target from a request.
	ingress := docker(t, "run", "--rm", "-d", "--network", network, "--publish", "127.0.0.1::13306", "--cap-drop", "ALL", "--read-only", "--user", "65532:65532", "--entrypoint", "/matrix-product-endpoint", image, "web:8443")
	defer func() {
		if ingress != "" {
			docker(t, "stop", "-t", "1", ingress)
		}
	}()
	base := "https://" + docker(t, "port", ingress, "13306/tcp")
	browser := exec.CommandContext(ctx, "node", "browser.mjs", base, filepath.Join(secrets, "secret-auth", "version-0001"), os.Getenv("MATRIX_PLAYWRIGHT"))
	browser.Env = append(os.Environ(), "CLOSE_DISPOSABLE_TENANCY=acceptance-hosted")
	browser.Stdout = os.Stdout
	browser.Stderr = os.Stderr
	if err := browser.Run(); err != nil {
		t.Fatal(err)
	}
	docker(t, "stop", "-t", "1", ingress)
	ingress = ""
	stop()
	var retained bool
	if err := admin.QueryRow(ctx, `SELECT closed_at IS NOT NULL AND (SELECT count(*) FROM tenancy.enterprises)=3 AND (SELECT count(*) FROM tenancy.members)=3 AND NOT EXISTS (SELECT FROM tenancy.sessions) FROM tenancy.installation`).Scan(&retained); err != nil || !retained {
		t.Fatal("stopping application failed to preserve retained records or revoke sessions")
	}
	if _, err := provider.Ensure(ctx, create); err != nil {
		t.Fatal("database lifecycle affected by application exit")
	}
	t.Log("application stopped, independent managed PostgreSQL remains usable and data retained")
}

func immutableMetadata(id paasv1.ResourceID, name string, scope paasv1.ResourceScope, at time.Time) paasv1.ResourceMetadata {
	return paasv1.ResourceMetadata{ID: id, Name: name, Scope: scope, ResourceVersion: 1, CreatedAt: at, UpdatedAt: at}
}

func hostedRequest(t *testing.T, team, imageID string, stop bool) paasv1.DeploymentExecutionRequest {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	scope := paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: paasv1.TenantID(team)}
	configuration := paasv1.ConfigurationRevision{
		APIVersion: paasv1.APIVersion, Kind: "ConfigurationRevision",
		Metadata: immutableMetadata("configuration-revision-one", "configuration-one", scope, now),
		Spec: paasv1.ConfigurationRevisionSpec{
			ConfigurationID: "configuration-real-compose",
			Values:          map[string]string{"MATRIX_TENANCY_INSTANCE": "acceptance-hosted", "MATRIX_TENANCY_AUDIENCE": "contract", "MATRIX_TENANCY_RETENTION_HOURS": "24", "MATRIX_TENANCY_LISTEN_ADDRESS": ":8443"},
		},
	}
	configuration.Spec.ContentDigest = paasv1.ConfigurationValuesDigest(configuration.Spec.Values)
	revision := paasv1.ApplicationRevision{
		APIVersion: paasv1.APIVersion, Kind: "ApplicationRevision",
		Metadata: immutableMetadata("revision-real-compose", "revision-real-compose", scope, now),
		Spec: paasv1.ApplicationRevisionSpec{
			ApplicationID: "application-real-compose", Revision: "revision-0001",
			ContentDigest: imageID,
			Components: []paasv1.ApplicationRevisionComponent{{
				Name: "web",
				Artifact: paasv1.ArtifactRef{
					Kind: paasv1.ArtifactOCIImage, Locator: "private.invalid/saas/tenancy",
					Digest: imageID,
				},
				Resources: paasv1.ResourceRequirements{CPUMillis: 500, MemoryBytes: 96 * 1024 * 1024},
				Endpoints: []paasv1.ApplicationEndpoint{{
					Name: "ready", Port: 8443, Protocol: paasv1.EndpointTCP,
					Visibility: paasv1.EndpointPrivate,
				}},
				Inputs: []paasv1.ComponentInput{
					{Name: "settings", Kind: paasv1.InputConfiguration, Injection: paasv1.InjectionEnvironment, Required: true},
				},
			}},
		},
	}
	generation := paasv1.DeploymentGeneration{
		APIVersion: paasv1.APIVersion, Kind: "DeploymentGeneration", Scope: scope,
		DeploymentID: "deployment-real-compose", Generation: 1,
		Spec: paasv1.DeploymentSpec{
			ApplicationRevisionID: revision.Metadata.ID,
			PlacementPolicyID:     "placement-policy-real-compose",
			DesiredState:          paasv1.DeploymentDesiredRunning,
			Components: []paasv1.DeploymentComponent{{
				Name: "web", Replicas: 1,
				Bindings: []paasv1.ComponentBinding{
					{Name: "settings", ConfigurationRevisionID: configuration.Metadata.ID},
				},
			}},
		},
		CreatedByOperationID: "operation-real-compose-1", CreatedAt: now,
	}
	for _, name := range []string{"db", "auth", "cert", "private"} {
		rev := paasv1.SecretVersionReference{SecretID: paasv1.ResourceID("secret-" + name), Version: "version-0001"}
		unit := &revision.Spec.Components[0]
		unit.Inputs = append(unit.Inputs, paasv1.ComponentInput{Name: name, Kind: paasv1.InputSecret, Injection: paasv1.InjectionFile, Required: true})
		deployed := &generation.Spec.Components[0]
		deployed.Bindings = append(deployed.Bindings, paasv1.ComponentBinding{Name: name, SecretVersion: &rev})
	}
	if stop {
		generation.Generation = 2
		generation.Spec.DesiredState = paasv1.DeploymentDesiredStopped
		generation.CreatedByOperationID = "operation-hosted-stop"
	}
	generation.ContentDigest = paasv1.DeploymentSpecContentDigest(generation.Spec)
	placement := paasv1.PlacementDecision{
		APIVersion: paasv1.APIVersion, Kind: "PlacementDecision",
		Metadata:     immutableMetadata("decision-real-compose-1", "decision-real-compose-1", scope, now),
		DeploymentID: generation.DeploymentID, DeploymentGeneration: generation.Generation,
		DeploymentResourceVersion: 1, ApplicationRevisionID: revision.Metadata.ID,
		PlacementPolicyID: generation.Spec.PlacementPolicyID, PolicyResourceVersion: 1,
		RequestedIsolationGuarantee: paasv1.IsolationWorkload,
		Outcome:                     paasv1.PlacementScheduled, ExecutionTargetID: "target-real-compose",
		ExecutionTargetResourceVersion: 1, GrantedIsolationGuarantee: paasv1.IsolationWorkload,
		CandidateSetDigest: imageID, DecidedAt: now,
	}
	request := paasv1.DeploymentExecutionRequest{
		Command: paasv1.AdapterCommandEnvelope{
			OperationID: generation.CreatedByOperationID, CommandID: "command-real-compose-1",
			Attempt: 1, Action: paasv1.AdapterApplyDeployment, Scope: scope,
			ApplicationID: revision.Spec.ApplicationID, ApplicationRevisionID: revision.Metadata.ID,
			DeploymentID: generation.DeploymentID, ExecutionTargetID: placement.ExecutionTargetID,
			BindingRef: "compose-real", Deadline: now.Add(2 * time.Minute),
		},
		Generation: generation, ApplicationRevision: revision,
		ConfigurationRevisions: []paasv1.ConfigurationRevision{configuration}, Placement: placement,
	}
	if stop {
		request.Command.Action = paasv1.AdapterStopDeployment
		request.Command.CommandID = "command-hosted-stop"
	}
	request.Command.RequestDigest = paasv1.DeploymentExecutionRequestDigest(request)
	if err := paasv1.ValidateDeploymentExecutionRequest(request); err != nil {
		t.Fatalf("real Compose request is invalid: %v", err)
	}
	return request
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
	source := docker(t, "ps", "--filter", "label=com.xiak.matrix.managedservice.installation="+id, "--filter", "label=com.xiak.matrix.role=managed-postgresql", "-q")
	if !regexp.MustCompile("^[a-f0-9]{12}$").MatchString(source) {
		t.Fatal("expected one test database")
	}
	image := docker(t, "inspect", "--format", "{{.Image}}", source)
	peer := docker(t, "run", "--rm", "--detach", "--network", "container:"+source, "--user", "postgres", "--tmpfs", "/restore:rw,mode=0700,uid=999,gid=999,size=256m", "--entrypoint", "sleep", image, "360")
	defer docker(t, "stop", "--time", "1", peer)
	run := func(args ...string) string { return docker(t, append([]string{"exec", peer}, args...)...) }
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
