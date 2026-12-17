package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedv1 "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/app/adapter/managedservice/localelasticsearch"
	"github.com/xiak/matrix/app/adapter/managedservice/locallogstash"
	"github.com/xiak/matrix/app/adapter/managedservice/localpostgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

func fixtureKey() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type products struct {
	team, root string
	policies   string
	runtime    *compose.LocalRuntime
	admin      *pgxpool.Pool
	address    url.URL
}

func (p *products) ensure(t *testing.T, provider adapterv1.Provisioner, request adapterv1.ProvisionRequest) adapterv1.ProvisionResult {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := provider.Delete(ctx, adapterv1.DeprovisionRequest{
			TenantID: p.team, InstallationID: request.InstallationID, OperationID: "retire-" + request.InstallationID,
			OfferingID: request.OfferingID, EngineVersion: request.EngineVersion, RegionID: "local-primary", Elasticsearch: request.Elasticsearch}); err != nil {
			t.Errorf("cleanup %s: %v", request.InstallationID, err)
		}
	})
	r, err := provider.Ensure(t.Context(), request)
	if err != nil {
		t.Fatalf("provision %s: %v", request.InstallationID, err)
	}
	return r
}

func provisionProducts(t *testing.T) *products {
	t.Helper()
	if env("TEST_PRODUCTS") != "1" {
		t.Skip("requires disposable managed PostgreSQL and Elastic test images")
	}
	p := &products{policies: t.TempDir(), team: "audit-" + fixtureKey()[:12], root: t.TempDir(), runtime: compose.NewLocalRuntime()}
	if os.Chmod(p.root, 0700) != nil {
		t.Fatal("protected fixture root")
	}
	password := fixtureKey()
	db, err := localpostgres.New(localpostgres.Config{Root: filepath.Join(p.root, "managed-postgres"), ImageID: os.Getenv("MATRIX_TEST_PG"), Runtime: p.runtime, NewSecret: func() ([]byte, error) { return []byte(password), nil }})
	if err != nil {
		t.Fatal(err)
	}
	pg := p.ensure(t, db, adapterv1.ProvisionRequest{TenantID: p.team, InstallationID: "audit-store", OperationID: "open-store", OfferingID: managedv1.PostgreSQLOfferingID, EngineVersion: "18", RegionID: "local-primary", QuotaShape: managedv1.QuotaShape{ID: "pg-small", DisplayName: "Small", CPUMillicores: 500, MemoryMiB: 1024, StorageGiB: 10}})
	p.address = url.URL{Scheme: "postgresql", Host: pg.Endpoint, Path: "/service", User: url.UserPassword("matrix_service", password), RawQuery: "sslmode=disable"}
	p.admin, err = pgxpool.New(t.Context(), p.address.String())
	if err != nil {
		t.Fatal("fixture database")
	}
	t.Cleanup(p.admin.Close)
	return p
}

type tenantFixture struct {
	id         string
	ledger     postgres.Ledger
	intake     usecase.Intake
	delivery   usecase.Delivery
	projection *elk.Projection
	cfg        elk.Config
	admin      elk.Access
	query      elk.Access
	pipeline   adapterv1.Provisioner
	request    adapterv1.ProvisionRequest
	runtime    compose.RuntimeProject
}

func (tn *tenantFixture) native(t *testing.T, method, path string, access elk.Access, body any, want ...int) []byte {
	t.Helper()
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, tn.cfg.Search+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal("fixture request")
	}
	req.SetBasicAuth(access.Username, access.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("kbn-xsrf", "matrix-acceptance")
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal("fixture connection")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil {
		t.Fatal("fixture response")
	}
	for _, code := range want {
		if res.StatusCode == code {
			return b
		}
	}
	t.Fatalf("unexpected fixture status %d", res.StatusCode)
	return nil
}

func (p *products) tenant(t *testing.T, id string, initial ...string) *tenantFixture {
	t.Helper()
	ctx := t.Context()
	tn := &tenantFixture{id: id}
	role := "audit_" + id
	password := fixtureKey()
	if _, err := p.admin.Exec(ctx, "CREATE USER "+role+" PASSWORD '"+password+"'"); err != nil {
		t.Fatal("runtime login")
	}
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "pilot", EventsPerDay: 50, MaxEventBytes: 1024, MaxPending: 3}
	control := postgres.Authority{Directory: p.policies, Index: locallogstash.Index(p.team, id+"-logstash")}
	if len(initial) > 0 {
		control.InitialIdentity = initial[0]
	}
	if err := postgres.Provision(ctx, p.admin, id, role, plan, control); err != nil {
		t.Fatal(err)
	}
	dsn := p.address
	dsn.User = url.UserPassword(role, password)
	pool, err := pgxpool.New(ctx, dsn.String())
	if err != nil {
		t.Fatal("runtime pool")
	}
	t.Cleanup(pool.Close)
	tn.ledger = postgres.Ledger{Pool: pool, Space: id, Authority: control}
	if err = tn.ledger.Check(ctx, plan); err != nil {
		t.Fatal("runtime scope")
	}
	tn.intake = usecase.Intake{Store: tn.ledger, Source: domain.Source{Space: id, ID: "approval", Actions: []string{"contract.approved"}}, Now: time.Now}

	ep := os.Getenv("MATRIX_TEST_ENDPOINT")
	esRoot := filepath.Join(p.root, "managed-elasticsearch")
	esImage := os.Getenv("MATRIX_TEST_ES")
	es, err := localelasticsearch.New(localelasticsearch.Config{Root: esRoot, ImageID: esImage, EndpointImageID: ep, Runtime: p.runtime})
	if err != nil {
		t.Fatal(err)
	}
	request := func(name string) adapterv1.ProvisionRequest {
		return adapterv1.ProvisionRequest{TenantID: p.team, InstallationID: id + "-" + name, OperationID: "create-" + id + "-" + name, OfferingID: name + "-8.19", EngineVersion: "8.19.23", RegionID: "local-primary", QuotaShape: managedv1.QuotaShape{ID: name + "-small", DisplayName: "Small", CPUMillicores: 1000, MemoryMiB: 1536, StorageGiB: 10}}
	}
	esReq := request("elasticsearch")
	search := p.ensure(t, es, esReq)
	t.Log(id, "search ready")
	lsRoot := filepath.Join(p.root, "managed-logstash")
	ls, err := locallogstash.New(locallogstash.Config{Root: lsRoot, ImageID: os.Getenv("MATRIX_TEST_LS"), EndpointImageID: ep, Runtime: p.runtime, ElasticsearchRoot: esRoot, ElasticsearchImageID: esImage})
	if err != nil {
		t.Fatal(err)
	}
	lsReq := request("logstash")
	lsReq.Elasticsearch = &adapterv1.ElasticsearchDependency{InstallationID: esReq.InstallationID, ResourceVersion: 1, RegionID: esReq.RegionID, EngineVersion: esReq.EngineVersion}
	input := p.ensure(t, ls, lsReq)
	tn.request, tn.pipeline = lsReq, ls
	name := localcontainer.ProjectName(p.team, lsReq.InstallationID)
	dir := filepath.Join(lsRoot, name)
	tn.runtime = compose.RuntimeProject{Name: name, Directory: dir, EffectDocument: filepath.Join(dir, "compose.json"), ObservationDocument: filepath.Join(dir, "observe.json"), TimeoutSeconds: 120}
	secret := func(root, installation, file string) string {
		b, err := localcontainer.ReadProtectedSecret(filepath.Join(root, localcontainer.ProjectName(p.team, installation), file))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(b)
		return string(b)
	}
	tn.admin = elk.Access{Username: "elastic", Password: secret(esRoot, esReq.InstallationID, "elasticsearch-password")}
	tn.cfg = elk.Config{Input: input.Endpoint, Search: search.Endpoint, Index: locallogstash.Index(p.team, lsReq.InstallationID), Ingest: elk.Access{Username: "matrix", Password: secret(lsRoot, lsReq.InstallationID, "logstash-secret")}, Verify: elk.Access{Username: "verify-" + id, Password: fixtureKey()}}
	v := tn.cfg.Verify
	tn.native(t, "PUT", "/_security/role/"+v.Username, tn.admin, map[string]any{"indices": []any{map[string]any{"names": []string{tn.cfg.Index}, "privileges": []string{"read"}}}}, 200)
	tn.native(t, "PUT", "/_security/user/"+v.Username, tn.admin, map[string]any{"roles": []string{v.Username}, "password": v.Password}, 200)
	tn.projection, err = elk.New(tn.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.projection.Close)
	tn.delivery = usecase.Delivery{Store: tn.ledger, Source: tn.intake.Source, Index: tn.projection}
	return tn
}

func (tn *tenantFixture) receive(t *testing.T, n int) domain.Record {
	t.Helper()
	e := domain.Event{ID: fmt.Sprintf("evt-%d", n), Actor: "staff-07", Action: "contract.approved", OccurredAt: "2026-12-17T01:02:03Z", Target: "contract-31", Outcome: "success", Correlation: "approval-8"}
	r, err := tn.intake.Receive(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	return domain.Record{Event: e, Receipt: r}
}

func (tn *tenantFixture) drain(t *testing.T, expected int64) {
	t.Helper()
	end := time.Now().Add(40 * time.Second)
	for time.Now().Before(end) {
		ok, err := tn.delivery.Advance(t.Context())
		if err != nil && err != usecase.Pending {
			t.Fatal(err)
		}
		if ok {
			continue
		}
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	u, err := tn.intake.Usage(t.Context())
	if err != nil || u.Pending != 0 || u.ConfirmedThrough != expected || u.Accepted != expected {
		t.Fatal("meter or projection", u, err)
	}
}

func TestManagedProjection(t *testing.T) {
	p := provisionProducts(t)
	ctx := t.Context()
	a := p.tenant(t, "beta")
	first := a.receive(t, 42)
	a.drain(t, 1)
	t.Log("retention and read-back verified")
	// Stop the actual producer. Retention can continue up to the purchased limit.
	if err := p.runtime.Stop(ctx, a.runtime); err != nil {
		t.Fatal(err)
	}
	next := a.receive(t, 43)
	if ok, err := a.delivery.Advance(ctx); ok || err == nil {
		t.Fatal("advanced while disconnected")
	}
	a.receive(t, 44)
	a.receive(t, 45)
	e := first.Event
	e.ID = "evt-46"
	if _, err := a.intake.Receive(ctx, e); err != domain.Backlog {
		t.Fatal("unbounded backlog", err)
	}
	if r := a.receive(t, 42); r != first {
		t.Fatal("replay while disconnected")
	}
	if _, err := a.pipeline.Ensure(ctx, a.request); err != nil {
		t.Fatal("restart", err)
	}
	if err := a.projection.Send(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err := a.projection.Send(ctx, next); err != nil {
		t.Fatal(err)
	}
	a.drain(t, 4)
	if _, err := a.intake.Receive(ctx, e); err != nil {
		t.Fatal(err)
	}
	a.drain(t, 5)
	a.native(t, "POST", "/"+a.cfg.Index+"/_refresh", a.admin, nil, 200)
	count := a.native(t, "GET", "/"+a.cfg.Index+"/_count", a.cfg.Verify, nil, 200)
	if !strings.Contains(string(count), `"count":5,`) {
		t.Fatal("wrong unique count")
	}
	a.native(t, "DELETE", "/"+a.cfg.Index, a.cfg.Verify, nil, 403)
	t.Log("connection loss, bounded backlog, restart, duplicate delivery and five unique documents verified")
	// A corrupt projection is never copied back into evidence or overwritten silently.
	a.native(t, "PUT", "/"+a.cfg.Index+"/_doc/"+first.DocumentID()+"?refresh=true", a.admin, map[string]string{"bad": "substitution"}, 200)
	if err := a.ledger.Rebuild(ctx, a.intake.Source.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.delivery.Advance(ctx); ok || err != domain.Corrupt {
		t.Fatal("damaged replica accepted", err)
	}
	// Only the isolated product owner can replace the damaged index.
	a.native(t, "DELETE", "/"+a.cfg.Index, a.admin, nil, 200)
	if _, err := a.pipeline.Ensure(ctx, a.request); err != nil {
		t.Fatal("new index", err)
	}
	a.drain(t, 5)
	if r := a.receive(t, 42); r != first {
		t.Fatal("lost evidence after rebuild")
	}
	a.native(t, "POST", "/"+a.cfg.Index+"/_refresh", a.admin, nil, 200)
	count = a.native(t, "GET", "/"+a.cfg.Index+"/_count", a.cfg.Verify, nil, 200)
	if !strings.Contains(string(count), `"count":5,`) {
		t.Fatal("incomplete rebuild")
	}
	t.Log("damaged replica rejected, deleted test index rebuilt from five unchanged receipts without new charges")
	// A rotation of the read-back identity must stop advancement even
	// if Logstash is accepting requests. Replay uses the same receipt.
	old := a.cfg.Verify
	a.cfg.Verify.Password = fixtureKey()
	a.native(t, "POST", "/_security/user/"+old.Username+"/_password", a.admin, map[string]string{"password": a.cfg.Verify.Password}, 200)
	a.native(t, "GET", "/"+a.cfg.Index+"/_count", old, nil, 401)
	sixth := a.receive(t, 47)
	if ok, err := a.delivery.Advance(ctx); ok || err == nil {
		t.Fatal("acknowledged with retired verifier")
	}
	if u, err := a.intake.Usage(ctx); err != nil || u.Pending != 1 || u.ConfirmedThrough != 5 || u.Accepted != 6 {
		t.Fatal("credential rotation lost the backlog", err)
	}
	a.native(t, "GET", "/"+a.cfg.Index+"/_doc/"+sixth.DocumentID(), a.cfg.Verify, nil, 404)
	replacement, err := elk.New(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	a.delivery.Index = replacement
	a.drain(t, 6)
	if repeat := a.receive(t, 47); repeat.Receipt != sixth.Receipt {
		t.Fatal("charged a replay after verifier rotation")
	}
	a.native(t, "POST", "/"+a.cfg.Index+"/_refresh", a.admin, nil, 200)
	count = a.native(t, "GET", "/"+a.cfg.Index+"/_count", a.cfg.Verify, nil, 200)
	if !strings.Contains(string(count), `"count":6,`) {
		t.Fatal("lost projection after verifier rotation")
	}
	t.Log("old verifier rejected, one outstanding event confirmed exactly once with the replacement")
}
