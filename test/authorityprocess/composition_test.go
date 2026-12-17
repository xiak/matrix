package authorityprocess

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	amqp "github.com/rabbitmq/amqp091-go"
	managed "github.com/xiak/matrix/api/managedservice/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	resp "github.com/xiak/matrix/test/managedserviceonboarding"
)

func TestSolutionApplicationCenter(t *testing.T) {
	const key = "MATRIX_COMPOSITION_TEST_DSN"
	if os.Getenv(key) == "" {
		t.Skip("requires disposable PG18 and pinned managed products")
	}
	runAuthorityProcessMode(t, authorityProcessComposition, key, "matrix_authority_process_composition_", newProcessNodeFixture)
}

type grant struct {
	ID, User, Node, Namespace, State, Sealed string
	BindingVersion                           int64
	Target                                   struct{ Unit, Input, Environment string }
}
type centerClient struct{ base, key string }

func (c centerClient) request(t *testing.T, path, key string, v any, expected int, out any) []byte {
	t.Helper()
	method := "POST"
	if v == nil {
		method = "GET"
	}
	r := performJSONWithIdempotency(t, method, c.base+path, c.key, key, v)
	if r.Status != expected || out != nil && json.Unmarshal(r.Body, out) != nil {
		var safe struct{ Code string }
		_ = json.Unmarshal(r.Body, &safe)
		t.Fatalf("center %s status %d expected %d code %s", path, r.Status, expected, safe.Code)
	}
	return r.Body
}

type inventory struct {
	Environments []struct {
		Design struct {
			Environment string
			Revision    int
		}
		Bindings []grant
		Live     struct {
			Deployments map[string]struct {
				Revision, Phase, Health string
				Generation              int
			}
		}
	}
}

func (c centerClient) wait(t *testing.T, id, state string) grant {
	t.Helper()
	deadline := time.Now().Add(80 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		var s inventory
		c.request(t, "systems/retail/shop", "", nil, 200, &s)
		for _, e := range s.Environments {
			for _, b := range e.Bindings {
				if b.ID == id {
					last = b.State
					if b.State == state {
						if (b.Sealed != "") != (state == "ACTIVE") {
							t.Fatal("incorrect envelope lifecycle")
						}
						return b
					}
					if last == "RECONCILING" && b.BindingVersion >= 3 {
						t.Fatalf("provider %s unresolved after retry", b.Node)
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("consumer timeout", last)
	return grant{}
}

func (c centerClient) release(t *testing.T, b grant) {
	t.Helper()
	r := map[string]any{"project": "retail", "system": "shop", "id": b.ID, "expectedVersion": b.BindingVersion}
	c.request(t, "releases", "release-"+b.ID, r, 200, nil)
	c.wait(t, b.ID, "RELEASED")
	c.request(t, "releases", "release-"+b.ID, r, 200, nil)
}

func (c centerClient) save(t *testing.T, d map[string]any, code int) {
	t.Helper()
	var plan struct {
		Digest     string
		Recordable bool
		Blockers   []string
	}
	c.request(t, "preflight", "", d, 200, &plan)
	if plan.Digest == "" || !plan.Recordable {
		t.Fatal("not recordable", plan.Blockers)
	}
	req := map[string]any{"design": d, "expectedDigest": plan.Digest}
	key := "rev-" + newManagedHexSuffix(t)
	c.request(t, "revisions", key, req, code, nil)
	if code == 200 {
		c.request(t, "revisions", key, req, code, nil)
	}
}
func workloadKey(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func decrypt(k *rsa.PrivateKey, b grant) (string, error) {
	envelope, err := base64.StdEncoding.DecodeString(b.Sealed)
	if err != nil {
		return "", err
	}
	plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, k, envelope, []byte(b.ID))
	defer clear(plain)
	return string(plain), err
}
func exerciseComposition(t *testing.T, ctx context.Context, db *pgx.Conn, runtime managedProductRuntime, iam, paas, admin, executionTenant string, catalog func(string) string, customer string) []string {
	type doc = map[string]any
	var secrets []string
	base := paas + "/managed-services/v1/"
	clients := []centerClient{}
	ids := []string{}
	for _, label := range []string{"alpha", "beta"} {
		account, login := "team-"+newManagedHexSuffix(t), "team."+newManagedHexSuffix(t)
		if label == "alpha" {
			account = executionTenant
		}
		initial, rotated := "Init8!"+newManagedHexSuffix(t), "Prod9!"+newManagedHexSuffix(t)
		r := performJSON(t, "POST", iam+"/v1/accounts", admin, doc{"id": account, "displayName": label, "rootLoginName": login, "rootDisplayName": "Owner", "initialPassword": initial, "requestId": "account-" + label})
		if r.Status != 201 {
			t.Fatal("account", r.Status)
		}
		session := loginIAM(t, iam, login, initial, "login-"+label)
		changePasswordIAM(t, iam, session.Credential, initial, rotated, "first-"+label)
		secrets = append(secrets, initial, rotated, session.Credential)
		clients = append(clients, centerClient{base + "application-center/", session.Credential})
		ids = append(ids, account)
	}
	a, b := clients[0], clients[1]
	fixtures := map[string]managedProductFixture{
		"db":     managedMySQLFixture(t, "solution", runtime.images.mysql),
		"events": managedRabbitMQFixture(t, "solution", runtime.images.rabbitmq),
		"cache":  {name: "Redis 8.2", serviceID: managed.RedisServiceID, offeringID: managed.RedisOfferingID, quotaShapeID: "redis-small", engineVersion: "8.2.11", installationID: newManagedProductID(t, "solution", "redis"), imageID: runtime.images.redis, runtimeDirectory: "managed-redis", credentialFile: "redis-password"},
	}
	for key, f := range fixtures {
		f.tenantID = ids[0]
		fixtures[key] = f
		defer cleanupManagedProduct(t, f)
	}
	defer cleanupManagedProductWorker(t, runtime.workerContainer, runtime.volumeName)
	instances := map[string]managed.ServiceInstallation{}
	projects := map[string]string{}
	buy := func(name string) {
		f := fixtures[name]
		i := orderTrialResource(t, ctx, paas, serviceTeam{credential: a.key}, f, nil)
		projects[name] = assertManagedProductRuntime(t, ctx, i, runtime, f)
		instances[name] = i
		t.Logf("ready %s %s version %d", name, i.EngineVersion, i.ResourceVersion)
	}
	buy("cache")
	keys := map[string]*rsa.PrivateKey{"orders": workloadKey(t), "purchases": workloadKey(t)}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	artifact := fmt.Sprintf("sha256:%x", sha256.Sum256(content))
	unit := func(name string, key *rsa.PrivateKey) doc {
		return doc{"key": name, "source": "CUSTOMER", "version": "r1", "owner": "retail", "purpose": "shop", "domain": "sales", "verify": "https-ready", "artifact": artifact, "workloadKey": base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&key.PublicKey))}
	}
	design := func(env string, nodes, links []doc) doc {
		return doc{"project": "retail", "system": "shop", "environment": env, "revision": 1, "region": "local-primary", "nodes": nodes, "links": links}
	}
	private := design("prod", []doc{unit("orders", workloadKey(t)), {"key": "pay", "source": "CUSTOMER", "version": "v1", "owner": "buyer", "purpose": "payment", "verify": "sandbox", "contract": "payments-v1"}}, []doc{{"kind": "BINDS", "from": "pay", "to": "orders", "version": "v1", "input": "payment"}})
	nodes := []doc{unit("orders", keys["orders"]), unit("purchases", keys["purchases"])}
	var links []doc
	targets := map[string][]string{"db": {"orders"}, "events": {"orders"}, "cache": {"orders", "purchases"}}
	for _, name := range []string{"db", "events", "cache"} {
		f := fixtures[name]
		node := doc{"key": name, "version": f.engineVersion, "purpose": name, "offering": f.offeringID, "owner": "retail"}
		if name == "cache" {
			node["source"] = "REUSE"
			node["resource"] = instances[name].ID
			node["expectedVersion"] = instances[name].ResourceVersion
			node["shared"] = true
		} else {
			node["source"] = "NEW"
			node["shape"] = f.quotaShapeID
			node["quantity"] = 1
		}
		nodes = append(nodes, node)
		for _, u := range targets[name] {
			links = append(links, doc{"kind": "BINDS", "from": name, "to": u, "input": name, "version": f.engineVersion})
		}
	}
	poc := design("poc", nodes, links)
	snapshot := func() string {
		var value string
		if err := db.QueryRow(ctx, `SELECT jsonb_build_array(
    (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.id) FROM managedservice.service_installations i),
    (SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id) FROM managedservice.quota_entitlements q),
    (SELECT count(*) FROM managedservice.operations))::text`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := snapshot()
	var plan struct {
		Purchase, Reuse, Customer []string
		Recordable                bool
		Batches                   [][]string
	}
	a.request(t, "preflight", "", poc, 200, &plan)
	if !plan.Recordable || len(plan.Purchase) != 2 || len(plan.Reuse) != 1 || len(plan.Customer) != 2 || len(plan.Batches) != 2 {
		t.Fatal("wrong preflight", plan)
	}
	b.request(t, "preflight", "", poc, 404, nil)
	empty := centerClient{catalog("[]") + "/managed-services/v1/application-center/", a.key}
	closed := centerClient{catalog(`[{"id":"mysql","salesClosed":true},{"id":"rabbitmq"},{"id":"redis","salesClosed":true}]`) + "/managed-services/v1/application-center/", a.key}
	var check struct {
		Recordable bool
		Blockers   []string
	}
	empty.request(t, "preflight", "", design("test", nodes[2:4], nil), 200, &check)
	if check.Recordable || !strings.Contains(strings.Join(check.Blockers, ","), "OFFERING_UNAVAILABLE") {
		t.Fatal("empty control plane offered a new resource")
	}
	closed.request(t, "preflight", "", poc, 200, &check)
	if check.Recordable || !strings.Contains(strings.Join(check.Blockers, ","), "db:SALES_CLOSED") {
		t.Fatal("closed offer admitted")
	}
	closed.request(t, "preflight", "", design("test", nodes[4:], nil), 200, &check)
	if !check.Recordable {
		t.Fatal("existing usable resource hidden after closure")
	}
	t.Log("empty catalog has no purchase, closed sales block new MySQL but preserve Redis reuse")
	exerciseWaves(t, ctx, a, customer, nodes[2:], private["nodes"].([]doc)[1], b, paas, runtime.images)
	if before != snapshot() {
		t.Fatal("preflight modified quota or runtime")
	}
	t.Log("preflight two purchases, one reuse, two customer workloads, no authority mutation")
	a.save(t, poc, 200)
	a.save(t, design("prod", nodes, links), 409)
	// Only the worker's verified, locally built customer image can be run.
	createPaaSApplication(t, paas, a.key, "shop-web", "shop-web", "create-web", 201)
	spec := paasv1.ApplicationRevisionSpec{ApplicationID: "shop-web", Revision: "v1", ContentDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("shop-v1"))), Components: []paasv1.ApplicationRevisionComponent{
		{Name: "web", Artifact: paasv1.ArtifactRef{Kind: paasv1.ArtifactOCIImage, Locator: "registry.invalid/shop/web", Digest: runtime.images.customer}, Resources: paasv1.ResourceRequirements{CPUMillis: 200, MemoryBytes: 64 * 1024 * 1024}},
	}}
	revision := paasv1.CreateApplicationRevisionRequest{ID: "shop-revision", Name: "shop-revision", Spec: spec}
	if r := performJSONWithIdempotency(t, "POST", paas+"/v1/application-revisions", a.key, "revision-web", revision); r.Status != 201 {
		t.Fatal("hosted revision", r.Status)
	}
	deployment := paasv1.CreateDeploymentRequest{ID: "shop-deployment", Name: "shop-deployment", Spec: paasv1.DeploymentSpec{
		ApplicationRevisionID: revision.ID, PlacementPolicyID: "placement-policy-local", DesiredState: paasv1.DeploymentDesiredRunning, Components: []paasv1.DeploymentComponent{{Name: "web", Replicas: 1}},
	}}
	if r := performJSONWithIdempotency(t, "POST", paas+"/v1/deployments", a.key, "deploy-web", deployment); r.Status != 202 {
		t.Fatal("hosted deployment", r.Status)
	}
	hosted := unit("web", workloadKey(t))
	delete(hosted, "workloadKey")
	hosted["artifact"] = runtime.images.customer
	hosted["hosting"] = doc{"application": "shop-web", "deployment": deployment.ID, "revision": revision.ID, "generation": 1}
	private["nodes"] = append(private["nodes"].([]doc), hosted)
	b.request(t, "preflight", "", private, 404, nil)
	a.save(t, private, 200)
	b.request(t, "systems/retail/shop", "", nil, 404, nil)
	b.save(t, design("poc", []doc{unit("orders", workloadKey(t))}, nil), 200)
	var other inventory
	data := b.request(t, "systems/retail/shop", "", nil, 200, &other)
	if len(other.Environments) != 1 || bytes.Contains(data, []byte(instances["cache"].ID)) {
		t.Fatal("foreign disclosure")
	}
	var own inventory
	a.request(t, "systems/retail/shop", "", nil, 200, &own)
	if len(own.Environments) != 2 || own.Environments[0].Design.Environment != "poc" || own.Environments[1].Design.Environment != "prod" {
		t.Fatal("environment confusion")
	}
	live := own.Environments[1].Live.Deployments["web"]
	deadline := time.Now().Add(90 * time.Second)
	for live.Health != "HEALTHY" && live.Phase != "FAILED" && time.Now().Before(deadline) {
		time.Sleep(time.Second)
		var state inventory
		a.request(t, "systems/retail/shop", "", nil, 200, &state)
		live = state.Environments[1].Live.Deployments["web"]
	}
	if live.Revision != "shop-revision" || live.Generation != 1 || live.Phase != "READY" || live.Health != "HEALTHY" {
		t.Fatal("inexact hosted deployment evidence", live)
	}
	t.Log("hosted deployment revision, generation, phase and health", live)
	t.Log("two ordinary accounts and two environments with identical system and service names separated")
	buy("db")
	buy("events")
	grants := map[string]grant{}
	for _, name := range []string{"cache", "db", "events"} {
		i := instances[name]
		for _, u := range targets[name] {
			target := doc{"project": "retail", "system": "shop", "environment": "poc", "revision": 1, "unit": u, "input": name}
			req := doc{"target": target, "resource": i.ID, "version": i.ResourceVersion}
			command := "bind-" + name + "-" + u
			b.request(t, "bindings", command, req, 404, nil)
			var g, replay grant
			a.request(t, "bindings", command, req, 200, &g)
			a.request(t, "bindings", command, req, 200, &replay)
			if g.ID != replay.ID || g.State != "PENDING" {
				t.Fatal("unstable command receipt")
			}
			a.request(t, "bindings", command+"-duplicate", req, 409, nil)
			g = a.wait(t, g.ID, "ACTIVE")
			if _, err := decrypt(keys[u], g); err != nil {
				t.Fatal("workload envelope")
			}
			grants[name+u] = g
			t.Log("active binding", name, u)
		}
		if r := performJSONWithIdempotency(t, "POST", base+"service-installations/"+i.ID+"/termination", a.key, "busy-"+name, nil); r.Status != 409 {
			t.Fatal("termination bypassed consumer", name, r.Status)
		}
	}
	if _, err := decrypt(keys["orders"], grants["cachepurchases"]); err == nil {
		t.Fatal("cross-workload decryption")
	}
	runCustomerServices(t, ctx, a, instances, keys, grants, projects["cache"])
	route := paas + "/v1/deployments/shop-deployment"
	existing := performJSON(t, "GET", route, a.key, nil)
	var deployed paasv1.Deployment
	if existing.Status != 200 || json.Unmarshal(existing.Body, &deployed) != nil || deployed.Generation != 1 {
		t.Fatal("missing hosted deployment")
	}
	deployed.Spec.DesiredState = paasv1.DeploymentDesiredStopped
	stopped := performJSONWithHeaders(t, "PUT", route, a.key, "stop-web", deployed.Spec, map[string]string{"If-Match": existing.Header.Get("ETag")})
	if stopped.Status != 202 {
		t.Fatal("stop hosted deployment", stopped.Status)
	}
	deadline = time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		var state inventory
		a.request(t, "systems/retail/shop", "", nil, 200, &state)
		live = state.Environments[1].Live.Deployments["web"]
		if live.Phase == "STOPPED" {
			break
		}
		time.Sleep(time.Second)
	}
	if live.Generation != 2 || live.Health != "UNKNOWN" || live.Phase != "STOPPED" {
		t.Fatal("stale hosted evidence", live)
	}
	t.Log("hosted deployment stopped without stale health", live)
	for _, name := range []string{"events", "db", "cache"} {
		i := instances[name]
		// Race a fresh reservation against owner-authorized termination.
		start := make(chan struct{})
		target := doc{"project": "retail", "system": "shop", "environment": "poc", "revision": 1, "unit": "orders", "input": name}
		req := doc{"target": target, "resource": i.ID, "version": i.ResourceVersion}
		var acquired, stopped processResponse
		var lock pgx.Tx
		waitBlocked := func(count int) {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				var n int
				if err := lock.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND wait_event_type='Lock'", paasAPILogin).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if n >= count {
					return
				}
				if _, err := lock.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("race barrier timeout", count)
		}
		if name == "cache" {
			lock, err = db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Rollback(ctx)
			if _, err = lock.Exec(ctx, "SELECT id FROM managedservice.service_installations WHERE id=$1 FOR UPDATE", i.ID); err != nil {
				t.Fatal(err)
			}
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			acquired = performJSONWithIdempotency(t, "POST", a.base+"bindings", a.key, "race-"+name, req)
		})
		if lock != nil {
			close(start)
			waitBlocked(1)
		}
		wg.Go(func() {
			<-start
			stopped = performJSONWithIdempotency(t, "POST", base+"service-installations/"+i.ID+"/termination", a.key, "stop-race-"+name, nil)
		})
		if lock != nil {
			waitBlocked(2)
			if err := lock.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		} else {
			close(start)
		}
		wg.Wait()
		if lock != nil && acquired.Status != 200 {
			t.Fatal("blocked stale terminator won despite committed hold")
		}
		t.Logf("race %s bind=%d terminate=%d", name, acquired.Status, stopped.Status)
		switch {
		case acquired.Status == 200 && stopped.Status == 409:
			var g grant
			if json.Unmarshal(acquired.Body, &g) != nil {
				t.Fatal("race grant")
			}
			a.release(t, a.wait(t, g.ID, "ACTIVE"))
			if r := performJSONWithIdempotency(t, "POST", base+"service-installations/"+i.ID+"/termination", a.key, "finish-"+name, nil); r.Status != 202 {
				t.Fatal("cleanup after race", r.Status)
			}
		case acquired.Status == 409 && stopped.Status == 202:
		default:
			t.Fatal("non-exclusive outcome")
		}
		var held int
		if db.QueryRow(ctx, "SELECT count(*) FROM managedservice.consumer_bindings WHERE installation_id=$1 AND state<>'RELEASED'", i.ID).Scan(&held) != nil || held != 0 {
			t.Fatal("dangling hold")
		}
		waitManagedProductTerminated(t, ctx, paas, a.key, fixtures[name])
		assertManagedProductDeleted(t, ctx, runtime, fixtures[name], projects[name], *i.Endpoint)
	}
	return secrets
}

// Exercise the actual preflight result. The first wave is a readiness fixture:
// this rehearsal cannot buy the listed products or grant native credentials.
func exerciseWaves(t *testing.T, ctx context.Context, client centerClient, binary string, products []map[string]any, payment map[string]any, other centerClient, paas string, images managedProductImages) {
	type doc = map[string]any
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	artifact := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	unit := func(i int) string { return fmt.Sprintf("service-%02d", i) }
	nodes := []doc{payment}
	for _, product := range products {
		n := doc{}
		for k, v := range product {
			n[k] = v
		}
		n["shared"] = n["key"] != "db"
		nodes = append(nodes, n)
	}
	prerequisites := nodes
	var links []doc
	requires := map[string][]string{}
	peers := map[string]string{}
	ports := map[string]*reservedProcessAddress{}
	endpoints := map[string]string{}
	for i := 0; i < 50; i++ {
		name := unit(i)
		port := reserveProcessAddress(t)
		defer port.close()
		ports[name] = port
		endpoints[name] = "http://" + port.address + "/ready/" + name
		nodes = append(nodes, doc{"key": name, "source": "CUSTOMER", "version": "r1", "owner": "retail", "purpose": "shop", "domain": "sales", "verify": "ready", "artifact": artifact})
		if i < 2 {
			for _, n := range prerequisites {
				if i == 0 || n["shared"] == true {
					key := n["key"].(string)
					links = append(links, doc{"kind": "BINDS", "from": key, "to": name, "version": n["version"], "input": key})
					requires[name] = append(requires[name], key)
				}
			}
		} else {
			kind := []string{"REQUIRES", "RELEASE"}[i%2]
			links = append(links, doc{"kind": kind, "from": unit(i - 2), "to": name, "version": "r1"})
			requires[name] = []string{unit(i - 2)}
		}
		peers[name] = unit(i ^ 1)
		links = append(links, doc{"kind": "CALLS", "from": name, "to": peers[name], "version": "r1", "timeoutMs": 500, "fallback": "defer"})
	}
	var plan struct {
		Recordable bool
		Batches    [][]string
	}
	client.request(t, "preflight", "", doc{"project": "retail", "system": "shop", "environment": "waves", "revision": 1, "region": "local-primary", "nodes": nodes, "links": links}, 200, &plan)
	if !plan.Recordable || len(plan.Batches) != 26 || strings.Join(plan.Batches[0], ",") != "cache,db,events,pay" {
		t.Fatal("invalid authenticated plan", plan)
	}
	started := time.Now()
	ready := map[string]bool{}
	mux := http.NewServeMux()
	for _, n := range prerequisites {
		mux.HandleFunc("GET /ready/"+n["key"].(string), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	}
	first := httptest.NewServer(mux)
	defer first.Close()
	for _, key := range plan.Batches[0] {
		ready[key] = true
		endpoints[key] = first.URL + "/ready/" + key
	}
	children := map[string]*childProcess{}
	checks := 0
	for _, batch := range plan.Batches[1:] {
		for _, name := range batch {
			port := ports[name]
			if port == nil || children[name] != nil {
				t.Fatal("unknown or duplicate service", name)
			}
			args := []string{"wave", name, port.address, endpoints[peers[name]]}
			for _, from := range requires[name] {
				if !ready[from] {
					t.Fatal("premature service", name, from)
				}
				args = append(args, endpoints[from])
				checks++
			}
			port.release(t)
			cmd := exec.CommandContext(ctx, binary, args...)
			cmd.Env = []string{} // Do not inherit test database access.
			child := startChildCommand(t, cmd)
			defer child.stop()
			children[name] = child
		}
		for _, name := range batch {
			waitHTTPStatus(t, ctx, children[name], endpoints[name], http.StatusNoContent)
			ready[name] = true
		}
	}
	if len(children) != 50 || checks != 54 {
		t.Fatal("incomplete topology", len(children), checks)
	}
	for name, child := range children {
		waitHTTPStatus(t, ctx, child, "http://"+ports[name].address+"/call", http.StatusNoContent)
	}
	t.Logf("26 waves, 50 HTTP services, 54 predecessor checks and 50 peer calls in %s", time.Since(started))
	// Move the first two roles onto managed hosting. The other 48 customer
	// processes keep their original listeners and PIDs through every rollout.
	for _, key := range []string{unit(0), unit(1)} {
		children[key].stop()
		delete(children, key)
	}
	exerciseHostedRollout(t, ctx, client, other, paas, images, nodes[len(prerequisites):], links, func() {
		for name, child := range children {
			assertAuthorityProcessRunning(t, name, child)
			waitHTTPStatus(t, ctx, child, "http://"+ports[name].address+"/call", http.StatusNoContent)
		}
	})
}

// Two customer HTTP services run with separate private keys. Neither gets
// product boot credentials or a platform identity in its request path.
func runCustomerServices(t *testing.T, ctx context.Context, client centerClient, instances map[string]managed.ServiceInstallation, keys map[string]*rsa.PrivateKey, grants map[string]grant, redisProject string) {
	pass := func(g grant) string {
		p, err := decrypt(keys[g.Target.Unit], g)
		if err != nil {
			t.Fatal("decrypt")
		}
		return p
	}
	a, b := grants["cacheorders"], grants["cachepurchases"]
	if a.User == b.User || a.Namespace != b.Namespace {
		t.Fatal("incorrect sharing identity")
	}
	open := func(g grant) *resp.RedisSession {
		s, err := resp.DialRedis(ctx, *instances["cache"].Endpoint)
		if err != nil {
			t.Fatal("cache unavailable")
		}
		if _, err = s.Command("AUTH", g.User, pass(g)); err != nil {
			s.Close()
			return nil
		}
		return s
	}
	first, second := open(a), open(b)
	if first == nil || second == nil {
		t.Fatal("native cache login failed")
	}
	defer first.Close()
	defer second.Close()
	if _, err := first.Command("SET", "other:key", "bad"); err == nil {
		t.Fatal("namespace bypass")
	}
	dbGrant := grants["dborders"]
	config := mysql.NewConfig()
	config.User, config.Passwd, config.DBName = dbGrant.User, pass(dbGrant), dbGrant.Namespace
	config.Net = "tcp"
	config.Addr = *instances["db"].Endpoint
	config.Timeout = 4 * time.Second
	connector, err := mysql.NewConnector(config)
	if err != nil {
		t.Fatal("database config")
	}
	database := sql.OpenDB(connector)
	defer database.Close()
	if _, err = database.ExecContext(ctx, "CREATE TABLE orders (id VARCHAR(64) PRIMARY KEY)"); err != nil {
		t.Fatal("order table creation")
	}
	if _, err = database.ExecContext(ctx, "SELECT User FROM mysql.user"); err == nil {
		t.Fatal("administrative read")
	}
	mq := grants["eventsorders"]
	endpoint, err := url.Parse(*instances["events"].Endpoint)
	if err != nil {
		t.Fatal("message endpoint")
	}
	endpoint.User = url.UserPassword(mq.User, pass(mq))
	broker, err := amqp.Dial(endpoint.String())
	if err != nil {
		t.Fatal("message consumer login")
	}
	defer broker.Close()
	ch, err := broker.Channel()
	if err != nil {
		t.Fatal("AMQP channel")
	}
	defer ch.Close()
	exchange, queue := mq.Namespace+".orders", mq.Namespace+".created"
	if err = ch.ExchangeDeclare(exchange, "direct", true, false, false, false, nil); err != nil {
		t.Fatal("declare exchange")
	}
	if _, err = ch.QueueDeclare(queue, true, false, false, false, nil); err != nil {
		t.Fatal("declare queue")
	}
	if err = ch.QueueBind(queue, "created", exchange, false, nil); err != nil {
		t.Fatal("route messages")
	}
	if err = ch.Confirm(false); err != nil {
		t.Fatal("publisher confirmation")
	}
	confirms := ch.NotifyPublish(make(chan amqp.Confirmation, 1))
	id := "order-" + newManagedHexSuffix(t)
	orders := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/orders" {
			w.WriteHeader(404)
			return
		}
		if _, err := database.ExecContext(r.Context(), "INSERT INTO orders(id) VALUES (?)", id); err != nil {
			w.WriteHeader(500)
			return
		}
		var stored string
		if database.QueryRowContext(r.Context(), "SELECT id FROM orders WHERE id=?", id).Scan(&stored) != nil || stored != id {
			w.WriteHeader(500)
			return
		}
		if _, err := first.Command("SET", a.Namespace+":order", stored); err != nil {
			w.WriteHeader(502)
			return
		}
		if ch.PublishWithContext(r.Context(), exchange, "created", true, false, amqp.Publishing{Body: []byte(stored)}) != nil {
			w.WriteHeader(503)
			return
		}
		select {
		case confirm := <-confirms:
			if !confirm.Ack {
				w.WriteHeader(503)
				return
			}
		case <-time.After(5 * time.Second):
			w.WriteHeader(504)
			return
		}
		w.WriteHeader(201)
	}))
	defer orders.Close()
	purchases := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/purchases" {
			w.WriteHeader(404)
			return
		}
		order, err := second.Command("GET", b.Namespace+":order")
		if err != nil || order != id {
			w.WriteHeader(502)
			return
		}
		if _, err = second.Command("SET", b.Namespace+":purchased", id); err != nil {
			w.WriteHeader(502)
			return
		}
		_, _ = io.WriteString(w, id)
	}))
	defer purchases.Close()
	call := func(s *httptest.Server, path string, code int) {
		res, err := s.Client().Post(s.URL+path, "text/plain", nil)
		if err != nil {
			t.Fatal("customer API")
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(res.Body, 128))
		if res.StatusCode != code || code == 200 && string(body) != id {
			t.Fatal(path, res.StatusCode)
		}
	}
	call(orders, "/orders", 201)
	call(purchases, "/purchases", 200)
	msg, ok, err := ch.Get(queue, true)
	if err != nil || !ok || string(msg.Body) != id {
		t.Fatal("missing order event")
	}
	t.Log("customer HTTPS order -> MySQL commit/read -> Redis set -> RabbitMQ publish/consume -> purchasing service")
	client.release(t, a)
	if _, err = first.Command("PING"); err == nil {
		t.Fatal("released Redis session survived")
	}
	if old := open(a); old != nil {
		old.Close()
		t.Fatal("revoked credential still works")
	}
	call(purchases, "/purchases", 200)
	t.Log("revoked orders live session and fresh login denied, purchases continues read/write")
	// Restart only the disposable cache proven to be owned by the fixture.
	filter := "label=com.docker.compose.project=" + redisProject
	idBytes, err := exec.CommandContext(ctx, "docker", "ps", "--no-trunc", "--quiet", "--filter", filter, "--filter", "label=com.docker.compose.service=redis", "--filter", "label=com.xiak.matrix.managedservice.installation="+instances["cache"].ID).Output()
	container := strings.TrimSpace(string(idBytes))
	if err != nil || len(container) != 64 || exec.CommandContext(ctx, "docker", "restart", container).Run() != nil {
		t.Fatal("restart owned Redis")
	}
	until := time.Now().Add(25 * time.Second)
	var resumed *resp.RedisSession
	for time.Now().Before(until) {
		probe, err := resp.DialRedis(ctx, *instances["cache"].Endpoint)
		if err == nil {
			if _, err = probe.Command("AUTH", b.User, pass(b)); err == nil {
				resumed = probe
				break
			}
			probe.Close()
		}
		time.Sleep(400 * time.Millisecond)
	}
	if resumed == nil {
		t.Fatal("surviving binding not recovered")
	}
	defer resumed.Close()
	if value, err := resumed.Command("GET", b.Namespace+":purchased"); err != nil || value != id {
		t.Fatal("lost retained Redis data")
	}
	if old := open(a); old != nil {
		old.Close()
		t.Fatal("restarted cache restored revoked access")
	}
	t.Log("Redis restart retained AOF data, surviving user and revocation")
	client.release(t, dbGrant)
	if database.PingContext(ctx) == nil {
		t.Fatal("released SQL login survived")
	}
	client.release(t, mq)
	if !broker.IsClosed() {
		t.Fatal("released AMQP session survived")
	}
	if old, err := amqp.Dial(endpoint.String()); err == nil {
		old.Close()
		t.Fatal("released MQ login survived")
	}
	client.release(t, b)
	for _, i := range instances {
		r := performJSON(t, "GET", strings.TrimSuffix(client.base, "application-center/")+"service-installations/"+i.ID, client.key, nil)
		var actual managed.ServiceInstallation
		if r.Status != 200 || json.Unmarshal(r.Body, &actual) != nil || actual.Phase != managed.InstallationReady || actual.ResourceVersion != i.ResourceVersion {
			t.Fatal("release mutated resource lifecycle")
		}
	}
	t.Log("all four releases confirmed, three resources remain READY")
}

func customerImage(t *testing.T, ctx context.Context, root, temporary, tenant, version string) string {
	t.Helper()
	dir := filepath.Join(temporary, "customer-"+version)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	buildAuthorityLinuxBinary(t, ctx, root, dir, "shop", "./test/authorityprocess/testdata/shop")
	file := "FROM scratch\nCOPY --chmod=0555 shop /shop\nUSER 65532:65532\nHEALTHCHECK --interval=2s --timeout=2s CMD [\"/shop\",\"check\"]\nENTRYPOINT [\"/shop\"]\n"
	file += "ENV SHOP_REVISION=" + version + "\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(file), 0600); err != nil {
		t.Fatal(err)
	}
	tag := "matrix-test-shop:" + tenant + "-" + version
	if err := exec.CommandContext(ctx, "docker", "build", "--network", "none", "--pull=false", "--tag", tag, dir).Run(); err != nil {
		t.Fatal("build customer image")
	}
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ids, err := exec.CommandContext(clean, "docker", "ps", "--all", "--quiet", "--no-trunc", "--filter", "label=com.xiak.matrix.tenant-id="+tenant, "--filter", "label=com.xiak.matrix.deployment-id", "--filter", "ancestor="+tag).Output()
		if err != nil {
			t.Error("inspect customer cleanup")
			return
		}
		for _, id := range strings.Fields(string(ids)) {
			if len(id) != 64 || exec.CommandContext(clean, "docker", "rm", "--force", id).Run() != nil {
				t.Error("customer cleanup")
			}
		}
		if exec.CommandContext(clean, "docker", "image", "rm", tag).Run() != nil {
			t.Error("remove trial tag")
		}
	})
	id, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", tag).Output()
	if err != nil {
		t.Fatal("customer image identity")
	}
	return strings.TrimSpace(string(id))
}

// Install a second tenant policy through the restricted worker routine using
// the actual observed pool and machine. Never replace the verifier's policy.
func assignCustomerProfile(t *testing.T, ctx context.Context, admin *pgx.Conn, source *pgx.ConnConfig, installation, tenant string) {
	t.Helper()
	config := source.Copy()
	config.User, config.Password = paasWorkerLogin, processDBPassword
	config.DefaultQueryExecMode = pgx.QueryExecModeCacheStatement
	worker, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("open placement worker")
	}
	defer worker.Close(context.Background())
	var pool, target, policy string
	var pv, tv int64
	err = admin.QueryRow(ctx, `SELECT p.resource_version,t.resource_version,
 jsonb_set(p.document,'{metadata,resourceVersion}',to_jsonb(p.resource_version+1))::text,
 jsonb_set(t.document,'{metadata,resourceVersion}',to_jsonb(t.resource_version+1))::text,
 jsonb_set(a.document,'{metadata,scope,tenantId}',to_jsonb($1::text))::text
 FROM paas.execution_pools p JOIN paas.execution_targets t ON t.execution_pool_id=p.id
 CROSS JOIN paas.placement_policies a
 WHERE p.id='execution-pool-local' AND t.id='execution-target-local' AND a.id='placement-policy-local'
 AND a.tenant_id='organization-process'`, tenant).Scan(&pv, &tv, &pool, &target, &policy)
	if err != nil {
		t.Fatal("read verified local profile", err)
	}
	tx, err := worker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT set_config('matrix.tenant_id',$1,true)", tenant); err != nil {
		t.Fatal(err)
	}
	var ok bool
	err = tx.QueryRow(ctx, "SELECT paas.reconcile_local_execution_profile($1,$2,$3::jsonb,$4,$5::jsonb,0,$6::jsonb)", installation, pv, pool, tv, target, policy).Scan(&ok)
	if err != nil || !ok || tx.Commit(ctx) != nil {
		t.Fatal("customer placement profile", err)
	}
}

// A controlled rollout changes the two hosted roles through the public PaaS
// authority. The other 48 workloads are independently owned live HTTP peers.
func exerciseHostedRollout(t *testing.T, ctx context.Context, a, b centerClient, paas string, images managedProductImages, nodes, edges []map[string]any, verifyPeers func()) {
	type doc = map[string]any
	type progress struct {
		ID, State, Digest string
		Version           int
		Regression        []string
		Steps             []struct {
			Unit           string
			Batch          int
			Apply, Restore struct{ Operation, Result string }
		}
	}
	const first, second = "service-00", "service-01"
	if len(nodes) != 50 {
		t.Fatal("missing customer workloads")
	}
	createPaaSApplication(t, paas, a.key, "rollout-app", "rollout-app", "create-rollout-app", 201)
	missing := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("not-in-the-trusted-catalog")))
	builds := map[string]string{"r1": images.customer, "r2": images.upgrade, "r3": images.next, "blocked": missing}
	for _, version := range []string{"r1", "r2", "r3", "blocked"} {
		spec := paasv1.ApplicationRevisionSpec{ApplicationID: "rollout-app", Revision: version, ContentDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("customer-"+version))), Components: []paasv1.ApplicationRevisionComponent{
			{Name: "web", Artifact: paasv1.ArtifactRef{Kind: paasv1.ArtifactOCIImage, Locator: "registry.invalid/rollout/web", Digest: builds[version]}, Resources: paasv1.ResourceRequirements{CPUMillis: 100, MemoryBytes: 64 * 1024 * 1024}},
		}}
		req := paasv1.CreateApplicationRevisionRequest{ID: paasv1.ResourceID("app-" + version), Name: "app-" + version, Spec: spec}
		if r := performJSONWithIdempotency(t, "POST", paas+"/v1/application-revisions", a.key, "revision-"+version, req); r.Status != 201 {
			t.Fatal("register rollout image", version, r.Status)
		}
	}
	service := func(name string) paasv1.Deployment {
		r := performJSON(t, "GET", paas+"/v1/deployments/"+name, a.key, nil)
		var d paasv1.Deployment
		if r.Status != 200 || json.Unmarshal(r.Body, &d) != nil {
			t.Fatal("deployment unavailable", r.Status)
		}
		return d
	}
	for i, name := range []string{first, second} {
		spec := paasv1.DeploymentSpec{ApplicationRevisionID: "app-r1", PlacementPolicyID: "placement-policy-local", DesiredState: paasv1.DeploymentDesiredRunning, Components: []paasv1.DeploymentComponent{{Name: "web", Replicas: 1}}}
		req := paasv1.CreateDeploymentRequest{ID: paasv1.ResourceID(name), Name: name, Spec: spec}
		if r := performJSONWithIdempotency(t, "POST", paas+"/v1/deployments", a.key, "deploy-"+name, req); r.Status != 202 {
			t.Fatal("create rollout deployment", r.Status)
		}
		nodes[i]["hosting"] = doc{"application": "rollout-app", "revision": "app-r1", "deployment": name, "generation": 1}
		nodes[i]["artifact"] = images.customer
	}
	links := []doc{{"from": first, "to": second, "kind": "RELEASE", "version": "r1"}}
	for _, l := range edges {
		if l["kind"] == "BINDS" {
			continue
		}
		if l["kind"] != "RELEASE" && (l["from"] == first || l["from"] == second) {
			l["accepts"] = []string{"r1", "r2", "r3"}
		}
		links = append(links, l)
	}
	design := doc{"project": "retail", "system": "release", "environment": "poc", "region": "local-primary", "revision": 1, "nodes": nodes, "links": links}
	a.save(t, design, 200)
	deadline := time.Now().Add(90 * time.Second)
	for {
		var state inventory
		a.request(t, "systems/retail/release", "", nil, 200, &state)
		live := state.Environments[0].Live.Deployments
		if live[first].Health == "HEALTHY" && live[second].Health == "HEALTHY" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hosted units failed readiness", live)
		}
		time.Sleep(time.Second)
	}
	change := func(name, build, version string) doc {
		return doc{"unit": name, "revision": "app-" + build, "version": version, "artifact": builds[build]}
	}
	proposal := func(rev int, changes ...doc) doc {
		return doc{"project": "retail", "system": "release", "environment": "poc", "revision": rev, "changes": changes}
	}
	single := proposal(1, change(first, "r2", "r2"))
	b.request(t, "rollouts/preview", "", single, 404, nil)
	a.request(t, "rollouts/preview", "", proposal(1, change(first, "r2", "v9")), 422, nil)
	run := func(id string, p doc, count int, fail bool) {
		t.Helper()
		var plan progress
		a.request(t, "rollouts/preview", "", p, 200, &plan)
		if len(plan.Steps) != count || len(plan.Regression) != 50 || plan.Steps[0].Unit != first || count > 1 && (plan.Steps[1].Unit != second || plan.Steps[1].Batch != 2) {
			t.Fatal("bad rollout plan", plan)
		}
		approval := doc{"proposal": p, "digest": plan.Digest}
		var r progress
		a.request(t, "rollouts", id, approval, 200, &r)
		b.request(t, "rollouts/advance", "foreign-"+id, doc{"project": "retail", "system": "release", "environment": "poc", "id": id, "version": r.Version}, 404, nil)
		until := time.Now().Add(240 * time.Second)
		before := service(second)
		for seq := 0; seq < 500 && time.Now().Before(until); seq++ {
			restore := r.State == "FAILED"
			if restore && !fail {
				t.Fatal("unexpected failure", id, r)
			}
			cmd := doc{"project": "retail", "system": "release", "environment": "poc", "id": id, "version": r.Version, "recover": restore}
			last := r.Version
			var result progress
			a.request(t, "rollouts/advance", fmt.Sprintf("%s-%d", id, seq), cmd, 200, &result)
			if result.Version != last {
				t.Logf("%s v%d %s (%s %s)", id, result.Version, result.State, result.Steps[0].Apply.Result, result.Steps[0].Restore.Result)
				if last == 1 {
					a.request(t, "rollouts/advance", "stale-"+id, cmd, 409, nil)
					replayKey := fmt.Sprintf("%s-%d", id, seq)
					var replay progress
					a.request(t, "rollouts/advance", replayKey, cmd, 200, &replay)
					if replay.Version != result.Version || replay.ID != result.ID {
						t.Fatal("lost advance receipt")
					}
					// Reuse the fence key for a different instruction. The conflict
					// must be detected before the first real provider mutation.
					generation := service(first).Generation
					cmd["version"] = result.Version
					a.request(t, "rollouts/advance", replayKey, cmd, 409, nil)
					if service(first).Generation != generation {
						t.Fatal("replayed key changed a live deployment")
					}
				}
			} else {
				time.Sleep(time.Second)
			}
			r = result
			if r.Steps[0].Apply.Result != "HEALTHY" && service(second).Generation != before.Generation {
				t.Fatal("second wave started early")
			}
			if r.State == "RECOVERY_FAILED" || r.State == "CANCELLED" {
				t.Fatal("recovery lost", r)
			}
			if r.State == "SUCCEEDED" || r.State == "RESTORED" {
				break
			}
		}
		if !fail && r.State != "SUCCEEDED" || fail && (r.State != "RESTORED" || r.Steps[1].Apply.Result != "FAILED") {
			t.Fatal("outcome", r)
		}
		for _, s := range r.Steps {
			if s.Apply.Operation == "" || fail && (s.Restore.Operation == "" || s.Restore.Result != "HEALTHY") {
				t.Fatal("missing provider receipt")
			}
		}
		verifyPeers()
	}
	verify := func(ga, gb uint64, ra, rb string) {
		da, db := service(first), service(second)
		if da.Generation != ga || db.Generation != gb || string(da.Spec.ApplicationRevisionID) != "app-"+ra || string(db.Spec.ApplicationRevisionID) != "app-"+rb || da.Status.Phase != paasv1.DeploymentReady || db.Status.Phase != paasv1.DeploymentReady {
			t.Fatal("wrong generations", da.Generation, db.Generation)
		}
		t.Logf("verified service-00 %s g%d, service-01 %s g%d, 48 unchanged live peers", ra, ga, rb, gb)
	}
	run("single", single, 1, false)
	verify(2, 1, "r2", "r1")
	a.request(t, "rollouts/preview", "", single, 409, nil)
	run("together", proposal(2, change(second, "r2", "r2"), change(first, "r3", "r3")), 2, false)
	verify(3, 2, "r3", "r2")
	run("failure", proposal(3, change(first, "r1", "r1"), change(second, "blocked", "r3")), 2, true)
	verify(5, 4, "r3", "r2")
	for _, name := range []string{first, second} {
		d := service(name)
		d.Spec.DesiredState = paasv1.DeploymentDesiredStopped
		res := performJSONWithHeaders(t, "PUT", paas+"/v1/deployments/"+name, a.key, "stop-"+name, d.Spec, map[string]string{"If-Match": fmt.Sprintf("\"%d\"", d.Metadata.ResourceVersion)})
		if res.Status != 202 {
			t.Fatal("stop", res.Status)
		}
	}
	for _, name := range []string{first, second} {
		until := time.Now().Add(time.Minute)
		for service(name).Status.Phase != paasv1.DeploymentStopped {
			if time.Now().After(until) {
				t.Fatal("stop failed")
			}
			time.Sleep(time.Second)
		}
	}
	// A separate operator stopped both deployments. The design is current, but
	// neither generation is. The original plan must not restart either workload.
	a.request(t, "rollouts/preview", "", proposal(4, change(first, "r2", "r2")), 409, nil)
	if service(first).Generation != 6 || service(second).Generation != 5 {
		t.Fatal("stale plan mutated a stopped deployment")
	}
}
