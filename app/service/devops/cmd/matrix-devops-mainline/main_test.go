package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func TestManagedSourceSelectionPrecedesProviderCredentials(t *testing.T) {
	sources, err := installedSources()
	if err != nil {
		t.Fatal(err)
	}
	known := devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea-v1"}
	_, catalog := sources.catalogs.For(known)
	_, hook := sources.hooks.For(known)
	_, review := sources.reviews.For(known)
	_, merge := sources.merges.For(known)
	if !catalog || !hook || !review || !merge {
		t.Fatal("installed Gitea capabilities are incomplete")
	}
	// No installation files exist. A fall-through would attempt to open the
	// trust or credential files and return an unrelated filesystem error.
	o := operator{root: t.TempDir(), sources: sources}
	unknown := devops.SourceConnectionSpec{AdapterID: "source-adapter-fixture-v1", EndpointOrigin: "https://external.example.com",
		WebhookSecretRef: "events", FetchCredentialRef: "read", ReportCredentialRef: "write"}
	env := environment{Scope: devops.ResourceScope{TenantID: "tenant"}, Connection: "external", Source: unknown}
	if _, err := o.inspectCapacity(t.Context(), env, nil); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal(err)
	}
	if err := o.ensureHook(t.Context(), domain.ExecutorProfile{Source: unknown}); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal(err)
	}
	if _, err := o.inspectMerge(t.Context(), env, domain.MergeProbe{}); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal(err)
	}
	if _, err := o.fetch(t.Context(), domain.MainlineSource{Connection: devops.SourceConnection{Spec: unknown}}, ""); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal(err)
	}
}

func TestGatewayRefusalScopeAndReplacement(t *testing.T) {
	root := t.TempDir()
	o := operator{root: root, access: &gatewayAccess{}}
	for _, file := range []string{"gateway-token", "hosting-token"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte("first-proof"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var calls atomic.Int32
	oldStarted, releaseOld := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") == "Bearer first-proof" {
			switch r.URL.Path {
			case "/api/platform/devops/v1/pipelines/denied":
				if r.Method == http.MethodPost {
					w.WriteHeader(http.StatusForbidden)
					return
				}
			case "/api/platform/devops/v1/pipelines/slow":
				close(oldStarted)
				<-releaseOld
				w.WriteHeader(http.StatusUnauthorized)
				return
			case "/api/platform/devops/v1/pipelines/expired":
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	defer func() {
		select {
		case <-releaseOld:
		default:
			close(releaseOld)
		}
	}()
	send := func(path string, body any, hosting bool) error {
		var result struct{}
		return o.send(t.Context(), server.URL, path, body, &result, hosting, 0, "")
	}
	for range 3 {
		if err := send("pipelines/denied", struct{}{}, false); !errors.Is(err, errPermission) || strings.Contains(err.Error(), "first-proof") {
			t.Fatalf("forbidden write: %v", err)
		}
	}
	if calls.Load() != 1 || send("pipelines/denied", nil, false) != nil || send("pipelines/allowed", struct{}{}, false) != nil {
		t.Fatal("forbidden operation retried or blocked another operation")
	}
	done := make(chan error, 1)
	go func() { done <- send("pipelines/slow", nil, false) }()
	select {
	case <-oldStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight call did not start")
	}
	if !errors.Is(send("pipelines/expired", nil, false), errAuthentication) {
		t.Fatal("401 not recognized")
	}
	before := calls.Load()
	route := operator{root: t.TempDir(), account: root, access: o.access}
	if err := route.send(t.Context(), server.URL, "pipelines/allowed", nil, &struct{}{}, false, 0, ""); !errors.Is(err, errAuthentication) || calls.Load() != before {
		t.Fatal("another route retried the same unauthorized credential")
	}
	if send("deployments/orders", nil, true) != nil || calls.Load() != before+1 {
		t.Fatal("DevOps denial leaked to application hosting")
	}
	if err := os.WriteFile(filepath.Join(root, "gateway-token"), []byte("new-proof"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := send("pipelines/denied", struct{}{}, false); err != nil {
		t.Fatal(err)
	}
	close(releaseOld)
	if !errors.Is(<-done, errAuthentication) || send("pipelines/allowed", nil, false) != nil || calls.Load() != before+3 {
		t.Fatal("late rejection disrupted the replacement credential")
	}
}

func TestPoolRefusesStaleCapacityAndDrainsTicketsUntilFreshAuthority(t *testing.T) {
	root := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := domain.ExecutorProfile{Scope: devops.ResourceScope{TenantID: "orders"}, ID: "node", PublicKey: fmt.Sprintf("%x", pub),
		Source:      devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea-v1", EndpointOrigin: "https://git-23000-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306", FetchCredentialRef: "read", ReportCredentialRef: "write", WebhookSecretRef: "hook"},
		Binding:     devops.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: "1", RepositoryPath: "team/orders", TrustedDefaultBranch: "main"},
		RegistryPin: domain.ContentDigest([]byte("cert")), Repository: "team/orders"}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.HasSuffix(r.URL.Path, "/capacity") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var h domain.ExecutorHeartbeat
		if r.Method != http.MethodPost || r.URL.Path != "/api/platform/devops/v1/source-connections/source/executors" ||
			devops.Decode(r.Body, &h) != nil || h.Profile != p || h.Verify(time.Now().UTC(), sourcev1.ManagedRepository) != nil {
			t.Error("invalid signed heartbeat")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer expired":
			w.WriteHeader(http.StatusUnauthorized)
		case "Bearer offline":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "Bearer renewed":
			_ = json.NewEncoder(w).Encode(mainline.Executor{Profile: p, Digest: p.Digest(), Online: true})
		default:
			t.Error("unexpected proof")
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	rotate := func(raw string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "gateway-token"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	id := devops.PoolRunnerPrefix("orders") + strings.Repeat("a", 64)
	fleet := mainline.NewFleet([]domain.PoolNode{{ID: id, Name: "one"}})
	policy := domain.PoolPolicy{ID: "checkout", Version: 1, Nodes: id, Parallelism: 1, RecycleSeconds: 30}
	fleet.Configure(policy, 1)
	o := operator{root: root, workers: fleet, access: &gatewayAccess{}}
	r := &routeState{operator: o, capacity: capacity{Profile: p, Gateway: server.URL}}
	a := poolAgent{operator: o, key: key, routes: []*routeState{r}, policy: policy, verifying: 1}
	peer := mainline.NodePeer{ID: id, ValidUntil: time.Now().Add(time.Minute)}
	busy, err := fleet.Poll(peer)
	if err != nil || busy.Ticket == "" {
		t.Fatalf("first ticket: %v", err)
	}
	rotate("expired")
	for range 3 {
		modes, err := a.observe(t.Context())
		if !errors.Is(err, errAuthentication) || len(modes) != 0 {
			t.Fatalf("invalid authentication: %v", err)
		}
	}
	if calls.Load() != 1 || fleet.Touch(peer, busy.Ticket, true, nil) != nil {
		t.Fatal("denial retried or lost the in-flight ticket")
	}
	assertPaused := func() {
		t.Helper()
		if work, e := fleet.Poll(peer); e != nil || work.Ticket != "" {
			t.Fatalf("new work without authority: %v", e)
		}
	}
	assertPaused()
	rotate("blocked")
	if err := o.send(t.Context(), server.URL, "source-connections/source/capacity", struct{}{}, &struct{}{}, false, 0, ""); !errors.Is(err, errPermission) {
		t.Fatal(err)
	}
	a.env = environment{Connection: "source", Gateway: server.URL}
	r.ready = domain.ContentDigest([]byte("previous-grant"))
	for range 3 {
		if modes, e := a.observe(t.Context()); !errors.Is(e, errPermission) || len(modes) != 0 || calls.Load() != 2 {
			t.Fatalf("stale route contacted after discovery denial: %v calls=%d", e, calls.Load())
		}
	}
	assertPaused()
	a.env = environment{}
	rotate("offline")
	if modes, e := a.observe(t.Context()); !errors.Is(e, mainline.ErrSource) || len(modes) != 0 {
		t.Fatalf("gateway unavailable: %v", e)
	}
	assertPaused()
	rotate("renewed")
	if _, e := a.observe(t.Context()); e != nil || calls.Load() != 4 {
		t.Fatalf("new observation: %v calls=%d", e, calls.Load())
	}
	if work, e := fleet.Poll(peer); e != nil || work.Ticket == "" || work.Ticket == busy.Ticket {
		t.Fatalf("new ticket missing after recovery: %v", e)
	}
}

func TestResumedHandoffUsesTheOriginalOperationAndPrecondition(t *testing.T) {
	type received struct{ method, path, token, version, key, body string }
	calls := make(chan received, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls <- received{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("If-Match"), r.Header.Get("Idempotency-Key"), string(body)}
		if len(calls) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusConflict)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	digest := "sha256:" + strings.Repeat("a", 64)
	var g request
	g.Gateway, g.Socket, g.Registry = server.URL, filepath.Join(root, "runner.sock"), "https://127.0.0.1:22001"
	g.Destination.Scope.TenantID = "tenant-one"
	g.Destination.ProjectID, g.Destination.PipelineID = "project-one", "pipeline-one"
	g.Destination.RevisionDigest, g.Destination.RegistryPin, g.Destination.Repository = digest, digest, "team/orders"
	g.Target = domain.DeliveryTarget{Application: "app", Deployment: "orders", Component: "web", Generation: 1, Version: 2}
	data, _ := json.Marshal(g)
	for name, raw := range map[string]string{"request.json": string(data), "hosting-token": "deployment-only", "gateway-token": "other-token"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	d := domain.Delivery{Phase: domain.Deploying, Handoff: domain.Handoff{SourceGeneration: 1, Expected: 2, Generation: 2, Previous: "previous"},
		Artifact: &domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: g.Destination, MergeCommit: strings.Repeat("b", 40)}, ManifestDigest: digest}}
	report := func(domain.DeliveryPhase, domain.Handoff) error {
		t.Fatal("reported completion without matching evidence")
		return nil
	}
	d.Artifact.RunID = devops.ResourceID("pipeline-run-" + strings.Repeat("1", 48))
	d.Artifact.InputDigest, d.Artifact.BindingDigest, d.Artifact.SourceDigest = digest, digest, digest
	d.Artifact.Toolchain = devops.Go126OfflineToolchainImageDigest
	d.Artifact.ID, _ = d.Artifact.CommandID()
	d.Candidate = domain.Candidate{RunID: d.Artifact.RunID, Commit: d.Artifact.MergeCommit, Input: digest, Binding: digest}
	enrolled := domain.Enrollment{Destination: g.Destination, Target: g.Target}
	for _, want := range []error{mainline.ErrSource, mainline.ErrStale} {
		err := mainline.ReconcileHosting(t.Context(), hostingAPI{operator{root: root}, g}, enrolled, d, mainline.Timeline{}, false, report)
		if !errors.Is(err, want) {
			t.Fatalf("unexpected recovery result: %v", err)
		}
	}
	if len(calls) != 2 {
		t.Fatal("unexpected traffic after restart")
	}
	first, again := <-calls, <-calls
	if first != again || first.version != `"2"` || first.path != "/api/platform/paas/v1/deployments/orders/release-artifact" ||
		first.method != "POST" || first.token != "Bearer deployment-only" || !strings.HasPrefix(first.key, "sha256:") ||
		!strings.Contains(first.body, `"manifestDigest":"`+digest+`"`) || strings.Contains(first.body, "token") {
		t.Fatal("handoff did not preserve target, authority, body, idempotency or version")
	}
}

func TestOnlyAnUnambiguousPrivateApprovalCanSelectResources(t *testing.T) {
	root := t.TempDir()
	o := operator{root: root}
	socket := filepath.Join(root, "runner.sock")
	control := "http://127.0.0.1:8080"
	registry := "https://127.0.0.1:22001"
	digest := "sha256:" + strings.Repeat("1", 64)
	document := fmt.Sprintf(`{
  "gateway":%q,"registry":%q,"runnerSocket":%q,
  "destination":{"scope":{"tenantId":"tenant-one"},"projectId":"project-one","pipelineId":"pipeline-one",
  "revisionDigest":%q,"registryPin":%q,"repository":"team/sum"}
 }`, control, registry, socket, digest, digest)
	read := func(raw string) (request, error) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "request.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		return o.grant()
	}
	current, err := read(document)
	if err != nil || current.Registry != registry || current.Destination.Repository != "team/sum" || current.Socket != socket {
		t.Fatal("denied exact request", err)
	}
	for reason, invalid := range map[string]string{
		"duplicate":  strings.Replace(document, `"destination":`, `"gateway":"http://127.0.0.1:4444","destination":`, 1),
		"case alias": strings.Replace(document, "pipelineId", "PipelineId", 1),
		"manual":     strings.Replace(document, `"destination":`, `"mergeCommit":"fake","destination":`, 1),
		"extra":      document + "{}",
		"command":    strings.Replace(document, `"pipelineId"`, `"command":"make","pipelineId"`, 1),
		"escape":     strings.Replace(document, "team/sum", "team/../other", 1),
		"gateway":    strings.Replace(document, control, "http://example.invalid:8080", 1),
		"registry":   strings.Replace(document, registry, "http://127.0.0.1:22001", 1),
		"redirect":   strings.Replace(document, registry, registry+"@other.invalid", 1),
	} {
		if _, err := read(invalid); err == nil {
			t.Errorf("accepted %s", reason)
		}
	}
}

func TestExecutorPinsOneApprovedBuildAndCannotBroadenAnAssignment(t *testing.T) {
	root := t.TempDir()
	o := operator{root: root}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := domain.ExecutorProfile{Scope: devops.ResourceScope{TenantID: "tenant"}, ID: "node", PublicKey: fmt.Sprintf("%x", pub),
		Source:      devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea-v1", EndpointOrigin: "https://git-23000-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306", FetchCredentialRef: "read", ReportCredentialRef: "write", WebhookSecretRef: "hook"},
		Binding:     devops.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: "1", RepositoryPath: "team/orders", TrustedDefaultBranch: "main"},
		RegistryPin: domain.ContentDigest([]byte("cert")), Repository: "team/orders",
		Target: domain.DeliveryTarget{Application: "orders", Deployment: "app", Component: "web", Generation: 1, Version: 2}}
	if err := p.Validate(sourcev1.ManagedRepository); err != nil {
		t.Fatal(err)
	}
	c := capacity{Profile: p, Gateway: "https://127.0.0.1:8443", Registry: "https://127.0.0.1:23000", Socket: filepath.Join(root, "runner.sock")}
	dest := domain.Destination{Scope: p.Scope, ProjectID: "sales", PipelineID: "orders", RevisionDigest: domain.ContentDigest([]byte("revision")), RegistryPin: p.RegistryPin, Repository: p.Repository, Package: "./cmd/orders"}
	a := domain.Assignment{Version: 1, Pipeline: dest.PipelineID, Enrollment: domain.Enrollment{Target: p.Target, Destination: dest, PublicKey: p.PublicKey},
		Command: domain.ExecutorCommand{ExecutorID: p.ID, Revision: dest.RevisionDigest, ProfileDigest: p.Digest(), Package: dest.Package, Deploy: true}}
	grant, err := c.approved(a)
	if err != nil || grant.Destination != dest || grant.Target != p.Target {
		t.Fatal("valid assignment rejected")
	}
	for range 2 {
		if err := o.bind(grant); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("service attests only an existing grant after live inspection", func(t *testing.T) {
		pool := domain.PoolWorkload{Tenant: p.Scope.TenantID, Connection: p.Binding.SourceConnectionID, Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "author"}, Pool: "build", Signer: p.PublicKey}
		local := &nodeProbeReceiver{operator: o, pool: pool, key: private, path: executorgatewayhttp.HeartbeatPath, env: environment{Gateway: c.Gateway, Socket: c.Socket, Registry: c.Registry}}
		r := domain.DeliveryRoute{Pool: pool, RevisionID: "revision", BindingID: "binding", BindingDigest: domain.ContentDigest([]byte("binding")), Assignment: a}
		poolID, _ := pool.ID()
		routeID, _ := r.ID()
		q := domain.RouteChallenge{PoolID: poolID, Workload: routeID, RevisionID: r.RevisionID, BindingID: r.BindingID, BindingDigest: r.BindingDigest, Assignment: a,
			Consent: domain.ContentDigest([]byte("consent")), Renewal: domain.ContentDigest([]byte("renewal")), Nonce: domain.ContentDigest([]byte("random"))}
		if _, ok := local.attestRoute(q); ok {
			t.Fatal("attested without a pool renewal")
		}
		sighting := inspectedPool{renewal: q.Renewal, until: time.Now().Add(time.Minute), capacity: domain.Capacity{
			Scope: p.Scope, Connection: pool.Connection, PublicKey: p.PublicKey, Source: p.Source, RegistryPin: p.RegistryPin, Repositories: []devops.RepositoryBindingSpec{p.Binding}, Hosting: true}}
		local.latest.Store(&sighting)
		if _, ok := local.attestRoute(q); ok {
			t.Fatal("missing registration was accepted")
		}
		stored := c
		stored.Profile.PublicKey = ""
		raw, _ := json.Marshal(stored)
		if err := os.WriteFile(filepath.Join(root, "pool.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		answer, ok := local.attestRoute(q)
		if !ok || answer.Verify(r, q, time.Now()) != nil {
			t.Fatal("rejected signed route")
		}
		changed := r
		changed.Assignment.Enrollment.Destination.ProjectID = "other"
		x := q
		x.Assignment = changed.Assignment
		x.Workload, _ = changed.ID()
		if _, ok := local.attestRoute(x); ok {
			t.Fatal("changed local assignment accepted")
		}
		for _, mutate := range []func(*inspectedPool){
			func(s *inspectedPool) { s.until = time.Now().Add(-time.Second) },
			func(s *inspectedPool) { s.renewal = domain.ContentDigest([]byte("another")) },
			func(s *inspectedPool) { s.capacity.Hosting = false },
			func(s *inspectedPool) { s.capacity.RegistryPin = domain.ContentDigest([]byte("changed")) },
			func(s *inspectedPool) { s.capacity.Repositories = nil },
		} {
			other := sighting
			mutate(&other)
			local.latest.Store(&other)
			if _, ok := local.attestRoute(q); ok {
				t.Fatal("attested despite changed capacity")
			}
		}
		if got, e := o.grant(); e != nil || got != grant {
			t.Fatal("ready check mutated local approval")
		}
	})
	for _, mutate := range []func(*domain.Assignment){
		func(a *domain.Assignment) { a.Enrollment.Destination.Scope.TenantID = "other" },
		func(a *domain.Assignment) { a.Enrollment.Destination.Repository = "team/other" },
		func(a *domain.Assignment) { a.Enrollment.Destination.Package = "." },
		func(a *domain.Assignment) { a.Enrollment.Target.Generation++ },
		func(a *domain.Assignment) { a.Command.Deploy = false },
		func(a *domain.Assignment) { a.Command.ProfileDigest = domain.ContentDigest([]byte("other")) },
	} {
		bad := a
		mutate(&bad)
		if _, err := c.approved(bad); err == nil {
			t.Fatal("accepted an unauthorized assignment")
		}
	}
	a.Enrollment.Target = domain.DeliveryTarget{}
	a.Command.Deploy = false
	build, err := c.approved(a)
	if err != nil || build.Target != (domain.DeliveryTarget{}) {
		t.Fatal("build-only mode retained hosting authority")
	}
	if o.bind(build) == nil {
		t.Fatal("changed a private grant in place")
	}
	if current, err := o.grant(); err != nil || current != grant {
		t.Fatal("original grant was lost")
	}
}

func TestReadGrantNeverOverwritesAnExistingAuthority(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(root); err != nil || info.Mode().Perm() != 0700 {
		t.Skip("requires Unix directory permissions")
	}
	for range 2 {
		if err := storePrivate(root, "instance.json", []byte("scoped")); err != nil {
			t.Fatal(err)
		}
	}
	if storePrivate(root, "instance.json", []byte("other")) == nil || storePrivate(root, "../escape", []byte("other")) == nil {
		t.Fatal("redirected grant")
	}
	data, err := os.ReadFile(filepath.Join(root, "instance.json"))
	if err != nil || string(data) != "scoped" {
		t.Fatal("grant changed")
	}
	if err := os.Symlink(filepath.Join(root, "instance.json"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if storePrivate(root, "link", []byte("scoped")) == nil {
		t.Fatal("accepted linked grant")
	}
}

func TestPoolRouteJournalIsolationAndRestart(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(root); err != nil || info.Mode().Perm() != 0700 {
		t.Skip("requires Unix directory permissions")
	}
	o := operator{root: root}
	a := domain.ExecutorProfile{ID: "a", Repository: "team/a"}
	b := domain.ExecutorProfile{ID: "b", Repository: "team/b"}
	node, err := o.route(a, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := o.route(b, false)
	if err != nil || second.root == node.root || second.root == o.root {
		t.Fatal("routes shared mutable working state")
	}
	if err = os.WriteFile(filepath.Join(o.root, "gateway-token"), []byte("only-in-account"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(node.root, "request.json"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err := o.route(a, false)
	if err != nil || restarted != node {
		t.Fatal("lost working state after restart")
	}
	if data, err := restarted.read("request.json"); err != nil || string(data) != "first" {
		t.Fatal("approval lost")
	}
	if _, err := second.read("request.json"); err == nil {
		t.Fatal("sibling obtained approval")
	}
	if data, err := second.read("gateway-token"); err != nil || string(data) != "only-in-account" {
		t.Fatal("lost issuer")
	}
	if _, err := os.Stat(filepath.Join(second.root, "gateway-token")); !os.IsNotExist(err) {
		t.Fatal("duplicated a secret")
	}
}

// Both clients belong to the same installation and present its valid
// certificates. Only the tenant owning the slot may use its UUID or ticket.
func testPoolCertificates(t *testing.T) (*x509.CertPool, func(int64, string) tls.Certificate) {
	t.Helper()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	public, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, signing)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, uri string) tls.Certificate {
		t.Helper()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), KeyUsage: x509.KeyUsageDigitalSignature,
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		if uri == "" {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			u, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			leaf.URIs = []*url.URL{u}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, signing)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
	}
	return roots, issue
}

func TestVerificationWindowRequiresDedicatedPeerAndOneFreshRenewal(t *testing.T) {
	const scheduler = "spiffe://matrix.test/services/mr-scheduler"
	pool := domain.PoolWorkload{
		Tenant: "orders", Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "owner"},
		Connection: "source", Pool: "checkout", Signer: strings.Repeat("4", 64),
	}
	workload, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	node := devops.PoolRunnerPrefix(pool.Tenant) + strings.Repeat("a", 64)
	f := mainline.NewFleet([]domain.PoolNode{{ID: node, Name: "east"}})
	peer := mainline.NodePeer{ID: node, ValidUntil: time.Now().Add(time.Minute)}
	window := domain.VerificationWindow{
		Workload: workload, Renewal: domain.ContentDigest([]byte("local-report")), Pending: 1,
		Policy: domain.PoolPolicy{ID: pool.Pool, Version: 1, Nodes: node, Parallelism: 1, RecycleSeconds: 30},
	}
	roots, issue := testPoolCertificates(t)
	s := httptest.NewUnstartedServer(&nodeProbeReceiver{operator: operator{workers: f}, pool: pool, path: executorgatewayhttp.VerificationWindowPath})
	s.TLS, err = executorgatewayhttp.NewAdminTLSConfig(issue(2, ""), roots, scheduler)
	if err != nil {
		t.Fatal(err)
	}
	s.StartTLS()
	defer s.Close()
	route := func(serial int64, uri string) *executorgatewayhttp.PoolRoutes {
		t.Helper()
		r := new(executorgatewayhttp.PoolRoutes)
		if err := r.Register(workload, s.URL, issue(serial, uri), roots); err != nil {
			t.Fatal(err)
		}
		return r
	}
	// Even a valid certificate from the same issuer is scoped to its purpose.
	schedule := route(3, scheduler)
	renew := route(4, "spiffe://matrix.test/services/pool-heartbeat")
	observe := route(5, "spiffe://matrix.test/services/pool-observer")
	if schedule.ScheduleVerification(t.Context(), window) == nil {
		t.Fatal("accepted before local renewal")
	}
	f.WitnessRenewal(1, "local-report")
	for _, c := range []*executorgatewayhttp.PoolRoutes{renew, observe} {
		if c.ScheduleVerification(t.Context(), window) == nil {
			t.Fatal("unrelated service opened scheduling")
		}
	}
	if job, err := f.Poll(peer); err != nil || job.Ticket != "" {
		t.Fatal("poll without scheduler", err)
	}
	if err := schedule.ScheduleVerification(t.Context(), window); err != nil {
		t.Fatal(err)
	}
	job, err := f.Poll(peer)
	if err != nil || job.Ticket == "" || job.Package != "" || len(job.Snapshot) > 0 {
		t.Fatal("expected empty MR poll only", err)
	}
	if err := f.Touch(peer, job.Ticket, true, nil); err != nil {
		t.Fatal(err)
	}
	if schedule.ScheduleVerification(t.Context(), window) == nil {
		t.Fatal("repeated schedule accepted")
	}
	if next, err := f.Poll(peer); err != nil || next.Ticket != "" {
		t.Fatal("replay restored budget", err)
	}
}

func TestCloudSlotChecksTenantEvenWithCurrentInstanceAndTicket(t *testing.T) {
	const namespace = "spiffe://matrix.test/installation/runners"
	const instance = "74af39fe-8f80-4202-b433-22135d4a1fbc"
	identity := func(tenant devops.TenantID) string {
		return namespace + "/nodes/mxp-" + strings.TrimPrefix(devops.PoolRunnerPrefix(tenant), "pool-") + "east/slots/1"
	}
	id, err := executorgatewayhttp.RunnerID(identity("orders"))
	if err != nil {
		t.Fatal(err)
	}
	fleet := mainline.NewFleet([]domain.PoolNode{{ID: id, Name: "east", Power: "STARTING", InstanceID: instance}})
	fleet.Configure(domain.PoolPolicy{ID: "checkout", Version: 1, Nodes: id, Parallelism: 1, RecycleSeconds: 30}, 1)

	roots, issue := testPoolCertificates(t)
	server := httptest.NewUnstartedServer(workerReceiver{fleet})
	server.TLS, err = executorgatewayhttp.NewRunnerTLSConfig(issue(2, ""), roots, namespace)
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	defer server.Close()
	client := func(cert tls.Certificate) *http.Client {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		}}}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	owner := client(issue(3, identity("orders")))
	foreign := client(issue(4, identity("other-tenant")))
	machine := instance
	post := func(client *http.Client, action, ticket string, want int) string {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/v1/pool/"+action, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Matrix-Instance", machine)
		r.Header.Set("X-Matrix-Ticket", ticket)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || len(body) != 0 || resp.Header.Get("X-Matrix-Source") != "" || resp.Header.Get("X-Matrix-Package") != "" {
			t.Fatalf("%s status %d want %d, response bytes %d, read error %v", action, resp.StatusCode, want, len(body), err)
		}
		result := resp.Header.Get("X-Matrix-Ticket")
		if (result != "") != (want == http.StatusOK) {
			t.Fatalf("unexpected ticket disclosure or missing grant for %s", action)
		}
		return result
	}

	post(foreign, "presence", "", http.StatusForbidden)
	machine = "74af39fe-8f80-4202-b433-22135d4a1fbd"
	post(owner, "presence", "", http.StatusForbidden)
	machine = instance
	post(owner, "presence", "", http.StatusNoContent)
	post(foreign, "poll", "", http.StatusForbidden)
	ticket := post(owner, "poll", "", http.StatusOK)
	post(owner, "presence", ticket, http.StatusForbidden)
	machine = "74af39fe-8f80-4202-b433-22135d4a1fbd"
	post(owner, "renew", ticket, http.StatusConflict)
	post(owner, "complete", ticket, http.StatusConflict)
	machine = instance
	for _, action := range []string{"renew", "complete"} {
		post(foreign, action, ticket, http.StatusConflict)
		post(owner, action, ticket, http.StatusNoContent)
	}
	post(owner, "complete", ticket, http.StatusConflict)
}
