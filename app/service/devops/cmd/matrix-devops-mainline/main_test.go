package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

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
	p := domain.ExecutorProfile{Scope: devops.ResourceScope{TenantID: "tenant"}, ID: "node", PublicKey: strings.Repeat("a", 64),
		Source:      devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea-v1", EndpointOrigin: "https://git-23000-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306", FetchCredentialRef: "read", ReportCredentialRef: "write", WebhookSecretRef: "hook"},
		Binding:     devops.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: "1", RepositoryPath: "team/orders", TrustedDefaultBranch: "main"},
		RegistryPin: domain.ContentDigest([]byte("cert")), Repository: "team/orders",
		Target: domain.DeliveryTarget{Application: "orders", Deployment: "app", Component: "web", Generation: 1, Version: 2}}
	if err := p.Validate(); err != nil {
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
