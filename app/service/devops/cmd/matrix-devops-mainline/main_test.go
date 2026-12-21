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
		err := mainline.ReconcileHosting(t.Context(), hostingAPI{operator{root}, g}, enrolled, d, mainline.Timeline{}, false, report)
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
