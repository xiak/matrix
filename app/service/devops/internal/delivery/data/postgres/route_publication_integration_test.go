//go:build linux

package postgres_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// TLS termination in front of real, isolated Zot. Drop the response only
// after a successful manifest PUT. While the outcome is unknown the test
// operator can revoke write consent, then restore just the reader's path.
type publicationFault struct {
	puts, writes, reads atomic.Int32
	hidden              atomic.Bool
	release             atomic.Bool
	confirmed           domain.ArtifactVersion
	moveTag             func(tag, commit string)
}

func (f *publicationFault) start(t *testing.T, crt, key []byte) {
	t.Helper()
	cert, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse("http://127.0.0.1:17446")
	proxy := httputil.NewSingleHostReverseProxy(origin)
	proxy.ErrorLog = log.New(io.Discard, "", 0)
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.Request.Method == http.MethodPut && strings.Contains(r.Request.URL.Path, "/manifests/") && r.StatusCode == 201 {
			f.hidden.Store(true)
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) { panic(http.ErrAbortHandler) }
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, ok := r.BasicAuth()
		if !ok || !strings.HasPrefix(r.URL.Path, "/v2/team/freight/") {
			t.Error("missing auth or foreign repository")
			w.WriteHeader(403)
			return
		}
		if r.Method == http.MethodGet {
			if user != "matrix_reader" {
				t.Error("write account used to read")
			}
			if f.hidden.Load() && !f.release.Load() {
				w.WriteHeader(503)
				return
			}
			if f.release.Load() {
				f.reads.Add(1)
			}
		} else {
			if user != "matrix_publisher" || f.hidden.Load() {
				t.Error("wrong or repeated writer")
			}
			f.writes.Add(1)
			if strings.Contains(r.URL.Path, "/manifests/") {
				f.puts.Add(1)
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	server.Listener.Close()
	server.Listener, err = net.Listen("tcp", "127.0.0.1:28446")
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)
}

func (f *publicationFault) exercise(t *testing.T, ctx context.Context, root string, route domain.DeliveryRoute, path, actor, foreign string, call func(string, string, string, any, int) []byte, grant func(string, ...iam.PolicyStatement) iam.PolicyAttachment) domain.ArtifactVersion {
	t.Helper()
	id, err := route.ID()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "publication-"+id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"registry-reader", "registry-writer"} {
		raw, e := os.ReadFile(filepath.Join(os.Getenv("MATRIX_DEVOPS_HEARTBEAT_PROCESS_TEST_TLS"), name))
		if e != nil || len(raw) < 32 || os.WriteFile(filepath.Join(dir, name), raw, 0600) != nil {
			t.Fatal("missing isolated registry credential")
		}
		clear(raw)
	}
	read := func() mainline.Workbench {
		t.Helper()
		var v mainline.Workbench
		if json.Unmarshal(call(http.MethodGet, path+"/delivery?view=workbench", actor, nil, 200), &v) != nil || len(v.Deliveries) != 1 {
			t.Fatal("invalid workbench")
		}
		return v
	}
	before := read().Deliveries[0]
	if before.Phase != domain.Built || before.Build == nil || f.writes.Load() != 0 {
		t.Fatal("upload before consent")
	}
	verifyTaskGrants(t, path, actor, foreign, route, call, grant, "publication")
	start := time.Now()
	await := func(label string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(85 * time.Second)
		for !done() {
			if time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatalf("%s: phase=%s writes=%d manifests=%d", label, read().Deliveries[0].Phase, f.writes.Load(), f.puts.Load())
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	await("waiting for Zot commit", f.hidden.Load)
	v := read()
	if v.Deliveries[0].Phase != domain.Publishing || v.Deliveries[0].Artifact != nil || len(v.Artifacts) != 0 || v.Deliveries[0].Version != 3 || f.puts.Load() != 1 {
		t.Fatal("unconfirmed artifact became available")
	}
	t.Logf("Zot committed, dropped acknowledgement after %s. No artifact available", time.Since(start))
	revoke := func(purpose string) {
		endpoint := path + "/delivery-publication-" + purpose
		var p mainline.RouteDelegationPlan
		if json.Unmarshal(call(http.MethodGet, endpoint, actor, nil, 200), &p) != nil || p.Status != "ACTIVE" || p.Workload != id {
			t.Fatal("bad grant", purpose)
		}
		cmd := mainline.RouteDelegationCommand{Action: "REVOKE", Workload: id, Version: p.Version, Binding: p.Binding}
		call(http.MethodPost, endpoint, actor, cmd, 200)
		if json.Unmarshal(call(http.MethodGet, endpoint, actor, nil, 200), &p) != nil || p.Status != "UNBOUND" {
			t.Fatal("revocation not visible", purpose)
		}
	}
	revoke("write")
	if err := os.Remove(filepath.Join(dir, "registry-writer")); err != nil {
		t.Fatal(err)
	}
	writes := f.writes.Load()
	recovery := time.Now()
	f.release.Store(true)
	await("read-only confirmation", func() bool {
		if f.reads.Load() < 3 {
			return false
		}
		v = read()
		if v.Deliveries[0].Phase == domain.Published {
			return true
		}
		time.Sleep(time.Second)
		return false
	})
	d := v.Deliveries[0]
	if d.Candidate != before.Candidate || d.Build != nil || d.Version != 4 || d.Attempt != 1 || d.Artifact == nil ||
		d.Artifact.ManifestDigest != before.Build.ManifestDigest || d.Artifact.SourceDigest != before.Build.SourceDigest ||
		f.puts.Load() != 1 || f.writes.Load() != writes || len(v.Artifacts) != 1 {
		t.Fatal("recovery changed artifact or repeated publication")
	}
	revoke("read")
	if after := read(); len(after.Artifacts) != 1 || after.Deliveries[0].Phase != domain.Published {
		t.Fatal("revocation hid history")
	}
	t.Logf("read-only reconciliation %s, %d authenticated reads, one manifest and one artifact", time.Since(recovery), f.reads.Load())
	f.confirmed = *d.Artifact
	return f.confirmed
}

// Verify issuance after Zot lost its acknowledgement and both registry
// delegations were revoked. Neither user can cause another push or deploy.
func (f *publicationFault) verifyDistribution(t *testing.T, api, base, editor, publisher, foreign string, author, issuer iam.User,
	call func(string, string, string, any, int) []byte, grantRun, revokePublish func()) {
	t.Helper()
	v := f.confirmed
	writes := f.writes.Load()
	const tag = "v1.0.0"
	path := base + "/" + tag
	save := map[string]any{"action": "SAVE", "expectedVersion": 0, "runId": v.RunID, "inputDigest": v.InputDigest, "manifestDigest": v.ManifestDigest,
		"title": "Checkout freight", "notes": "Free delivery now includes orders of exactly 5000 cents.", "prerelease": false}
	var draft mainline.SoftwareReleaseView
	start := time.Now()
	if json.Unmarshal(call(http.MethodPost, path, editor, save, http.StatusOK), &draft) != nil || draft.State != "DRAFT" || draft.Version != 1 || draft.Tag != tag || draft.Author != string(author.ID) || draft.VerifyArtifact(v, "VERIFIED") != nil {
		t.Fatal("issuance draft does not describe the recovered artifact")
	}
	saved := time.Since(start)
	publish := map[string]any{"action": "PUBLISH", "expectedVersion": draft.Version, "manifestDigest": draft.ManifestDigest}
	call(http.MethodPost, path, editor, publish, 403)
	call(http.MethodGet, path, foreign, nil, 403)
	call(http.MethodGet, path, publisher, nil, 403)
	call(http.MethodPost, path, publisher, publish, 403)
	grantRun()
	call(http.MethodPost, path, publisher, save, 403)
	start = time.Now()
	var issued mainline.SoftwareReleaseView
	raw := call(http.MethodPost, path, publisher, publish, 200)
	if json.Unmarshal(raw, &issued) != nil || issued.State != "PUBLISHED" || issued.Version != 2 || issued.Tag != tag ||
		issued.Author != draft.Author || issued.Actor != string(issuer.ID) || issued.Notes != draft.Notes || issued.Title != draft.Title || issued.Prerelease || issued.VerifyArtifact(v, "VERIFIED") != nil {
		t.Fatal("issued a different draft")
	}
	elapsed := time.Since(start)
	names := map[string]string{}
	for _, person := range issued.Actors {
		names[person.ID] = person.Username
	}
	if len(issued.Actors) != 2 || names[issued.Author] != author.LoginName || names[issued.Actor] != issuer.LoginName {
		t.Fatal("issuer identity mismatch")
	}
	check := func(data []byte) {
		t.Helper()
		var view mainline.SoftwareReleaseView
		if json.Unmarshal(data, &view) != nil || view.SoftwareRelease != issued.SoftwareRelease {
			t.Fatal("published evidence changed")
		}
	}
	f.moveTag(tag, issued.MergeCommit)
	check(call(http.MethodGet, path, publisher, nil, 200))
	check(call(http.MethodPost, path, publisher, publish, 200))
	save["expectedVersion"] = issued.Version
	call(http.MethodPost, path, editor, save, 409)
	call(http.MethodGet, path, foreign, nil, 403)
	revokePublish()
	call(http.MethodPost, path, publisher, publish, 403)
	check(call(http.MethodGet, path, editor, nil, 200))
	evidence := api + "/v1/projects/" + string(issued.Project) + "/changes/" + string(issued.Run)
	query := "?pipelineId=" + string(issued.Pipeline)
	var proof struct {
		mainline.SupplyChain
		SBOMDigest string
	}
	if json.Unmarshal(call(http.MethodGet, evidence+"/supply-chain"+query, editor, nil, 200), &proof) != nil ||
		proof.Inventory == nil || proof.RunID != issued.Run || proof.ProjectID != issued.Project || proof.PipelineID != issued.Pipeline ||
		proof.ManifestDigest != issued.ManifestDigest || proof.ArtifactID != issued.ArtifactID || proof.SourceDigest != v.SourceDigest ||
		proof.MergeCommit != v.MergeCommit || proof.InputDigest != v.InputDigest || proof.InventoryStatus != "VERIFIED" {
		t.Fatal("missing attested release evidence")
	}
	sbom := call(http.MethodGet, evidence+"/sbom"+query, editor, nil, 200)
	var doc struct {
		BomFormat, SpecVersion string
		Metadata               struct {
			Component struct{ Name, Version string }
		}
		Components []struct {
			Type, Name, Version string
			Hashes              []struct{ Alg, Content string }
		}
	}
	if domain.ContentDigest(sbom) != proof.SBOMDigest || json.Unmarshal(sbom, &doc) != nil ||
		doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Metadata.Component.Name != v.ID || doc.Metadata.Component.Version != v.ManifestDigest {
		t.Fatal("downloaded SBOM did not match the issued container")
	}
	var apps int
	for _, c := range doc.Components {
		if c.Type != "application" {
			continue
		}
		apps++
		if c.Name != proof.Inventory.Module || c.Version != v.MergeCommit || len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" || "sha256:"+c.Hashes[0].Content != proof.Inventory.BinaryDigest {
			t.Fatal("SBOM application does not match the signed binary")
		}
	}
	if apps != 1 {
		t.Fatal("expected exactly one application")
	}
	if f.puts.Load() != 1 || f.writes.Load() != writes {
		t.Fatal("distribution repeated a registry write")
	}
	t.Logf("issue %s merge=%.10s manifest=%.19s binary=%.19s SBOM=%d draft=%s publish=%s", tag, issued.MergeCommit, issued.ManifestDigest, proof.Inventory.BinaryDigest, len(sbom), saved, elapsed)
}
