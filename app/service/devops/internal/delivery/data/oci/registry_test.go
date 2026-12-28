package oci

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

func publication(pin []byte) domain.MainlineInput {
	return domain.MainlineInput{Destination: domain.Destination{Scope: devops.ResourceScope{TenantID: "tenant_one"}, ProjectID: "project-one", PipelineID: "pipeline-one", RevisionDigest: domain.ContentDigest([]byte("revision")), RegistryPin: domain.ContentDigest(pin), Repository: "team/sum"}, RunID: devops.ResourceID("pipeline-run-" + strings.Repeat("a", 48)), InputDigest: domain.ContentDigest([]byte("run")), BindingDigest: domain.ContentDigest([]byte("binding")), MergeCommit: strings.Repeat("a", 40), SourceDigest: domain.ContentDigest([]byte("source")), Toolchain: devops.Go126OfflineToolchainImageDigest}
}

func TestConfirmRecoversLostResponseAndFailsClosedOnChangedContent(t *testing.T) {
	objects := map[string][]byte{}
	writes := 0
	var damaged bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := "/v2/team/sum/"
		name, _, _ := r.BasicAuth()
		if !strings.HasPrefix(r.URL.Path, scope) {
			t.Error("request left repository")
		}
		if r.Method == "GET" {
			if name != "matrix_reader" {
				t.Error("read used publisher")
			}
			key := filepath.Base(r.URL.Path)
			b, found := objects[key]
			if !found {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Docker-Content-Digest", key)
			if damaged {
				b = []byte("corrupt")
			}
			_, _ = w.Write(b)
			return
		}
		if name != "matrix_publisher" {
			t.Error("write used non-publisher")
		}
		if r.Method == "POST" {
			w.Header().Set("Location", scope+"blobs/uploads/abc")
			w.WriteHeader(202)
			return
		}
		b, _ := io.ReadAll(r.Body)
		digest := domain.ContentDigest(b)
		if r.URL.Query().Get("digest") != digest && filepath.Base(r.URL.Path) != digest {
			t.Error("not addressed by digest")
		}
		objects[digest] = b
		writes++
		if writes == 3 {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(201)
	}))
	defer server.Close()
	pin := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	input := publication(pin)
	// Use the fixture transport only for this ephemeral test port.
	var sent atomic.Int32
	r := &Registry{client: server.Client(), destination: input.Destination, origin: server.URL, prefix: "/v2/team/sum/", reader: []byte("reader"),
		manifestSent: func(digest string) {
			if digest != domain.ContentDigest([]byte("manifest")) {
				t.Errorf("unexpected manifest write %s", digest)
			}
			sent.Add(1)
		}}
	id, err := input.CommandID()
	if err != nil {
		t.Fatal(err)
	}
	image := Image{id, content(manifestType, []byte("manifest")), content(configType, []byte("config")), content(layerType, []byte("layer"))}
	ctx := context.Background()
	if r.Confirm(ctx, input, image, false) == nil || writes != 0 {
		t.Fatal("missing accepted")
	}
	if err := r.Confirm(ctx, input, image, true); err == nil || writes != 0 {
		t.Fatal("read grant authorized a write")
	}
	var grants int
	r.obtainWriter = func() ([]byte, error) { grants++; return bytes.Repeat([]byte("w"), 32), nil }
	if err := r.Confirm(ctx, input, image, true); err != nil {
		t.Fatal(err)
	}
	if grants != 1 {
		t.Fatal("writer not obtained once")
	}
	clear(r.writer)
	r.writer = nil
	r.obtainWriter = func() ([]byte, error) {
		t.Fatal("writer recovered without confirmed absence")
		return nil, ErrUntrusted
	}
	if err := r.Confirm(ctx, input, image, true); err != nil || writes != 3 {
		t.Fatal("non-idempotent replay", writes, err)
	}
	damaged = true
	if r.Confirm(ctx, input, image, true) == nil || writes != 3 {
		t.Fatal("corrupt receipt repaired or accepted")
	}
	if count := sent.Load(); count != 1 {
		t.Fatalf("lost PUT response, verification GET and replay produced %d observed writes, want one", count)
	}
	input.Destination.Repository = "team/other"
	if r.Confirm(ctx, input, image, true) != ErrUntrusted {
		t.Fatal("changed grant accepted")
	}
	if _, err := Build(input, []byte("foreign")); err == nil {
		t.Fatal("untrusted layer accepted")
	}
	if _, err := NewRegistry(input.Destination, "https://127.0.0.1:21712", []byte("wrong"), bytes.Repeat([]byte("x"), 32), bytes.Repeat([]byte("y"), 32)); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

func TestGoInventoryKeepsVersionsButNotPrivateBuildPaths(t *testing.T) {
	raw := &debug.BuildInfo{GoVersion: "go1.26.8", Main: debug.Module{Path: "example.org/freight"},
		Settings: []debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"}, {Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"}, {Key: "secret", Value: "private-value"}},
		Deps: []*debug.Module{
			{Path: "example.org/tax", Version: "v0.0.0", Replace: &debug.Module{Path: "/tmp/private-build"}},
			{Path: "example.org/rates", Version: "v1.1.0", Replace: &debug.Module{Path: "example.org/fork", Version: "v1.1.1"}},
		}}
	d := domain.ContentDigest([]byte("executable"))
	out, err := linkedModules(raw, d)
	if err != nil || out.BinaryDigest != d || len(out.Modules) != 2 || out.Modules[0].Replacement == nil || out.Modules[0].Replacement.Path != "example.org/fork" || !out.Modules[1].Local {
		t.Fatal(out, err)
	}
	doc, _ := json.Marshal(out)
	if bytes.Contains(doc, []byte("private")) {
		t.Fatal("private path or environment in inventory")
	}
	raw.Deps[0].Replace.Version = "(devel)"
	if got, err := linkedModules(raw, d); err != nil || !got.Modules[1].Local || got.Modules[1].Replacement != nil {
		t.Fatal("Go local replacement marker")
	}
	raw.Settings = append(raw.Settings, raw.Settings[0])
	if _, err := linkedModules(raw, d); err == nil {
		t.Fatal("ambiguous build settings")
	}
	raw.Settings = raw.Settings[:len(raw.Settings)-1]
	raw.Settings[2].Value = "1"
	if _, err := linkedModules(raw, d); err == nil {
		t.Fatal("different build profile")
	}
	if _, err := Inventory([]byte("not a Go executable")); err == nil {
		t.Fatal("foreign executable")
	}
}

func TestHostedRegistryProtocol(t *testing.T) {
	root := os.Getenv("MATRIX_TEST_HOSTED_OCI")
	if root == "" {
		t.Skip("requires a disposable managed registry")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal("missing fixture material")
		}
		return b
	}
	pin := read("server.crt")
	in := publication(pin)
	file, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	img, err := Build(in, raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRegistry(in.Destination, os.Getenv("MATRIX_TEST_HOSTED_ORIGIN"), pin, read("zot-password"), read("zot-reader"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Confirm(context.Background(), in, img, true); err != nil {
		t.Fatal("native push", err)
	}
	if err := r.Confirm(context.Background(), in, img, false); err != nil {
		t.Fatal("native pull", err)
	}
}
