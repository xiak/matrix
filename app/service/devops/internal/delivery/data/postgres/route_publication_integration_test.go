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
	return *d.Artifact
}
