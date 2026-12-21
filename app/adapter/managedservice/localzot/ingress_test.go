package localzot

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestQuotaSerializesCompetingWritesAndSurvivesRestart(t *testing.T) {
	root := t.TempDir()
	store := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if err := os.WriteFile(filepath.Join(root, filepath.Base(r.URL.Path)), data, 0600); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusCreated)
	})
	handler := registryIngress(root, 10, store)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for _, name := range []string{"a", "b"} {
		wg.Go(func() {
			<-barrier
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest("PUT", "/v2/team/orders/blobs/uploads/"+name, strings.NewReader("123456")))
			results <- rec.Code
		})
	}
	close(barrier)
	wg.Wait()
	close(results)
	statuses := map[int]int{}
	for c := range results {
		statuses[c]++
	}
	if statuses[201] != 1 || statuses[413] != 1 {
		t.Fatalf("competing uploads: %v", statuses)
	}
	h := registryIngress(root, 10, store)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("PATCH", "/v2/team/orders/blobs/uploads/c", strings.NewReader("12345"))
	req.ContentLength = -1
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatal("chunked body bypassed prior reservation")
	}
	if free, err := remaining(root, 10); err != nil || free != 4 {
		t.Fatal("failed upload changed storage")
	}
}

func TestRegistryRejectsBypassAndMissingCapacity(t *testing.T) {
	h := registryIngress(filepath.Join(t.TempDir(), "unavailable"), 100, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("forwarded unsafe request") }))
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{"PUT", "/v2/team/image/blobs/uploads/x", 503},
		{"POST", "/v2/team/image/blobs/uploads/?mount=sha256:1&from=another/image", 403},
		{"DELETE", "/v2/team/image/manifests/current", 405},
		{"GET", "/v2", 404},
		{"GET", "/metrics", 404},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.code {
			t.Errorf("%s %s: %d", c.method, c.path, rec.Code)
		}
	}
}
