package elk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

func TestFixedTargetsAndBoundedProtocol(t *testing.T) {
	var called atomic.Int64
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Add(1) }))
	defer trap.Close()
	writer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL, http.StatusTemporaryRedirect)
	}))
	defer writer.Close()
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			t.Error("missing restricted identity")
		}
		w.Write([]byte(strings.Repeat("x", 65537)))
	}))
	defer verify.Close()
	c := Config{Input: writer.URL, Search: verify.URL, Index: "matrix-" + strings.Repeat("a", 24) + "-events", Ingest: Access{"matrix", strings.Repeat("a", 32)}, Verify: Access{"verifier", strings.Repeat("b", 32)}}
	for _, mutate := range []func(*Config){
		func(v *Config) { v.Search = "http://api.test:9000" },
		func(v *Config) { v.Input += "/path" },
		func(v *Config) { v.Index = "*" },
		func(v *Config) { v.Verify.Username = "elastic" },
		func(v *Config) { v.Verify.Password = v.Ingest.Password },
		func(v *Config) { v.Input = "https://u:p@api.test:8080" },
	} {
		v := c
		mutate(&v)
		if _, err := New(v); err == nil {
			t.Fatal("invalid profile")
		}
	}
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Send(context.Background(), domain.Record{}); err == nil || called.Load() != 0 {
		t.Fatal("redirect followed")
	}
	if _, ok, err := p.Read(t.Context(), strings.Repeat("a", 64)); ok || err == nil {
		t.Fatal("overlong response")
	}
	if _, _, err := p.Read(t.Context(), "../_security"); err != domain.Invalid {
		t.Fatal("invalid ID")
	}
}
