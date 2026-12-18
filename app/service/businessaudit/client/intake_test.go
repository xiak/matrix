package client

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAmbiguousSubmissionAndGuardedReturn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	var down atomic.Bool
	var writes, probes, redirects atomic.Int32
	token := strings.Repeat("x", 64)
	const payload = `{"eventId":"approval-7","actorRef":"customer"}`
	var sites [2]string
	roots := x509.NewCertPool()
	for i := range sites {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ready" {
				if r.Header.Get("Authorization") != "" {
					t.Error("probe leaked credentials")
				}
				if i == 0 {
					if down.Load() {
						probes.Store(0)
						w.WriteHeader(503)
						return
					}
					probes.Add(1)
				}
				w.WriteHeader(204)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("missing grant")
			}
			switch r.URL.Path {
			case "/v1/events":
				body, _ := io.ReadAll(r.Body)
				if string(body) != payload || r.Method != "POST" {
					t.Error("altered event")
				}
				writes.Add(1)
				if i == 0 {
					// The first site commits, then its response becomes unreachable.
					down.Store(true)
					<-r.Context().Done()
					return
				}
				_, _ = io.WriteString(w, "original receipt")
			case "/v1/receipts/approval-7":
				_, _ = io.WriteString(w, "original receipt")
			case "/v1/usage":
				http.Redirect(w, r, "/external", 307)
			case "/external":
				redirects.Add(1)
			case "/v1/receipts/denied":
				w.WriteHeader(403)
			case "/v1/receipts/duplicate":
				w.WriteHeader(409)
			case "/v1/receipts/peak":
				w.WriteHeader(429)
			default:
				t.Error("unexpected route")
			}
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		defer server.Close()
		sites[i] = server.URL
		roots.AddCert(server.Certificate())
	}
	defer cancel()
	c, err := New(ctx, sites, roots, token)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Submit(ctx, []byte(payload))
	if err != nil || got.Endpoint != sites[1] || got.Status != 200 || string(got.Body) != "original receipt" || writes.Load() != 2 || got.Attempts != 2 {
		t.Fatal(got, err)
	}
	down.Store(false)
	for c.Active() != sites[0] && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	receipt, err := c.Receipt(ctx, "approval-7")
	if err != nil || string(receipt.Body) != string(got.Body) || receipt.Endpoint != sites[0] || probes.Load() < 3 {
		t.Fatal("unsafe failback", err)
	}
	for id, status := range map[string]int{"denied": 403, "duplicate": 409, "peak": 429} {
		r, err := c.Receipt(ctx, id)
		if err != nil || r.Status != status || r.Attempts != 1 {
			t.Fatal(id, r, err)
		}
	}
	if r, err := c.Usage(ctx); err != nil || r.Status != 307 || r.Attempts != 1 || redirects.Load() != 0 {
		t.Fatal("followed redirect")
	}
	if _, err := c.Submit(ctx, []byte(`{"eventId":"a","eventId":"b"}`)); err == nil || writes.Load() != 2 {
		t.Fatal("ambiguous event ID")
	}
	if _, err := c.Receipt(ctx, "../usage"); err == nil {
		t.Fatal("path injection")
	}
	cancel()
	if _, err := c.Usage(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatal("active after shutdown", err)
	}
}

func TestOnlyConfiguredOrigins(t *testing.T) {
	const a = "https://a.test"
	for _, site := range []string{a, "http://a.test", "https://user@b.test", "https://b.test/x", "https://b.test?x", "https://b.test#x"} {
		if _, err := New(t.Context(), [2]string{a, site}, x509.NewCertPool(), strings.Repeat("x", 64)); err == nil {
			t.Fatal(site)
		}
	}
}
