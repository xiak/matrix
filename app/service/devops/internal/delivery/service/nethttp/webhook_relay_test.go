package nethttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRelayRetriesOnlyTemporaryFailureWithTheSameDelivery(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		h, err := NewWebhookRelay("tenant-one", "source-one", "source-adapter-gitea-v1")
		if err != nil {
			t.Fatal(err)
		}
		calls := make(chan struct{}, 3)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if string(b) != "original" || r.Header.Get("X-Gitea-Delivery") != "event" || r.Header.Get("X-Gitea-Signature") != "signed" {
				t.Error("modified delivery")
			}
			calls <- struct{}{}
			if len(calls) == 1 {
				w.WriteHeader(status)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		h.(*webhookRelay).target = srv.URL
		r := httptest.NewRequest(http.MethodPost, "/gitea", strings.NewReader("original"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Gitea-Event", "pull_request")
		r.Header.Set("X-Gitea-Delivery", "event")
		r.Header.Set("X-Gitea-Signature", "signed")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		srv.Close()
		if status == 503 && (w.Code != 204 || len(calls) != 2) || status == 403 && (w.Code != 403 || len(calls) != 1) {
			t.Fatalf("status %d calls %d upstream %d", w.Code, len(calls), status)
		}
	}
}

func TestWebhookRelayHasOneBoundDestinationAndNoCallerAuthority(t *testing.T) {
	if _, err := NewWebhookRelay("tenant-one", "source-one", "unregistered"); err == nil {
		t.Fatal("unknown relay protocol")
	}
	if _, err := NewWebhookRelay("tenant-one", "../another", "source-adapter-gitea-v1"); err == nil {
		t.Fatal("invalid binding")
	}
	h, err := NewWebhookRelay("tenant-one", "source-one", "source-adapter-gitea-v1")
	if err != nil {
		t.Fatal(err)
	}
	relay := h.(*webhookRelay)
	const path = "/v1/source-ingress/tenant-one/source-one"
	if relay.target != "http://devops-api:8080"+path {
		t.Fatal(relay.target)
	}
	const raw = "{\n \"action\" : \"opened\" }"
	calls := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.RequestURI() != path || string(b) != raw || r.Header.Get("X-Gitea-Signature") != "signature" || r.Header.Get("X-Internal") != "" ||
			r.Header.Get("X-Hub-Signature-256") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Gitea-Delivery") != "event" {
			t.Error("provider bytes, target or authority changed")
		}
		calls <- r.Header.Get("X-Gitea-Event")
		if r.Header.Get("X-Gitea-Event") == "push" {
			w.Header().Set("Location", "/other")
			w.WriteHeader(307)
			_, _ = w.Write([]byte("private error"))
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	relay.target = srv.URL + path
	send := func(route string, headers ...string) int {
		r := httptest.NewRequest(http.MethodPost, route, strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Gitea-Event", "pull_request")
		r.Header.Set("X-Gitea-Signature", "signature")
		r.Header.Set("X-Gitea-Delivery", "event")
		r.Header.Set("X-Internal", "untrusted")
		r.Header.Set("Cookie", "private")
		r.Header.Set("X-Hub-Signature-256", "compat")
		for _, key := range headers {
			if key == "too long" {
				r.Header.Set("X-Gitea-Delivery", strings.Repeat("d", 129))
				continue
			}
			if key == "push" {
				r.Header.Set("X-Gitea-Event", "push")
			} else {
				r.Header.Add(key, "extra")
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Body.Len() != 0 || w.Header().Get("Location") != "" {
			t.Fatal("leaked upstream response")
		}
		return w.Code
	}
	for _, key := range []string{"Authorization", "Idempotency-Key", "X-Gitea-Signature", "Content-Type", "X-Gitea-Event", "Content-Encoding", "Matrix-Tenant-ID", "too long"} {
		if send("/gitea", key) < 400 {
			t.Fatal(key)
		}
	}
	if send("/gitea?target=other") != 404 || send("/admin") != 404 || len(calls) != 0 {
		t.Fatal("unbound route forwarded")
	}
	if send("/gitea") != 204 || send("/gitea", "push") != 502 || len(calls) != 2 {
		t.Fatal("unexpected delivery")
	}
}
