package nethttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebhookRelayHasOneBoundDestinationAndNoCallerAuthority(t *testing.T) {
	if _, err := NewWebhookRelay("tenant-one", "../another"); err == nil {
		t.Fatal("invalid binding")
	}
	h, err := NewWebhookRelay("tenant-one", "source-one")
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
		if r.Method != "POST" || r.URL.RequestURI() != path || string(b) != raw || r.Header.Get("X-Gitea-Signature") != "signature" || r.Header.Get("X-Internal") != "" {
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
		for _, key := range headers {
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
	for _, key := range []string{"Authorization", "Idempotency-Key", "X-Gitea-Signature", "Content-Type", "X-Gitea-Event", "Content-Encoding", "Matrix-Tenant-ID"} {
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
