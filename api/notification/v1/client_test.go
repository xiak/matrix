package notificationv1

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestPreferredAlternateCannotSpendEntireAuthorizationBudget(t *testing.T) {
	restored := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(403)
	}))
	defer restored.Close()
	silent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer silent.Close()
	var f Failover
	f.avoidPrimaryUntil.Store(time.Now().Add(2 * time.Second).UnixNano())
	client := restored.Client()
	client.Timeout = 3 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	code, _, err := f.Post(ctx, client, restored.URL, silent.URL, "product-access", nil, []byte("{}"), true)
	if err != nil || code != 403 {
		t.Fatal("did not obtain the live denial", code, err)
	}
}

func TestFailoverKeepsIdentityAndHonorsDenials(t *testing.T) {
	var calls atomic.Int64
	m := Message{ID: "m1", Kind: "audit.failure", Channel: "webhook"}
	backup := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		payload, _ := io.ReadAll(r.Body)
		want, _ := json.Marshal(m)
		if !bytes.Equal(payload, want) || r.Header.Get("X-Matrix-Subscription") != "audit" || r.Header.Get("X-Matrix-Tenant") != "beta" || r.Header.Get("Authorization") != "Bearer key" || r.URL.Path != "/v1/messages" {
			t.Error("changed submission")
		}
		_, _ = w.Write([]byte(`{"id":"m1","kind":"audit.failure","channel":"webhook","state":"pending"}`))
	}))
	defer backup.Close()
	var status atomic.Int64
	var upgraded atomic.Bool
	primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if upgraded.Load() {
			ReplyUpgrade(w, r)
			return
		}
		w.Header().Set("Location", backup.URL+"/v1/messages")
		w.WriteHeader(int(status.Load()))
	}))
	defer primary.Close()
	client := primary.Client()
	client.Timeout = 3 * time.Second
	b := Binding{Endpoint: primary.URL, Alternate: backup.URL, Tenant: "beta", Subscription: "audit", Credential: "key"}
	for _, c := range []int64{200, 307, 400, 401, 403, 409, 421, 429} {
		status.Store(c)
		if b.publish(t.Context(), client, new(Failover), m) == nil || calls.Load() != 0 {
			t.Fatalf("retried status %d", c)
		}
	}
	status.Store(503)
	if err := b.publish(t.Context(), client, new(Failover), m); err != nil || calls.Load() != 1 {
		t.Fatalf("failover %v", err)
	}
	upgraded.Store(true)
	if err := b.publish(t.Context(), client, new(Failover), m); err != nil || calls.Load() != 2 {
		t.Fatalf("verified upgrade missing %v", err)
	}
	if code, _, err := new(Failover).Post(t.Context(), client, b.Endpoint, b.Alternate, "product-access", nil, nil, true); err != nil || code != 421 || calls.Load() != 2 {
		t.Fatal("upgraded version treated as alternate registry")
	}
	for _, v := range []string{"https://user@alt", "http://alt", "https://primary:443", "https://alt?q", "https://alt/", "https://alt#x"} {
		if DistinctOrigins("https://primary", v) {
			t.Fatal("unsafe origin", v)
		}
	}
}
