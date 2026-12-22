package delivery

import (
	"crypto/sha256"
	"fmt"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBindingAndChannelIsolation(t *testing.T) {
	key := strings.Repeat("a", 48)
	s := Subscription{Tenant: "shop", Consumer: "audit", Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(key))), Kinds: []string{"audit.failure"}}
	r := Routes{Registry: "https://internal", Credential: strings.Repeat("b", 48), Release: "team/notify/test/1.0.0", Subscriptions: map[string]Subscription{"access": s}}
	if r.Prepare() != nil || r.Authenticate(key, "access", "shop") != "access" || r.Authenticate(key, "access", "other") != "" || r.Authenticate(key, "another", "shop") != "" {
		t.Fatal("crossed credential boundary")
	}
	if !r.Permits("access", domain.Message{Kind: "audit.failure", Channel: "inbox"}) || r.Permits("access", domain.Message{Kind: "audit.failure", Channel: "webhook"}) || r.Permits("access", domain.Message{Kind: "tenant.invitation", Channel: "inbox"}) {
		t.Fatal("undeclared purpose")
	}
	r.Subscriptions["other"] = s
	if r.Prepare() == nil {
		t.Fatal("duplicated credential")
	}
	delete(r.Subscriptions, "other")
	s.MeterDigest = s.Digest
	r.Subscriptions["access"] = s
	if r.Prepare() == nil {
		t.Fatal("sender credential doubles as meter")
	}
	meter := strings.Repeat("m", 48)
	s.MeterDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(meter)))
	r.Subscriptions["access"] = s
	if r.Prepare() != nil || r.Meter(key) != "" || r.Meter(meter) != "access" || r.Authenticate(meter, "access", "shop") != "" {
		t.Fatal("meter must only read its assigned subscription")
	}
	for _, credential := range []string{key, meter, r.Credential} {
		r.PoolDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(credential)))
		if r.Prepare() == nil {
			t.Fatal("reused credential for pool accounting")
		}
	}
	pool := strings.Repeat("p", 48)
	r.PoolDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(pool)))
	if r.Prepare() != nil || !r.PoolMeter(pool) || r.PoolMeter(key) || r.PoolMeter(meter) || r.Authenticate(pool, "", "") != "" || r.Meter(pool) != "" {
		t.Fatal("pool meter credential is not isolated")
	}
	r.Elastic = true
	for _, key := range []string{pool, key, meter, r.Credential} {
		r.OperatorDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(key)))
		if r.Prepare() == nil {
			t.Fatal("reused operator credential")
		}
	}
	op := strings.Repeat("o", 48)
	r.OperatorDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(op)))
	if r.Prepare() != nil || !r.Operator(op) || r.Operator(key) || r.PoolMeter(op) || r.Authenticate(op, "", "") != "" {
		t.Fatal("operator can impersonate a subscriber")
	}
	s.Webhook = "http://external"
	s.Secret = key
	r.Subscriptions["access"] = s
	if r.Prepare() == nil {
		t.Fatal("cleartext callback")
	}
}

// A late TLS close_notify after cancellation belongs to the departing
// subscription. Flushing twice must not record another byte or another sale.
func TestFlushChargesWebhookClosureToOriginalWindow(t *testing.T) {
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer peer.Close()
	binding := Subscription{Tenant: "shop", Consumer: "audit", Digest: fmt.Sprintf("%x", sha256.Sum256([]byte("grant"))), Kinds: []string{"audit.failure"}, Webhook: peer.URL, Secret: strings.Repeat("w", 40)}
	r := Routes{Registry: "https://internal", Credential: strings.Repeat("x", 40), Release: "team/notify/test/v1", Subscriptions: map[string]Subscription{"audit": binding}}
	if err := r.Prepare(); err != nil {
		t.Fatal(err)
	}
	tr := r.webhooks["audit"].Transport.(*http.Transport)
	tr.TLSClientConfig = peer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	m := domain.Receipt{Message: domain.Message{ID: "one", Kind: "audit.failure", Channel: "webhook"}}
	if err := r.Deliver(t.Context(), "audit", m); err != nil {
		t.Fatal(err)
	}
	before := r.Usage().ReadPool("webhook")
	r.CloseIdleWebhooks()
	after := r.Usage().ReadPool("webhook")
	if before.SentBytes <= 0 || after.SentBytes <= before.SentBytes || after.SentBytes != after.Members["audit"].SentBytes || after.Attempts != before.Attempts || after.Delivered != before.Delivered {
		t.Fatal("lost or misattributed TLS close", before, after)
	}
	r.CloseIdleWebhooks()
	if r.Usage().ReadPool("webhook").SentBytes != after.SentBytes {
		t.Fatal("double charge")
	}
}
