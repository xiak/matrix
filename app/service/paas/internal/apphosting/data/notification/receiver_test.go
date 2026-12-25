package notification

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/publishnotification"
)

func TestRetriesKeepOnlyTheOriginalServiceEnvelope(t *testing.T) {
	event := publishnotification.Event{ID: "ab3", Deployment: "orders", Fact: "deployment.failed", Lease: "private-lease", Occurred: time.Now().UTC()}
	envelope, err := iamv1.NewNotificationEvent("account", "paas", "orders", "paas-ab3", iamv1.DeploymentFailed, event.Occurred)
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := json.Marshal(envelope)
	results := make(chan int, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(raw, expected) || r.URL.RequestURI() != iamv1.NotificationEventPath || r.Method != "POST" ||
			r.Header.Get("Content-Type") != "application/cloudevents+json" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
			t.Error("unexpected service envelope or identity")
		}
		select {
		case status := <-results:
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(status)
		default:
			t.Error("unexpected additional submission")
			w.WriteHeader(500)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	pair := server.TLS.Certificates[0]
	priv, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
	for _, origin := range []string{"http://insecure", server.URL + "/custom", server.URL + "?q", server.URL + "#fragment", "https://user@host"} {
		if _, err := New(origin, cert, cert, key); err == nil {
			t.Fatal("unsafe origin", origin)
		}
	}
	receiver, err := New(server.URL, cert, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.client.CloseIdleConnections()
	for _, s := range []struct {
		code int
		want publishnotification.Outcome
	}{
		{503, publishnotification.Retry}, {429, publishnotification.Retry}, {204, publishnotification.Delivered},
		{307, publishnotification.Rejected}, {403, publishnotification.Rejected}, {409, publishnotification.Rejected},
	} {
		results <- s.code
		if got := receiver.Send(context.Background(), "account", event); got != s.want {
			t.Fatalf("%d returned %s", s.code, got)
		}
		event.Lease = "new-lease"
	}
	event.Fact = "unregistered"
	if receiver.Send(context.Background(), "account", event) != publishnotification.Rejected {
		t.Fatal("forwarded unsupported fact")
	}
}
