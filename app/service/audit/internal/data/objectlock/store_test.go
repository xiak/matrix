package objectlock

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

func TestBindingExcludesCredentialsButPinsCustodyLocation(t *testing.T) {
	c := Config{Endpoint: "https://archive.invalid", Bucket: "approved", Region: "local", Access: "writer", Secret: "test"}
	a, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Access, c.Secret = "reader", "rotated"
	b, err := Open(c)
	if err != nil || b.Target() != a.Target() {
		t.Fatal("credential-specific route")
	}
	c.Bucket = "another"
	b, err = Open(c)
	if err != nil || b.Target() == a.Target() {
		t.Fatal("moved without reapproval")
	}
	for _, s := range []string{"http://example.invalid", "https://name:pass@archive.invalid", "https://archive.invalid?key=value", "https://archive.invalid/path"} {
		c.Endpoint = s
		if _, err = Open(c); err == nil {
			t.Fatal("accepted insecure endpoint")
		}
	}
}

type storageStatus int

func (s storageStatus) RoundTrip(*http.Request) (*http.Response, error) {
	res := &http.Response{StatusCode: int(s), Body: http.NoBody, Header: http.Header{}}
	if s != 200 {
		res.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	return res, nil
}
func TestOnlyTransportLossAdmitsADegradedWrite(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), "GET", "https://archive.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []storageStatus{200, 403, 404, 502, 503, 504} {
		res, err := (observedClock{status}).RoundTrip(req)
		switch status {
		case 200:
			if !errors.Is(err, d.ErrUnproven) {
				t.Fatal("missing time accepted")
			}
		case 403, 404:
			if err != nil || res.StatusCode != int(status) {
				t.Fatal("lost service rejection", err)
			}
		default:
			if !errors.Is(err, d.ErrOffline) {
				t.Fatal("unrecognized transport loss", status, err)
			}
		}
	}
	for _, loss := range []error{d.ErrOffline, context.DeadlineExceeded} {
		if evidenceError(loss, d.ErrDenied) != d.ErrDenied || evidenceError(d.ErrDenied, loss) != d.ErrDenied {
			t.Fatal("transport error hid denial")
		}
	}
}

func TestPrivateStoreBindsTLSWithoutChangingCustody(t *testing.T) {
	c := Config{Endpoint: "https://127.0.0.1:443", Bucket: "sealed", Region: "local", Access: "reader", Secret: "test"}
	a, e := Open(c)
	if e != nil {
		t.Fatal(e)
	}
	c.ClientTLS = &tls.Config{RootCAs: x509.NewCertPool(), Certificates: []tls.Certificate{{}}, MinVersion: tls.VersionTLS12}
	c.Withdrawn = true
	b, e := Open(c)
	if e != nil || a.Target() != b.Target() {
		t.Fatal("custody changed", e)
	}
	if _, e = b.Versions(context.Background(), "fixture"); !errors.Is(e, d.ErrOffline) {
		t.Fatal(e)
	}
	c.Withdrawn = false
	for _, change := range []func(*tls.Config){
		func(c *tls.Config) { c.RootCAs = nil }, func(c *tls.Config) { c.Certificates = nil }, func(c *tls.Config) { c.InsecureSkipVerify = true }, func(c *tls.Config) { c.ServerName = "another" },
	} {
		target := c
		target.ClientTLS = c.ClientTLS.Clone()
		change(target.ClientTLS)
		if _, e := Open(target); !errors.Is(e, d.ErrDenied) {
			t.Fatal("incomplete trust accepted")
		}
	}
	c.Endpoint = "http://127.0.0.1:80"
	if _, e := Open(c); !errors.Is(e, d.ErrDenied) {
		t.Fatal("plaintext fallback")
	}
}
