package objectlock

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestVersionBoundLockEvidence(t *testing.T) {
	until := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	stamp := until.Format(time.RFC3339)
	for _, scenario := range []string{"complete", "omitted", "partial", "denied", "offline-denied", "offline", "conflict", "ambiguous", "wrong-version", "off", "expired", "governance", "short", "missing-hold"} {
		t.Run(scenario, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method != "GET" || r.URL.Path != "/sealed/entry" || q.Get("versionId") != "pinned" {
					t.Errorf("escaped version %s", r.URL)
					rw.WriteHeader(403)
					return
				}
				if scenario == "offline" || scenario == "offline-denied" {
					if scenario == "offline-denied" && q.Has("legal-hold") {
						rw.WriteHeader(http.StatusForbidden)
					} else {
						rw.WriteHeader(http.StatusServiceUnavailable)
					}
					return
				}
				if q.Has("retention") || q.Has("legal-hold") {
					if scenario != "omitted" && scenario != "partial" && scenario != "conflict" && scenario != "missing-hold" {
						rw.WriteHeader(403)
						return
					}
					if q.Has("retention") {
						_, _ = io.WriteString(rw, "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>"+stamp+"</RetainUntilDate></Retention>")
						return
					}
					if scenario == "missing-hold" {
						_, _ = io.WriteString(rw, "<LegalHold/>")
						return
					}
					_, _ = io.WriteString(rw, "<LegalHold><Status>ON</Status></LegalHold>")
					return
				}
				h := rw.Header()
				h.Set("X-Amz-Version-Id", "pinned")
				if scenario != "omitted" && scenario != "denied" && scenario != "missing-hold" {
					h.Set("X-Amz-Object-Lock-Mode", "COMPLIANCE")
					h.Set("X-Amz-Object-Lock-Retain-Until-Date", stamp)
					h.Set("X-Amz-Object-Lock-Legal-Hold", "ON")
				}
				switch scenario {
				case "partial", "conflict":
					h.Del("X-Amz-Object-Lock-Legal-Hold")
					if scenario == "conflict" {
						h.Set("X-Amz-Object-Lock-Retain-Until-Date", until.Add(time.Hour).Format(time.RFC3339))
					}
				case "ambiguous":
					h.Add("X-Amz-Object-Lock-Legal-Hold", "OFF")
				case "wrong-version":
					h.Set("X-Amz-Version-Id", "alien")
				case "off":
					h.Set("X-Amz-Object-Lock-Legal-Hold", "OFF")
				case "expired":
					h.Set("X-Amz-Object-Lock-Retain-Until-Date", until.Add(-2*time.Hour).Format(time.RFC3339))
				case "governance":
					h.Set("X-Amz-Object-Lock-Mode", "GOVERNANCE")
				case "short":
					_, _ = io.WriteString(rw, "x")
					return
				}
				_, _ = io.WriteString(rw, "payload")
			}))
			defer server.Close()
			s, e := Open(Config{Endpoint: server.URL, Bucket: "sealed", Region: "local", Access: "test", Secret: "test"})
			if e != nil {
				t.Fatal(e)
			}
			v := d.Version{Key: "entry", ID: "pinned", Size: 7, SHA256: d.Digest([]byte("payload"))}
			body, proof, e := s.Read(t.Context(), v)
			if e == nil {
				e = v.Check(body, proof, until)
			}
			good := scenario == "complete" || scenario == "omitted" || scenario == "partial"
			if (e == nil) != good || errors.Is(e, d.ErrOffline) != (scenario == "offline") {
				t.Fatalf("proof=%+v err=%v", proof, e)
			}
		})
	}
}

func TestPublicationRequiresAUniqueNameAndLiveBucketAdmission(t *testing.T) {
	const version = "<Version><Key>entry</Key><VersionId>one</VersionId></Version>"
	for _, tc := range []struct {
		name, listing, want string
	}{
		{"vacant", "", "new"},
		{"lost-reply", version, "one"},
		{"multiple", version + version, ""},
		{"mutable", "<Version><Key>entry</Key><VersionId>null</VersionId></Version>", ""},
		{"tombstone", "<DeleteMarker><Key>entry</Key></DeleteMarker>", ""},
		{"partial", "<IsTruncated>true</IsTruncated>", ""},
		{"suspended", "", ""},
		{"unlocked", "", ""},
		{"refused-during-outage", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Release the read-only checks together. No mutation may race a
			// delayed denial. Bound the rendezvous even on a broken transport.
			ready := make(chan struct{})
			seen := make(chan string, 4)
			writes := make(chan bool, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method == "PUT" {
					writes <- r.Header.Get("If-None-Match") == "*" && r.Header.Get("X-Amz-Object-Lock-Mode") == "COMPLIANCE" && r.Header.Get("X-Amz-Object-Lock-Legal-Hold") == "ON" && r.Header.Get("X-Amz-Checksum-Sha256") != ""
					w.Header().Set("X-Amz-Version-Id", "new")
					w.WriteHeader(http.StatusOK)
					return
				}
				var op string
				for _, k := range []string{"versioning", "object-lock", "versions"} {
					if q.Has(k) {
						op = k
					}
				}
				seen <- op
				select {
				case <-r.Context().Done():
					return
				case <-ready:
				}
				switch op {
				case "versions":
					if tc.name == "refused-during-outage" {
						w.WriteHeader(503)
						return
					}
					_, _ = io.WriteString(w, "<ListVersionsResult>"+tc.listing+"</ListVersionsResult>")
				case "versioning":
					if tc.name == "suspended" {
						_, _ = io.WriteString(w, "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>")
						return
					}
					_, _ = io.WriteString(w, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
				case "object-lock":
					if tc.name == "refused-during-outage" {
						w.WriteHeader(403)
						return
					}
					if tc.name == "unlocked" {
						_, _ = io.WriteString(w, "<ObjectLockConfiguration/>")
						return
					}
					_, _ = io.WriteString(w, "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")
				default:
					w.WriteHeader(400)
				}
			}))
			defer server.Close()
			s, err := Open(Config{Endpoint: server.URL, Bucket: "sealed", Region: "local", Access: "test", Secret: "test"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan struct{})
			var id string
			go func() {
				defer close(done)
				id, err = s.FindOrCreate(ctx, "entry", []byte("encrypted"), time.Now().Add(time.Hour))
			}()
			required := map[string]bool{"versioning": true, "object-lock": true, "versions": true}
			for len(required) > 0 {
				select {
				case op := <-seen:
					delete(required, op)
				case <-ctx.Done():
					t.Fatalf("bucket admission blocked: %v", required)
				case <-writes:
					t.Fatal("unadmitted write")
				}
			}
			close(ready)
			<-done
			if id != tc.want || (err == nil) != (tc.want != "") || errors.Is(err, d.ErrOffline) {
				t.Fatalf("version %q, error %v", id, err)
			}
			if tc.want == "new" {
				if len(writes) != 1 || !<-writes {
					t.Fatal("missing conditional locked create")
				}
			} else if len(writes) != 0 {
				t.Fatal("unexpected mutation")
			}
		})
	}
}
