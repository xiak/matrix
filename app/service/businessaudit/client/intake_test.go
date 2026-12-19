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
	"testing/synctest"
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

func TestQuorumElectionPreservesPendingAcknowledgement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var unavailable atomic.Bool
	started, finish := make(chan struct{}), make(chan struct{})
	callEnded := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			if unavailable.Load() {
				w.WriteHeader(503)
			} else {
				w.WriteHeader(204)
			}
			return
		}
		if r.Method == "GET" {
			if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("k", 64) {
				t.Error("missing lookup grant")
			}
			if r.URL.Path == "/v1/receipts/previous" {
				_, _ = io.WriteString(w, "confirmed")
			} else {
				w.WriteHeader(403)
			}
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		select {
		case <-finish:
			_, _ = io.WriteString(w, "committed")
		case <-r.Context().Done():
			close(callEnded)
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	standby := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer standby.Close()
	defer cancel()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	roots.AddCert(standby.Certificate())
	c, err := New(ctx, [2]string{server.URL, standby.URL}, roots, strings.Repeat("k", 64))
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan Result, 1)
	go func() {
		r, _ := c.Submit(ctx, []byte("{\"eventId\":\"approved-1\"}"))
		result <- r
	}()
	select {
	case <-started:
		unavailable.Store(true)
	case <-ctx.Done():
		t.Fatal("no submission")
	}
	for c.Active() != "" && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	read, stopRead := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stopRead()
	if got, err := c.Receipt(read, "previous"); err != nil || got.Attempts != 1 || string(got.Body) != "confirmed" {
		t.Fatal("verified read lost during election", got, err)
	}
	if got, err := c.Receipt(read, "revoked"); err != nil || got.Status != 403 || got.Attempts != 1 {
		t.Fatal("authorization bypass", got, err)
	}
	short, expire := context.WithTimeout(ctx, 50*time.Millisecond)
	defer expire()
	if got, err := c.Usage(short); !errors.Is(err, context.DeadlineExceeded) || got.Attempts != 0 {
		t.Fatal("usage bypassed admission", got, err)
	}
	close(finish)
	select {
	case <-callEnded:
		t.Fatal("canceled the only pending proof")
	case r := <-result:
		if r.Status != 200 || r.Attempts != 1 || string(r.Body) != "committed" {
			t.Fatal("lost acknowledgement", r)
		}
	case <-ctx.Done():
		t.Fatal("unnecessary wait for a new route")
	}
}

func TestFailbackDrainsPendingWritesWithoutBlockingQueries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	var returned atomic.Bool
	var primaryWrites atomic.Int32
	started, release := make(chan struct{}, 1), make(chan struct{})
	var sites [2]string
	roots := x509.NewCertPool()
	for i := range sites {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/ready":
				if i == 0 && !returned.Load() {
					w.WriteHeader(503)
					return
				}
				w.WriteHeader(204)
			case r.Method == "GET":
				_, _ = io.WriteString(w, "prior receipt")
			default:
				_, _ = io.Copy(io.Discard, r.Body)
				if i == 0 {
					primaryWrites.Add(1)
				} else {
					select {
					case started <- struct{}{}:
					case <-r.Context().Done():
						return
					}
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				_, _ = io.WriteString(w, "confirmed")
			}
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		defer server.Close()
		sites[i] = server.URL
		roots.AddCert(server.Certificate())
	}
	defer cancel()
	c, err := New(ctx, sites, roots, strings.Repeat("k", 64))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan Result, 1)
	go func() {
		r, _ := c.Submit(ctx, []byte(`{"eventId":"pending"}`))
		done <- r
	}()
	select {
	case <-started:
		returned.Store(true)
	case <-ctx.Done():
		t.Fatal("standby unavailable")
	}
	for c.Active() != sites[0] && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	short, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	receipt, err := c.Receipt(short, "prior")
	if err != nil || receipt.Endpoint != sites[0] || string(receipt.Body) != "prior receipt" {
		t.Fatal("query stalled on pending standby write", receipt, err)
	}
	if r, err := c.Submit(short, []byte(`{"eventId":"cancelled"}`)); err == nil || r.Attempts != 0 || primaryWrites.Load() != 0 {
		t.Fatal("cancelled request crossed the handover", r, err)
	}
	close(release)
	if r := <-done; r.Endpoint != sites[1] || r.Attempts != 1 || string(r.Body) != "confirmed" {
		t.Fatal("lost pending acknowledgement", r)
	}
	quick, finish := context.WithTimeout(ctx, 600*time.Millisecond)
	defer finish()
	r, err := c.Submit(quick, []byte(`{"eventId":"next"}`))
	if err != nil || r.Attempts != 1 || r.Endpoint != sites[0] || r.Status != 200 || primaryWrites.Load() != 1 {
		t.Fatal("new write blocked after drain", r, err)
	}
}

func TestStalledStandbyCannotBlockFailback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		standby := new(route)
		standby.writing.Add(1)
		open := make(chan struct{})
		go standby.drain(t.Context(), open)
		synctest.Wait()
		select {
		case <-open:
			t.Fatal("in-flight write was ignored")
		default:
		}
		select {
		case <-open:
		case <-time.After(1250 * time.Millisecond):
			t.Fatal("stalled standby consumed the failback budget")
		}
	})
}

type stalledWrite struct {
	calls atomic.Int32
}

func (s *stalledWrite) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" {
		s.calls.Add(1)
		if r.URL.Host == "primary.test" {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("receipt"))}, nil
}

func TestQueuedCallsCrossFailureWithoutSendingToTheLostEntrance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		client := &Client{lifetime: ctx, sites: [2]string{"https://primary.test", "https://standby.test"}, dispatch: make(chan struct{}, 2)}
		primary, standby := new(stalledWrite), new(stalledWrite)
		live, lose := context.WithCancel(ctx)
		defer lose()
		a, b := &http.Client{Transport: primary}, &http.Client{Transport: standby}
		client.current.Store(&route{index: 0, live: live, reads: a, writes: a})
		done := make(chan Result, 5)
		for _, id := range []string{"one", "two", "three", "four", "five"} {
			go func() {
				got, err := client.Submit(ctx, []byte(`{"eventId":"`+id+`"}`))
				if err != nil {
					t.Error(err)
				}
				done <- got
			}()
		}
		synctest.Wait()
		if primary.calls.Load() != 2 || len(done) != 0 {
			t.Fatal("unbounded dispatch", primary.calls.Load())
		}
		if got, err := client.Receipt(ctx, "previous"); err != nil || got.Status != 200 || got.Attempts != 1 {
			t.Fatal("reads starved by writes", got, err)
		}
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if got, err := client.Submit(short, []byte(`{"eventId":"expired"}`)); !errors.Is(err, context.DeadlineExceeded) || got.Attempts != 0 {
			t.Fatal("queue time did not consume the original deadline", got, err)
		}
		client.current.Store(&route{index: 1, live: ctx, reads: b, writes: b})
		lose()
		synctest.Wait()
		if len(done) != 5 || primary.calls.Load() != 2 || standby.calls.Load() != 5 {
			t.Fatal("lost or excess submissions", len(done), primary.calls.Load(), standby.calls.Load())
		}
		retried := 0
		for range 5 {
			got := <-done
			if got.Status != 200 || got.Endpoint != client.sites[1] || got.Attempts < 1 || got.Attempts > 2 {
				t.Fatal(got)
			}
			retried += got.Attempts - 1
		}
		if retried != 2 {
			t.Fatal("only requests sent before interruption may retry", retried)
		}
	})
}

func TestTransientProbeFailureDoesNotReplayAPendingWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	proof := make(chan struct{})
	var started atomic.Bool
	var probes atomic.Int32
	var attempts atomic.Int32
	primary := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			if started.Load() {
				switch probes.Add(1) {
				case 1:
					w.WriteHeader(503)
					return
				case 3:
					close(proof)
				}
			}
			w.WriteHeader(204)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		attempts.Add(1)
		started.Store(true)
		select {
		case <-proof:
			_, _ = io.WriteString(w, "confirmed")
		case <-r.Context().Done():
		}
	}))
	primary.EnableHTTP2 = true
	primary.StartTLS()
	defer primary.Close()
	standby := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			w.WriteHeader(204)
			return
		}
		attempts.Add(1)
		_, _ = io.WriteString(w, "unneeded retry")
	}))
	defer standby.Close()
	defer cancel()
	roots := x509.NewCertPool()
	roots.AddCert(primary.Certificate())
	roots.AddCert(standby.Certificate())
	c, err := New(ctx, [2]string{primary.URL, standby.URL}, roots, strings.Repeat("k", 64))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Submit(ctx, []byte(`{"eventId":"one"}`))
	if err != nil || got.Status != 200 || got.Endpoint != primary.URL || got.Attempts != 1 || attempts.Load() != 1 || string(got.Body) != "confirmed" {
		t.Fatal("unnecessary handover", got, err, attempts.Load())
	}
}
