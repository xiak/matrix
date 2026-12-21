package client

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/service/intakewire"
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

func TestFailbackDrainsDuringProbesAndReopensOnAFalseReturn(t *testing.T) {
	for _, stable := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var up atomic.Bool
			var sends atomic.Int32
			wire := windowTransport(func(r *http.Request) (*http.Response, error) {
				code := 200
				if r.URL.Path == "/ready" {
					code = 204
					if r.URL.Host == "primary.test" && !up.Load() {
						code = 503
					}
				} else if r.Method == http.MethodPost {
					sends.Add(1)
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("receipt"))}, nil
			})
			c := &Client{lifetime: ctx, sites: [2]string{"https://primary.test", "https://standby.test"}, dispatch: make(chan struct{}, 1), channel: func() *http.Client { return &http.Client{Transport: wire} }}
			go c.monitor()
			synctest.Wait()
			if c.Active() != c.sites[1] {
				t.Fatal("missing standby")
			}
			pending := c.current.Load()
			pending.writing.Add(1)
			up.Store(true)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			done := make(chan Result, 1)
			go func() { r, _ := c.Submit(ctx, []byte(`{"eventId":"next"}`)); done <- r }()
			synctest.Wait()
			read, err := c.Receipt(ctx, "already-confirmed")
			if sends.Load() != 0 || err != nil || read.Endpoint != c.sites[1] || read.Status != 200 {
				t.Fatal("early switch or stalled receipt", sends.Load(), err, read)
			}
			up.Store(stable)
			pending.writing.Add(-1)
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			want := 1
			if stable {
				if sends.Load() != 0 {
					t.Fatal("sent before third successful probe")
				}
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				want = 0
			}
			select {
			case r := <-done:
				if sends.Load() != 1 || r.Attempts != 1 || r.Endpoint != c.sites[want] || r.Status != 200 {
					t.Fatal("lost, duplicated or misrouted call", r, sends.Load())
				}
			default:
				t.Fatal("write gate stranded a new submission", stable)
			}
		})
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

func TestSingleEventEntranceHandsTheProbeToReadsOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var probes atomic.Int32
		channel := func() *http.Client {
			var checked, used atomic.Bool
			return &http.Client{Transport: windowTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/ready" {
					if used.Load() || req.Header.Get("Authorization") != "" {
						t.Error("business connection reused for probes")
					}
					checked.Store(true)
					probes.Add(1)
					return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
				}
				used.Store(true)
				if checked.Load() != (req.Method == "GET") || req.Header.Get("Authorization") != "Bearer tenant" {
					t.Error("wrong handover connection or credentials")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})}
		}
		c := &Client{lifetime: ctx, token: "tenant", sites: [2]string{"https://a.test", "https://b.test"}, dispatch: make(chan struct{}, 1), channel: channel}
		go c.monitor()
		synctest.Wait()
		if v, err := c.Receipt(ctx, "previous"); err != nil || v.Status != 200 {
			t.Fatal(v, err)
		}
		if v, err := c.Submit(ctx, []byte(`{"eventId":"next"}`)); err != nil || v.Status != 200 {
			t.Fatal(v, err)
		}
		time.Sleep(2 * probeInterval)
		if probes.Load() < 4 {
			t.Fatal("health probes stopped after handover")
		}
	})
}

func TestOnlyBatchedStandbyCanUseTheRestOfThePage(t *testing.T) {
	for _, tc := range []struct {
		site    int
		grouped bool
		want    int64
	}{{0, true, 2}, {1, false, 2}, {1, true, 4}} {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			c := &Client{lifetime: ctx, sites: [2]string{"https://a.test", "https://b.test"}, dispatch: make(chan struct{}, 2), takeover: make(chan struct{}, 2)}
			release := make(chan struct{})
			var admitted atomic.Int64
			wire := windowTransport(func(req *http.Request) (*http.Response, error) {
				count := 1
				if req.Header.Get("Content-Type") == intakewire.MediaType {
					var w intakewire.Window
					if err := json.NewDecoder(req.Body).Decode(&w); err != nil {
						t.Error(err)
					}
					count = len(w.Events)
				}
				admitted.Add(int64(count))
				<-release
				return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader("conflict"))}, nil
			})
			r := &route{live: ctx, index: tc.site, writes: &http.Client{Transport: wire}}
			r.windows.Store(tc.grouped)
			c.current.Store(r)
			done := make(chan Result, 5)
			for _, id := range []string{"a", "b", "c", "d", "e"} {
				go func() {
					got, err := c.Submit(ctx, []byte(`{"eventId":"`+id+`"}`))
					if err != nil {
						t.Error(err)
					}
					done <- got
				}()
			}
			synctest.Wait()
			time.Sleep(3 * time.Millisecond)
			synctest.Wait()
			if admitted.Load() != tc.want || len(done) != 0 {
				t.Error("unbounded or stalled intake", tc, admitted.Load())
			}
			close(release)
			for range 5 {
				if got := <-done; got.Attempts != 1 || got.Status != 409 {
					t.Fatal("unexpected receipt or duplicate attempt", got)
				}
			}
			synctest.Wait()
			if len(c.dispatch)+len(c.takeover) != 0 || admitted.Load() != 5 || r.writing.Load() != 0 {
				t.Fatal("leaked a slot or replayed an event")
			}
		})
	}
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

type windowTransport func(*http.Request) (*http.Response, error)

func (f windowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestActiveProbeRechecksAStallOnlyWithAHealthyPeer(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		peer, first, second            int
		wantUp, wantPause, independent bool
	}{
		{"both transports stalled", 204, 0, 0, false, false, true},
		{"only original stalled", 204, 0, 204, true, false, true},
		{"no alternate", 503, 0, 204, false, false, false},
		{"first confirmed", 204, 204, 0, true, false, true},
		{"paused confirmation", 204, 0, 503, false, true, true},
		{"late explicit pause", 204, 503, 204, false, true, true},
		{"concurrent explicit pause", 204, 204, 503, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var extra atomic.Int32
				probe := func(code int, delay time.Duration, corroborate bool) *http.Client {
					return &http.Client{Transport: windowTransport(func(req *http.Request) (*http.Response, error) {
						if req.Header.Get("Authorization") != "" || req.URL.Path != "/ready" {
							t.Error("probe exceeded its authority")
						}
						if corroborate {
							extra.Add(1)
							if req.URL.Host != "a.test" {
								t.Error("wrong recheck target")
							}
						}
						if code == 0 {
							<-req.Context().Done()
							return nil, req.Context().Err()
						}
						time.Sleep(delay)
						return &http.Response{StatusCode: code, Body: http.NoBody}, nil
					})}
				}
				c := &Client{lifetime: t.Context(), sites: [2]string{"https://a.test", "https://b.test"}, channel: func() *http.Client { return probe(tc.second, 0, true) }}
				check := [2]*http.Client{probe(tc.first, 175*time.Millisecond, false), probe(tc.peer, 0, false)}
				start := time.Now()
				ok, _, paused := c.probeEntrances(&check, &route{index: 0})
				if ok[0] != tc.wantUp || paused[0] != tc.wantPause || ok[1] != (tc.peer == 204) || (extra.Load() == 1) != tc.independent || extra.Load() > 1 {
					t.Fatal("incorrect probe result", ok, paused, extra.Load())
				}
				if elapsed := time.Since(start); elapsed > 300*time.Millisecond || tc.first == 0 && elapsed < 240*time.Millisecond {
					t.Fatal("checks were serialized or active request abandoned", elapsed)
				}
			})
		})
	}
}

func TestReturningEntranceEscapesAStalledProbeConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var lost atomic.Bool
		channel := func() *http.Client {
			var stalled atomic.Bool
			return &http.Client{Transport: windowTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "preferred.test" {
					if lost.Load() {
						stalled.Store(true)
					}
					if stalled.Load() {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					if r.Header.Get("Authorization") != "" {
						t.Error("credentials on probe")
					}
				}
				return &http.Response{StatusCode: 204, Header: http.Header{}, Body: http.NoBody}, nil
			})}
		}
		c := &Client{lifetime: ctx, sites: [2]string{"https://preferred.test", "https://standby.test"}, channel: channel}
		go c.monitor()
		synctest.Wait()
		if c.Active() != c.sites[0] {
			t.Fatal("missing initial route")
		}
		lost.Store(true)
		time.Sleep(650 * time.Millisecond)
		if c.Active() != c.sites[1] {
			t.Fatal("did not switch")
		}
		lost.Store(false)
		time.Sleep(150 * time.Millisecond)
		if c.Active() != c.sites[1] {
			t.Fatal("premature return")
		}
		time.Sleep(700 * time.Millisecond)
		if c.Active() != c.sites[0] {
			t.Fatal("old connection blocked return")
		}
	})
}

func TestPausedRouteWithholdsNewWritesAndKeepsOutstandingReceipts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var paused atomic.Bool
		started, release := make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		channel := func() *http.Client {
			return &http.Client{Transport: windowTransport(func(req *http.Request) (*http.Response, error) {
				status := 204
				if req.URL.Path == "/ready" {
					if req.URL.Host == "a.test" && paused.Load() {
						status = 503
					}
				} else {
					if attempts.Add(1) == 1 {
						close(started)
						select {
						case <-release:
						case <-req.Context().Done():
							return nil, req.Context().Err()
						}
					}
					status = 200
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("receipt"))}, nil
			})}
		}
		c := &Client{lifetime: ctx, sites: [2]string{"https://a.test", "https://b.test"}, dispatch: make(chan struct{}, 2), channel: channel}
		go c.monitor()
		synctest.Wait()
		done := make(chan Result, 2)
		submit := func() { r, _ := c.Submit(ctx, []byte(`{"eventId":"one"}`)); done <- r }
		go submit()
		<-started
		paused.Store(true)
		time.Sleep(250 * time.Millisecond)
		if c.Active() != "" {
			t.Fatal("paused entrance continued to admit writes")
		}
		go submit()
		time.Sleep(560 * time.Millisecond)
		if attempts.Load() != 1 || c.Active() != "" {
			t.Fatal("premature replay")
		}
		paused.Store(false)
		time.Sleep(150 * time.Millisecond)
		close(release)
		for range 2 {
			if r := <-done; r.Attempts != 1 || r.Status != 200 || r.Endpoint != c.sites[0] {
				t.Fatal("lost live receipt", r)
			}
		}
		paused.Store(true)
		time.Sleep(950 * time.Millisecond)
		if c.Active() != c.sites[1] {
			t.Fatal("persistent pause did not switch")
		}
	})
}

func TestVerifiedEntranceKeepsBatchesMovingWithoutBlockingProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var attempts, probes atomic.Int32
		first, release := make(chan struct{}), make(chan struct{})
		channel := func() *http.Client {
			var checked, writing atomic.Bool
			return &http.Client{Transport: windowTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/ready" {
					if writing.Load() || req.Header.Get("Authorization") != "" {
						t.Error("write connection or credential reused by probe")
					}
					if req.URL.Host == "primary.test" {
						checked.Store(true)
						probes.Add(1)
					}
					return &http.Response{StatusCode: 204, Header: http.Header{"Accept-Post": {intakewire.MediaType}}, Body: http.NoBody}, nil
				}
				if req.URL.Host != "primary.test" || req.Header.Get("Authorization") != "Bearer tenant" ||
					req.Header.Get("Content-Type") != intakewire.MediaType {
					t.Error("unexpected write authority")
				}
				if writing.Swap(true) {
					t.Error("both windows stalled on one transport")
				}
				if attempts.Add(1) == 1 {
					if !checked.Load() {
						t.Error("cold first batch")
					}
					close(first)
					<-release
				}
				return &http.Response{StatusCode: 403, Body: http.NoBody}, nil
			})}
		}
		c := &Client{lifetime: ctx, sites: [2]string{"https://primary.test", "https://other.test"}, token: "tenant", dispatch: make(chan struct{}, 4), channel: channel}
		go c.monitor()
		synctest.Wait()
		results := make(chan Result, 4)
		send := func() {
			for range 2 {
				go func() {
					r, err := c.Submit(ctx, []byte(`{"eventId":"test"}`))
					if err != nil || r.Attempts != 1 || r.Status != 403 {
						t.Error("replayed or lost denial", err, r)
					}
					results <- r
				}()
			}
		}
		send()
		<-first
		send()
		time.Sleep(250 * time.Millisecond)
		if len(results) != 2 || attempts.Load() != 2 || probes.Load() < 3 {
			t.Fatal("stalled connection prevented independent progress")
		}
		close(release)
		for range 4 {
			<-results
		}
	})
}

func TestWindowPreservesPerEventResultsAndAttemptBudgets(t *testing.T) {
	for _, mode := range []string{"mixed", "reordered", "substituted", "truncated", "old server", "authority denied"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				input := []string{`{"eventId":"one"}`, `{ "eventId":"one","targetRef":"conflict" }`, `{"eventId":"quota"}`}
				want := map[string]int{input[0]: 400, input[1]: 409, input[2]: 429}
				var windows, singles atomic.Int32
				send := windowTransport(func(req *http.Request) (*http.Response, error) {
					response := func(status int, body []byte) (*http.Response, error) {
						return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body))}, nil
					}
					if req.URL.Host != "a.test" || req.URL.Path != "/v1/events" || req.Method != "POST" || req.Header.Get("Authorization") != "Bearer test" {
						t.Error("unexpected request")
					}
					if req.Header.Get("Content-Type") == "application/json" {
						singles.Add(1)
						body, _ := io.ReadAll(req.Body)
						return response(want[string(body)], body)
					}
					var q intakewire.Window
					if req.Header.Get("Content-Type") != intakewire.MediaType || json.NewDecoder(req.Body).Decode(&q) != nil || len(q.Events) != 3 {
						t.Error("unexpected event count")
						return response(403, nil)
					}
					n := windows.Add(1)
					var reply intakewire.Reply
					for _, body := range q.Events {
						reply.Results = append(reply.Results, intakewire.Result{Input: intakewire.Input(body), Status: want[string(body)], Body: body})
					}
					if n == 1 {
						switch mode {
						case "reordered":
							reply.Results[0], reply.Results[1] = reply.Results[1], reply.Results[0]
						case "substituted":
							reply.Results[1].Status = 200
						case "truncated":
							reply.Results = reply.Results[:2]
						case "old server":
							return response(415, nil)
						case "authority denied":
							return response(403, nil)
						}
					}
					body, _ := json.Marshal(reply)
					return response(200, body)
				})
				c := &Client{lifetime: ctx, token: "test", sites: [2]string{"https://a.test", "https://b.test"}, dispatch: make(chan struct{}, 4)}
				r := &route{live: ctx, writes: &http.Client{Transport: send}}
				r.windows.Store(true)
				c.current.Store(r)
				done := make(chan struct{}, len(input))
				for _, ev := range input {
					go func() {
						defer func() { done <- struct{}{} }()
						res, e := c.Submit(ctx, []byte(ev))
						if mode == "authority denied" {
							if e != nil || res.Status != 403 || res.Attempts != 1 {
								t.Error("denial retried")
							}
							return
						}
						attempts := 2
						if mode == "mixed" {
							attempts = 1
						}
						if e != nil || res.Status != want[ev] || string(res.Body) != ev || res.Attempts != attempts {
							t.Error("altered submission or reply", res.Status, res.Attempts, e)
						}
					}()
				}
				for range input {
					<-done
				}
				if mode == "old server" && (windows.Load() != 1 || singles.Load() != 3 || r.windows.Load()) {
					t.Fatal("no downgrade")
				}
				if mode != "old server" && singles.Load() != 0 {
					t.Fatal("unexpected fallback")
				}
			})
		})
	}
}

func TestWindowDropsExpiredAndRetiredCallsWithoutSending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{lifetime: t.Context(), sites: [2]string{"https://a.test", "https://b.test"}, dispatch: make(chan struct{}, 2)}
		send := windowTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "b.test" || r.Header.Get("Content-Type") != "application/json" {
				t.Error("crossed route generation")
			}
			return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader("conflict"))}, nil
		})
		r := &route{live: t.Context(), writes: &http.Client{Transport: send}}
		r.windows.Store(true)
		c.current.Store(r)
		short, cancel := context.WithCancel(t.Context())
		expired, live := make(chan Result, 1), make(chan Result, 1)
		go func() { got, _ := c.Submit(short, []byte(`{"eventId":"expired"}`)); expired <- got }()
		go func() { got, _ := c.Submit(t.Context(), []byte(`{"eventId":"live"}`)); live <- got }()
		synctest.Wait()
		cancel()
		c.current.Store(&route{live: t.Context(), index: 1, writes: r.writes})
		if got := <-expired; got.Attempts != 0 {
			t.Fatal("expired call sent")
		}
		if got := <-live; got.Attempts != 1 || got.Status != 409 || got.Endpoint != c.sites[1] {
			t.Fatal("call lost", got)
		}
	})
}
