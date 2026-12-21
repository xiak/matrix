// Package client connects a producer directly to two independent audit
// entrances. Every producer owns its routing state, with no central proxy.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/intakewire"
)

var Unavailable = errors.New("audit intake unavailable")

type route struct {
	index         int
	live          context.Context
	stop          context.CancelFunc
	writes, reads *http.Client
	writing       atomic.Int64
	admitted      atomic.Pointer[chan struct{}]
	windows       atomic.Bool
	warmed        *http.Client
	batches       atomic.Uint64
	mu            sync.Mutex
	waiting       *writeWindow
}

// Bound the number of ambiguous writes if a site disappears. Queueing
// belongs to the caller's deadline and does not consume a network attempt.
// Reads and probes never compete for these slots.
// Budget one 512-event segment plus half of its successor on the
// high-volume plan. The waiting callers keep their original deadline.
const preferredOutstanding = 24 * intakewire.Limit

type Client struct {
	dispatch chan struct{}
	// An advertised standby can accept the rest of one projection page
	// during handover. Share these slots across route generations, and
	// never borrow them for primary, legacy or unbatched requests.
	takeover chan struct{}
	sites    [2]string
	token    string
	channel  func() *http.Client
	current  atomic.Pointer[route]
	lastRead atomic.Pointer[route]
	lifetime context.Context
}

// Result retains transport attempt counts even if recovery was transparent
// to the application. HTTP authorization and quota decisions are terminal.
type Result struct {
	Status, Attempts int
	Body             []byte
	Endpoint         string
	Attempted        time.Time
}

// New accepts only provider-configured HTTPS origins. Cancel the lifetime
// to stop all probes and requests. The private roots are shared exclusively
// by the two approved endpoints.
func New(ctx context.Context, sites [2]string, roots *x509.CertPool, credential string) (*Client, error) {
	if roots == nil || len(credential) < 32 || sites[0] == sites[1] {
		return nil, domain.Invalid
	}
	for _, site := range sites {
		u, e := url.Parse(site)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || site != "https://"+u.Host {
			return nil, domain.Invalid
		}
	}
	pool := roots.Clone()
	channel := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true, MaxConnsPerHost: 8, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	c := &Client{
		sites: sites, token: credential, channel: channel, lifetime: ctx,
		dispatch: make(chan struct{}, preferredOutstanding),
		takeover: make(chan struct{}, domain.ProjectionLimit-preferredOutstanding),
	}
	go c.monitor()
	return c, nil
}

func (c *Client) ready(check *http.Client, site string, budget time.Duration) (ready, windows, paused bool) {
	ctx, cancel := context.WithTimeout(c.lifetime, budget)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", site+"/ready", nil)
	res, err := check.Do(req)
	if err != nil {
		return false, false, false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusNoContent, res.Header.Get("Accept-Post") == intakewire.MediaType, res.StatusCode == http.StatusServiceUnavailable
}

// A black-holed connection consumes the entire probe budget. Once the
// alternate is ready, use the next probe tick for one independent check
// of a stalled active entrance. Join both checks before retiring a route.
// The extra connection is never used for writes or counted as a return
// probe, and an isolated transport error cannot displace a healthy site.
func (c *Client) probeEntrances(check *[2]*http.Client, old *route) (ok, windows, paused [2]bool) {
	active := 0
	if old != nil {
		active = old.index
	}
	peer := 1 - active
	poll := func(i int) {
		ok[i], windows[i], paused[i] = c.ready(check[i], c.sites[i], 240*time.Millisecond)
		if !ok[i] && !paused[i] {
			check[i].CloseIdleConnections()
			check[i] = c.channel()
		}
	}
	recheckAt := time.Now().Add(probeInterval)
	done := make(chan struct{})
	go func() { defer close(done); poll(active) }()
	poll(peer)
	if old == nil || !ok[peer] {
		<-done
		return
	}

	select {
	case <-done:
	case <-time.After(time.Until(recheckAt)):
	}
	overlap := false
	select {
	case <-done:
		if ok[active] {
			return
		}
	default:
		overlap = true
	}
	confirm := c.channel()
	up, accept, held := c.ready(confirm, c.sites[active], 200*time.Millisecond)
	confirm.CloseIdleConnections()
	<-done
	// Concurrent replies cannot be ordered. Honor an explicit pause
	// on either connection, keeping the outstanding receipts alive.
	if overlap && (held || paused[active]) {
		ok[active], windows[active], paused[active] = false, false, true
	} else if !ok[active] {
		ok[active], windows[active], paused[active] = up, accept, held
	}
	return
}

const probeInterval = 100 * time.Millisecond

func (c *Client) monitor() {
	// A black-holed HTTP/2 probe connection can outlive its request
	// deadline. Retire it independently of the still reachable site, so
	// the next recovery probe does not wait behind TCP retransmissions.
	check := [2]*http.Client{c.channel(), c.channel()}
	defer func() {
		for _, p := range check {
			p.CloseIdleConnections()
		}
	}()
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()
	var streak [2]int
	var draining *route
	var reconsider time.Time
	for {
		old := c.current.Load()
		ok, windows, paused := c.probeEntrances(&check, old)
		for i, up := range ok {
			if up {
				streak[i]++
			} else {
				streak[i] = 0
			}
		}
		next := -1
		switch {
		case ok[0] && (!ok[1] || old == nil || old.index == 0 || streak[0] >= 3):
			next = 0
		case ok[1]:
			next = 1
		}
		// A reachable but paused entrance can be refreshing a quorum
		// proof. Withdraw new submissions immediately, but give the
		// original route a short opportunity to return its receipts.
		// A transport outage never waits for this grace period.
		if old != nil {
			reconsider = time.Time{}
			if paused[old.index] && next >= 0 && next != old.index {
				grace := 550 * time.Millisecond
				if old.writing.Load() > 0 {
					grace = 1200 * time.Millisecond
				}
				reconsider = time.Now().Add(grace)
				next = -1
			}
		} else if draining != nil && paused[draining.index] && time.Now().Before(reconsider) {
			next = -1
		}
		if old == nil && next >= 0 || old != nil && old.index != next {
			var r *route
			if next >= 0 {
				ctx, cancel := context.WithCancel(c.lifetime)
				// Retire the old route's sockets. Only a successful probe of
				// the new origin can donate its connection to this generation.
				// Immediately move future probes to a separate transport.
				r = &route{index: next, live: ctx, stop: cancel, writes: c.channel()}
				if windows[next] {
					r.warmed, r.reads = check[next], c.channel()
					r.windows.Store(true)
				} else {
					// Single-event entrances have no grouped write to warm.
					// Reuse the successful handshake for receipt lookups,
					// which may run while the previous route is draining.
					r.reads = check[next]
				}
				check[next] = c.channel()
				context.AfterFunc(ctx, func() {
					r.writes.CloseIdleConnections()
					r.reads.CloseIdleConnections()
					if r.warmed != nil {
						r.warmed.CloseIdleConnections()
					}
				})
			}
			if r != nil {
				c.lastRead.Store(r)
			}
			// A planned return may race the last standby proposal. Fence new
			// submissions briefly while allowing receipts and probes to flow.
			// Loss of the active entrance must never wait for this drain.
			if old != nil && old.index == 1 && next == 0 && ok[1] {
				open := make(chan struct{})
				r.admitted.Store(&open)
				c.current.Store(r)
				go old.drain(r.live, open)
			} else {
				c.current.Store(r)
			}
			// If neither site is admitting traffic during an election,
			// withdraw the route without discarding an in-flight reply.
			// Cancel a dead socket as soon as there is a working alternate.
			if old != nil {
				draining = old
				time.AfterFunc(7*time.Second, old.stop)
			}
			if next >= 0 && draining != nil {
				if next != draining.index && !ok[draining.index] {
					draining.stop()
				}
				draining = nil
			}
		}
		// Start draining an occupied standby on the first successful
		// return probe. Do not route to the primary until all three
		// probes pass. If it falters, resume the same standby immediately.
		// Readers and already dispatched attempts do not use this gate.
		if old != nil && old.index == 1 {
			if next == 1 && ok[0] && ok[1] {
				if old.admitted.Load() == nil && old.writing.Load() > 0 {
					resume := make(chan struct{})
					old.admitted.Store(&resume)
				}
			} else if gate := old.admitted.Swap(nil); gate != nil {
				close(*gate)
			}
		}
		select {
		case <-c.lifetime.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *route) drain(ctx context.Context, open chan<- struct{}) {
	defer close(open)
	deadline := time.NewTimer(1200 * time.Millisecond)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for r.writing.Load() > 0 {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-tick.C:
		}
	}
}

func (c *Client) Active() string {
	if r := c.current.Load(); r != nil && r.live.Err() == nil {
		return c.sites[r.index]
	}
	return ""
}

// Submit freezes the exact body once. No generic HTTP method or user URL
// can be replayed, and an ambiguous success always keeps its original ID.
func (c *Client) Submit(ctx context.Context, body []byte) (Result, error) {
	body = bytes.Clone(body)
	var event domain.Event
	if contractjson.DecodeObjectBytes(body, 4096, &event) != nil || !domain.ValidID(event.ID) {
		return Result{}, domain.Invalid
	}
	return c.call(ctx, "POST", "/v1/events", body)
}

func (c *Client) Receipt(ctx context.Context, id string) (Result, error) {
	if !domain.ValidID(id) || id == "." || id == ".." {
		return Result{}, domain.Invalid
	}
	return c.call(ctx, "GET", "/v1/receipts/"+url.PathEscape(id), nil)
}

func (c *Client) Usage(ctx context.Context) (Result, error) {
	return c.call(ctx, "GET", "/v1/usage", nil)
}

func (c *Client) call(ctx context.Context, method, path string, body []byte) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.lifetime, cancel)
	defer stop()
	var result Result
	routeForCall := func() *route {
		r := c.current.Load()
		// During an election the last reachable site may still serve
		// immutable receipts from its verified prefix. It must authorize
		// each lookup. Never use this fallback for writes or usage.
		if r == nil && method == "GET" && strings.HasPrefix(path, "/v1/receipts/") {
			return c.lastRead.Load()
		}
		return r
	}
	for ctx.Err() == nil {
		r := routeForCall()
		if r != nil && r.live.Err() == nil {
			batched := method == "POST" && r.windows.Load()
			var slot chan struct{}
			if method == "POST" {
				gate := r.admitted.Load()
				if gate != nil {
					select {
					case <-ctx.Done():
						continue
					case <-r.live.Done():
						continue
					case <-*gate:
					}
					// A returning primary closes the old standby gate to
					// release its waiters. Do not register them as in flight
					// on the retired entrance while its drain is counting.
					// The post-registration check below still fences a new race.
					if c.current.Load() != r || r.admitted.Load() != gate {
						continue
					}
				}
				var extra chan struct{}
				if r.index == 1 && batched {
					extra = c.takeover
				}
				select {
				case c.dispatch <- struct{}{}:
					slot = c.dispatch
				case extra <- struct{}{}:
					slot = extra
				case <-ctx.Done():
					continue
				case <-r.live.Done():
					continue
				}
				r.writing.Add(1)
				// Recheck after registration so a concurrent handover either
				// sees this attempt or excludes it before any bytes are sent.
				if c.current.Load() != r || r.admitted.Load() != gate || ctx.Err() != nil || (batched && !r.windows.Load()) {
					r.writing.Add(-1)
					<-slot
					continue
				}
			}
			endpoint := c.sites[r.index]
			var status int
			var data []byte
			var err error
			var sent time.Time
			if batched {
				status, data, sent, err = c.collect(ctx, r, body)
			} else {
				sent = time.Now()
				status, data, err = c.attempt(ctx, r, method, endpoint+path, body, "application/json", 8192)
			}
			if !sent.IsZero() {
				result.Endpoint = endpoint
				result.Attempts++
				result.Attempted = sent
			}
			if method == "POST" {
				r.writing.Add(-1)
				<-slot
			}
			if err == nil && status != 502 && status != 503 && status != 504 {
				result.Status, result.Body = status, data
				return result, nil
			}
			if ctx.Err() != nil {
				break
			}
			if routeForCall() != r {
				continue
			}
		}
		pause := min(25*time.Millisecond<<min(result.Attempts, 4), 400*time.Millisecond)
		if method == "POST" && result.Attempts > 0 && routeForCall() == r && r != nil {
			// Give the health loop a full observation before a rejected
			// admission is replayed on the same entrance.
			pause = max(pause, 150*time.Millisecond)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
	if c.lifetime.Err() != nil {
		return result, c.lifetime.Err()
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	return result, Unavailable
}
func (c *Client) attempt(parent context.Context, r *route, method, target string, body []byte, media string, limit int64) (int, []byte, error) {
	timeout := 7 * time.Second
	if method == "GET" {
		timeout = 800 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	stop := context.AfterFunc(r.live, cancel)
	defer stop()
	req, e := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if e != nil {
		return 0, nil, e
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if method == "POST" {
		req.Header.Set("Content-Type", media)
	}
	transport := r.writes
	if method == "GET" {
		transport = r.reads
	} else if media == intakewire.MediaType && r.warmed != nil && r.batches.Add(1)%2 == 1 {
		// Let the first window use the already verified TLS connection.
		// Independent batches can progress during a lost packet or a
		// handshake on the other connection. Never race the same batch.
		transport = r.warmed
	}
	resp, e := transport.Do(req)
	if e != nil {
		return 0, nil, e
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return 0, nil, Unavailable
	}
	return resp.StatusCode, raw, nil
}
