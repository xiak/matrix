package rabbit

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
)

// A station is a separately provisioned broker and worker. It never gets
// Redis coordinates, subscription credentials, payloads or channel secrets.
type Station struct {
	Site                string   `json:"site"`
	Release             string   `json:"release"`
	Bindings            []string `json:"bindings"`
	DirectorCertificate string   `json:"directorCertificate"`
}

type Standby struct {
	Site        string   `json:"site"`
	Address     string   `json:"address"`
	Certificate string   `json:"certificate"`
	Bindings    []string `json:"bindings"`
}

func trusted(pair tls.Certificate, peer string, server bool) (*tls.Config, error) {
	block, rest := pem.Decode([]byte(peer))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || len(pair.Certificate) == 0 {
		return nil, domain.Invalid
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || leaf.Equal(&x509.Certificate{Raw: pair.Certificate[0]}) {
		return nil, domain.Invalid
	}
	trust := x509.NewCertPool()
	trust.AddCert(leaf)
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(leaf) {
				return domain.Denied
			}
			return nil
		}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = trust
	} else {
		cfg.RootCAs = trust
	}
	return cfg, nil
}

type frame struct {
	Op      string   `json:"op"`
	Member  string   `json:"member,omitempty"`
	Tickets []string `json:"tickets,omitempty"`
}

func wireReader(c net.Conn) *bufio.Scanner {
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 4096), 8192)
	return sc
}
func receive(sc *bufio.Scanner) (frame, error) {
	var v frame
	if !sc.Scan() || contractjson.DecodeObjectBytes(sc.Bytes(), 8192, &v) != nil || len(v.Tickets) > 64 {
		return frame{}, domain.Invalid
	}
	return v, nil
}
func members(site, release string, ids []string) (map[string]string, error) {
	if !domain.ValidKey(site) || site == "home" || release == "" || len(ids) == 0 || len(ids) > 64 {
		return nil, domain.Invalid
	}
	out := map[string]string{}
	for _, id := range ids {
		if !domain.ValidKey(id) || out[id] != "" {
			return nil, domain.Invalid
		}
		out[id] = fmt.Sprintf("%x", sha256.Sum256([]byte(site+"\x00"+release+"\x00"+id)))
	}
	return out, nil
}

// A per-session exclusive queue contains only random, single-use references.
// Connection loss destroys this queue. The durable origin immediately
// invalidates outstanding grants and reissues them under a fresh session.
type stationQueue struct {
	member            usecase.PreparedMember
	inbound, outbound chan string
}

func (q *stationQueue) Ready(_ context.Context, _ string, n int) ([]string, error) {
	var ids []string
	for range n {
		select {
		case id := <-q.inbound:
			ids = append(ids, id)
		default:
			return ids, nil
		}
	}
	return ids, nil
}
func (q *stationQueue) Dispatch(ctx context.Context, _ string, token string) error {
	select {
	case q.outbound <- token:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s Station) Serve(ctx context.Context, addr, broker string, pair tls.Certificate) error {
	allowed, e := members(s.Site, s.Release, s.Bindings)
	if e != nil {
		return e
	}
	conf, e := trusted(pair, s.DirectorCertificate, true)
	if e != nil {
		return e
	}
	listener, e := tls.Listen("tcp", addr, conf)
	if e != nil {
		return e
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	slots := make(chan struct{}, 128)
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		c, e := listener.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				defer c.Close()
				cancel := context.AfterFunc(ctx, func() { _ = c.Close() })
				defer cancel()
				s.serve(ctx, c, broker, allowed)
			})
		default:
			_ = c.Close()
		}
	}
}
func (s Station) serve(ctx context.Context, c net.Conn, broker string, allowed map[string]string) {
	sc := wireReader(c)
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if c.(*tls.Conn).HandshakeContext(ctx) != nil {
		return
	}
	link, err := (Pool{URL: broker, Release: s.Release, transient: true}).Connect(ctx)
	if err != nil {
		return
	}
	defer link.Close()
	channels := map[string]*stationQueue{}
	defer func() {
		for _, q := range channels {
			q.member.Stop()
		}
	}()
	for {
		_ = c.SetDeadline(time.Now().Add(12 * time.Second))
		in, e := receive(sc)
		if e != nil || link.IsClosed() {
			return
		}
		ok := false
		for _, v := range allowed {
			if v == in.Member {
				ok = true
				break
			}
		}
		if !ok || in.Op != "work" && len(in.Tickets) != 0 {
			return
		}
		out := frame{Op: in.Op, Member: in.Member}
		q := channels[in.Member]
		switch in.Op {
		case "prepare":
			if q != nil {
				return
			}
			q = &stationQueue{inbound: make(chan string, 64), outbound: make(chan string, 64)}
			link.(*connection).pool.Router = q
			q.member, e = link.Prepare(ctx, in.Member)
			if e != nil {
				return
			}
			channels[in.Member] = q
		case "start":
			if q == nil || q.member.Done() != nil || q.member.Start() != nil {
				return
			}
		case "stop":
			if q == nil {
				return
			}
			q.member.Stop()
			delete(channels, in.Member)
		case "work":
			if q == nil || q.member.Done() == nil {
				return
			}
			select {
			case <-q.member.Done():
				return
			default:
			}
			for _, id := range in.Tickets {
				if len(id) < 20 || !domain.ValidKey(id) {
					return
				}
				select {
				case q.inbound <- id:
				default:
					return
				}
			}
			for n := len(q.outbound); n > 0; n-- {
				out.Tickets = append(out.Tickets, <-q.outbound)
			}
		default:
			return
		}
		if json.NewEncoder(c).Encode(out) != nil {
			return
		}
	}
}

// Measure at the socket boundary, including TLS negotiation and failed moves.
type wire struct {
	net.Conn
	usage *usecase.Usage
	site  string
}

func (c wire) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	c.usage.RecordTransit(c.site, 0, n, 0)
	return n, e
}
func (c wire) Write(p []byte) (int, error) {
	n, e := c.Conn.Write(p)
	c.usage.RecordTransit(c.site, n, 0, 0)
	return n, e
}

func (s Standby) Install(d *usecase.Dispatcher, release string, pair tls.Certificate, r usecase.Router) error {
	host, _, e := net.SplitHostPort(s.Address)
	if e != nil || host == "" || r.Usage == nil {
		return domain.Invalid
	}
	approved, e := members(s.Site, release, s.Bindings)
	if e != nil {
		return e
	}
	conf, e := trusted(pair, s.Certificate, false)
	if e != nil {
		return e
	}
	conf.ServerName = host
	r.Usage.RecordTransit(s.Site, 0, 0, 0)
	return d.EnableStandby(s.Site, func(ctx context.Context) (usecase.DispatchConnection, error) {
		deadline, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer stop()
		conn, err := (&net.Dialer{}).DialContext(deadline, "tcp", s.Address)
		if err != nil {
			return nil, err
		}
		c := tls.Client(wire{conn, r.Usage, s.Site}, conf)
		if err := c.HandshakeContext(deadline); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return &remote{conn: c, sc: wireReader(c), router: r, approved: approved, site: s.Site}, nil
	})
}

type remote struct {
	conn     *tls.Conn
	sc       *bufio.Scanner
	router   usecase.Router
	approved map[string]string
	site     string
	mu       sync.Mutex
	closed   atomic.Bool
}

func (c *remote) IsClosed() bool { return c.closed.Load() }
func (c *remote) Close() {
	if !c.closed.Swap(true) {
		_ = c.conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
		_ = c.conn.Close()
	}
}
func (c *remote) call(v frame) (frame, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.IsClosed() {
		return frame{}, net.ErrClosed
	}
	timeout := 1800 * time.Millisecond
	if v.Op == "prepare" {
		timeout = 4 * time.Second
	}
	_ = c.conn.SetDeadline(time.Now().Add(timeout))
	if e := json.NewEncoder(c.conn).Encode(v); e != nil {
		c.Close()
		return frame{}, e
	}
	res, e := receive(c.sc)
	if e != nil || res.Op != v.Op || res.Member != v.Member || v.Op != "work" && len(res.Tickets) != 0 {
		c.Close()
		return frame{}, net.ErrClosed
	}
	return res, nil
}
func (c *remote) Prepare(ctx context.Context, binding string) (usecase.PreparedMember, error) {
	id := c.approved[binding]
	if id == "" {
		return nil, domain.Denied
	}
	if _, e := c.call(frame{Op: "prepare", Member: id}); e != nil {
		return nil, e
	}
	life, stop := context.WithCancel(ctx)
	return &proxyMember{link: c, binding: binding, id: id, ctx: life, cancel: stop}, nil
}

type proxyMember struct {
	link        *remote
	binding, id string
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
}

func (m *proxyMember) Start() error {
	if _, err := m.link.call(frame{Op: "start", Member: m.id}); err != nil {
		return err
	}
	m.done = make(chan struct{})
	go m.run()
	return nil
}
func (m *proxyMember) Stop() {
	m.cancel()
	if m.done != nil {
		<-m.done
	}
	_, _ = m.link.call(frame{Op: "stop", Member: m.id})
}
func (m *proxyMember) Done() <-chan struct{} { return m.done }

// The reply names a grant, never a message. Scope the map to the live
// connection AND binding. A remote worker cannot select another receipt.
// Losing a frame discards this entire generation. The coordinator must
// stop all dispatches and reclaim unclaimed leases before resuming.
func (m *proxyMember) run() {
	defer close(m.done)
	defer m.cancel()
	r := m.link.router
	type grant struct {
		ticket string
		until  time.Time
	}
	pending := map[string]grant{}
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 8)
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-tick.C:
		}
		for _, g := range pending {
			if time.Now().After(g.until) {
				m.link.Close()
				return
			}
		}
		req := frame{Op: "work", Member: m.id}
		if room := 64 - len(pending); room > 0 {
			batch, finish := context.WithTimeout(context.WithoutCancel(m.ctx), 2*time.Second)
			list, e := r.Ready(batch, m.binding, min(room, 32))
			finish()
			if e == nil {
				for _, ticket := range list {
					token := rand.Text()
					pending[token] = grant{ticket, time.Now().Add(5 * time.Second)}
					req.Tickets = append(req.Tickets, token)
				}
			}
		}
		if m.ctx.Err() != nil {
			return
		}
		res, e := m.link.call(req)
		if e != nil {
			return
		}
		for _, id := range res.Tickets {
			g, ok := pending[id]
			if !ok || time.Now().After(g.until) {
				m.link.Close()
				return
			}
			delete(pending, id)
			select {
			case <-m.ctx.Done():
				return
			case slots <- struct{}{}:
			}
			r.Usage.RecordTransit(m.link.site, 0, 0, 1)
			workers.Go(func() {
				defer func() { <-slots }()
				job, stop := context.WithTimeout(context.WithoutCancel(m.ctx), 8*time.Second)
				defer stop()
				_ = r.Dispatch(job, m.binding, g.ticket)
			})
		}
	}
}
