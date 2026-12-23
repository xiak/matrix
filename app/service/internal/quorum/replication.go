// Package quorum transports a fixed three-voter journal. No subscriber
// keys, ELK credentials or database logins cross the peer boundary.
package quorum

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
	"regexp"
)

var (
	invalid = errors.New("invalid replication configuration")
	denied  = errors.New("untrusted voter")
	corrupt = errors.New("invalid consensus state")
	region  = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
)

func (v *Voter) WireBytes() int64 { return v.wire.Load() }

type Peer struct {
	Address     string `json:"address"`
	Region      string `json:"region"`
	Certificate string `json:"certificate"`
}

type Storage interface {
	raft.Storage
	Save(context.Context, *pb.HardState, []*pb.Entry) error
}

type read struct {
	ctx   context.Context
	token []byte
	done  chan uint64
}
type proposal struct {
	data []byte
	done chan error
}

// A remote leader can remain in place after a successful service failback.
// Only the preferred entrance asks for a voluntary Raft transfer, after
// sustained forwarding and fresh proof of its local durable position.
type forwarding struct {
	term, since          uint64
	forwarded, requested bool
	rounds               int
}

func (f *forwarding) proposal(term, committed uint64) {
	if f.term != term {
		*f = forwarding{term: term}
	}
	if !f.forwarded {
		f.since = committed
		f.forwarded = true
	}
}

func (f *forwarding) caughtUp(term, index, committed, last uint64) bool {
	if !f.forwarded || f.requested || term != f.term || index <= f.since || index != committed || last != committed {
		return false
	}
	f.forwarded = false
	f.rounds++
	f.requested = f.rounds >= 3
	return f.requested
}

const publicationHeader = "X-Matrix-Audit-Published"

type publication struct {
	index uint64
	at    time.Time
}

type Voter struct {
	id           uint64
	peers        []Peer
	tlsConfig    *tls.Config
	certificates [][]byte
	path         string
	inbox        chan *pb.Message
	queue        [3]chan []byte
	failed       chan uint64
	reads        chan read
	reading      chan struct{}
	writes       chan proposal
	changed      chan uint64
	bytes        atomic.Int64
	wire         atomic.Int64
	published    atomic.Uint64
	partner      atomic.Pointer[publication]
}

func New(id uint64, peers []Peer, key []byte, binding string) (*Voter, error) {
	if id < 1 || id > 3 || len(peers) != 3 {
		return nil, invalid
	}
	if b, e := hex.DecodeString(binding); e != nil || len(b) != 32 {
		return nil, invalid
	}
	certs := x509.NewCertPool()
	v := &Voter{id: id, peers: peers, path: "/v1/replication/" + binding, inbox: make(chan *pb.Message, 64), failed: make(chan uint64, 16), reads: make(chan read), reading: make(chan struct{}, 1), writes: make(chan proposal), changed: make(chan uint64, 1)}
	own, e := tls.X509KeyPair([]byte(peers[id-1].Certificate), key)
	if e != nil || len(own.Certificate) != 1 {
		return nil, denied
	}
	seenKeys := map[string]bool{}
	for i, p := range peers {
		host, port, e := net.SplitHostPort(p.Address)
		if e != nil || port == "" || host == "" || !region.MatchString(p.Region) {
			return nil, invalid
		}
		cert, e := parseLeaf(p.Certificate)
		if e != nil || cert.IsCA || cert.VerifyHostname(host) != nil || time.Now().After(cert.NotAfter) || time.Now().Before(cert.NotBefore) {
			return nil, denied
		}
		if seenKeys[string(cert.RawSubjectPublicKeyInfo)] {
			return nil, invalid
		}
		seenKeys[string(cert.RawSubjectPublicKeyInfo)] = true
		for j := 0; j < i; j++ {
			// A single region must never own a majority of durable votes.
			if peers[j].Address == p.Address || peers[j].Region == p.Region {
				return nil, invalid
			}
		}
		if i != int(id-1) {
			certs.AddCert(cert)
		}
		v.certificates = append(v.certificates, cert.Raw)
		v.queue[i] = make(chan []byte, 32)
	}
	v.tlsConfig = &tls.Config{Certificates: []tls.Certificate{own}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: certs}
	return v, nil
}

func parseLeaf(s string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(s))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	return x509.ParseCertificate(block.Bytes)
}

func (v *Voter) Barrier(ctx context.Context) (uint64, error) {
	// Progress checks and receipt misses share one ReadIndex waiter.
	// A second caller cannot displace the first unexpired proof.
	select {
	case v.reading <- struct{}{}:
		defer func() { <-v.reading }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	r := read{ctx, make([]byte, 16), make(chan uint64, 1)}
	if _, err := rand.Read(r.token); err != nil {
		return 0, err
	}
	select {
	case v.reads <- r:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	select {
	case i := <-r.done:
		return i, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// Changes is a coalesced wake-up. It never replaces ReadIndex or the
// database's committed cursor. A failed journal save cannot signal it.
func (v *Voter) Changes() <-chan uint64 { return v.changed }

func (v *Voter) Propose(ctx context.Context, data []byte) error {
	p := proposal{data, make(chan error, 1)}
	select {
	case v.writes <- p:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case e := <-p.done:
		return e
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ReportProgress exchanges an advisory cursor only. It cannot satisfy a
// quorum, advance the local log, certify a receipt or gate availability.
func (v *Voter) ReportProgress(index uint64) uint64 {
	if v.id == 1 || v.id == 2 {
		v.published.Store(index)
		if p := v.partner.Load(); p != nil && time.Since(p.at) < time.Second && p.index <= index {
			return p.index
		}
	}
	return 0
}

func (v *Voter) observePartner(raw string) {
	index, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || index == 0 {
		return
	}
	now := time.Now()
	for {
		prev := v.partner.Load()
		if prev != nil && (prev.index > index && now.Sub(prev.at) < time.Second || prev.at.After(now)) {
			return
		}
		if v.partner.CompareAndSwap(prev, &publication{index, now}) {
			return
		}
	}
}

func (v *Voter) servingPeer(id uint64) bool {
	return v.id == 1 && id == 2 || v.id == 2 && id == 1
}

func (v *Voter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.Method != "POST" || r.URL.Path != v.path || r.URL.RawQuery != "" {
		w.WriteHeader(403)
		return
	}
	var m pb.Message
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if e != nil || proto.Unmarshal(raw, &m) != nil || m.GetFrom() < 1 || m.GetFrom() > 3 || m.GetFrom() == v.id || m.GetTo() != v.id || !bytes.Equal(v.certificates[m.GetFrom()-1], r.TLS.PeerCertificates[0].Raw) || raft.IsLocalMsg(m.GetType()) || m.GetSnapshot() != nil || len(m.Responses) != 0 {
		w.WriteHeader(403)
		return
	}
	for _, entry := range m.Entries {
		if entry.GetType() != pb.EntryNormal {
			w.WriteHeader(403)
			return
		}
	}
	select {
	case v.inbox <- &m:
		if v.servingPeer(m.GetFrom()) {
			if index := v.published.Load(); index != 0 {
				w.Header().Set(publicationHeader, strconv.FormatUint(index, 10))
			}
		}
		w.WriteHeader(204)
	default:
		w.WriteHeader(503)
	}
}

func (v *Voter) send(ctx context.Context, i int) {
	p := v.peers[i]
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(p.Certificate))
	dialer := net.Dialer{}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := dialer.DialContext(ctx, network, address)
		if e != nil {
			return nil, e
		}
		return countedConn{c, &v.wire}, nil
	}, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: v.tlsConfig.Certificates, RootCAs: roots}, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 650 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-v.queue[i]:
			req, err := http.NewRequestWithContext(ctx, "POST", "https://"+p.Address+v.path, bytes.NewReader(data))
			if err == nil {
				v.bytes.Add(int64(len(data)))
				resp, e := client.Do(req)
				if e == nil {
					resp.Body.Close()
					if resp.StatusCode == 204 {
						// Only the other pinned serving voter can report
						// progress. Older voters omit this optional response.
						if v.servingPeer(uint64(i+1)) && len(resp.Header.Values(publicationHeader)) == 1 {
							v.observePartner(resp.Header.Get(publicationHeader))
						}
						continue
					}
				}
			}
			select {
			case v.failed <- uint64(i + 1):
			case <-ctx.Done():
				return
			}
		}
	}
}

// Queue saturation is a lost transmission, never a vote.
func (v *Voter) enqueue(to uint64, data []byte) {
	select {
	case v.queue[to-1] <- data:
	default:
		select {
		case v.failed <- to:
		default:
		}
	}
}

func (v *Voter) Run(ctx context.Context, j Storage) error {
	return v.Listen(ctx, j, v.peers[v.id-1].Address, 3)
}

// Bound transport concurrency per peer by the existing Raft inflight
// window. Only the number of independent HTTP round trips changes.
func (v *Voter) Listen(ctx context.Context, j Storage, address string, sendersPerPeer int) error {
	const inflight = 8
	if sendersPerPeer < 1 || sendersPerPeer > inflight {
		return invalid
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Persistent committed entries are the state machine inbox. Projection
	// advances a separate transactional cursor and can resume independently.
	h, _, e := j.InitialState()
	if e != nil {
		return e
	}
	// Leave room inside the 1.3s publication probe for voting and a
	// new ReadIndex. The randomized election interval is 500–950ms,
	// with a 150ms heartbeat. Keep pre-voting and quorum checks enabled.
	const tick = 50 * time.Millisecond
	n, e := raft.NewRawNode(&raft.Config{ID: v.id, Storage: j, Applied: h.GetCommit(), ElectionTick: 10, HeartbeatTick: 3, MaxSizePerMsg: 512 << 10, MaxCommittedSizePerReady: 1 << 20, MaxInflightMsgs: inflight, MaxUncommittedEntriesSize: 2 << 20, PreVote: true, CheckQuorum: true})
	if e != nil {
		return e
	}
	srv := http.Server{Handler: v, TLSConfig: v.tlsConfig, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	listener, e := net.Listen("tcp", address)
	if e != nil {
		return e
	}
	stop := make(chan error, 1)
	var workers sync.WaitGroup
	workers.Go(func() { stop <- srv.ServeTLS(countedListener{listener, &v.wire}, "", "") })
	for i := range v.peers {
		if i != int(v.id-1) {
			// Do not serialize all AppendEntries, ReadIndex and heartbeat
			// acknowledgements behind one WAN round trip. The Raft state
			// machine already tolerates loss and reordering.
			for range sendersPerPeer {
				workers.Go(func() { v.send(ctx, i) })
			}
		}
	}
	defer func() {
		cancel()
		_ = srv.Close()
		workers.Wait()
		slog.Info("replication stopped", "outboundBytes", v.bytes.Load(), "tlsBytes", v.wire.Load())
	}()
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	// Barrier serializes callers. A new read replaces
	// a timed-out probe. Late ReadStates cannot authorize a newer request.
	var pending read
	committed := h.GetCommit()
	// The first contracted voter is the preferred write entrance. On a
	// pristine journal give it a head start to avoid forwarding every
	// proposal across regions. Existing terms never use this campaign.
	bootstrap := v.id == 1 && h.GetTerm() == 0 && committed == 0
	ticks := 0
	var forwarded forwarding
	// Bias a two-survivor election towards the serving site. Defer
	// only the witness's own pre-vote requests. It must reply to
	// incoming votes immediately and can still win with a newer log.
	var fallback <-chan time.Time
	var campaign [2][]byte
	var campaignTerm uint64
	for {
		for n.HasReady() {
			if ctx.Err() != nil {
				return nil
			}
			ready := n.Ready()
			if !raft.IsEmptySnap(ready.Snapshot) {
				return corrupt
			}
			if e = j.Save(ctx, ready.HardState, ready.Entries); e != nil {
				if ctx.Err() != nil {
					return nil
				}
				return e
			}
			if n := ready.HardState.GetCommit(); n > committed {
				committed = n
				select {
				case v.changed <- n:
				default:
					// Preserve the newest durable upper bound. A slow
					// projector must not mistake a backlog for one arrival.
					select {
					case <-v.changed:
					default:
					}
					v.changed <- n // single journal writer
				}
			}
			for _, m := range ready.Messages {
				if m.GetTo() < 1 || m.GetTo() > 3 {
					return corrupt
				}
				buf, err := proto.Marshal(m)
				if err != nil {
					return err
				}
				if v.id == 3 && m.GetType() == pb.MsgPreVote && m.GetTo() != v.id {
					if fallback == nil {
						// Cover the 450ms election spread and one WAN round trip.
						fallback = time.After(600 * time.Millisecond)
						campaignTerm = m.GetTerm()
					}
					campaign[m.GetTo()-1] = buf
					continue
				}
				v.enqueue(m.GetTo(), buf)
			}
			transfer := false
			for _, state := range ready.ReadStates {
				if pending.done != nil && bytes.Equal(state.RequestCtx, pending.token) {
					if v.id == 1 && forwarded.forwarded && !forwarded.requested && pending.ctx.Err() == nil {
						st := n.BasicStatus()
						if st.Lead != 0 && st.Lead != v.id {
							last, err := j.LastIndex()
							if err != nil {
								return err
							}
							transfer = forwarded.caughtUp(st.GetTerm(), state.Index, committed, last)
						}
					}
					pending.done <- state.Index
					pending = read{}
				}
			}
			n.Advance(ready)
			if fallback != nil && ready.SoftState != nil && ready.RaftState != raft.StatePreCandidate {
				// A live leader or a new vote supersedes this campaign.
				fallback, campaign = nil, [2][]byte{}
			}
			if transfer {
				// The incumbent decides whether to hand off. Neither the
				// request nor a new term authorizes any receipt.
				n.TransferLeader(v.id)
			}
			// A request forwarded to the lost leader may never receive a
			// ReadState. Bind a new round to the same caller and deadline.
			// The previous leader's delayed response must not satisfy it.
			if ready.SoftState != nil && ready.Lead != 0 && pending.done != nil && pending.ctx.Err() == nil {
				pending.token = make([]byte, 16)
				if _, err := rand.Read(pending.token); err != nil {
					return err
				}
				n.ReadIndex(pending.token)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-stop:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-fallback:
			if st := n.BasicStatus(); st.RaftState == raft.StatePreCandidate && st.GetTerm()+1 == campaignTerm {
				for i, data := range campaign {
					if data != nil {
						v.enqueue(uint64(i+1), data)
					}
				}
			}
			fallback, campaign = nil, [2][]byte{}
		case <-ticker.C:
			n.Tick()
			if bootstrap {
				ticks++
				if time.Duration(ticks)*tick == 300*time.Millisecond {
					bootstrap = false
					if st := n.BasicStatus(); st.GetTerm() == 0 && st.Lead == 0 {
						if err := n.Campaign(); err != nil {
							return err
						}
					}
				}
			}
		case msg := <-v.inbox:
			_ = n.Step(msg)
		case id := <-v.failed:
			n.ReportUnreachable(id)
		case r := <-v.reads:
			pending = r
			n.ReadIndex(r.token)
		case p := <-v.writes:
			err := n.Propose(p.data)
			if err == nil && v.id == 1 {
				if st := n.BasicStatus(); st.Lead != 0 && st.Lead != v.id {
					forwarded.proposal(st.GetTerm(), committed)
				}
			}
			p.done <- err
		}
	}
}

// Count encrypted writes in both directions at the socket, including
// handshakes and HTTP acknowledgements. TCP/IP retransmits are not visible.
type countedConn struct {
	net.Conn
	sent *atomic.Int64
}

func (c countedConn) Write(data []byte) (int, error) {
	n, e := c.Conn.Write(data)
	c.sent.Add(int64(n))
	return n, e
}

type countedListener struct {
	net.Listener
	sent *atomic.Int64
}

func (l countedListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return countedConn{c, l.sent}, nil
}
