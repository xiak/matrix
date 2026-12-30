package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Only the installation provisions addresses, trust anchors and slot
// identities. A console user can select a subset, never a network target.
type nodeListener struct {
	Integration   *probeListener `json:"integration,omitempty"`
	Publication   *probeListener `json:"publication,omitempty"`
	Hosting       *probeListener `json:"hosting,omitempty"`
	Build         *probeListener `json:"mainlineBuild,omitempty"`
	Verification  *probeListener `json:"verification,omitempty"`
	Heartbeat     *probeListener `json:"heartbeat,omitempty"`
	Probe         *probeListener `json:"observation,omitempty"`
	HostDirectory string         `json:"hostDirectory,omitempty"`
	Address       string         `json:"address"`
	Namespace     string         `json:"namespace"`
	Nodes         []struct {
		Name     string `json:"name"`
		Identity string `json:"identity"`
	} `json:"nodes"`
}

// Each endpoint has a separate client trust root and a single service
// identity. The browser cannot supply these values.
type probeListener struct {
	Address        string            `json:"address"`
	ClientIdentity string            `json:"clientIdentity"`
	Owner          string            `json:"ownerId"`
	Pool           devops.ResourceID `json:"poolId"`
}

func (o operator) listenWorkers(env environment) (*mainline.Fleet, func(), error) {
	config := env.Workers
	var roster []domain.PoolNode
	invalid := func() (*mainline.Fleet, func(), error) { return nil, nil, domain.ErrPublicationDenied }
	if config == nil || len(config.Nodes) == 0 || len(config.Nodes) > devops.MaxPoolNodes || config.Namespace == "" {
		return invalid()
	}
	names := map[string]bool{}
	for _, n := range config.Nodes {
		id, err := executorgatewayhttp.RunnerID(n.Identity)
		if err != nil || !strings.HasPrefix(id, devops.PoolRunnerPrefix(env.Scope.TenantID)) ||
			!strings.HasPrefix(n.Identity, config.Namespace+"/nodes/") || !strings.HasSuffix(n.Identity, "/slots/1") ||
			devops.ValidateID("node", n.Name) != nil || names[n.Name] || names[id] {
			return invalid()
		}
		names[n.Name] = true
		names[id] = true
		node := domain.PoolNode{ID: id, Name: n.Name}
		if config.HostDirectory != "" {
			node.Power = "COLD"
		}
		roster = append(roster, node)
	}
	crt, e := o.read("pool-server.crt")
	key, k := o.read("pool-server.key")
	defer clear(key)
	ca, c := o.read("pool-runner-ca.pem")
	roots := x509.NewCertPool()
	cert, err := tls.X509KeyPair(crt, key)
	if e != nil || k != nil || c != nil || err != nil || !roots.AppendCertsFromPEM(ca) {
		return invalid()
	}
	configTLS, err := executorgatewayhttp.NewRunnerTLSConfig(cert, roots, config.Namespace)
	if err != nil {
		return invalid()
	}
	listener, err := net.Listen("tcp", config.Address)
	if err != nil {
		return invalid()
	}
	f := mainline.NewFleet(roster)
	s := &http.Server{Handler: workerReceiver{f}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 4096}
	go func() { _ = s.Serve(tls.NewListener(listener, configTLS)) }()
	return f, func() { _ = s.Close() }, nil
}

type workerReceiver struct{ fleet *mainline.Fleet }

func (h workerReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		len(r.TLS.PeerCertificates[0].URIs) != 1 || r.ContentLength < 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id, err := executorgatewayhttp.RunnerID(r.TLS.PeerCertificates[0].URIs[0].String())
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	until, err := executorgatewayhttp.PeerDeadline(r.TLS, time.Now())
	if err != nil || len(r.Header.Values("X-Matrix-Instance")) > 1 || len(r.Header.Values("X-Matrix-Ticket")) > 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	peer := mainline.NodePeer{ID: id, Instance: r.Header.Get("X-Matrix-Instance"), ValidUntil: until}
	switch r.URL.Path {
	case "/v1/pool/presence":
		if r.ContentLength != 0 || r.Header.Get("X-Matrix-Ticket") != "" || h.fleet.Presence(peer) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/pool/poll":
		job, err := h.fleet.Poll(peer)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if job.Ticket == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("X-Matrix-Ticket", job.Ticket)
		w.Header().Set("X-Matrix-Package", job.Package)
		w.Header().Set("Content-Type", "application/octet-stream")
		if len(job.Snapshot) > 0 {
			fmt.Fprintln(os.Stderr, "dispatch", id, domain.ContentDigest(job.Snapshot))
			w.Header().Set("X-Matrix-Source", domain.ContentDigest(job.Snapshot))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(job.Snapshot)
		clear(job.Snapshot)
	case "/v1/pool/renew", "/v1/pool/complete":
		done := r.URL.Path == "/v1/pool/complete"
		ticket := r.Header.Get("X-Matrix-Ticket")
		if (!done && r.ContentLength != 0) || r.ContentLength > 32<<20 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err = h.fleet.Touch(peer, ticket, false, nil); err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if done {
			b, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
			if readErr != nil || int64(len(b)) != r.ContentLength || h.fleet.Touch(peer, ticket, true, b) != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (o operator) listenPoolEndpoint(env environment, key ed25519.PrivateKey, path string, builds *buildStation) (func(), error) {
	config := env.Workers
	var entry *probeListener
	var caName string
	switch path {
	case executorgatewayhttp.MergeObservationPath:
		entry, caName = config.Integration, "pool-integration-ca.pem"
	case executorgatewayhttp.NodeReportPath:
		entry, caName = config.Probe, "pool-observer-ca.pem"
	case executorgatewayhttp.HeartbeatPath:
		entry, caName = config.Heartbeat, "pool-heartbeat-ca.pem"
	case executorgatewayhttp.RouteHostingPath:
		entry, caName = config.Hosting, "pool-hosting-ca.pem"
	case executorgatewayhttp.RoutePublicationPath:
		entry, caName = config.Publication, "pool-publication-ca.pem"
	case executorgatewayhttp.RouteBuildPath:
		entry, caName = config.Build, "pool-build-ca.pem"
	case executorgatewayhttp.VerificationWindowPath:
		entry, caName = config.Verification, "pool-verification-ca.pem"
	}
	if entry == nil {
		return nil, domain.ErrPublicationDenied
	}
	for _, other := range []*probeListener{config.Integration, config.Probe, config.Heartbeat, config.Verification, config.Build, config.Publication, config.Hosting} {
		if other != nil && other != entry && (other.ClientIdentity == entry.ClientIdentity || other.Owner != entry.Owner || other.Pool != entry.Pool) {
			return nil, domain.ErrPublicationDenied
		}
	}
	w := domain.PoolWorkload{Tenant: env.Scope.TenantID, Connection: env.Connection,
		Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: entry.Owner}, Pool: entry.Pool, Signer: hex.EncodeToString(key.Public().(ed25519.PublicKey))}
	addr, err := netip.ParseAddrPort(entry.Address)
	if _, e := w.ID(); e != nil || err != nil || addr.Port() == 0 || addr.String() != entry.Address || addr.Addr().Zone() != "" ||
		(!addr.Addr().IsLoopback() && !addr.Addr().IsPrivate()) || strings.HasPrefix(entry.ClientIdentity, env.Workers.Namespace+"/") {
		return nil, domain.ErrPublicationDenied
	}
	crt, c := o.read("pool-server.crt")
	raw, k := o.read("pool-server.key")
	ca, a := o.read(caName)
	cert, err := tls.X509KeyPair(crt, raw)
	clear(raw)
	roots := x509.NewCertPool()
	if err != nil || c != nil || k != nil || a != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, domain.ErrPublicationDenied
	}
	cfg, err := executorgatewayhttp.NewAdminTLSConfig(cert, roots, entry.ClientIdentity)
	if err != nil {
		return nil, err
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	h := &nodeProbeReceiver{operator: o, env: env, pool: w, key: append(ed25519.PrivateKey(nil), key...), path: path, builds: builds}
	s := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	s.SetKeepAlivesEnabled(false)
	go func() { _ = s.Serve(tls.NewListener(listener, cfg)) }()
	return func() { _ = s.Close() }, nil
}

// A readiness request must follow this process's own live inspection of
// Gitea and the pool. Restart, a new report or expiry invalidates the link.
type inspectedPool struct {
	capacity domain.Capacity
	renewal  string
	until    time.Time
}

type nodeProbeReceiver struct {
	publishing sync.Map // one concurrent reconciliation per assigned route
	builds     *buildStation
	latest     atomic.Pointer[inspectedPool]
	operator
	env  environment
	path string
	pool domain.PoolWorkload
	key  ed25519.PrivateKey
}

func (h *nodeProbeReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	readiness := h.path == executorgatewayhttp.HeartbeatPath && r.RequestURI == executorgatewayhttp.RouteHeartbeatPath
	limit := int64(2048)
	if readiness {
		limit = 8192
	} else if h.path == executorgatewayhttp.RouteBuildPath || h.path == executorgatewayhttp.RoutePublicationPath || h.path == executorgatewayhttp.RouteHostingPath {
		limit = 256 << 10
	}
	if r.Method != http.MethodPost || (!readiness && r.RequestURI != h.path) ||
		r.ContentLength < 1 || r.ContentLength > limit || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, err := executorgatewayhttp.PeerDeadline(r.TLS, time.Now()); err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if h.path == executorgatewayhttp.MergeObservationPath {
		var q executorgatewayhttp.MergeQuery
		pool, err := h.pool.ID()
		if err != nil || devops.Decode(http.MaxBytesReader(w, r.Body, limit), &q) != nil || q.Workload != pool || !q.Probe.Matches(h.env.Scope, h.env.Connection, h.env.Source) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		window, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
		defer cancel()
		observation, err := h.inspectMerge(window, h.env, q.Probe)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(observation)
		return
	}
	if h.path == executorgatewayhttp.RouteHostingPath {
		var q domain.HostingSignature
		if h.builds == nil || devops.Decode(http.MaxBytesReader(w, r.Body, limit), &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c := q.Challenge
		route := domain.DeliveryRoute{Pool: h.pool, RevisionID: c.RevisionID, BindingID: c.BindingID, BindingDigest: c.BindingDigest, Assignment: c.Assignment}
		if !q.Valid(route, time.Now()) || !h.workers.AcceptsBuild(c.Renewal, q.PoolVersion) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if _, _, ok := h.approvedRoute(c, &h.builds.latest); !ok || r.Context().Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		sig := ed25519.Sign(h.key, q.Statement.SigningBytes(c.Assignment.Enrollment))
		raw, _ := json.Marshal(domain.SignedTransition{Change: q.Statement, Signature: hex.EncodeToString(sig)})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		_, _ = w.Write(raw)
		return
	}
	if h.path == executorgatewayhttp.RoutePublicationPath {
		var q domain.PublicationRequest
		if h.builds == nil || devops.Decode(http.MaxBytesReader(w, r.Body, limit), &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := h.exchangePublication(r.Context(), q)
		raw, marshalErr := json.Marshal(reply)
		if err != nil || marshalErr != nil || len(raw) > executorgatewayhttp.PublicationReceiptLimit {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		_, _ = w.Write(raw)
		return
	}
	if h.path == executorgatewayhttp.RouteBuildPath {
		var q domain.BuildRequest
		if h.builds == nil || devops.Decode(http.MaxBytesReader(w, r.Body, limit), &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := h.exchangeBuild(q)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
		return
	}
	if readiness {
		var q domain.RouteChallenge
		if devops.Decode(http.MaxBytesReader(w, r.Body, limit), &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		report, ok := h.attestRoute(q)
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
		return
	}
	if h.path == executorgatewayhttp.VerificationWindowPath {
		var v domain.VerificationWindow
		if devops.Decode(http.MaxBytesReader(w, r.Body, 2048), &v) != nil || h.workers.OpenVerification(h.pool, v) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Renewal string `json:"renewalDigest"`
		}{v.Renewal})
		return
	}
	if h.path == executorgatewayhttp.HeartbeatPath {
		var q domain.HeartbeatChallenge
		if devops.Decode(http.MaxBytesReader(w, r.Body, 2048), &q) != nil || !q.ValidFor(h.pool) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Inspect Gitea and the live roster with local, scoped credentials.
		// A connection count alone cannot refresh a catalog.
		c, err := h.inspectCapacity(r.Context(), h.env, h.key)
		if err != nil || c.Digest() != q.CapacityDigest {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		report := domain.CapacityRenewal{Nodes: c.Nodes, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
		report.Signature = hex.EncodeToString(ed25519.Sign(h.key, report.SigningBytes(q)))
		if !q.Resume {
			live := &inspectedPool{capacity: c, renewal: domain.ContentDigest([]byte(report.Signature)), until: time.Now().Add(9 * time.Second)}
			h.latest.Store(live)
			if h.builds != nil {
				h.builds.latest.Store(live)
			}
		}
		if h.env.Workers.Verification != nil && !q.Resume {
			h.workers.WitnessRenewal(q.Version, report.Signature)
		}
		raw, _ := json.Marshal(report)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		_, _ = w.Write(raw)
		return
	}
	var q domain.NodeChallenge
	if devops.Decode(http.MaxBytesReader(w, r.Body, 2048), &q) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	report, err := h.workers.Connections(h.pool, q)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	report.Signature = hex.EncodeToString(ed25519.Sign(h.key, report.SigningBytes(q)))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

// The workload can attest an already provisioned assignment, never create
// a journal, install a hook or fetch a user's gateway or hosting token.
func (h *nodeProbeReceiver) attestRoute(q domain.RouteChallenge) (domain.RouteAttestation, bool) {
	_, _, ok := h.approvedRoute(q, &h.latest)
	if !ok {
		return domain.RouteAttestation{}, false
	}
	report := domain.RouteAttestation{ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
	report.Signature = hex.EncodeToString(ed25519.Sign(h.key, report.SigningBytes(q)))
	return report, true
}

func (h *nodeProbeReceiver) approvedRoute(q domain.RouteChallenge, latest *atomic.Pointer[inspectedPool]) (operator, domain.ExecutorProfile, bool) {
	live := latest.Load()
	r := domain.DeliveryRoute{Pool: h.pool, RevisionID: q.RevisionID, BindingID: q.BindingID, BindingDigest: q.BindingDigest, Assignment: q.Assignment}
	if live == nil || !q.Matches(r) || q.Renewal != live.renewal || !time.Now().Before(live.until) {
		return operator{}, domain.ExecutorProfile{}, false
	}
	// The first executor uses the installation root. Other journal locations
	// are derived solely from the validated hexadecimal profile digest.
	o := h.operator
	c, err := o.capacity(h.key)
	if err != nil || c.Profile.Digest() != q.Assignment.Command.ProfileDigest {
		sub := filepath.Join(o.root, "route-"+q.Assignment.Command.ProfileDigest[len("sha256:"):])
		if actual, e := filepath.EvalSymlinks(sub); e != nil || actual != sub {
			return operator{}, domain.ExecutorProfile{}, false
		}
		st, e := os.Lstat(sub)
		if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return operator{}, domain.ExecutorProfile{}, false
		}
		o = operator{root: sub, account: h.root, sources: h.sources}
		c, err = o.capacity(h.key)
	}
	if err != nil || c.Gateway != h.env.Gateway || c.Registry != h.env.Registry || c.Socket != h.env.Socket {
		return operator{}, domain.ExecutorProfile{}, false
	}
	p := c.Profile
	actual, e := live.capacity.Register(domain.Registration{CapacityDigest: live.capacity.Digest(), Executor: p.ID, RepositoryID: p.Binding.ExternalRepositoryID, Authorized: true, Repository: p.Repository, Target: p.Target}, sourcev1.ManagedRepository)
	if e != nil || actual != p {
		return operator{}, domain.ExecutorProfile{}, false
	}
	want, e := c.approved(q.Assignment)
	grant, err := o.grant()
	if e != nil || err != nil || grant != want || !time.Now().Before(live.until) {
		return operator{}, domain.ExecutorProfile{}, false
	}
	return o, p, latest.Load() == live
}
