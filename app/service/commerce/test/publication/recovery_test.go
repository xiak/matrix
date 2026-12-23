package publication_test

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func recoveryMesh(t *testing.T) (m mesh) {
	dir := os.Getenv("MATRIX_NOTICE_MESH")
	if dir == "" {
		return m
	}
	data, e := os.ReadFile(filepath.Join(dir, "topology.json"))
	check(t, e)
	check(t, json.Unmarshal(data, &m))
	if len(m.Hosts) != 3 || m.Local < 0 || m.Local > 2 {
		t.Fatal("invalid placement")
	}
	zones := map[string]bool{}
	ips := map[string]bool{}
	for _, h := range m.Hosts {
		if !net.ParseIP(h.IP).IsPrivate() || h.Zone == "" || h.Peer == "" || h.Control == "" || h.Entrance == "" || zones[h.Zone] || ips[h.IP] {
			t.Fatal("required three independent sites")
		}
		zones[h.Zone] = true
		ips[h.IP] = true
	}
	return m
}
func localVoter(t *testing.T, name string) (string, []byte) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	check(t, e)
	cert := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	check(t, e)
	der, e := x509.MarshalPKCS8PrivateKey(key)
	check(t, e)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

type siteCommand struct {
	Setup                  clusterSetup
	Writers                json.RawMessage `json:",omitempty"`
	Op                     string
	Group, Contract, Trust string
	Routes                 doc
	Sources                []string
	Policy                 json.RawMessage
	Database               string
}
type observationRow struct {
	ID, Kind, Channel, State string
	Accepted, Delivered      time.Time
}
type siteRead struct {
	URL, Cache, Queue string
	Entry, Registry   string
	CPU               map[string]int64
	Network           int64
	Drained           bool
	Rows              map[string][]observationRow
}
type recoveryHost struct {
	ledger authorityHost
	peer   atomic.Value
	*trial
	peers                []doc
	slot                 int
	key                  []byte
	ip                   string
	address, replication atomic.Value
	entry, authority     atomic.Value
	password, imageID    string
	carried              map[string]int64
}

var labels = []string{"router", "next", "witness"}

func (l *recoveryHost) forward(port string, target *atomic.Value) string {
	bind := l.ip + ":" + port
	if l.ip == "" {
		bind = "127.0.0.1:0"
		if port == "18313" && l.gateway != "" {
			bind = l.gateway + ":0"
		}
	}
	s, e := net.Listen("tcp4", bind)
	check(l.t, e)
	l.t.Cleanup(func() { s.Close() })
	go func() {
		for {
			p, e := s.Accept()
			if e != nil {
				return
			}
			go func() {
				defer p.Close()
				address, _ := target.Load().(string)
				if address == "" {
					return
				}
				q, e := net.DialTimeout("tcp4", address, time.Second)
				if e != nil {
					return
				}
				defer q.Close()
				go func() { _, _ = io.Copy(q, p); p.Close() }()
				_, _ = io.Copy(p, q)
			}()
		}
	}()
	return "https://" + s.Addr().String()
}

func (l *recoveryHost) gates() (string, string) {
	return []string{"front", "frontnext"}[l.slot], "auth" + labels[l.slot]
}
func (l *recoveryHost) sample() siteRead {
	out := siteRead{CPU: map[string]int64{}}
	name := labels[l.slot]
	for _, svc := range []string{name, "cache" + name, "mq" + name} {
		if l.slot == 2 && svc == "mq"+name {
			continue
		}
		fields := strings.Fields(l.docker("exec", l.containers[svc], "cat", "/sys/fs/cgroup/cpu.stat"))
		if len(fields) < 2 || fields[0] != "usage_usec" {
			l.t.Fatal("cgroup required")
		}
		n, e := strconv.ParseInt(fields[1], 10, 64)
		check(l.t, e)
		key := "matrix-notification"
		if svc == "cache"+name {
			key = "redis"
		} else if svc == "mq"+name {
			key = "rabbitmq"
		}
		out.CPU[key] = l.carried[key] + n*1000
	}
	if l.ledger.net != nil {
		db, dcs := l.ledgerNames()
		out.CPU["postgres"] = l.carried["postgres"] + containerCPU(l.trial, db)
		out.CPU["etcd"] = l.carried["etcd"] + containerCPU(l.trial, dcs)
	}
	if l.slot < 2 {
		front, auth := l.gates()
		if l.containers[front] != "" {
			out.CPU["edge"] = l.carried["edge"] + containerCPU(l.trial, front)
			out.CPU["authority"] = l.carried["authority"] + containerCPU(l.trial, auth)
		}
	}
	if l.ip != "" {
		s, e := os.ReadFile("/sys/class/net/mxha/statistics/tx_bytes")
		check(l.t, e)
		out.Network, e = strconv.ParseInt(strings.TrimSpace(string(s)), 10, 64)
		check(l.t, e)
	}
	return out
}

func (l *recoveryHost) operate(cmd siteCommand) siteRead {
	name := labels[l.slot]
	cache, mq := "cache"+name, "mq"+name
	switch cmd.Op {
	case "directory", "postgres", "lose-writer", "restore-db", "restore-cluster", "freeze-directory", "thaw-directory":
		return l.ledgerOp(cmd)
	case "provision":
		if l.password != "" {
			l.t.Fatal("provision twice")
		}
		pw := secret()
		l.password = pw
		l.start(cache, 0, []string{"-e", "REDISCLI_AUTH=" + pw}, "redis:7-alpine", "redis-server", "--appendonly", "yes", "--appendfsync", "always", "--requirepass", pw)
		if l.slot != 2 {
			l.start(mq, 0, []string{"-e", "RABBITMQ_DEFAULT_USER=notify", "-e", "RABBITMQ_DEFAULT_PASS=" + pw, "--hostname", mq, "-e", "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS=+S 2:2"}, "rabbitmq:3.13-alpine")
		}
		return siteRead{Cache: l.containers[cache], Queue: l.containers[mq]}
	case "gates":
		if l.slot >= 2 || len(cmd.Sources) != 2 || len(cmd.Policy) == 0 || cmd.Database == "" {
			l.t.Fatal("invalid authorization deployment")
		}
		front, auth := l.gates()
		files := map[string][]byte{"POLICY_FILE": cmd.Policy, "DATABASE_DSN_FILE": []byte(cmd.Database)}
		if len(cmd.Writers) > 0 {
			files["WRITERS_FILE"] = cmd.Writers
			files["ROOTS_FILE"] = []byte(cmd.Trust)
		}
		opts := l.options("COMMERCE", files, map[string]string{"IAM_ENDPOINT": "https://unused.invalid"})
		l.authority.Store(l.start(auth, 8443, opts, l.image("matrix-commerce", "1.0.0-"+auth)))
		opts = l.options("NOTIFICATION", map[string][]byte{"CONFIG_FILE": raw(doc{"ingress": cmd.Sources}), "TRUST_FILE": []byte(cmd.Trust)}, map[string]string{})
		opts = append(opts, "-e", "SSL_CERT_FILE=/tmp/private/TRUST_FILE")
		image := l.imageID
		if image == "" {
			image = l.image("matrix-notification", "edge")
		}
		l.entry.Store(l.start(front, 8443, opts, image))
		return siteRead{Entry: l.forward("18308", &l.entry), Registry: l.forward("18309", &l.authority)}
	case "recover-gates":
		front, auth := l.gates()
		l.docker("start", l.containers[auth], l.containers[front])
		l.authority.Store(l.docker("port", l.containers[auth], "8443"))
		l.entry.Store(l.docker("port", l.containers[front], "8443"))
		return siteRead{}
	case "isolate", "resume":
		_, auth := l.gates()
		op := "pause"
		if cmd.Op == "resume" {
			op = "unpause"
		}
		l.docker(op, l.containers[auth])
		return siteRead{}
	case "deploy":
		if l.containers[name] != "" || cmd.Group == "" || l.password == "" {
			l.t.Fatal("deployment")
		}
		pw := l.password
		cfg := doc{"protection": doc{"site": l.slot + 1, "group": cmd.Group, "contract": cmd.Contract, "listen": "0.0.0.0:8444", "voters": l.peers, "bootstrap": true}, "redis": "redis://:" + pw + "@" + cache + ":6379/0"}
		if l.slot != 2 {
			cfg["rabbit"] = "amqp://notify:" + pw + "@" + mq + ":5672/"
			cfg["routes"] = cmd.Routes
		}
		image := l.imageID
		if image == "" {
			image = l.image("matrix-notification", "1.0.0")
		}
		opts := l.options("NOTIFICATION", map[string][]byte{"CONFIG_FILE": raw(cfg), "VOTER_KEY_FILE": l.key, "TRUST_FILE": []byte(cmd.Trust)}, map[string]string{})
		opts = append(opts, "-e", "SSL_CERT_FILE=/tmp/private/TRUST_FILE")
		if l.ip != "" {
			opts = append(opts, "-p", "127.0.0.1::8444")
			l.forward("18301", &l.replication)
			if l.slot != 2 {
				l.forward("18303", &l.address)
			}
		}
		l.start(name, 8443, opts, image)
	case "sample":
		return l.sample()
	case "kill":
		if l.slot == 2 {
			l.t.Fatal("wrong outage")
		}
		sample := l.sample()
		l.carried = sample.CPU
		front, auth := l.gates()
		targets := []string{name, mq, cache, front, auth}
		if l.ledger.net != nil {
			db, dcs := l.ledgerNames()
			targets = append(targets, db, dcs)
		}
		args := []string{"kill"}
		for _, s := range targets {
			args = append(args, l.containers[s])
		}
		l.docker(args...)
		for _, s := range targets {
			if l.docker("inspect", "--format", "{{.State.Running}}", l.containers[s]) != "false" {
				l.t.Fatal("incomplete site loss")
			}
		}
		return sample
	case "restore":
		l.docker("start", l.containers[cache], l.containers[mq])
		for count := 0; l.docker("exec", l.containers[cache], "redis-cli", "ping") != "PONG"; count++ {
			if count >= 80 {
				l.t.Fatal("AOF reload")
			}
			time.Sleep(150 * time.Millisecond)
		}
		l.docker("start", l.containers[name])
	case "pause", "unpause":
		l.docker(cmd.Op, l.containers[name])
		return siteRead{}
	case "receipts":
		v := siteRead{Rows: map[string][]observationRow{}}
		for _, b := range []string{"audit", "tenancy"} {
			values := l.docker("exec", l.containers[cache], "redis-cli", "--raw", "HVALS", "notification:{"+b+"}:receipts")
			for _, line := range strings.Split(values, "\n") {
				if line == "" {
					continue
				}
				var row observationRow
				check(l.t, json.Unmarshal([]byte(line), &row))
				v.Rows[b] = append(v.Rows[b], row)
			}
		}
		return v
	case "drained":
		for _, b := range []string{"audit", "tenancy"} {
			if l.docker("exec", l.containers[cache], "redis-cli", "--raw", "ZCARD", "notification:{"+b+"}:due") != "0" {
				return siteRead{}
			}
		}
		return siteRead{Drained: true}
	default:
		l.t.Fatal("unknown action")
	}
	mapped := l.docker("port", l.containers[name], "8443")
	url := "https://" + mapped
	if l.ip != "" {
		l.replication.Store(l.docker("port", l.containers[name], "8444"))
		l.address.Store(mapped)
		url = "https://" + l.ip + ":18303"
	}
	return siteRead{URL: url}
}

func (m mesh) pair(i int) mesh {
	local := 0
	if i == m.Local {
		local = 1
	}
	return mesh{Hosts: []peerSite{m.Hosts[2], m.Hosts[i]}, Local: local}
}

type controlSite func(siteCommand) siteRead

func (m mesh) link(t *testing.T, i int) controlSite {
	ch := m.pair(i).control(t)
	enc, dec := json.NewEncoder(ch), json.NewDecoder(ch)
	t.Cleanup(func() {
		_ = ch.SetDeadline(time.Now().Add(5 * time.Second))
		op := "done"
		if t.Failed() {
			op = "abort"
		}
		_ = enc.Encode(siteCommand{Op: op})
		_ = ch.Close()
	})
	return func(cmd siteCommand) (v siteRead) {
		_ = ch.SetDeadline(time.Now().Add(90 * time.Second))
		check(t, enc.Encode(cmd))
		check(t, dec.Decode(&v))
		return v
	}
}

func (m mesh) host(t *testing.T, x *trial, i int) *recoveryHost {
	local := &recoveryHost{trial: x, slot: i}
	for j, h := range m.Hosts {
		if i == j {
			local.ip = h.IP
			key, e := os.ReadFile(filepath.Join(os.Getenv("MATRIX_NOTICE_MESH"), "peer.key"))
			check(t, e)
			local.key = key
		}
		local.peers = append(local.peers, doc{"region": h.Zone, "address": h.IP + ":18301", "certificate": h.Peer})
	}
	return local
}
func (m mesh) serveSite(t *testing.T) {
	dir := os.Getenv("MATRIX_NOTICE_MESH")
	x := &trial{t: t, bin: os.Getenv("MATRIX_PUBLICATION_BIN"), network: "t13-dr-" + secret()[:10], containers: map[string]string{}, trust: []byte(m.Hosts[m.Local].Entrance)}
	var err error
	x.private, err = os.ReadFile(filepath.Join(dir, "entry.key"))
	check(t, err)
	x.docker("network", "create", x.network)
	t.Cleanup(func() { x.docker("network", "rm", x.network) })
	l := m.host(t, x, m.Local)
	ch := m.pair(m.Local).control(t)
	defer ch.Close()
	_ = ch.SetDeadline(time.Now().Add(12 * time.Minute))
	enc, dec := json.NewEncoder(ch), json.NewDecoder(ch)
	for {
		var op siteCommand
		check(t, dec.Decode(&op))
		if op.Op == "abort" {
			t.Fatal("trial failed at verifier")
		}
		if op.Op == "done" {
			return
		}
		check(t, enc.Encode(l.operate(op)))
	}
}

type sinkWindow struct {
	sync.Mutex
	success                                   map[string]time.Time
	times                                     []time.Time
	duplicates, invalid                       int
	missing, repeatMissing, proofs, confirmed int
	duplicateOf                               []time.Time
}

func (x *trial) protectedReceiver(b string) (subscriber, *sinkWindow) {
	s := &sandbox{secret: secret(), mailbox: "localhost:2525"}
	sub := subscriber{b, secret(), secret(), s}
	v := &sinkWindow{success: map[string]time.Time{}}
	uncertain := map[string]bool{}
	for i := 0; i < 9996; i += 64 {
		uncertain[digest(fmt.Sprintf("%s/service-%05d", b, i))] = true
	}
	s.webhook = internal(x.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			v.Lock()
			defer v.Unlock()
			id, nonce := r.Header.Get("Idempotency-Key"), r.Header.Get("X-Matrix-Challenge")
			sign := func(purpose string) string {
				mac := hmac.New(sha256.New, []byte(s.secret))
				fmt.Fprintf(mac, "matrix.notification.receipt.v1\n%s\n%s\n%s", purpose, id, nonce)
				return hex.EncodeToString(mac.Sum(nil))
			}
			v.proofs++
			if len(id) != 64 || len(nonce) < 20 || !hmac.Equal([]byte(r.Header.Get("X-Matrix-Signature")), []byte(sign("query"))) {
				v.invalid++
				w.WriteHeader(403)
				return
			}
			if _, ok := v.success[id]; !ok {
				w.WriteHeader(404)
				return
			}
			v.confirmed++
			w.Header().Set("X-Matrix-Receipt", sign("delivered"))
			w.WriteHeader(204)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 2048))
		mac := hmac.New(sha256.New, []byte(s.secret))
		mac.Write(body)
		var msg struct{ DeliveryID, Kind string }
		v.Lock()
		defer v.Unlock()
		if !hmac.Equal([]byte(r.Header.Get("X-Matrix-Signature")), []byte(hex.EncodeToString(mac.Sum(nil)))) || json.Unmarshal(body, &msg) != nil || msg.Kind != kind(b) || len(msg.DeliveryID) != 64 || msg.DeliveryID != r.Header.Get("Idempotency-Key") {
			v.invalid++
			w.WriteHeader(403)
			return
		}
		if _, exists := v.success[msg.DeliveryID]; exists {
			v.duplicates++
			if uncertain[msg.DeliveryID] {
				v.repeatMissing++
			}
			v.duplicateOf = append(v.duplicateOf, v.success[msg.DeliveryID])
		} else {
			at := time.Now()
			v.success[msg.DeliveryID] = at
			v.times = append(v.times, at)
			// The receiver committed, but its response reported an upstream failure.
			if uncertain[msg.DeliveryID] {
				v.missing++
				w.WriteHeader(503)
				return
			}
		}
		w.WriteHeader(204)
	})))
	return sub, v
}

type siteStatus struct {
	Site, Owner, Epoch, Applied, Committed uint64
	Prepared                               bool
	WireBytes                              int64
}

func (g notificationTrial) waitSite(url string, owner uint64) siteStatus {
	var status siteStatus
	end := time.Now().Add(60 * time.Second)
	var last int
	for time.Now().Before(end) {
		code, data, e := g.request(url, g.collector, "site", nil)
		last = code
		if code == 200 && e == nil && json.Unmarshal(data, &status) == nil && status.Owner == owner && status.Prepared {
			return status
		}
		time.Sleep(120 * time.Millisecond)
	}
	g.t.Fatal("site not prepared", owner, status, last)
	return status
}

// Only the direct load uses this client. Count a retry sent to a
// different site separately from a client resubmission or a /ready probe.
type ingressCounts struct {
	http.RoundTripper
	retried, unknown, calls, secondaryOK atomic.Int64
	alternate                            string
}

func (c *ingressCounts) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	resp, e := c.RoundTripper.RoundTrip(r)
	if e != nil {
		c.unknown.Add(1)
		return resp, e
	}
	if resp.StatusCode == 200 && "https://"+r.URL.Host == c.alternate {
		c.secondaryOK.Add(1)
	}
	n, parse := strconv.Atoi(resp.Header.Get("X-Matrix-Ingress-Attempts"))
	if parse != nil || n < 1 || n > 3 {
		c.unknown.Add(1)
	} else {
		c.retried.Add(int64(n - 1))
	}
	return resp, e
}

func TestNotificationRecovery(t *testing.T) {
	if os.Getenv("MATRIX_POOL_COSTS") != "recovery" || os.Getenv("MATRIX_PUBLICATION_BIN") == "" {
		t.Skip("isolated three-voter trial")
	}
	profile := os.Getenv("MATRIX_RECOVERY_PROFILE")
	dual := profile != "single"
	dbOnly := profile == "authority-db"
	protected := dbOnly || profile == "authority-site"
	if !protected && dual && profile != "" && profile != "dual" {
		t.Fatal("unknown failure profile")
	}
	retryBudget := 30 * time.Second
	if protected {
		retryBudget = 80 * time.Second
	}
	placement := recoveryMesh(t)
	remote := len(placement.Hosts) > 0
	if remote && placement.Local != 2 {
		placement.serveSite(t)
		return
	}
	x, admin, runtime := newTrial(t, os.Getenv("MATRIX_PUBLICATION_BIN"))
	image := x.image("matrix-notification", "1.0.0")
	ctrl := [3]controlSite{}
	origins := []string{"https://router:8443", "https://next:8443"}
	zones := []string{"a", "b", "c"}
	roots := x.client.Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	bundle := string(x.trust)
	// Both profiles use the same bounded session budget per authority.
	// Four local CPU-sized sessions cannot serve 128 clients across a WAN.
	dbDSN := x.dsn("commerce_runtime", "postgres") + "&pool_max_conns=40"
	if remote {
		for i, h := range placement.Hosts {
			zones[i] = h.Zone
			if i < 2 {
				ctrl[i] = placement.link(t, i)
				origins[i] = "https://" + h.IP + ":18303"
				bundle += h.Entrance
				if !roots.AppendCertsFromPEM([]byte(h.Entrance)) {
					t.Fatal("untrusted endpoint")
				}
			} else {
				site := placement.host(t, x, i)
				site.imageID = image
				// Only the per-run encrypted network can reach this runtime-role connection.
				if !protected {
					var db atomic.Value
					db.Store(x.docker("port", x.containers["database"], "5432"))
					site.forward("18307", &db)
					dbDSN = strings.Replace(dbDSN, "database:5432", h.IP+":18307", 1)
				}
				ctrl[i] = site.operate
			}
		}
	} else {
		var voters []doc
		var keys [][]byte
		for i, name := range labels {
			cert, key := localVoter(t, name)
			keys = append(keys, key)
			voters = append(voters, doc{"region": zones[i], "address": name + ":8444", "certificate": cert})
		}
		for i := range labels {
			h := &recoveryHost{trial: x, peers: voters, slot: i, key: keys[i], imageID: image}
			// Exercise the same command encoding as a remote site, including
			// absence of the optional writer topology on existing deployments.
			ctrl[i] = func(cmd siteCommand) siteRead {
				var received siteCommand
				check(t, json.Unmarshal(raw(cmd), &received))
				return h.operate(received)
			}
		}
	}
	var cluster *authorityTrial
	images := []string{image}
	if protected {
		cluster, admin, runtime = x.startAuthority(placement, ctrl, bundle)
		x.writers = cluster.reader
		dbDSN = cluster.appDSN
		images = append(images, x.image("matrix-notification", "1.1.0"))
	}
	for i, op := range ctrl {
		ids := op(siteCommand{Op: "provision"})
		if i == 0 {
			x.containers["redis"] = ids.Cache
			x.containers["broker"] = ids.Queue
		}
	}
	plan := forecastPlan(false)
	plan.Pool.Dispatch.IdleSeconds = 60
	c := x.registry(admin, runtime, images, &plan)
	c.change("dev", "draft", 0, 204)
	c.change("dev", "submit", 0, 204)
	c.change("reviewer", "approve", 0, 204)
	a, first := x.protectedReceiver("audit")
	b, second := x.protectedReceiver("tenancy")
	windows := []*sinkWindow{first, second}
	operator := secret()
	g := notificationTrial{center: c, subscribers: []subscriber{a, b}, collector: secret()}
	for _, m := range g.subscribers {
		c.change(m.binding, "subscribe", 0, 204)
	}
	if protected {
		c.change("dev", "draft", 1, 204)
		cluster.reconcile(c, 0, 1, 2)
	}
	routes := c.routerConfig(0, "", a.sinks, map[string]doc{"audit": a.route(), "tenancy": b.route()}, g.collector)["routes"].(doc)
	routes["operatorDigest"] = digest(operator)
	x.entryTrust = []byte(bundle)
	var gates [2]siteRead
	for i := 0; i < 2; i++ {
		if i == 1 && !dual {
			break
		}
		op := siteCommand{Op: "gates", Sources: origins, Trust: bundle, Policy: raw(c.policy), Database: dbDSN}
		if protected {
			cfg := cluster.config
			cfg.Members = slices.Clone(cfg.Members)
			cfg.Members[0], cfg.Members[i] = cfg.Members[i], cfg.Members[0]
			op.Writers = raw(cfg)
		}
		gates[i] = ctrl[i](op)
		x.entry[i] = gates[i].Entry
		if !remote {
			x.entry[i] = []string{"https://front:8443", "https://frontnext:8443"}[i]
		}
	}
	routes["registry"] = gates[0].Registry
	if !remote {
		routes["registry"] = "https://authrouter:8443"
	}
	if dual {
		routes["alternateRegistry"] = gates[1].Registry
		if !remote {
			routes["alternateRegistry"] = "https://authnext:8443"
		}
		for _, m := range g.subscribers {
			routes["subscriptions"].(map[string]doc)[m.binding]["verifyReceipt"] = true
		}
	}

	tr := x.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.RootCAs = roots
	tr.MaxIdleConnsPerHost = 160
	x.client = &http.Client{Transport: tr, Timeout: 7 * time.Second}
	t.Cleanup(x.client.CloseIdleConnections)
	for i, v := range gates {
		if v.Registry != "" {
			x.ready([]string{"authrouter", "authnext"}[i], v.Registry)
		}
	}
	cmd := siteCommand{Op: "deploy", Group: secret(), Contract: digest(string(raw(routes))), Trust: bundle, Routes: routes}
	var addr [3]string
	// Commission A with the witness before admitting the second
	// contender. Bootstrap is not a simulated takeover.
	witness := cmd
	witness.Routes = nil
	addr[2] = ctrl[2](witness).URL
	addr[0] = ctrl[0](cmd).URL
	g.waitSite(addr[0], 1)
	addr[1] = ctrl[1](cmd).URL
	t.Log("three sites provisioned", zones)
	g.waitSite(addr[1], 1)
	g.url = gates[0].Entry
	x.ready("front", g.url)
	if dual {
		x.ready("frontnext", gates[1].Entry)
	}
	source, tenantKey := secret(), secret()
	audit := g.consumerChannel("audit", a.key, source, "webhook")
	tenants := g.consumerChannel("tenancy", b.key, tenantKey, "webhook")
	g.call(tenants, tenantKey, "enterprises", doc{"id": "acme", "name": "Acme"}, 200)
	for _, key := range []string{a.key, b.key, g.collector, b.meter} {
		g.call(addr[0], key, "site/failback", doc{"epoch": 1}, 403)
	}
	g.call(addr[0], operator, "site/failback", doc{"epoch": 1}, 409)
	g.call(g.url, a.key, "site", nil, 404)
	g.call(g.url, b.key, "messages", doc{"id": "invalid", "channel": "webhook", "kind": "audit.failure"}, 403)

	const count = 10000
	const direct = count - 4
	const burst = 64
	type times struct {
		sync.Mutex
		acks     []time.Time
		latency  []int64
		attempts []time.Time
	}
	ack := &times{}
	var current, peak, errors, retries atomic.Int64
	var wg sync.WaitGroup
	prices := quote.Pricing{TargetBPS: 3000, BudgetMinor: 100, ForecastMinor: 50}
	tariff := plan.Tariff
	// Three-site capacity and all encrypted traffic, priced once before ingress.
	window, traffic := int64(260000), int64(512<<20)
	if protected {
		window, traffic = 360000, 1024<<20
	}
	projected := recoveryBill(t, tariff, window, nil, traffic, 2*count, dual, protected)
	prices.ForecastMinor = (projected.Total + 19999999) / 20000000
	assessment, e := prices.AssessBundle(1, projected.Total, 2*count, count)
	check(t, e)
	price := assessment.RecommendedMinimumMinor
	t.Log("price locked", price, "fen per 10k", projected.Total)
	samples := func() (out [3]siteRead) {
		for i, op := range ctrl {
			out[i] = op(siteCommand{Op: "sample"})
		}
		return out
	}
	metrics := &ingressCounts{RoundTripper: tr, alternate: gates[1].Entry}
	submit := &http.Client{Transport: metrics, Timeout: x.client.Timeout}
	var entry notification.Failover
	baseline := samples()
	start := time.Now()
	load, cancel := context.WithCancel(t.Context())
	for _, m := range g.subscribers {
		for slot := range burst {
			wg.Go(func() {
				for i := slot; i < direct; i += burst {
					select {
					case <-load.Done():
						return
					case <-time.After(time.Until(start.Add(time.Duration(i/burst) * 650 * time.Millisecond))):
					}
					id := fmt.Sprintf("service-%05d", i)
					message := doc{"id": id, "kind": kind(m.binding), "channel": "webhook"}
					began := time.Now()
					n := current.Add(1)
					for prior := peak.Load(); n > prior && !peak.CompareAndSwap(prior, n); prior = peak.Load() {
					}
					for {
						headers := http.Header{}
						headers.Set("Authorization", "Bearer "+m.key)
						headers.Set("X-Matrix-Tenant", cBinding(m.binding))
						headers.Set("X-Matrix-Subscription", m.binding)
						attempt := time.Now()
						status, body, err := entry.Post(load, submit, gates[0].Entry, gates[1].Entry, "messages", headers, raw(message), true)
						if load.Err() != nil {
							return
						}
						if status == 200 && err == nil {
							var row observationRow
							if json.Unmarshal(body, &row) != nil || row.ID != id || row.Kind != kind(m.binding) || row.Accepted.IsZero() {
								errors.Add(1)
							}
							ack.Lock()
							ack.acks = append(ack.acks, time.Now())
							ack.attempts = append(ack.attempts, attempt)
							ack.latency = append(ack.latency, time.Since(began).Microseconds())
							ack.Unlock()
							break
						}
						if time.Since(began) > retryBudget || (err == nil && status != 503) {
							if errors.Add(1) <= 3 {
								t.Logf("unconfirmed %s %d status %d %v", m.binding, i, status, err)
							}
							break
						}
						retries.Add(1)
						time.Sleep(100 * time.Millisecond)
					}
					current.Add(-1)
				}
			})
		}
	}
	defer wg.Wait()
	defer cancel()
	business := func(name string) {
		g.call(audit, source, "events", doc{"eventId": name, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actorRef": "agent", "action": "contract.approved", "targetRef": "invoice", "outcome": "failure", "correlationId": name}, 200)
		g.call(tenants, tenantKey, "enterprises/acme/invitations", doc{"subject": "member-" + name}, 200)
	}
	sourceIDs := func(m subscriber) []string {
		schema := "tenancy"
		if m.binding == "audit" {
			schema = "audit_" + digest("business-audit/v1/beta")[:24]
		}
		return strings.Fields(g.docker("exec", g.containers["database"], "psql", "-U", "postgres", "-d", m.binding, "-Atc", "SELECT message_id FROM "+schema+".notification_receipts"))
	}
	business("begin")
	time.Sleep(9 * time.Second)
	for _, m := range g.subscribers {
		if len(sourceIDs(m)) != 1 {
			t.Fatal("source did not confirm first business notification", m.binding)
		}
	}
	g.call(g.url, a.key, "messages/service-00001", nil, 200)
	mark := func() (n int) { ack.Lock(); defer ack.Unlock(); return len(ack.acks) }
	before := mark()
	loss := time.Now()
	if dbOnly {
		ctrl[0](siteCommand{Op: "lose-writer"})
	} else {
		ctrl[0](siteCommand{Op: "kill"})
	}
	stopped := time.Now()
	// Trigger actual SaaS work before any repair. The sources retain their own outboxes.
	business("disaster")
	var gatesRestoring time.Time
	restoreEntry := func() {
		gatesRestoring = time.Now()
		ctrl[0](siteCommand{Op: "recover-gates"})
		x.ready("authrouter", gates[0].Registry)
		x.ready("front", g.url)
	}
	if !dual {
		time.Sleep(time.Until(stopped.Add(10 * time.Second)))
		restoreEntry()
	}
	var standby, caught, returned siteStatus
	var back, dbBack time.Time
	var returnTime time.Duration
	databaseReport := doc{}
	if protected {
		// An unreachable writer must never authorize via an old connection.
		if dbOnly {
			g.call(addr[0], a.key, "messages/service-00001", nil, 503)
		} else {
			g.call(addr[1], a.key, "messages/service-00001", nil, 503)
		}
		writer := cluster.ready(-1, 1)
		databaseReport["eligible_us"] = time.Since(stopped).Microseconds()
		databaseReport["promoted"] = nodes[writer]
		cluster.reconcile(c, 1, 2)
		c.change("dev", "submit", 1, 204)
		databaseReport["committed_us"] = time.Since(stopped).Microseconds()
		cluster.reconcile(c, 1, 2)
		if dbOnly {
			standby = g.waitSite(addr[0], 1)
			if standby.Epoch != 1 {
				t.Fatal("unnecessary delivery transfer")
			}
		} else {
			standby = g.waitSite(addr[1], 2)
			databaseReport["delivery_ready_us"] = time.Since(stopped).Microseconds()
		}
		// Keep the failed member down until both distinct SaaS events have
		// reached their own signed receivers and source outboxes.
		for i, m := range g.subscribers {
			for until := stopped.Add(88 * time.Second); ; time.Sleep(250 * time.Millisecond) {
				ids := sourceIDs(m)
				w := windows[i]
				w.Lock()
				confirmed := len(ids) == 2
				for _, id := range ids {
					if w.success[digest(m.binding+"/"+id)].IsZero() {
						confirmed = false
					}
				}
				w.Unlock()
				if confirmed {
					break
				}
				if time.Now().After(until) {
					t.Fatal("missing real event during outage", m.binding, len(ids))
				}
			}
		}
		if before < 64 || mark() <= before || mark() == 2*direct {
			t.Fatal("failure outside active load")
		}
		gatesRestoring = time.Now()
		databaseReport["offline_us"] = gatesRestoring.Sub(stopped).Microseconds()
		if dbOnly {
			ctrl[0](siteCommand{Op: "restore-db"})
		} else {
			if metrics.secondaryOK.Load() == 0 {
				t.Fatal("no secondary ingress")
			}
			ctrl[0](siteCommand{Op: "restore-cluster"})
		}
		dbBack = cluster.handback(writer)
		databaseReport["rejoin_us"] = dbBack.Sub(gatesRestoring).Microseconds()
		databaseReport["return_us"] = time.Since(dbBack).Microseconds()
		cluster.reconcile(c, 0, 1, 2)
		c.change("reviewer", "approve", 1, 204)
		cluster.reconcile(c, 0, 1, 2)
		databaseReport["revisions"] = c.revision
		databaseReport["digest"] = digest(strings.Join(cluster.history, ""))
	}
	if dbOnly {
		back = dbBack
		returnTime = time.Duration(databaseReport["return_us"].(int64)) * time.Microsecond
		caught = g.waitSite(addr[1], 1)
		returned = g.waitSite(addr[0], 1)
		if returned.Epoch != standby.Epoch || caught.Epoch != standby.Epoch {
			t.Fatal("unexpected delivery transfer")
		}
		business("caught")
		time.Sleep(2 * time.Second)
	} else {
		if !protected {
			standby = g.waitSite(addr[1], 2)
		} else if v := g.waitSite(addr[1], 2); v.Epoch != standby.Epoch {
			t.Fatal("delivery ownership changed during database return")
		}
		if standby.Epoch == 1 || before < 64 {
			t.Fatal("no takeover", standby, before)
		}
		t.Log("confirmed ownership before restarting entry", time.Since(loss), "before", before, "epoch", standby.Epoch)
		live := gates[0].Entry
		if dual {
			live = gates[1].Entry
		}
		g.call(live, a.key, "messages/service-00001", nil, 200)
		if dual {
			time.Sleep(time.Until(stopped.Add(10 * time.Second)))
			if mark() <= before || metrics.secondaryOK.Load() == 0 {
				t.Fatal("no admissions before restoring failed processes")
			}
			restoreEntry()
		}
		time.Sleep(2 * time.Second)
		if mark() <= before {
			t.Fatal("no continued admissions")
		}
		addr[0] = ctrl[0](siteCommand{Op: "restore"}).URL
		caught = g.waitSite(addr[0], 2)
		if caught.Epoch != standby.Epoch || caught.Applied < standby.Committed {
			t.Fatal("premature failback", caught)
		}
		g.call(addr[0], a.key, "messages/service-00001", nil, 503)
		// A legacy voter can lose its read barrier during catch-up. A 503
		// proves nothing. Re-establish ownership before repeating only the
		// obsolete challenge. Every window must still observe a conflict.
		rejectStale := func(old uint64, expected siteStatus) {
			for attempt := range 3 {
				status, _, err := g.request(addr[0], operator, "site/failback", doc{"epoch": old})
				check(t, err)
				if status == 409 {
					return
				}
				if status != 503 || dual || attempt == 2 {
					t.Fatal("stale epoch was not definitively rejected", status)
				}
				t.Log("stale return challenge unavailable, checking ownership", old)
				for _, endpoint := range addr[:2] {
					if v := g.waitSite(endpoint, expected.Owner); v.Epoch != expected.Epoch {
						t.Fatal("ownership changed during stale challenge", v)
					}
				}
			}
		}
		rejectStale(1, caught)
		g.call(addr[0], b.key, "site/failback", doc{"epoch": standby.Epoch}, 403)
		business("caught")
		time.Sleep(5 * time.Second)
		if v := g.waitSite(addr[1], 2); v.Epoch != standby.Epoch {
			t.Fatal("automatic return")
		}
		atReturn := mark()
		for i, w := range windows {
			w.Lock()
			t.Log("signed before handback", g.subscribers[i].binding, len(w.success))
			w.Unlock()
		}
		back = time.Now()
		for {
			status, _, err := g.request(addr[0], operator, "site/failback", doc{"epoch": standby.Epoch})
			if status == 204 && err == nil {
				break
			}
			if status != 409 || time.Since(back) > 8*time.Second {
				t.Fatal("return failed", status, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		returned = g.waitSite(addr[0], 1)
		returnTime = time.Since(back)
		if returned.Epoch == standby.Epoch || atReturn == 2*direct {
			t.Fatal("no live return")
		}
		rejectStale(standby.Epoch, returned)
		t.Log("guarded return", returnTime, atReturn, "epoch", returned.Epoch)
	}
	business("returned")
	wg.Wait()
	if peak.Load() < 64 || errors.Load() != 0 || mark() != 2*direct {
		t.Fatal("load", peak.Load(), errors.Load(), mark())
	}
	t.Log("all acknowledged", mark(), peak.Load(), retries.Load())
	end := time.Now().Add(200 * time.Second)
	for {
		ready := true
		for _, window := range windows {
			window.Lock()
			n := len(window.success)
			window.Unlock()
			if n != count {
				ready = false
				if time.Now().After(end) {
					t.Fatal("not drained", n)
				}
			}
		}
		if ready {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	for !ctrl[0](siteCommand{Op: "drained"}).Drained || !ctrl[1](siteCommand{Op: "drained"}).Drained {
		if time.Now().After(end) {
			t.Fatal("outboxes did not drain")
		}
		time.Sleep(300 * time.Millisecond)
	}
	for i := range addr[:2] {
		current := g.waitSite(addr[i], 1)
		if current.Epoch != returned.Epoch {
			t.Fatal("ownership changed after controlled return", returned.Epoch, current)
		}
	}
	t.Log("ownership stable through drain", returned.Epoch)
	// Stop the meters before moving ledger evidence to the verifier.
	measured := samples()
	span := time.Since(start).Milliseconds()
	var stored [2]siteRead
	for {
		complete := true
		for i := range stored {
			stored[i] = ctrl[i](siteCommand{Op: "receipts"})
			for _, m := range g.subscribers {
				records := stored[i].Rows[m.binding]
				if len(records) != count {
					complete = false
				}
				for _, row := range records {
					if row.State != "delivered" {
						complete = false
					}
				}
			}
		}
		if complete {
			break
		}
		if time.Now().After(end) {
			t.Fatal("unfinished ledgers")
		}
		time.Sleep(time.Second)
	}
	final := measured
	elapsed := span
	var bytes int64
	for i, v := range final {
		for k, n := range v.CPU {
			if n < baseline[i].CPU[k] {
				t.Fatal("counter decreased")
			}
			final[i].CPU[k] = n - baseline[i].CPU[k]
		}
		final[i].Network -= baseline[i].Network
		bytes += final[i].Network
	}
	if remote && bytes == 0 {
		t.Fatal("no encrypted traffic")
	}
	report := doc{"dual": dual, "entry_switches": metrics.calls.Load() - int64(mark()) - retries.Load(), "secondary_ok": metrics.secondaryOK.Load(), "gate_outage_us": gatesRestoring.Sub(stopped).Microseconds(), "forward_retries": metrics.retried.Load(), "unobserved": metrics.unknown.Load(), "stop_us": stopped.Sub(loss).Microseconds(), "regions": zones, "peak": peak.Load(), "duration_ms": elapsed, "direct": mark(), "retries": retries.Load(), "sites": final, "bytes": bytes, "primary": returned, "secondary": standby, "caught": caught, "ack_latency": quantiles(ack.latency), "takeover": interruption(t, ack.acks, stopped), "return": interruption(t, ack.acks, back), "return_us": returnTime.Microseconds()}
	if protected {
		for i, at := range ack.attempts {
			if at.After(stopped) {
				databaseReport["fresh_ack_us"] = ack.acks[i].Sub(stopped).Microseconds()
				break
			}
		}
		if dbOnly {
			report["gate_outage_us"] = 0
		}
		if databaseReport["fresh_ack_us"] == nil {
			t.Fatal("no fresh admission")
		}
		databaseReport["return"] = interruption(t, ack.acks, dbBack)
		report["database"] = databaseReport
		report["profile"] = profile
	}
	var attempts int64
	for i, m := range g.subscribers {
		ids := sourceIDs(m)
		if len(ids) != 4 {
			t.Fatal("SaaS receipt count", m.binding, len(ids))
		}
		for _, id := range ids {
			g.call(g.url, g.subscribers[1-i].key, "messages/"+id, nil, 404)
			g.call(g.url, m.key, "messages/"+id, nil, 200)
		}
		for i := range direct {
			ids = append(ids, fmt.Sprintf("service-%05d", i))
		}
		rows := map[string]observationRow{}
		for _, row := range stored[0].Rows[m.binding] {
			rows[row.ID] = row
		}
		for _, row := range stored[1].Rows[m.binding] {
			if rows[row.ID] != row {
				t.Fatal("split ledger", m.binding)
			}
		}
		window := windows[i]
		window.Lock()
		if len(rows) != count || len(window.success) != count || window.invalid != 0 {
			t.Fatalf("count mismatch %d %d %d", len(rows), len(window.success), window.invalid)
		}
		var elapsedUS []int64
		for _, id := range ids {
			row, ok := rows[id]
			if !ok || row.Kind != kind(m.binding) || row.Channel != "webhook" || row.Delivered.Before(row.Accepted) || window.success[digest(m.binding+"/"+id)].IsZero() {
				t.Fatal("lost or foreign receipt", m.binding, id)
			}
			delete(rows, id)
			elapsedUS = append(elapsedUS, row.Delivered.Sub(row.Accepted).Microseconds())
		}
		// The secondary must deliver both real source events before
		// restoring either failed endpoint, not just catch up at the end.
		var during, prior int
		for _, id := range ids[:4] {
			at := window.success[digest(m.binding+"/"+id)]
			t.Log("business timing", m.binding, "received_us", at.Sub(stopped).Microseconds())
			if at.Before(stopped) {
				prior++
			}
			if at.After(stopped) && at.Before(gatesRestoring) {
				during++
			}
		}
		if prior != 1 || dual && during != 1 {
			t.Fatal("SaaS did not reach standby while primary entry and authority were down", m.binding)
		}
		priorToStop := 0
		for _, at := range window.duplicateOf {
			if !at.After(stopped) {
				priorToStop++
			}
		}
		report[m.binding] = doc{"during_failure": during, "duplicate_original_before_stop": priorToStop, "faults": window.missing, "repeated_faults": window.repeatMissing, "checks": window.proofs, "verified": window.confirmed, "delivered": len(ids), "business": 4, "duplicates": window.duplicates, "takeover": interruption(t, window.times, stopped), "return": interruption(t, window.times, back), "delay": quantiles(elapsedUS)}
		if window.missing != 157 || dual && (window.confirmed == 0 || window.repeatMissing >= window.missing) {
			t.Fatal("external acknowledgement not exercised", m.binding, window.missing, window.confirmed, window.repeatMissing)
		}
		// Price every provider request, including the receipt query.
		attempts += int64(len(ids) + window.duplicates + window.proofs)
		duplicates := window.duplicates
		window.Unlock()
		t.Log(m.binding, "10000 IDs both journals, 4 real SaaS records, foreign reads denied", duplicates, "duplicate callbacks, first delivery before stop", priorToStop)
	}
	expense := recoveryBill(t, tariff, elapsed, final[:], bytes, attempts, dual, protected)
	revenue, actual, e := prices.SettleBundle(price, expense.Total, 2*count, count)
	check(t, e)
	report["forecast"] = projected
	report["expense"] = expense
	report["revenue"] = revenue
	report["assessment"] = actual
	if actual.BelowTarget {
		t.Error("margin alert")
	}
	if dual {
		// Expire any routing preference. A paused primary is a silent
		// socket, not a fast refusal. The secondary must read revocations.
		ctrl[0](siteCommand{Op: "isolate"})
		c.change("tenancy", "pause", 0, 204)
		g.call(addr[0], b.key, "messages", doc{"id": "paused", "kind": kind(b.binding), "channel": "webhook"}, 403)
		g.call(addr[0], a.key, "messages/service-00001", nil, 200)
		ctrl[1](siteCommand{Op: "isolate"})
		g.call(addr[0], a.key, "messages/service-00001", nil, 503)
		g.call(addr[0], a.key, "messages", doc{"id": "unauthorized", "kind": kind(a.binding), "channel": "webhook"}, 503)
		ctrl[0](siteCommand{Op: "resume"})
		ctrl[1](siteCommand{Op: "resume"})
		if status := g.waitSite(addr[0], 1); status.Epoch != returned.Epoch {
			t.Fatal("unexpected transfer on authority recovery", status)
		}
		c.change("tenancy", "resume", 0, 204)
		g.call(g.url, a.key, "messages/unauthorized", nil, 404)
		g.call(g.url, b.key, "messages/paused", nil, 404)
		t.Log("live revocation seen through alternate, loss of both authorities failed closed")
	}
	// A solitary former primary cannot issue new receipts or serve stale ones.
	ctrl[1](siteCommand{Op: "pause"})
	ctrl[2](siteCommand{Op: "pause"})
	for _, caseData := range []struct {
		path    string
		payload any
	}{{"messages/service-00001", nil}, {"messages", doc{"id": "partition", "kind": "audit.failure", "channel": "webhook"}}} {
		g.call(addr[0], a.key, caseData.path, caseData.payload, 503)
	}
	ctrl[2](siteCommand{Op: "unpause"})
	g.waitSite(addr[0], 1)
	time.Sleep(650 * time.Millisecond)
	ctrl[1](siteCommand{Op: "unpause"})
	g.waitSite(addr[0], 1)
	g.call(g.url, a.key, "messages/service-00001", nil, 200)
	t.Log("no minority confirmation or stale query")
	if protected {
		cluster.minority(c, ctrl)
		databaseReport["final_revisions"] = c.revision
		databaseReport["final_digest"] = digest(strings.Join(cluster.history, ""))
	}
	t.Log("RECOVERY", string(raw(report)))
}
func containerCPU(x *trial, name string) int64 {
	fields := strings.Fields(x.docker("exec", x.containers[name], "cat", "/sys/fs/cgroup/cpu.stat"))
	if len(fields) < 2 || fields[0] != "usage_usec" {
		x.t.Fatal("cpu missing")
	}
	n, e := strconv.ParseInt(fields[1], 10, 64)
	check(x.t, e)
	return n * 1000
}
func interruption(t *testing.T, times []time.Time, when time.Time) doc {
	for i, at := range times {
		if at.After(when) && i > 0 {
			return doc{"first_us": at.Sub(when).Microseconds(), "gap_us": at.Sub(times[i-1]).Microseconds()}
		}
	}
	t.Fatal("load did not span outage")
	return nil
}

type protectionExpense struct {
	Primary, Secondary, Witness, Ingress, Authority, Postgres, Directory, Traffic, Channel, Labor, Total int64
}

func recoveryBill(t *testing.T, tariff cost.DeliveryTariff, ms int64, sites []siteRead, wire, attempts int64, dual, protected bool) protectionExpense {
	n := func(rate cost.Rate, v int64) int64 { amount, e := rate.Nano(v); check(t, e); return amount }
	resource := func(i int, key string) int64 {
		cpu := ms * 700000
		if sites != nil {
			var ok bool
			cpu, ok = sites[i].CPU[key]
			if !ok || cpu < 0 {
				t.Fatal("cost meter missing")
			}
		}
		if key == "edge" || key == "authority" || key == "postgres" || key == "etcd" {
			key = "matrix-notification"
		}
		return n(tariff.CPU, cpu) + n(tariff.Running[key], ms)
	}
	station := func(i int) int64 { return resource(i, "matrix-notification") + resource(i, "redis") }
	p := protectionExpense{Primary: station(0) + resource(0, "rabbitmq"), Secondary: station(1) + resource(1, "rabbitmq"), Witness: station(2), Ingress: resource(0, "edge"), Authority: resource(0, "authority"), Traffic: n(tariff.Egress, wire), Channel: n(tariff.Webhook, attempts), Labor: n(tariff.Labor, (ms*tariff.LaborBPS+9999)/10000)}
	if dual {
		p.Ingress += resource(1, "edge")
		p.Authority += resource(1, "authority")
	}
	if protected {
		for i := range nodes {
			p.Postgres += resource(i, "postgres")
			p.Directory += resource(i, "etcd")
		}
	}
	p.Total = p.Postgres + p.Directory + p.Primary + p.Secondary + p.Witness + p.Ingress + p.Authority + p.Traffic + p.Channel + p.Labor
	return p
}
