package publication_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
)

// Only the commerce installation participates in physical replication.
// Customer applications retain their own databases and outboxes.
const authorityImage = "matrix-authority-ha:trial"
const authorityScope = "notice"

var nodes = [3]string{"pga", "pgb", "pgc"}

type clusterSetup struct {
	Peer, Postgres, API             [3]string
	Token, Admin, Replica, Operator string
}
type authorityHost struct {
	directory, database, api atomic.Value
	net                      *trial
}

func (l *recoveryHost) ledgerNames() (string, string) {
	return nodes[l.slot], "dcs" + nodes[l.slot][2:]
}

// The application network cannot reach the writable etcd API. Expose only
// the exact linearizable range used by the commercial reader, over TLS.
func (l *recoveryHost) readLeader() string {
	allowed := raw(doc{"key": []byte("/service/" + authorityScope + "/leader")})
	client := &http.Client{Timeout: 550 * time.Millisecond, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	l.t.Cleanup(client.CloseIdleConnections)
	endpoint := &trial{t: l.t, trust: l.trust, private: l.private, gateway: l.gateway}
	if l.ip != "" {
		endpoint.gateway = l.ip
		endpoint.recoveryPort = 18314
	}
	return endpoint.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if err != nil || r.Method != "POST" || r.URL.RequestURI() != "/v3/kv/range" || !bytes.Equal(b, allowed) {
			w.WriteHeader(403)
			return
		}
		target := l.ledger.directory.Load().(string)
		req, _ := http.NewRequestWithContext(r.Context(), "POST", "http://"+target+"/v3/kv/range", bytes.NewReader(allowed))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

func (l *recoveryHost) ledgerOp(cmd siteCommand) siteRead {
	a := &l.ledger
	db, dcs := l.ledgerNames()
	s := cmd.Setup
	switch cmd.Op {
	case "directory":
		a.net = &trial{t: l.t, containers: l.containers, network: l.network + "-db", trust: l.trust, private: l.private}
		if l.slot == 0 || l.ip != "" {
			l.docker("network", "create", a.net.network)
			l.t.Cleanup(func() { l.docker("network", "rm", a.net.network) })
		}
		var peers []string
		for i, address := range s.Peer {
			peers = append(peers, "dcs"+nodes[i][2:]+"=http://"+address)
		}
		a.directory.Store(a.net.start(dcs, 2379, []string{"-p", "127.0.0.1::2380", "--entrypoint", "/usr/local/bin/etcd"}, authorityImage,
			"--name="+dcs, "--data-dir=/var/lib/postgresql/data/etcd", "--initial-cluster-token="+s.Token,
			"--initial-cluster="+strings.Join(peers, ","), "--listen-client-urls=http://0.0.0.0:2379",
			"--advertise-client-urls=http://"+dcs+":2379", "--listen-peer-urls=http://0.0.0.0:2380",
			"--initial-advertise-peer-urls=http://"+s.Peer[l.slot], "--heartbeat-interval=200", "--election-timeout=2000", "--log-level=warn"))
		if l.ip != "" {
			l.peer.Store(l.docker("port", l.containers[dcs], "2380"))
			l.forward("18311", &l.peer)
		}
		return siteRead{URL: l.readLeader()}
	case "postgres":
		// A linearizable read can succeed before etcd decides the initial
		// cluster protocol version. Patroni needs both to start.
		waitDirectoryVersion(l.t, a.directory.Load().(string))
		config := doc{"scope": authorityScope, "name": db, "etcd3": doc{"hosts": []string{dcs + ":2379"}, "use_proxies": true},
			"restapi": doc{"listen": "0.0.0.0:8008", "connect_address": s.API[l.slot], "authentication": doc{"username": "operator", "password": s.Operator}},
			"bootstrap": doc{
				"dcs": doc{"ttl": 20, "loop_wait": 1, "retry_timeout": 3, "primary_start_timeout": 0, "primary_stop_timeout": 5,
					"synchronous_mode": true, "synchronous_mode_strict": true, "synchronous_node_count": 2, "check_timeline": true,
					"postgresql": doc{"use_pg_rewind": true, "parameters": doc{"wal_log_hints": "on", "wal_keep_size": "128MB",
						"fsync": "on", "synchronous_commit": "remote_apply", "max_connections": 150, "ssl": "on",
						"ssl_cert_file": "/inputs/TLS_CERT_FILE", "ssl_key_file": "/tmp/pg.key", "password_encryption": "scram-sha-256"}}},
				"initdb": []any{"data-checksums", doc{"encoding": "UTF8"}, doc{"auth-host": "scram-sha-256"}}},
			"postgresql": doc{"listen": "0.0.0.0:5432", "connect_address": s.Postgres[l.slot], "data_dir": "/var/lib/postgresql/data/pgdata",
				"bin_dir": "/usr/lib/postgresql/16/bin", "authentication": doc{"superuser": doc{"username": "postgres", "password": s.Admin},
					"replication": doc{"username": "replica", "password": s.Replica, "sslmode": "require"}},
				"pg_hba": []string{"local all all trust", "host all postgres 127.0.0.1/32 scram-sha-256", "hostssl replication replica 0.0.0.0/0 scram-sha-256", "hostssl all all 0.0.0.0/0 scram-sha-256"}},
			"tags": doc{"failover_priority": 100 - 10*l.slot},
		}
		dir := a.net.inputs(map[string][]byte{"config.json": raw(config)}, map[string]string{})
		opts := []string{"-p", "127.0.0.1::8008", "--mount", "type=bind,source=" + dir + ",target=/inputs,readonly", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m,mode=1777", "--entrypoint", "sh"}
		a.database.Store(a.net.start(db, 5432, opts, authorityImage, "-ec", "umask 077; cat /inputs/TLS_KEY_FILE > /tmp/pg.key; exec patroni /inputs/config.json"))
		a.api.Store(l.docker("port", l.containers[db], "8008"))
		return siteRead{URL: strings.TrimPrefix(l.forward("18313", &a.database), "https://"), Entry: strings.TrimPrefix(l.forward("18312", &a.api), "https://")}
	case "lose-writer":
		if l.slot != 0 {
			l.t.Fatal("not initial writer")
		}
		if l.carried == nil {
			l.carried = map[string]int64{}
		}
		l.carried["postgres"] += containerCPU(l.trial, db)
		l.docker("kill", l.containers[db])
		if l.docker("inspect", "--format", "{{.State.Running}}", l.containers[db]) != "false" {
			l.t.Fatal("database still running")
		}
	case "restore-db", "restore-cluster":
		if cmd.Op == "restore-cluster" {
			l.docker("start", l.containers[dcs])
			a.directory.Store(l.docker("port", l.containers[dcs], "2379"))
			l.peer.Store(l.docker("port", l.containers[dcs], "2380"))
		}
		l.docker("start", l.containers[db])
		a.database.Store(l.docker("port", l.containers[db], "5432"))
		a.api.Store(l.docker("port", l.containers[db], "8008"))
	case "freeze-directory", "thaw-directory":
		mode := "pause"
		if cmd.Op == "thaw-directory" {
			mode = "unpause"
		}
		l.docker(mode, l.containers[dcs])
	default:
		l.t.Fatal("unexpected ledger command")
	}
	return siteRead{}
}

func waitDirectoryVersion(t *testing.T, addr string) {
	client := &http.Client{Timeout: time.Second}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		res, err := client.Get("http://" + addr + "/version")
		if err != nil {
			continue
		}
		var v struct {
			Cluster string `json:"etcdcluster"`
		}
		err = json.NewDecoder(res.Body).Decode(&v)
		res.Body.Close()
		if err == nil && v.Cluster == "3.5.0" {
			return
		}
	}
	t.Fatal("directory version unavailable")
}

// The verifier has operator access. Neither commerce process receives these
// credentials or can use the switchover API.
type authorityTrial struct {
	t              *testing.T
	setup          clusterSetup
	config         postgres.WriterTopology
	directory, api [3]string
	admin          [3]*pgxpool.Pool
	reader         *postgres.Writers
	appDSN         string
	client         *http.Client
	history        []string
}

func (x *trial) startAuthority(m mesh, ctrl [3]controlSite, bundle string) (*authorityTrial, *pgxpool.Pool, *pgxpool.Pool) {
	t := x.t
	h := &authorityTrial{t: t, setup: clusterSetup{Token: secret(), Admin: secret(), Replica: secret(), Operator: secret()}}
	h.config.Scope = authorityScope
	for i, node := range nodes {
		h.setup.Peer[i] = "dcs" + node[2:] + ":2380"
		h.setup.Postgres[i] = node + ":5432"
		h.setup.API[i] = node + ":8008"
		if len(m.Hosts) > 0 {
			host := m.Hosts[i].IP
			h.setup.Peer[i] = host + ":18311"
			h.setup.Postgres[i] = host + ":18313"
			h.setup.API[i] = host + ":18312"
		}
	}
	cert := filepath.Join(t.TempDir(), "roots.pem")
	check(t, os.WriteFile(cert, []byte(bundle), 0600))
	transport := x.client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.RootCAs = transport.TLSClientConfig.RootCAs.Clone()
	if !transport.TLSClientConfig.RootCAs.AppendCertsFromPEM([]byte(bundle)) {
		t.Fatal("database trust")
	}
	h.client = &http.Client{Transport: transport, Timeout: time.Second}
	t.Cleanup(h.client.CloseIdleConnections)
	for i, op := range ctrl {
		h.directory[i] = op(siteCommand{Op: "directory", Setup: h.setup}).URL
	}
	for i := range nodes {
		for end := time.Now().Add(30 * time.Second); ; {
			cluster, _ := h.read(i)
			if cluster != "" {
				if h.config.ClusterID != "" && h.config.ClusterID != cluster {
					t.Fatal("different voter sets")
				}
				h.config.ClusterID = cluster
				break
			}
			if time.Now().After(end) {
				t.Fatal("directory unavailable", i)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	t.Log("one directory majority on all three nodes")
	var runtime *pgxpool.Pool
	for i, op := range ctrl {
		v := op(siteCommand{Op: "postgres", Setup: h.setup})
		h.api[i] = v.Entry
		dsn := func(role, pw string) string {
			return "postgres://" + role + ":" + pw + "@" + v.URL + "/postgres?sslmode=verify-full&sslrootcert=" + url.QueryEscape(cert) + "&connect_timeout=2"
		}
		region := "region" + nodes[i][2:]
		if len(m.Hosts) > 0 {
			region = m.Hosts[i].Zone
		}
		h.config.Members = append(h.config.Members, postgres.WriterMember{Name: nodes[i], Region: region, Postgres: v.URL, Directory: h.directory[i]})
		pool, err := pgxpool.New(t.Context(), dsn("postgres", h.setup.Admin))
		check(t, err)
		t.Cleanup(pool.Close)
		h.admin[i] = pool
		if i == 0 {
			h.ready(0, 0)
			runtime, err = pgxpool.New(t.Context(), dsn("commerce_runtime", x.roles["commerce_runtime"]))
			check(t, err)
			t.Cleanup(runtime.Close)
			h.appDSN = dsn("commerce_runtime", x.roles["commerce_runtime"]) + "&pool_max_conns=40"
		}
	}
	h.ready(0, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, err := h.admin[0].Exec(ctx, "CREATE ROLE commerce_runtime LOGIN PASSWORD '"+x.roles["commerce_runtime"]+"'")
	check(t, err)
	h.reader, err = postgres.OpenWriters(ctx, h.appDSN, h.config)
	check(t, err)
	t.Cleanup(h.reader.Close)
	h.appDSN = strings.Replace(h.appDSN, url.QueryEscape(cert), "/tmp/private/ROOTS_FILE", 1)
	for i := range nodes {
		h.config.Members[i].Directory = internal(h.directory[i])
		if len(m.Hosts) == 0 {
			h.config.Members[i].Postgres = internal(h.config.Members[i].Postgres)
			if x.gateway != "" {
				h.config.Members[i].Postgres = strings.Replace(h.config.Members[i].Postgres, "127.0.0.1", x.gateway, 1)
			}
		}
	}
	return h, h.admin[0], runtime
}

func (h *authorityTrial) read(i int) (string, string) {
	b := raw(doc{"key": []byte("/service/" + authorityScope + "/leader")})
	res, e := h.client.Post(h.directory[i]+"/v3/kv/range", "application/json", bytes.NewReader(b))
	if e != nil {
		return "", ""
	}
	defer res.Body.Close()
	var out struct {
		Header struct {
			Cluster string `json:"cluster_id"`
		}
		KVs []struct{ Value []byte }
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&out) != nil {
		return "", ""
	}
	if len(out.KVs) == 1 {
		return out.Header.Cluster, string(out.KVs[0].Value)
	}
	return out.Header.Cluster, ""
}

// Wait for agreement between the quorum, the actual writable PostgreSQL
// process and streaming synchronous replicas. Never force promotion.
func (h *authorityTrial) eligible(i int) bool {
	res, err := h.client.Get("http://" + h.api[i] + "/synchronous")
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == 200
}

func (h *authorityTrial) ready(want, replicas int) int {
	t := h.t
	var leader, detail string
	var err error
	for until := time.Now().Add(85 * time.Second); time.Now().Before(until); time.Sleep(150 * time.Millisecond) {
		cluster, name := h.read(2)
		leader = name
		if cluster != h.config.ClusterID {
			continue
		}
		for i, node := range nodes {
			if name != node || want >= 0 && i != want || want < 0 && i == 0 {
				continue
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			var ok bool
			var n int
			err = h.admin[i].QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('synchronous_commit')='remote_apply'
   AND current_setting('fsync')='on' AND current_setting('cluster_name')=$1,
   current_setting('synchronous_standby_names'),(SELECT count(*) FROM pg_stat_replication
    WHERE state='streaming' AND sync_state='sync' AND replay_lsn IS NOT NULL)`, authorityScope).Scan(&ok, &detail, &n)
			cancel()
			if replicas == 1 && i != 0 && detail != nodes[3-i] {
				continue
			}
			if err == nil && ok && n == replicas && (replicas == 0 || detail != "") {
				// A streaming standby becomes eligible only after Patroni publishes
				// its synchronization state to the majority directory.
				if replicas > 0 {
					for j := range nodes {
						if j != i && (replicas == 2 || j != 0) && !h.eligible(j) {
							ok = false
						}
					}
					if !ok {
						continue
					}
				}
				t.Log("writer", name, "synchronous", n, detail)
				return i
			}
		}
	}
	t.Fatal("writer not ready", want, leader, detail, err)
	return -1
}

func (h *authorityTrial) handback(writer int) time.Time {
	t := h.t
	if writer == 0 || h.ready(writer, 2) != writer {
		t.Fatal("wrong leader")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	// Freeze an LSN, then verify actual replay on the original data volume.
	var fence string
	check(t, h.admin[writer].QueryRow(ctx, "SELECT pg_current_wal_flush_lsn()::text").Scan(&fence))
	for {
		var ok bool
		check(t, h.admin[0].QueryRow(ctx, "SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn()>=$1::pg_lsn", fence).Scan(&ok))
		if ok {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	request := raw(doc{"leader": nodes[writer], "candidate": nodes[0]})
	call := func(operator bool) int {
		req, e := http.NewRequestWithContext(ctx, "POST", "http://"+h.api[writer]+"/switchover", bytes.NewReader(request))
		check(t, e)
		if operator {
			req.SetBasicAuth("operator", h.setup.Operator)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		resp, e := client.Do(req)
		check(t, e)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if call(false) != 401 {
		t.Fatal("unguarded switchover")
	}
	started := time.Now()
	if code := call(true); code != 200 {
		t.Fatal("guarded switchover failed", code)
	}
	h.ready(0, 2)
	return started
}

// Hash each immutable row separately, including the original installation's
// order, confirmation and cost book. Compare every previously observed prefix
// before accepting any newly committed suffix.
func (h *authorityTrial) reconcile(c *center, members ...int) {
	t := h.t
	for _, i := range members {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		var rows []string
		e := h.admin[i].QueryRow(ctx, `SELECT ARRAY[
   (SELECT to_jsonb(q)::text FROM commerce.quotes q WHERE buyer='team' AND id='before'),
   (SELECT to_jsonb(c)::text FROM commerce.confirmations c WHERE buyer='team' AND id='before'),
   (SELECT to_jsonb(p)::text FROM commerce.periods p WHERE period=$1)
   ] || ARRAY(SELECT to_jsonb(h)::text FROM commerce.publication_history h ORDER BY revision)`, c.policy.Book.Period).Scan(&rows)
		cancel()
		check(t, e)
		if int64(len(rows)) != 3+int64(c.revision) || len(rows) < len(h.history) {
			t.Fatal("missing publication history", i)
		}
		for j, row := range rows {
			if row == "" {
				t.Fatal("missing historical row", i, j)
			}
			rows[j] = digest(row)
			if j < len(h.history) && h.history[j] != rows[j] {
				t.Fatal("divergent record", i, j)
			}
		}
		h.history = rows
	}
	db, e := h.reader.Bind(c.policy)
	check(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	check(t, db.Check(ctx))
	purchase, e := db.Lookup(ctx, "team", "before")
	check(t, e)
	if purchase.Confirmed == nil {
		t.Fatal("purchase no longer confirmed")
	}
	_, e = db.Registry(ctx)
	check(t, e)
	t.Log("retained purchase, cost period and publication history", c.revision, members, digest(strings.Join(h.history, "")))
}

// Lose the directory majority with a still-writable, reachable PostgreSQL
// socket. The existing pooled connection cannot substitute for a lease.
func (h *authorityTrial) minority(c *center, ctrl [3]controlSite) {
	t := h.t
	db, err := h.reader.Bind(c.policy)
	check(t, err)
	check(t, db.Check(t.Context()))
	func() {
		for i := 1; i < 3; i++ {
			ctrl[i](siteCommand{Op: "freeze-directory"})
			defer ctrl[i](siteCommand{Op: "thaw-directory"})
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		if _, err = db.Registry(ctx); err == nil {
			t.Fatal("stale grant via isolated primary")
		}
		var primary bool
		check(t, h.admin[0].QueryRow(ctx, "SELECT NOT pg_is_in_recovery()").Scan(&primary))
		if !primary {
			t.Fatal("minority challenge missed writer")
		}
	}()
	h.ready(0, 2)
	h.reconcile(c, 0, 1, 2)
	t.Log("no authority via isolated directory on a live writer")
}

func TestAuthorityContinuity(t *testing.T) {
	if os.Getenv("MATRIX_POOL_COSTS") != "authority" {
		t.Skip("requires isolated database trial")
	}
	x, _, _ := newTrial(t, "")
	var ctrl [3]controlSite
	for i := range nodes {
		l := &recoveryHost{trial: x, slot: i}
		ctrl[i] = l.operate
	}
	h, admin, runtime := x.startAuthority(mesh{}, ctrl, string(x.trust))
	x.writers = h.reader
	x.startResources()
	c := x.registry(admin, runtime, []string{fmt.Sprintf("sha256:%s", secret())}, nil)
	c.change("dev", "draft", 0, 204)
	h.reconcile(c, 0, 1, 2)
	ctrl[0](siteCommand{Op: "lose-writer"})
	writer := h.ready(-1, 1)
	c.change("dev", "submit", 0, 204)
	ctrl[0](siteCommand{Op: "restore-db"})
	h.reconcile(c, 1, 2)
	h.handback(writer)
	h.reconcile(c, 0, 1, 2)
	c.change("reviewer", "approve", 0, 204)
	h.minority(c, ctrl)
}
