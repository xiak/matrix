package postgres

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

// WriterTopology is operator input. A lease value can select a configured
// member, never supply a host, password, trust root or replication command.
type WriterTopology struct {
	Scope     string         `json:"scope"`
	ClusterID string         `json:"clusterId"`
	Members   []WriterMember `json:"members"`
}

type WriterMember struct {
	Name      string `json:"name"`
	Region    string `json:"region"`
	Postgres  string `json:"postgres"`
	Directory string `json:"directory"`
}

type Writers struct {
	pools     map[string]*pgxpool.Pool
	cluster   string
	key       []byte
	endpoints []string
	client    *http.Client
}

var noWriter = errors.New("commercial writer not proven")

func endpointHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, v := range part {
			if !(v >= 'a' && v <= 'z' || v >= 'A' && v <= 'Z' || v >= '0' && v <= '9' || v == '-') {
				return false
			}
		}
	}
	return true
}

var label = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

func (cfg WriterTopology) valid() bool {
	id, err := strconv.ParseUint(cfg.ClusterID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != cfg.ClusterID || !label.MatchString(cfg.Scope) || len(cfg.Members) != 3 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range cfg.Members {
		u, e := url.Parse(v.Directory)
		host, port, err := net.SplitHostPort(v.Postgres)
		n, pe := strconv.ParseUint(port, 10, 16)
		if e != nil || u.Scheme != "https" || !endpointHost(u.Hostname()) || v.Directory != "https://"+u.Host || err != nil || !endpointHost(host) || pe != nil || n == 0 || !label.MatchString(v.Name) || !label.MatchString(v.Region) {
			return false
		}
		for k, x := range []string{v.Name, v.Region, net.JoinHostPort(strings.ToLower(host), strconv.Itoa(int(n))), strings.TrimSuffix(strings.ToLower(u.Host), ":443")} {
			key := strconv.Itoa(k) + "/" + x
			if seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	return true
}

// OpenWriters binds three independent pools. Connecting to a returning
// member never reuses a connection belonging to the promoted member.
func OpenWriters(ctx context.Context, dsn string, cfg WriterTopology) (*Writers, error) {
	if !cfg.valid() {
		return nil, noWriter
	}
	base, err := pgxpool.ParseConfig(dsn)
	if err != nil || base.ConnConfig.TLSConfig == nil || base.ConnConfig.TLSConfig.InsecureSkipVerify || len(base.ConnConfig.Fallbacks) > 0 || base.MinConns != 0 || base.MinIdleConns != 0 {
		return nil, noWriter
	}
	tr := &http.Transport{IdleConnTimeout: 60 * time.Second, MaxIdleConns: 128}
	tr.MaxIdleConnsPerHost = 64
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: base.ConnConfig.TLSConfig.RootCAs}
	w := &Writers{cluster: cfg.ClusterID, key: []byte("/service/" + cfg.Scope + "/leader"), pools: map[string]*pgxpool.Pool{}, client: &http.Client{Transport: tr, Timeout: 600 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for _, m := range cfg.Members {
		c := base.Copy()
		host, port, _ := net.SplitHostPort(m.Postgres)
		n, _ := strconv.Atoi(port)
		c.ConnConfig.Host, c.ConnConfig.Port = host, uint16(n)
		c.ConnConfig.TLSConfig = base.ConnConfig.TLSConfig.Clone()
		c.ConnConfig.TLSConfig.ServerName = host
		c.ConnConfig.ConnectTimeout = 1200 * time.Millisecond
		c.ConnConfig.RuntimeParams["synchronous_commit"] = "remote_apply"
		c.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
			var ok bool
			err := conn.QueryRow(ctx, `SELECT NOT pg_is_in_recovery()
    AND current_setting('transaction_read_only')='off'
    AND current_setting('cluster_name')=$1
    AND current_setting('synchronous_commit')='remote_apply'
    AND current_setting('synchronous_standby_names') NOT IN ('','__patroni_strict_sync_replica_placeholder__')
    AND current_setting('fsync')='on'`, cfg.Scope).Scan(&ok)
			if err != nil || !ok {
				return false, noWriter
			}
			return true, nil
		}
		p, err := pgxpool.NewWithConfig(ctx, c)
		if err != nil {
			w.Close()
			return nil, err
		}
		w.pools[m.Name] = p
		w.endpoints = append(w.endpoints, m.Directory+"/v3/kv/range")
	}
	return w, nil
}

func (w *Writers) Close() {
	w.client.CloseIdleConnections()
	for _, p := range w.pools {
		p.Close()
	}
}
func (w *Writers) Bind(p usecase.Policy) (Database, error) {
	db, err := New(nil, p)
	db.writers = w
	return db, err
}

type writerLease struct {
	Name         string
	Revision, ID int64
}

// Resolve the one Patroni leader key via a linearizable etcd v3 range.
// A valid negative result is binding. Only an unavailable transport or
// server can be retried at another endpoint of the same directory.
func (w *Writers) resolve(ctx context.Context) (writerLease, error) {
	if err := ctx.Err(); err != nil {
		return writerLease{}, err
	}
	body, _ := json.Marshal(struct {
		Key []byte `json:"key"`
	}{w.key})
	for _, addr := range w.endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(body))
		if err != nil {
			return writerLease{}, noWriter
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cache-Control", "no-store")
		res, err := w.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return writerLease{}, ctx.Err()
			}
			continue
		}
		buf, err := io.ReadAll(io.LimitReader(res.Body, 16385))
		res.Body.Close()
		if res.StatusCode >= 500 {
			continue
		}
		if res.StatusCode != 200 || err != nil || len(buf) > 16384 {
			return writerLease{}, noWriter
		}
		var out struct {
			Header struct {
				Cluster  string `json:"cluster_id"`
				Revision int64  `json:"revision,string"`
			} `json:"header"`
			KVs []struct {
				Key, Value []byte
				Revision   int64 `json:"mod_revision,string"`
				Lease      int64 `json:"lease,string"`
			} `json:"kvs"`
			More bool `json:"more"`
		}
		if json.Unmarshal(buf, &out) != nil || out.Header.Cluster != w.cluster || len(out.KVs) != 1 || out.More {
			return writerLease{}, noWriter
		}
		v := out.KVs[0]
		if !bytes.Equal(w.key, v.Key) || v.Lease == 0 || v.Revision < 1 || out.Header.Revision < v.Revision || w.pools[string(v.Value)] == nil {
			return writerLease{}, noWriter
		}
		return writerLease{string(v.Value), v.Revision, v.Lease}, nil
	}
	return writerLease{}, noWriter
}

func (db Database) primary(ctx context.Context) (*pgxpool.Pool, writerLease, error) {
	if db.writers == nil {
		return db.Pool, writerLease{}, nil
	}
	lease, err := db.writers.resolve(ctx)
	return db.writers.pools[lease.Name], lease, err
}

func (db Database) confirm(ctx context.Context, lease writerLease) error {
	if db.writers == nil {
		return nil
	}
	after, err := db.writers.resolve(ctx)
	if err != nil || after != lease {
		return noWriter
	}
	return nil
}

type checkedRow struct {
	ctx   context.Context
	db    Database
	lease writerLease
	row   pgx.Row
	err   error
}

func (r checkedRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	err := r.row.Scan(dest...)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if e := r.db.confirm(r.ctx, r.lease); e != nil {
		return e
	}
	return err
}
func (db Database) row(ctx context.Context, q string, args ...any) pgx.Row {
	if db.writers == nil {
		return db.Pool.QueryRow(ctx, q, args...)
	}
	p, lease, err := db.primary(ctx)
	if err != nil {
		return checkedRow{err: err}
	}
	return checkedRow{ctx, db, lease, p.QueryRow(ctx, q, args...), nil}
}

// No implicit replay after COMMIT. A changed lease is an indeterminate
// result. The caller must reconcile the original revision before retrying.
func (db Database) transaction(ctx context.Context, fn func(pgx.Tx) error) error {
	p, lease, err := db.primary(ctx)
	if err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return db.confirm(ctx, lease)
	})
	if err != nil {
		return err
	}
	return db.confirm(ctx, lease)
}
