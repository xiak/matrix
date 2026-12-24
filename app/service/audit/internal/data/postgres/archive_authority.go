package postgres

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
	"github.com/xiak/matrix/app/service/internal/processmtls"
)

// The installation admits the complete mapping, never an address returned by
// a health endpoint. Patroni owns promotion and fencing, not an archive login.
type ArchiveCluster struct {
	clientTLS     *tls.Config
	suspended     map[string]bool
	Scope, System string
	Members       []ArchiveMember
	Quorum        bool // Installation must explicitly pin Patroni quorum commit.
}
type ArchiveMember struct{ Name, Postgres, Primary string }

// Bind accepts names from the protected installation only. The signed store
// binding and database system identifier are checked separately by their owners.
func (c ArchiveCluster) Bind(lease processmtls.Lease) (*ArchiveCluster, error) {
	if c.Scope != lease.Directory.Installation || lease.TLS == nil || len(lease.TLS.Certificates) != 1 || lease.TLS.InsecureSkipVerify || lease.TLS.MinVersion < tls.VersionTLS12 || lease.TLS.RootCAs == nil || lease.TLS.ServerName != "" || len(c.Members) != 3 {
		return nil, d.ErrDenied
	}
	r := ArchiveCluster{Scope: c.Scope, Quorum: c.Quorum, System: c.System, clientTLS: lease.TLS, suspended: map[string]bool{}}
	domains := map[string]bool{}
	for _, m := range c.Members {
		n, ok := lease.Directory.Member(m.Name)
		if !ok || n.Services["postgres"] == 0 || n.Services["patroni"] == 0 || domains[n.Domain] || m.Postgres != "" || m.Primary != "" {
			return nil, d.ErrDenied
		}
		domains[n.Domain] = true
		if n.State != "active" {
			r.suspended[m.Name] = true
		} else {
			address, err := lease.Directory.Resolve(m.Name, "postgres")
			if err != nil {
				return nil, d.ErrDenied
			}
			api, err := lease.Directory.Resolve(m.Name, "patroni")
			if err != nil {
				return nil, d.ErrDenied
			}
			m.Postgres, m.Primary = address, "https://"+api
		}
		r.Members = append(r.Members, m)
	}
	return &r, nil
}

func (c ArchiveCluster) valid(base *pgx.ConnConfig) bool {
	n, err := strconv.ParseUint(c.System, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != c.System || c.Scope == "" || len(c.Members) != 3 || len(base.Fallbacks) != 0 {
		return false
	}
	secure := base.TLSConfig != nil && !base.TLSConfig.InsecureSkipVerify
	seen := make(map[string]bool)
	for _, m := range c.Members {
		if c.suspended[m.Name] {
			continue
		}
		host, port, e := net.SplitHostPort(m.Postgres)
		p, pe := strconv.ParseUint(port, 10, 16)
		u, ue := url.Parse(m.Primary)
		if e != nil || pe != nil || p == 0 || strconv.Itoa(int(p)) != port || host == "" || m.Name == "" || ue != nil || u.Hostname() == "" || m.Primary != u.Scheme+"://"+u.Host {
			return false
		}
		// Plaintext is restricted to loopback ports of disposable guests.
		if !secure && (base.TLSConfig != nil || host != "127.0.0.1" || u.Hostname() != host || u.Scheme != "http") || secure && u.Scheme != "https" {
			return false
		}
		for _, key := range []string{"n/" + m.Name, "pg/" + strings.ToLower(m.Postgres), "api/" + strings.ToLower(m.Primary)} {
			if seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	return true
}

var noPrimary = errors.New("synchronous archive authority unavailable")

func readStatus(ctx context.Context, client *http.Client, address string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return d.ErrDenied
	}
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return noPrimary
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return d.ErrDenied
	}
	if resp.StatusCode != http.StatusOK {
		return noPrimary
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil {
		return noPrimary
	}
	if len(raw) > 64<<10 || json.Unmarshal(raw, out) != nil {
		return d.ErrUnproven
	}
	return nil
}

// Cross-check leader lease, identity and live synchronous replication.
// Strict mode blocks commits if the final synchronous follower disappears.
func (c ArchiveCluster) check(ctx context.Context, client *http.Client, m ArchiveMember) error {
	var status struct {
		Role, State string
		System      string `json:"database_system_identifier"`
		Seen        int64  `json:"dcs_last_seen"`
		Patroni     struct{ Name, Scope string }
		Replication []struct {
			State string
			Sync  string `json:"sync_state"`
			Name  string `json:"application_name"`
		}
	}
	if e := readStatus(ctx, client, m.Primary+"/primary", &status); e != nil {
		return e
	}
	if status.State != "running" || status.Role != "primary" {
		return noPrimary
	}
	if status.System != c.System || status.Patroni.Scope != c.Scope || status.Patroni.Name != m.Name {
		return d.ErrDenied
	}
	var cfg struct {
		Sync   json.RawMessage `json:"synchronous_mode"`
		Count  int             `json:"synchronous_node_count"`
		Strict bool            `json:"synchronous_mode_strict"`
		TTL    int             `json:"ttl"`
	}
	// A quorum installation must declare its required replica count.
	if !c.Quorum {
		cfg.Count = 1
	}
	if e := readStatus(ctx, client, m.Primary+"/config", &cfg); e != nil {
		return e
	}
	// Never infer authority from a non-empty mode or from async followers.
	mode, expected := "true", "sync"
	if c.Quorum {
		mode, expected = `"quorum"`, "quorum"
	}
	if string(cfg.Sync) != mode || !cfg.Strict || cfg.TTL < 10 || cfg.Count < 1 || cfg.Count >= len(c.Members) {
		return d.ErrUnproven
	}
	if age := time.Now().Unix() - status.Seen; age < -5 || age >= int64(cfg.TTL)/2 {
		return noPrimary
	}
	// Every eligible standby must be a distinct, admitted peer. Do not
	// accept a fast but unregistered sender in the commit set.
	seen := make(map[string]bool)
	for _, p := range status.Replication {
		if p.Sync != expected {
			if p.Sync == "sync" || p.Sync == "quorum" {
				return noPrimary
			}
			continue
		}
		admitted := false
		for _, peer := range c.Members {
			if peer.Name == p.Name && peer.Name != m.Name && !c.suspended[peer.Name] {
				admitted = true
				break
			}
		}
		if !admitted || seen[p.Name] {
			return d.ErrDenied
		}
		if p.State != "streaming" {
			return noPrimary
		}
		seen[p.Name] = true
	}
	if len(seen) >= cfg.Count {
		return nil
	}
	return noPrimary
}

type ArchiveConnect func(context.Context) (*pgx.Conn, error)

func (c ArchiveCluster) session(ctx context.Context, base *pgx.ConnConfig, m ArchiveMember) (*pgx.Conn, error) {
	host, port, _ := net.SplitHostPort(m.Postgres)
	n, _ := strconv.Atoi(port)
	cfg := base.Copy()
	cfg.Host, cfg.Port = host, uint16(n)
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
		cfg.TLSConfig.ServerName = host
	}
	cfg.RuntimeParams["synchronous_commit"] = "remote_apply"
	cfg.ConnectTimeout = 2 * time.Second
	db, e := pgx.ConnectConfig(ctx, cfg)
	if e != nil {
		return nil, e
	}
	var identity, ready bool
	e = db.QueryRow(ctx, `SELECT current_setting('cluster_name')=$1 AND system_identifier::text=$2,
       NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
       AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on' AND current_setting('synchronous_commit')='remote_apply'
       AND CASE WHEN $3 THEN current_setting('synchronous_standby_names') ~ '^ANY [12] [(]' ELSE current_setting('synchronous_standby_names') NOT LIKE 'ANY %' END
       AND current_setting('synchronous_standby_names') NOT IN ('','__patroni_strict_sync_replica_placeholder__')
       FROM pg_control_system()`, c.Scope, c.System, c.Quorum).Scan(&identity, &ready)
	if e == nil && identity && ready {
		return db, nil
	}
	db.Close(context.Background())
	if e != nil {
		return nil, e
	}
	if !identity {
		return nil, d.ErrDenied
	}
	return nil, noPrimary
}

func transientAuthority(err error) bool {
	if errors.Is(err, d.ErrConflict) || errors.Is(err, d.ErrDenied) || errors.Is(err, d.ErrUnproven) {
		return false
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return strings.HasPrefix(pg.Code, "08") || pg.Code == "57P01" || pg.Code == "57P02" || pg.Code == "57P03" || pg.Code == "25006"
	}
	var op *net.OpError
	return errors.Is(err, noPrimary) || errors.Is(err, pgconn.ErrConnClosed) ||
		errors.As(err, &op) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}

// WithArchiveAuthority restarts the entire duty, never an individual SQL
// statement. A fresh session must win the advisory lock and reload the
// durable order. Detached/offline modes never contact the cluster.
func WithArchiveAuthority(ctx context.Context, dsn string, cluster *ArchiveCluster, continuous bool, run func(context.Context, ArchiveConnect) error) error {
	if cluster == nil {
		return run(ctx, func(ctx context.Context) (*pgx.Conn, error) { return pgx.Connect(ctx, dsn) })
	}
	base, err := pgx.ParseConfig(dsn)
	if err != nil || !cluster.valid(base) {
		return d.ErrDenied
	}
	if cluster.clientTLS != nil {
		if base.TLSConfig == nil || base.TLSConfig.InsecureSkipVerify {
			return d.ErrDenied
		}
		base.TLSConfig = cluster.clientTLS.Clone()
	}
	tr := &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: 10 * time.Second}
	if base.TLSConfig != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: base.TLSConfig.RootCAs, MinVersion: tls.VersionTLS12}
		if cluster.clientTLS != nil {
			tr.TLSClientConfig = cluster.clientTLS.Clone()
		}
	}
	client := &http.Client{Timeout: time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for {
		err = noPrimary
		for _, member := range cluster.Members {
			if cluster.suspended[member.Name] {
				continue
			}
			err = cluster.check(ctx, client, member)
			if errors.Is(err, noPrimary) {
				continue
			}
			if err != nil {
				return err
			}
			epoch, stop := context.WithCancelCause(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				tick := time.NewTicker(time.Second)
				defer tick.Stop()
				for {
					select {
					case <-epoch.Done():
						return
					case <-tick.C:
						if e := cluster.check(epoch, client, member); e != nil {
							stop(e)
							return
						}
					}
				}
			}()
			err = run(epoch, func(call context.Context) (*pgx.Conn, error) { return cluster.session(call, base, member) })
			stop(context.Canceled)
			<-done
			if ctx.Err() != nil && (errors.Is(err, pgconn.ErrConnClosed) || transientAuthority(err)) {
				return ctx.Err()
			}
			if cause := context.Cause(epoch); !errors.Is(cause, context.Canceled) && (err == nil || errors.Is(err, context.Canceled) || transientAuthority(err)) {
				err = cause
			}
			break
		}
		if !continuous || !transientAuthority(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
