package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
	"github.com/xiak/matrix/app/service/internal/processmtls"
)

// A health response can select only its pinned database. Losing authority
// must discard the old session and re-enter through the election path.
func TestArchiveAuthorityRequiresFreshStrictSynchronousLeader(t *testing.T) {
	const dsn = "postgres://localhost/archive?sslmode=disable"
	c := ArchiveCluster{Scope: "audit", System: "78"}
	var current atomic.Int32
	var state atomic.Int32
	for i := range 3 {
		name := fmt.Sprintf("member%d", i)
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if int(current.Load()) != i {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.URL.Path == "/config" {
				switch state.Load() {
				case 6:
					_, _ = io.WriteString(w, `{"synchronous_mode":true,"synchronous_mode_strict":true,"ttl":20}{}`)
					return
				case 7:
					http.Redirect(w, r, "/undisclosed-node", http.StatusTemporaryRedirect)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"synchronous_mode": true, "synchronous_mode_strict": state.Load() != 1, "ttl": 20})
				return
			}
			if r.URL.Path != "/primary" {
				w.WriteHeader(404)
				return
			}
			now, system, sync := time.Now().Unix(), "78", "sync"
			switch state.Load() {
			case 2:
				system = "90"
			case 3:
				sync = "async"
			case 4:
				now -= 30
			case 8:
				now += 60
			case 5:
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "running", "role": "primary", "database_system_identifier": system, "dcs_last_seen": now,
				"patroni": map[string]string{"name": name, "scope": "audit"}, "replication": []map[string]string{{"state": "streaming", "application_name": fmt.Sprintf("member%d", (i+1)%3), "sync_state": sync}}})
		}))
		t.Cleanup(s.Close)
		c.Members = append(c.Members, ArchiveMember{name, fmt.Sprintf("127.0.0.1:%d", 24000+i), s.URL})
	}
	deny := func(context.Context, ArchiveConnect) error { t.Fatal("authority accepted without proof"); return nil }
	for i, want := range []error{d.ErrUnproven, d.ErrDenied, noPrimary, noPrimary, d.ErrDenied, d.ErrUnproven, noPrimary, noPrimary} {
		state.Store(int32(i + 1))
		if e := WithArchiveAuthority(t.Context(), dsn, &c, false, deny); !errors.Is(e, want) {
			t.Fatalf("gate %d: %v", i, e)
		}
	}
	state.Store(0)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	calls := 0
	e := WithArchiveAuthority(ctx, dsn, &c, true, func(run context.Context, _ ArchiveConnect) error {
		calls++
		if calls == 1 {
			current.Store(1)
			<-run.Done()
			return run.Err()
		}
		if calls == 2 {
			// During promotion the health endpoint can change before PostgreSQL
			// leaves recovery. Re-elect on read-only, never on an order conflict.
			return &pgconn.PgError{Code: "25006"}
		}
		return d.ErrConflict
	})
	if !errors.Is(e, d.ErrConflict) || calls != 3 {
		t.Fatal("lost session was retained or permanent conflict retried", e, calls)
	}
	for _, err := range []error{d.ErrUnproven, d.ErrDenied, d.ErrConflict, &pgconn.PgError{Code: "42501"}, &pgconn.PgError{Code: "23505"}} {
		if transientAuthority(err) {
			t.Fatal("permanent failure treated as election", err)
		}
	}
	for _, err := range []error{pgconn.ErrConnClosed, io.ErrUnexpectedEOF, &pgconn.PgError{Code: "57P01"}, &pgconn.PgError{Code: "08006"}} {
		if !transientAuthority(err) {
			t.Fatal("process will exit during promotion", err)
		}
	}
}

func TestQuorumCommitRequiresPinnedModeAndAdmittedStandbys(t *testing.T) {
	type peer = map[string]string
	follower := func(name, mode string) peer {
		return peer{"application_name": name, "state": "streaming", "sync_state": mode}
	}
	a, b := follower("a", "quorum"), follower("b", "quorum")
	for _, tc := range []struct {
		name     string
		mode     any
		strict   bool
		required int
		live     []peer
		want     error
	}{
		{"both", "quorum", true, 1, []peer{a, b}, nil},
		{"survivor", "quorum", true, 1, []peer{b}, nil},
		{"only async", "quorum", true, 1, []peer{follower("a", "async")}, noPrimary},
		{"too few", "quorum", true, 2, []peer{b}, noPrimary},
		{"not strict", "quorum", false, 1, []peer{a, b}, d.ErrUnproven},
		{"mode changed", true, true, 1, []peer{follower("a", "sync")}, d.ErrUnproven},
		{"inconsistent status", "quorum", true, 1, []peer{a, follower("b", "sync")}, noPrimary},
		{"zero", "quorum", true, 0, []peer{a}, d.ErrUnproven},
		{"duplicate", "quorum", true, 1, []peer{a, a}, d.ErrDenied},
		{"foreign", "quorum", true, 1, []peer{a, follower("foreign", "quorum")}, d.ErrDenied},
		{"self", "quorum", true, 1, []peer{follower("primary", "quorum")}, d.ErrDenied},
		{"drained", "quorum", true, 1, []peer{a, b}, d.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/config" {
					_ = json.NewEncoder(w).Encode(map[string]any{"synchronous_mode": tc.mode, "synchronous_mode_strict": tc.strict, "synchronous_node_count": tc.required, "ttl": 20})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"state": "running", "role": "primary", "database_system_identifier": "78", "dcs_last_seen": time.Now().Unix(), "patroni": map[string]string{"name": "primary", "scope": "audit"}, "replication": tc.live})
			}))
			defer server.Close()
			m := ArchiveMember{Name: "primary", Primary: server.URL}
			c := ArchiveCluster{Scope: "audit", System: "78", Members: []ArchiveMember{m, {Name: "a"}, {Name: "b"}}, Quorum: true, suspended: map[string]bool{"b": tc.name == "drained"}}
			if err := c.check(t.Context(), server.Client(), m); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if tc.want == nil {
				c.Quorum = false
				if err := c.check(t.Context(), server.Client(), m); !errors.Is(err, d.ErrUnproven) {
					t.Fatal("unconfigured quorum", err)
				}
			}
		})
	}
}

func TestArchiveClusterPinsAllThreeMembers(t *testing.T) {
	cfg, e := pgx.ParseConfig("postgres://localhost/archive?sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	c := ArchiveCluster{Scope: "audit", System: "91", Members: []ArchiveMember{
		{"a", "127.0.0.1:1", "http://127.0.0.1:4"}, {"b", "127.0.0.1:2", "http://127.0.0.1:5"}, {"c", "127.0.0.1:3", "http://127.0.0.1:6"},
	}}
	if !c.valid(cfg) {
		t.Fatal("local test topology")
	}
	remote := ArchiveCluster{Scope: c.Scope, System: c.System}
	for i, m := range c.Members {
		host := fmt.Sprintf("authority%d.invalid", i)
		remote.Members = append(remote.Members, ArchiveMember{m.Name, host + ":5432", "https://" + host + ":8008"})
	}
	secure, err := pgx.ParseConfig("postgres://authority.invalid/archive?sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	if !remote.valid(secure) || remote.valid(cfg) {
		t.Fatal("remote configuration must verify TLS peers")
	}
	secure.TLSConfig.InsecureSkipVerify = true
	if remote.valid(secure) {
		t.Fatal("unverified remote peer accepted")
	}
	for _, bad := range []ArchiveMember{
		{"d", "127.0.0.1:3", "http://127.0.0.1:5"}, {"a", "127.0.0.1:3", "http://127.0.0.1:6"},
		{"c", "127.0.0.1:2", "http://127.0.0.1:6"}, {"c", "remote.test:3", "http://127.0.0.1:6"},
		{"c", "127.0.0.1:3", "http://remote.test:6"}, {"c", "127.0.0.1:3", "http://127.0.0.1:6/untrusted"},
	} {
		c.Members[2] = bad
		if c.valid(cfg) {
			t.Fatal("untrusted route", bad)
		}
	}
}

func TestPrivateAuthorityRequiresDistinctAdmittedDomainsAndMTLS(t *testing.T) {
	c := ArchiveCluster{Scope: "lab", System: "91"}
	lease := processmtls.Lease{Directory: processmtls.Directory{Installation: "lab"}, TLS: &tls.Config{RootCAs: x509.NewCertPool(), Certificates: []tls.Certificate{{}}, MinVersion: tls.VersionTLS12}}
	for j, name := range []string{"west", "east", "south"} {
		c.Members = append(c.Members, ArchiveMember{Name: name})
		lease.Directory.Nodes = append(lease.Directory.Nodes, processmtls.Node{Name: name, Address: fmt.Sprintf("10.1.0.%d", j+1), State: "active", Domain: name, Services: map[string]uint16{"postgres": 5432, "patroni": 8008}})
	}
	verify := func() {
		t.Helper()
		if _, err := c.Bind(lease); !errors.Is(err, d.ErrDenied) {
			t.Fatal("unsafe binding", err)
		}
	}
	bound, e := c.Bind(lease)
	if e != nil || bound.Members[1].Postgres != "10.1.0.2:5432" || bound.Members[2].Primary != "https://10.1.0.3:8008" {
		t.Fatal("lost pinned address", e)
	}
	c.Scope = "other"
	verify()
	c.Scope = "lab"
	lease.TLS.InsecureSkipVerify = true
	verify()
	lease.TLS.InsecureSkipVerify = false
	c.Members[1].Primary = "https://10.1.0.2:8888"
	verify()
	c.Members[1].Primary = ""
	lease.Directory.Nodes[2].Domain = "west"
	verify()
	lease.Directory.Nodes[2].Domain = "south"
	lease.Directory.Nodes[0].State = "draining"
	updated, e := c.Bind(lease)
	if e != nil || !updated.suspended["west"] || updated.Members[0].Primary != "" || bound.suspended["west"] {
		t.Fatal("drain not isolated", e)
	}
	delete(lease.Directory.Nodes[1].Services, "postgres")
	verify()
}
