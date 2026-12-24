package authorityprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	auditmigration "github.com/xiak/matrix/app/service/audit/migration"
)

// Each disposable guest has a separate durable disk, Patroni member and
// etcd vote. Two also hold the tenant vaults. No production endpoint or
// operator credentials are accepted by this fixture.
type archiveCluster struct {
	scope, network, system, database, password string
	members                                    []archiveMember
	sites                                      []archiveSite
	quorum                                     bool
}
type archiveMember struct{ Name, Postgres, Primary string }
type guestAuthority struct{ overlay string }

func startArchiveCluster(t *testing.T, ctx context.Context, root string) *archiveCluster {
	t.Helper()
	if os.Getenv("MATRIX_ARCHIVE_PAIR") != "kvm" || os.Getenv("MATRIX_EVENT_ARCHIVE") != "1" {
		t.Fatal("requires dedicated KVM archive trial")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	token := newManagedHexSuffix(t)
	a := &archiveCluster{scope: "archive" + token, network: "mx-ha-" + token, database: "matrix_authority_process_events_" + token, password: newManagedHexSuffix(t) + newManagedHexSuffix(t)}
	a.quorum = os.Getenv("MATRIX_ARCHIVE_QUORUM") == "1"
	var mode any = true
	if a.quorum {
		mode = "quorum"
	}
	replica := newManagedHexSuffix(t) + newManagedHexSuffix(t)
	var octets [2]byte
	_, checkErr := fmt.Sscanf(token[:4], "%02x%02x", &octets[0], &octets[1])
	check(checkErr)
	prefix := fmt.Sprintf("10.%d.%d.", 1+int(octets[0])%249, octets[1])
	subnet := prefix + "0/27"
	out, e := exec.CommandContext(ctx, "docker", "network", "create", "--internal", "--subnet", subnet, a.network).CombinedOutput()
	if e != nil {
		t.Fatal("private trial network", e, string(out))
	}
	t.Cleanup(func() {
		if e := exec.Command("docker", "network", "rm", a.network).Run(); e != nil {
			t.Error(e)
		}
	})
	var peers, hosts []string
	for i := range 3 {
		name := fmt.Sprintf("pg%d", i)
		addr := prefix + fmt.Sprint(11+i)
		peers = append(peers, name+"=http://"+addr+":2380")
		hosts = append(hosts, addr+":2379")
		a.members = append(a.members, archiveMember{name, freeAddress(t), "http://" + freeAddress(t)})
	}
	type object = map[string]any
	boots := map[string]bool{}
	for i, m := range a.members {
		dir := t.TempDir()
		addr := prefix + fmt.Sprint(11+i)
		config := object{
			"name": m.Name, "scope": a.scope,
			"restapi": object{"listen": "0.0.0.0:8008", "connect_address": addr + ":8008", "authentication": object{"username": "trial", "password": newManagedHexSuffix(t)}},
			"etcd3":   object{"hosts": hosts},
			"bootstrap": object{
				"dcs": object{"ttl": 20, "loop_wait": 3, "retry_timeout": 5, "synchronous_mode": mode, "synchronous_mode_strict": true, "synchronous_node_count": 1, "check_timeline": true,
					"postgresql": object{"use_pg_rewind": true, "parameters": object{"fsync": "on", "wal_log_hints": "on", "synchronous_commit": "remote_apply", "wal_keep_size": "128MB", "shared_buffers": "48MB", "max_connections": 180}}},
				"initdb": []any{"data-checksums", object{"encoding": "UTF8"}, object{"auth-host": "scram-sha-256"}}},
			"postgresql": object{"listen": "0.0.0.0:5432", "connect_address": addr + ":5432", "data_dir": "/state/pg", "bin_dir": "/usr/lib/postgresql/18/bin",
				"authentication": object{"superuser": object{"username": "postgres", "password": a.password}, "replication": object{"username": "replica", "password": replica}},
				"pg_hba":         []string{"local all all trust", "host replication replica 0.0.0.0/0 scram-sha-256", "host all all 0.0.0.0/0 scram-sha-256"}},
			"tags": object{"failover_priority": 100 - 10*i},
		}
		raw, err := json.Marshal(config)
		check(err)
		site := strings.Join([]string{m.Name, addr, strings.Join(peers, ","), prefix + "11", token}, " ") + "\n"
		mounts := []string{}
		for k, v := range map[string][]byte{"config.json": raw, "site": []byte(site)} {
			path := writeProtectedFile(t, dir, k, v)
			if os.Getuid() >= 0 && os.Getuid() != 1000 {
				check(os.Chmod(path, 0444))
			}
			mounts = append(mounts, filepath.ToSlash(path)+":/etc/cluster/"+k+":ro")
		}
		// Reserve disjoint /27s within the trial prefix. Large local test
		// installations may have no free Docker default address pools.
		subnetFor := func(n int) object {
			return object{"ipam": object{"config": []object{{"subnet": fmt.Sprintf("%s%d/27", prefix, n*32)}}}}
		}
		overlay, err := json.Marshal(object{
			"networks": object{"quorum": object{"external": true, "name": a.network},
				"vault": subnetFor(2*i + 1), "default": subnetFor(2*i + 2)},
			"services": object{"seaweed": object{"image": "matrix-t07-authority:local", "build": object{"target": "authority"}, "volumes": mounts, "mem_limit": "1560m",
				"networks": object{"quorum": object{"ipv4_address": addr}}, "ports": []string{m.Postgres + ":5432", strings.TrimPrefix(m.Primary, "http://") + ":8008"}}}})
		check(err)
		input := guestAuthority{overlay: writeProtectedFile(t, dir, "guest.json", overlay)}
		s := openArchiveSite(t, ctx, root, dir, &input)
		if b := s.boot(); boots[b] {
			t.Fatal("database members share an OS boot")
		} else {
			boots[b] = true
		}
		a.sites = append(a.sites, s)
	}
	index, db := a.primary(t, ctx, 3, "postgres")
	defer db.Close(context.Background())
	if index != 0 {
		t.Fatal("unexpected initial writer")
	}
	check(db.QueryRow(ctx, "SELECT system_identifier::text FROM pg_control_system()").Scan(&a.system))
	_, e = db.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{a.database}.Sanitize())
	check(e)
	t.Log("three PostgreSQL 18 guests, initial authority", index, "with two streaming replicas")
	return a
}

func (a *archiveCluster) dsn(i int, database string) string {
	u := url.URL{Scheme: "postgres", Host: a.members[i].Postgres, Path: "/" + database, User: url.UserPassword("postgres", a.password), RawQuery: "sslmode=disable&connect_timeout=2"}
	return u.String()
}

func (a *archiveCluster) primary(t *testing.T, ctx context.Context, n int, database string) (int, *pgx.Conn) {
	t.Helper()
	syncState := "sync"
	if a.quorum {
		syncState = "quorum"
	}
	client := http.Client{Timeout: time.Second}
	for end := time.Now().Add(95 * time.Second); time.Now().Before(end) && ctx.Err() == nil; {
		for i, m := range a.members {
			resp, e := client.Get(m.Primary + "/primary")
			if e != nil {
				continue
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				continue
			}
			c, e := pgx.Connect(ctx, a.dsn(i, database))
			if e != nil {
				continue
			}
			var ok bool
			e = c.QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('synchronous_commit')='remote_apply' AND current_setting('fsync')='on'
    AND (SELECT count(*) FROM pg_stat_replication WHERE state='streaming') >= $1
    AND EXISTS(SELECT FROM pg_stat_replication WHERE sync_state=$3 AND state='streaming')
    AND ($2='' OR $2=(SELECT system_identifier::text FROM pg_control_system()))`, n-1, a.system, syncState).Scan(&ok)
			if e == nil && ok {
				return i, c
			}
			c.Close(context.Background())
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("no synchronous PostgreSQL authority")
	return -1, nil
}

func (a *archiveCluster) profile() map[string]any {
	return map[string]any{"Scope": a.scope, "System": a.system, "Members": a.members, "Quorum": a.quorum}
}
func runtimeDSNForArchive(t *testing.T, admin *pgx.Conn, user string) string {
	t.Helper()
	u, err := url.Parse(runtimeDSN(t, admin.Config(), user, processDBPassword))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Del("pool_max_conns")
	u.RawQuery = q.Encode()
	return u.String()
}

// Carry one consistent cut of the live exercise into the disposable HA
// fixture. Only two selected test chains are copied. Native sequence, digests,
// constraints and signed evidence remain intact. This is not a runtime feed.
func (a *archiveCluster) carryChains(t *testing.T, ctx context.Context, source *pgx.Conn, east, west string) *pgx.Conn {
	t.Helper()
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, e := pgx.Connect(ctx, a.dsn(0, a.database))
	check(e)
	t.Cleanup(func() { db.Close(context.Background()) })
	assertPostgres18(t, ctx, db)
	assertCleanSchemas(t, ctx, db)
	check(auditmigration.Bootstrap(ctx, db))
	check(auditmigration.Up(ctx, db))
	check(auditmigration.Verify(ctx, db))
	check(pgx.BeginTxFunc(ctx, source, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(from pgx.Tx) error {
		return pgx.BeginFunc(ctx, db, func(to pgx.Tx) error {
			if _, e := from.Exec(ctx, `SELECT set_config('trial.first',$1,true),set_config('trial.second',$2,true)`, "tenant:"+east, "tenant:"+west); e != nil {
				return e
			}
			for _, item := range [][2]string{
				{"chain_heads", "tenant_id,installation_id,last_sequence,last_record_hash,updated_at"},
				{"records", "tenant_id,installation_id,sequence,source,event_id,event_document,canonical_document,content_digest,previous_hash,record_hash,ingested_at,retention"},
				{"event_registry", "source,event_id,tenant_id,installation_id,sequence,canonical_document,content_digest,record_hash"},
			} {
				var raw bytes.Buffer
				q := "COPY (SELECT " + item[1] + " FROM audit." + item[0] + ` WHERE chain_id IN(current_setting('trial.first'),current_setting('trial.second'))) TO STDOUT (FORMAT binary)`
				sent, e := from.Conn().PgConn().CopyTo(ctx, &raw, q)
				if e != nil {
					return e
				}
				got, e := to.Conn().PgConn().CopyFrom(ctx, &raw, "COPY audit."+item[0]+"("+item[1]+") FROM STDIN (FORMAT binary)")
				if e != nil {
					return e
				}
				if sent.RowsAffected() == 0 || sent.RowsAffected() != got.RowsAffected() {
					return fmt.Errorf("incomplete source transfer: %s", item[0])
				}
			}
			for _, tenant := range []string{east, west} {
				var expected, actual []string
				const hashes = "SELECT array_agg(record_hash ORDER BY sequence) FROM audit.records WHERE chain_id=$1"
				if e := from.QueryRow(ctx, hashes, "tenant:"+tenant).Scan(&expected); e != nil {
					return e
				}
				if e := to.QueryRow(ctx, hashes, "tenant:"+tenant).Scan(&actual); e != nil {
					return e
				}
				if len(expected) == 0 || !slices.Equal(expected, actual) {
					return fmt.Errorf("trial authority differs from business source")
				}
				t.Log("native hashes at HA boundary", len(actual))
			}
			return nil
		})
	}))
	return db
}
