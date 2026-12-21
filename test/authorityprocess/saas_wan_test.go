package authorityprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/app/service/businessaudit/client"
	"github.com/xiak/matrix/test/saashosting"
)

// Three real sites and a separate producer. The ephemeral encrypted
// network and public certificates are supplied by the acceptance job.
// No control listener is installed in the product binary.
type wanHost struct{ Zone, IP, Peer, Entrance, Control string }
type topology struct {
	Hosts  []wanHost
	Local  int
	Writes int
}

// Soak runs keep the same journal, quotas, indexes and callers across
// both cycles. The extra combined outage in each cycle tests a warm return
// followed by another loss of the entrance and the third voter.
const wanCycle = 1_200_000
const wanSoakWrites = 2 * wanCycle

func (v topology) dailyLimit() int { return max(wanCycle, v.Writes+1) }

func readTopology(t *testing.T) (topology, string) {
	t.Helper()
	dir := os.Getenv("MATRIX_AUDIT_WAN_DIR")
	b, e := os.ReadFile(filepath.Join(dir, "topology.json"))
	var v topology
	if !filepath.IsAbs(dir) || e != nil || json.Unmarshal(b, &v) != nil || len(v.Hosts) != 4 || v.Local < 0 || v.Local > 3 || (v.Writes != 1000000 && v.Writes != wanSoakWrites && v.Writes != 24000) || os.Getenv("MATRIX_REGIONAL_TRIAL_ID") == "" {
		t.Fatal("isolated trial topology")
	}
	for i, h := range v.Hosts {
		if !net.ParseIP(h.IP).IsPrivate() || h.Zone == "" {
			t.Fatal("invalid test zone")
		}
		for j := 0; j < i; j++ {
			if v.Hosts[j].IP == h.IP || i < 3 && v.Hosts[j].Zone == h.Zone {
				t.Fatal("shared failure domain")
			}
		}
	}
	return v, dir
}
func wanRoots(t *testing.T, certs ...string) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		if !p.AppendCertsFromPEM([]byte(c)) {
			t.Fatal("trust anchor")
		}
	}
	return p
}
func wanIdentity(t *testing.T, dir, name, cert string) tls.Certificate {
	key, e := os.ReadFile(filepath.Join(dir, name+".key"))
	if e != nil {
		t.Fatal("private test key")
	}
	defer clear(key)
	c, e := tls.X509KeyPair([]byte(cert), key)
	if e != nil {
		t.Fatal("certificate")
	}
	return c
}

// The driver brackets the write workload. Snapshot the VM separately
// from the chargeable component meters, which also include verification.
type hostReading struct {
	total, busy, app, memory, ram int64
}

func readHost(t *testing.T, pid int) hostReading {
	t.Helper()
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("host meter", err)
		}
		return string(raw)
	}
	decimal := func(s string) int64 {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < 0 {
			t.Fatal("host counter")
		}
		return v
	}
	// user and nice already include the guest counters. Exclude idle,
	// I/O wait and stolen time from the CPU consumed by the VM.
	var r hostReading
	line, _, _ := strings.Cut(read("/proc/stat"), "\n")
	cpu := strings.Fields(line)
	if len(cpu) < 9 || cpu[0] != "cpu" {
		t.Fatal("missing processor counters")
	}
	for i, s := range cpu[1:9] {
		v := decimal(s)
		r.total += v
		if i != 3 && i != 4 && i != 7 {
			r.busy += v
		}
	}
	stat := read(fmt.Sprintf("/proc/%d/stat", pid))
	// Skip pid and the command (which may contain spaces).
	fields := strings.Fields(stat[strings.LastIndex(stat, ")")+1:])
	if len(fields) < 13 {
		t.Fatal("missing process counters")
	}
	r.app = decimal(fields[11]) + decimal(fields[12])
	var available int64
	for _, l := range strings.Split(read("/proc/meminfo"), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || f[2] != "kB" {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			r.ram = decimal(f[1])
		case "MemAvailable:":
			available = decimal(f[1])
		}
	}
	if available <= 0 || available >= r.ram {
		t.Fatal("invalid available memory")
	}
	r.memory = r.ram - available
	return r
}

type siteCommand struct {
	op       string
	value    []byte
	response chan []byte
}

// Test control is a closed set of operations, pinned to the driver. It
// never accepts a process, path, command, container or target from the wire.
func siteControl(t *testing.T, v topology, dir string) <-chan siteCommand {
	c := v.Hosts[v.Local]
	ops := make(chan siteCommand)
	ctx, stop := context.WithCancel(t.Context())
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{wanIdentity(t, dir, "control", c.Control)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: wanRoots(t, v.Hosts[3].Control)}
	l, e := tls.Listen("tcp", c.IP+":18303", cfg)
	if e != nil {
		stop()
		t.Fatal(e)
	}
	srv := &http.Server{ReadTimeout: 4 * time.Second, WriteTimeout: 5 * time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if r.Method != "POST" || host != v.Hosts[3].IP {
			w.WriteHeader(403)
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
		if e != nil {
			w.WriteHeader(400)
			return
		}
		cmd := siteCommand{r.URL.Path, b, make(chan []byte, 1)}
		select {
		case ops <- cmd:
		case <-ctx.Done():
			return
		case <-r.Context().Done():
			return
		}
		select {
		case result := <-cmd.response:
			_, _ = w.Write(result)
		case <-ctx.Done():
		case <-r.Context().Done():
		}
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { stop(); _ = srv.Close() })
	return ops
}

// Only the isolated WAN database has these probes. Deferred triggers timestamp
// the end of the local transaction. NOTIFY is delivered only on commit. No
// customer bodies, identifiers or credentials leave the database.
func tracePublications(t *testing.T, ctx context.Context, db *pgx.Conn, schema string) {
	t.Helper()
	ns := pgx.Identifier{schema}.Sanitize()
	_, err := db.Exec(ctx, strings.ReplaceAll(`
LISTEN matrix_wan;
CREATE FUNCTION @.trace_delivery() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $timing$
DECLARE
 slot bigint;
 phase text;
 n bigint := 0;
BEGIN
 IF TG_TABLE_NAME = 'workspace' THEN
   SELECT applied INTO STRICT slot FROM @.ballot;
   n := (NEW.site_state->>'through')::bigint;
   phase := 'visible';
 ELSIF NEW.applied > OLD.applied THEN
   slot := NEW.applied;
   phase := 'applied';
 ELSIF NEW.committed > OLD.committed THEN
   slot := NEW.committed;
   phase := 'committed';
 ELSE
   RETURN NULL;
 END IF;
 PERFORM pg_notify('matrix_wan',concat_ws(' ',phase,slot,n,(extract(epoch FROM clock_timestamp())*1000000)::bigint));
 RETURN NULL;
END $timing$;
CREATE CONSTRAINT TRIGGER measure_journal AFTER UPDATE ON @.ballot
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION @.trace_delivery();
CREATE CONSTRAINT TRIGGER measure_delivery AFTER UPDATE OF site_state ON @.workspace
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION @.trace_delivery();`, "@", ns))
	if err != nil {
		t.Fatal("cannot observe publication", err)
	}
}

// Use the last durable log position of each published page. The first
// fixed lookup event is excluded. Do not infer event counts from log positions.
func publicationTimes(t *testing.T, ctx context.Context, db *pgx.Conn, role string, writes int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var committed, through, first, second int64
	starts, applied := map[int64]int64{}, map[int64]int64{}
	var delays, replay, delivery []int64
	var blocks [6][]int64
	var slow int
	var previousVisible, overlapUs int64
	var overlapped, slowOverlap int
	for through < int64(writes)+1 {
		msg, err := db.WaitForNotification(ctx)
		if err != nil {
			t.Fatal("missing committed timing", through, err)
		}
		var phase string
		var index, n, at int64
		if count, e := fmt.Sscan(msg.Payload, &phase, &index, &n, &at); e != nil || count != 4 || msg.Channel != "matrix_wan" || index <= 0 || at <= 0 {
			t.Fatal("invalid journal timing")
		}
		switch phase {
		case "committed":
			if index <= committed {
				t.Fatal("regressed journal timing")
			}
			for committed < index {
				committed++
				starts[committed] = at
			}
		case "applied":
			applied[index] = at
		case "visible":
			began, stored := starts[index], applied[index]
			if began <= 0 || stored < began || at < stored || n <= through || n > int64(writes)+1 {
				t.Fatal("invalid page timing", index, through, n)
			}
			if through > 0 {
				first += stored - began
				second += at - stored
				delays = append(delays, at-began)
				replay = append(replay, stored-began)
				delivery = append(delivery, at-stored)
				if at-began >= time.Second.Microseconds() {
					slow++
				}
				// The end of this page can commit while the previous
				// publication is still outstanding. Attribute only the
				// overlapping interval on the same database clock.
				if began < previousVisible {
					overlapped++
					overlapUs += previousVisible - began
					if at-began >= time.Second.Microseconds() {
						slowOverlap++
					}
				}
				if writes == wanSoakWrites {
					// Assign a page crossing a block boundary by its last
					// event, excluding the separate initial receipt.
					b := (n - 2) / int64(wanSoakWrites/len(blocks))
					blocks[b] = append(blocks[b], at-began)
				}
			} else if n != 1 {
				t.Fatal("missing initial page")
			}
			through, previousVisible = n, at
		default:
			t.Fatal("unknown journal timing")
		}
	}
	if len(delays) == 0 {
		t.Fatal("no measured publication")
	}
	slices.Sort(delays)
	slices.Sort(replay)
	slices.Sort(delivery)
	if writes == wanSoakWrites {
		for i, block := range blocks {
			if len(block) == 0 {
				t.Fatal("missing soak block", i)
			}
			slices.Sort(block)
			t.Logf("WAN block=%d site=%s pages=%d p50Us=%d p99Us=%d", i+1, role, len(block), block[len(block)/2], block[len(block)*99/100])
		}
	}
	t.Logf("WAN dispersion=%s p95Us=%d spreadUs=%d maxUs=%d slowPages=%d replayP99Us=%d deliveryP99Us=%d", role,
		delays[len(delays)*95/100], delays[len(delays)*99/100]-delays[len(delays)/2], delays[len(delays)-1], slow, replay[len(replay)*99/100], delivery[len(delivery)*99/100])
	t.Logf("WAN overlap=%s pages=%d slowPages=%d overlapUs=%d", role, overlapped, slowOverlap, overlapUs)
	t.Logf("WAN publication=%s pages=%d events=%d commitToApplyUs=%d applyToVisibleUs=%d totalP50Us=%d totalP99Us=%d", role, len(delays), writes, first, second, delays[len(delays)/2], delays[len(delays)*99/100])
}

func exerciseWANSite(t *testing.T, ctx context.Context, root string, team *serviceTeam, address url.URL, paas string, runtime managedProductRuntime) []string {
	type doc = map[string]any
	v, dir := readTopology(t)
	if v.Local == 3 {
		t.Fatal("driver cannot host data")
	}
	me := v.Hosts[v.Local]
	roles := []string{"primary", "standby", "edge"}
	role := roles[v.Local]
	work := t.TempDir()
	ops := siteControl(t, v, dir)
	db, e := pgx.Connect(ctx, address.String())
	if e != nil {
		t.Fatal("site database")
	}
	defer db.Close(ctx)
	password := testSecret()
	if _, e = db.Exec(ctx, "CREATE ROLE journal_runtime LOGIN PASSWORD '"+password+"'"); e != nil {
		t.Fatal("site runtime")
	}
	runtimeDB := address
	runtimeDB.User = url.UserPassword("journal_runtime", password)
	index := "matrix-" + sharedID("wan-index")[:24] + "-events"
	plan := doc{"revision": sharedID("wan-plan"), "tier": "professional", "retentionDays": 30, "maxPending": 4096, "eventsPerSecond": 4096, "maxEventBytes": 1024, "eventsPerDay": v.dailyLimit(), "concurrentQueries": 8, "maxExport": 0, "segmented": true, "eventsPerSegment": 512}
	contract := doc{"space": regionalSpace, "source": "contracts", "actions": []string{"contract.approved"}, "index": index, "plan": plan}
	var voters []doc
	for k, h := range v.Hosts[:3] {
		contract[roles[k]] = doc{"host": sharedID(roles[k]), "region": h.Zone}
		voters = append(voters, doc{"region": h.Zone, "address": h.IP + ":18301", "certificate": h.Peer})
	}
	contract["voters"] = voters
	peer, e := os.ReadFile(filepath.Join(dir, "peer.key"))
	if e != nil {
		t.Fatal("peer identity")
	}
	defer clear(peer)
	cfg := doc{"role": role, "contract": contract, "dsn": runtimeDB.String(), "peerKey": string(peer)}
	s := journalSite{role: role, dir: work, team: *team, db: db}
	keys := []string{password, string(peer)}
	if v.Local < 2 {
		s.search = openSearchTrial(t, ctx, team, paas, runtime)
		projection, deny, _, secret := regionalProjection(t, s.search, index)
		s.deny = deny
		keys = append(keys, secret...)
		cfg["projection"] = projection
		// Only the provider can set refresh cadence on this newly created
		// tenant index. The intake grant continues to allow create_doc only.
		s.search.native(t, "PUT", s.search.es, "/"+index+"/_settings", doc{"index": doc{"refresh_interval": "150ms"}})
		s.env = append(s.env, "MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS="+me.IP+":18302", "MATRIX_BUSINESS_AUDIT_TLS_CERT_FILE="+writeProtectedFile(t, work, "entry.crt", []byte(me.Entrance)), "MATRIX_BUSINESS_AUDIT_TLS_KEY_FILE="+filepath.Join(dir, "entry.key"))
	} else {
		s.team.stack = nil
	}
	for _, p := range append([]managedProductFixture{s.team.resource}, s.team.stack...) {
		service := strings.TrimPrefix(p.runtimeDirectory, "managed-")
		id := saashosting.Docker(t, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project="+localcontainer.ProjectName(p.tenantID, p.installationID), "--filter", "label=com.docker.compose.service="+service)
		if len(id) != 64 {
			t.Fatal("missing local resource")
		}
		s.containers = append(s.containers, id)
	}
	if v.Local < 2 && len(s.containers) != 4 {
		t.Fatal("missing shared ELK")
	}
	meter := buildAuthorityBinary(t, ctx, root, work, "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	binary := buildAuthorityBinary(t, ctx, root, work, "matrix-business-audit", "./app/service/businessaudit/cmd/matrix-business-audit")
	s.collect = ledgerAndELK(t, ctx, s.team, address, meter)
	t.Log("WAN prepared", role, me.Zone)
	var init siteCommand
	select {
	case init = <-ops:
	case <-ctx.Done():
		t.Fatal("driver absent")
	}
	if init.op != "/start" {
		t.Fatal("invalid start")
	}
	if v.Local < 2 {
		if len(init.value) != 64 {
			t.Fatal("invalid source")
		}
		keys = append(keys, string(init.value))
		cfg["credential"] = string(init.value)
		cfg["expiresAt"] = time.Now().Add(3 * time.Hour).UTC()
	} else if len(init.value) != 0 {
		t.Fatal("witness cannot ingest")
	}
	s.env = append(s.env, "MATRIX_BUSINESS_AUDIT_CONFIG_FILE="+writeProtectedFile(t, work, "private", encodeTrial(t, cfg)), "MATRIX_BUSINESS_AUDIT_POLICY_DIR="+work)
	setup := exec.CommandContext(ctx, binary, "provision-protection")
	setup.Env = append(slices.Clone(s.env), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE="+writeProtectedFile(t, work, "admin", []byte(address.String())))
	if e = setup.Run(); e != nil {
		t.Fatal("site provision", e)
	}
	fingerprint := exec.CommandContext(ctx, binary, "protection-route")
	fingerprint.Env = s.env
	data, e := fingerprint.Output()
	if e != nil || len(data) != 65 {
		t.Fatal("route fingerprint")
	}
	h := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
	schema := "audit_" + hex.EncodeToString(h[:12])
	if v.Local < 2 && v.Writes >= 1000000 {
		tracePublications(t, ctx, db, schema)
	}
	s.sample = s.collect()
	cmd := exec.CommandContext(ctx, binary, "protect")
	cmd.Env = s.env
	s.started = time.Now()
	s.app = startChildCommand(t, cmd)
	init.response <- bytes.TrimSpace(data)
	t.Log("WAN voter started", role, me.Zone)
	var resume func()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var measuring bool
	var started time.Time
	var initial hostReading
	var memory, samples, peak int64
	var gaps []int64
	for {
		var op siteCommand
		select {
		case op = <-ops:
		case <-tick.C:
			if measuring {
				current := readHost(t, s.app.command.Process.Pid)
				samples++
				memory += current.memory
				peak = max(peak, current.memory)
				// No probes of a deliberately paused database. The application
				// and OS counters still cover the full outage.
				if resume == nil {
					var gap int64
					if err := db.QueryRow(ctx, "SELECT committed-applied FROM "+schema+".ballot").Scan(&gap); err != nil || gap < 0 {
						t.Fatal("invalid replay gap", err)
					}
					gaps = append(gaps, gap)
				}
			}
			continue
		case <-ctx.Done():
			t.Fatal("trial timed out")
		}
		if op.op == "/abort" {
			op.response <- []byte("stopping")
			if v.Local == 1 {
				// Distinguish replication lag from an unavailable ingress.
				// Report cursors only, after the driver stopped measuring.
				probe, stop := context.WithTimeout(ctx, time.Second)
				var committed, applied, visible int64
				err := db.QueryRow(probe, "SELECT committed,applied,(site_state->>'through')::bigint FROM "+schema+".ballot,"+schema+".workspace").Scan(&committed, &applied, &visible)
				stop()
				if err == nil {
					t.Logf("WAN standby committed=%d applied=%d visibleEvents=%d", committed, applied, visible)
				}
			}
			t.Fatal("driver aborted the run")
		}
		if op.op != "/finish" {
			assertAuthorityProcessRunning(t, role, s.app)
		}
		switch op.op {
		case "/measure":
			if v.Local > 1 || !started.IsZero() {
				t.Fatal("invalid meter start")
			}
			started = time.Now()
			initial = readHost(t, s.app.command.Process.Pid)
			measuring = true
		case "/measured":
			if !measuring || samples == 0 || len(gaps) == 0 {
				t.Fatal("missing host samples")
			}
			measuring = false
			end := readHost(t, s.app.command.Process.Pid)
			total := end.total - initial.total
			if total <= 0 || end.busy <= initial.busy || end.app <= initial.app || end.ram != initial.ram {
				t.Fatal("discontinuous host counters")
			}
			slices.Sort(gaps)
			t.Logf("WAN hostStats=%s spanMs=%d samples=%d cpuTicks=%d busyTicks=%d appTicks=%d memoryKB=%d peakKB=%d ramKB=%d gapSamples=%d gapP99=%d gapMax=%d", role, time.Since(started).Milliseconds(), samples, total, end.busy-initial.busy, end.app-initial.app, memory/samples, peak, end.ram, len(gaps), gaps[len(gaps)*99/100], gaps[len(gaps)-1])
		case "/entrance":
			if resume != nil || v.Local != 0 {
				t.Fatal("invalid entrance loss")
			}
			// Drop only application traffic from the independent load generator.
			// Other entrances and the mTLS voting path stay up.
			change := func(action string) {
				if e := exec.CommandContext(ctx, "sudo", "iptables", action, "INPUT", "-i", "mxha", "-s", v.Hosts[3].IP, "-p", "tcp", "--dport", "18302", "-j", "DROP").Run(); e != nil {
					t.Fatal("entrance fault", e)
				}
			}
			change("-I")
			resume = sync.OnceFunc(func() { change("-D") })
			t.Cleanup(resume)
		case "/site":
			if resume != nil {
				t.Fatal("duplicate outage")
			}
			resume = s.fault(t, true)
		case "/restore":
			if resume == nil {
				t.Fatal("unexpected restore")
			}
			resume()
			resume = nil
		case "/proof":
			seq, err := strconv.Atoi(string(op.value))
			if err != nil || seq <= 0 {
				t.Fatal("proof cursor")
			}
			var digest string
			if err = db.QueryRow(ctx, "SELECT digest FROM "+schema+".evidence,"+schema+".workspace WHERE seq=$1 AND (site_state->>'through')::bigint>=seq", seq).Scan(&digest); err != nil {
				t.Fatal("missing acknowledged prefix", seq, err)
			}
			op.response <- []byte(digest)
			continue
		case "/check":
			if resume != nil {
				t.Fatal("unrecovered site")
			}
			awaitRegional(t, s.app, func() bool { _, n, _ := recoveryProgress(t, ctx, db); return n == v.Writes+1 })
			verifyRegionalLedger(t, ctx, db, v.Writes+1)
			rows, err := db.Query(ctx, "SELECT seq,event_id,digest FROM "+schema+".evidence ORDER BY seq")
			if err != nil {
				t.Fatal("ledger scan", err)
			}
			sum := sha256.New()
			n := 0
			for rows.Next() {
				var seq int
				var id, digest string
				if rows.Scan(&seq, &id, &digest) != nil || seq != n+1 {
					t.Fatal("chain gap")
				}
				n++
				fmt.Fprintf(sum, "%d/%s/%s\n", seq, id, digest)
			}
			if rows.Err() != nil || n != v.Writes+1 {
				t.Fatal("ledger length", n)
			}
			if v.Local < 2 {
				if v.Writes >= 1000000 {
					publicationTimes(t, ctx, db, role, v.Writes)
				}
				s.deny()
				var count struct{ Count int }
				if json.Unmarshal(s.search.native(t, "GET", s.search.es, "/"+index+"/_count", nil), &count) != nil || count.Count != n {
					t.Fatal("index divergence", count.Count, n)
				}
			}
			t.Logf("WAN verified role=%s region=%s count=%d", role, me.Zone, n)
			op.response <- sum.Sum(nil)
			continue
		case "/usage":
			end := s.collect()
			if e = s.app.command.Process.Signal(os.Interrupt); e != nil {
				t.Fatal(e)
			}
			_ = s.app.wait(12 * time.Second)
			if !s.app.exited {
				t.Fatal("stop timeout")
			}
			captures := regexp.MustCompile("outboundBytes=([0-9]+) tlsBytes=([0-9]+)").FindStringSubmatch(s.app.output())
			if len(captures) != 3 {
				t.Fatal("missing peer bytes")
			}
			sent, _ := strconv.ParseInt(captures[2], 10, 64)
			if sent <= 0 {
				t.Fatal("network sample")
			}
			recordRegional(t, work, role, s.team, s.sample, end, s.app, s.started, sent)
			body, err := os.ReadFile(filepath.Join(work, "usage.json"))
			if err != nil {
				t.Fatal("usage")
			}
			op.response <- body
			continue
		case "/finish":
			op.response <- []byte("ok")
			time.Sleep(300 * time.Millisecond)
			return keys
		default:
			t.Fatal("invalid operation")
		}
		t.Log("WAN fault", role, op.op)
		op.response <- []byte("ok")
	}
}

// TestRegionalProducers runs on the fourth host. The clock, workload,
// fault boundaries and confirmation ledger are independent of both sites.
func TestRegionalProducers(t *testing.T) {
	if os.Getenv("MATRIX_AUDIT_WAN_DIR") == "" {
		t.Skip("requires four isolated regional hosts")
	}
	v, dir := readTopology(t)
	if v.Local != 3 {
		t.Skip("data site")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Minute)
	defer cancel()
	root := repositoryRoot(t)
	work := t.TempDir()
	token := testSecret()
	sites := [2]string{"https://" + v.Hosts[0].IP + ":18302", "https://" + v.Hosts[1].IP + ":18302"}
	trust := wanRoots(t, v.Hosts[0].Entrance, v.Hosts[1].Entrance)
	control := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: wanRoots(t, v.Hosts[0].Control, v.Hosts[1].Control, v.Hosts[2].Control), Certificates: []tls.Certificate{wanIdentity(t, dir, "control", v.Hosts[3].Control)}}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 12 * time.Minute}
	defer control.CloseIdleConnections()
	var running [3]bool
	defer func() {
		// A failed driver must not strand healthy test hosts until the job timeout.
		for i, active := range running {
			if !active {
				continue
			}
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			req, _ := http.NewRequestWithContext(cleanup, "POST", "https://"+v.Hosts[i].IP+":18303/abort", nil)
			if res, err := control.Do(req); err == nil {
				res.Body.Close()
			}
			stop()
		}
	}()
	call := func(site int, op, value string) []byte {
		endpoint := "https://" + v.Hosts[site].IP + ":18303/" + op
		deadline := time.Now().Add(12 * time.Minute)
		for {
			req, _ := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(value))
			res, e := control.Do(req)
			if e != nil {
				if op == "start" && time.Now().Before(deadline) && ctx.Err() == nil && strings.Contains(e.Error(), "connection refused") {
					time.Sleep(time.Second)
					continue
				}
				t.Fatal("site control", site, op, e)
			}
			raw, e := io.ReadAll(io.LimitReader(res.Body, 65536))
			res.Body.Close()
			if e != nil || res.StatusCode != 200 || len(raw) == 0 {
				t.Fatal("site reply", site, op, res.StatusCode, e)
			}
			return raw
		}
	}
	var route string
	for i := range 3 {
		auth := token
		if i == 2 {
			auth = ""
		}
		key := string(call(i, "start", auth))
		running[i] = true
		if len(key) != 64 || i > 0 && key != route {
			t.Fatal("different contract")
		}
		route = key
	}
	regionalQuote(t, ctx, root, work, route)
	producer, err := client.New(ctx, sites, trust, token)
	if err != nil {
		t.Fatal(err)
	}
	awaitRegional(t, nil, func() bool { return producer.Active() == sites[0] })
	api := trialAPI{endpoint: sites[0], client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}}, Timeout: 4 * time.Second}}
	defer api.client.CloseIdleConnections()
	api.call(t, testSecret(), "usage", nil, 403)
	sub := auditSubscriber{source: token, space: regionalSpace, revision: sharedID("wan-plan"), tier: "professional", index: "matrix-" + sharedID("wan-index")[:24] + "-events", capacity: v.dailyLimit()}
	api.pulse(t, sub, 1)
	initial := api.call(t, token, "receipts/event-001", nil, 200)
	for _, site := range sites {
		api.endpoint = site
		awaitRegional(t, nil, func() bool {
			req, _ := http.NewRequestWithContext(ctx, "GET", site+"/v1/receipts/event-001", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			r, e := api.client.Do(req)
			if e != nil {
				return false
			}
			defer r.Body.Close()
			b, e := io.ReadAll(r.Body)
			return e == nil && r.StatusCode == 200 && bytes.Equal(initial, b)
		})
	}
	expected := regionalTraffic(t, ctx, v.Writes, producer, sites, initial, call)
	usage, e := producer.Usage(ctx)
	var measured struct {
		ConfirmedThrough int
		SourceSequence   int
		Pending          int
	}
	if e != nil || usage.Status != 200 || json.Unmarshal(usage.Body, &measured) != nil || measured.ConfirmedThrough != v.Writes+1 || measured.SourceSequence != v.Writes+1 || measured.Pending != 0 {
		t.Fatal("incorrect delivered sequence", measured, e)
	}
	for i := range 3 {
		if !bytes.Equal(call(i, "check", ""), expected) {
			t.Fatal("acknowledgement ledger mismatch", i)
		}
	}
	for i, role := range []string{"primary", "standby", "edge"} {
		b := call(i, "usage", "")
		writeProtectedFile(t, work, role+"-usage.json", b)
		call(i, "finish", "")
		running[i] = false
	}
	billJournal(t, ctx, work, route)
}

func regionalTraffic(t *testing.T, parent context.Context, writes int, producer *client.Client, sites [2]string, initial []byte, control func(int, string, string) []byte) []byte {
	const concurrency = 1000
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	type confirmation struct {
		protectionReceipt
		began, issued, received time.Time
		elapsed                 int64
		attempts                int
		endpoint                string
	}
	out := make(chan confirmation, concurrency*4)
	bad := make(chan string, concurrency+1)
	var readOK, readErrors, readRetries, recentReads atomic.Int64
	var recent atomic.Pointer[protectionReceipt]
	type readSample struct {
		start, end time.Time
		extra      int
	}
	var queries []readSample
	var longestRead time.Duration
	var first protectionReceipt
	if json.Unmarshal(initial, &first) != nil || first.Sequence != 1 {
		t.Fatal("invalid initial receipt")
	}
	completions := make([]protectionReceipt, writes+2)
	completions[1] = first
	var timings, steady []int64
	var opened time.Time
	var duration time.Duration
	var extraAttempts int
	if writes >= 1000000 {
		for site := range 2 {
			control(site, "measure", "")
		}
	}
	start := time.Now()
	workers.Go(func() {
		tick := time.NewTicker(30 * time.Millisecond)
		defer tick.Stop()
		prev := -2
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				site := slices.Index(sites[:], producer.Active())
				if site != prev {
					t.Logf("WAN active=%d elapsedMs=%d", site, time.Since(start).Milliseconds())
					prev = site
				}
			}
		}
	})
	workers.Go(func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			target := &first
			if latest := recent.Load(); latest != nil && readOK.Load()%2 == 1 {
				target = latest
			}
			started := time.Now()
			r, e := producer.Receipt(ctx, target.EventID)
			finished := time.Now()
			if ctx.Err() != nil {
				return
			}
			longestRead = max(longestRead, finished.Sub(started))
			queries = append(queries, readSample{started, finished, r.Attempts - 1})
			if r.Attempts > 1 {
				readRetries.Add(int64(r.Attempts - 1))
			}
			var actual protectionReceipt
			if e != nil || r.Status != 200 || json.Unmarshal(r.Body, &actual) != nil || actual != *target || (target == &first && !bytes.Equal(r.Body, initial)) {
				readErrors.Add(1)
				bad <- fmt.Sprintf("query failure status=%d attempts=%d", r.Status, r.Attempts)
				return
			}
			if target != &first {
				recentReads.Add(1)
			}
			readOK.Add(1)
		}
	})
	for k := range concurrency {
		workers.Go(func() {
			for i := k; i < writes; i += concurrency {
				id := fmt.Sprintf("approval-%07d", i)
				payload, _ := json.Marshal(map[string]string{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actorRef": "clerk", "action": "contract.approved", "targetRef": "invoice", "outcome": "success", "correlationId": id})
				began := time.Now()
				r, e := producer.Submit(ctx, payload)
				at := time.Now()
				var a protectionReceipt
				if e != nil || r.Status != 200 || json.Unmarshal(r.Body, &a) != nil || a.Workspace != regionalSpace || a.EventID != id || len(a.Digest) != 64 || a.Sequence <= 1 || a.Sequence > writes+1 {
					bad <- fmt.Sprintf("write failure status=%d attempts=%d event=%d err=%v", r.Status, r.Attempts, i, e)
					return
				}
				select {
				case <-ctx.Done():
					return
				case out <- confirmation{a, began, r.Attempted, at, at.Sub(began).Microseconds(), r.Attempts, r.Endpoint}:
				}
			}
		})
	}
	type fault struct {
		name                         string
		after                        int
		lost, first, fresh, restored time.Time
		prior                        int
		during                       int
		writes, pending, freshCalls  []int64
		extra, affected, maxAttempts int
	}
	events := []fault{{name: "entrance", after: writes / 12}, {name: "site", after: writes * 5 / 12}, {name: "combined", after: writes * 3 / 4}}
	wantSteady := 550000
	if writes == wanSoakWrites {
		wantSteady = 2 * (550000 + 100000)
		events = nil
		for _, offset := range []int{0, wanCycle} {
			events = append(events,
				fault{name: "entrance", after: offset + 83333},
				fault{name: "site", after: offset + 416666},
				fault{name: "combined", after: offset + 750000},
				fault{name: "combined", after: offset + 1000000})
		}
	}
	stage, retries, head := 0, 0, 1
	ok := 0
	for ok < writes {
		select {
		case <-ctx.Done():
			t.Fatal("test timeout", ok)
		case msg := <-bad:
			t.Fatal(msg, ok)
		case r := <-out:
			if completions[r.Sequence].Sequence != 0 {
				t.Fatal("duplicate acknowledgement", r.Sequence)
			}
			completions[r.Sequence] = r.protectionReceipt
			ok++
			if r.Sequence > head {
				head = r.Sequence
				recent.Store(&completions[head])
			}
			retries += r.attempts - 1
			timings = append(timings, r.elapsed)
			// Fixed completion ranges, chosen before the run. All calls
			// including failures, transitions and drain still count globally.
			if writes >= 1000000 {
				if !opened.IsZero() {
					steady = append(steady, r.elapsed)
					extraAttempts += r.attempts - 1
				}
				switch ok % wanCycle {
				case 150000, 500000, 800000, 1050000:
					opened = time.Now()
				case 350000, 700000, 950000, 1150000:
					duration += time.Since(opened)
					opened = time.Time{}
				}
			}
			// Count business calls overlapping the same ten-second interval
			// in each run. Keep their full latency, including the queue,
			// even if the acknowledgement came after the interval closed.
			for i := range events {
				f := &events[i]
				if f.lost.IsZero() || r.received.Before(f.lost) || !r.began.Before(f.lost.Add(10*time.Second)) {
					continue
				}
				f.writes = append(f.writes, r.elapsed)
				if r.began.Before(f.lost) {
					f.pending = append(f.pending, r.elapsed)
				} else {
					f.freshCalls = append(f.freshCalls, r.elapsed)
				}
				if r.attempts > 1 {
					f.affected++
					f.extra += r.attempts - 1
				}
				f.maxAttempts = max(f.maxAttempts, r.attempts)
			}
			if ok%25000 == 0 || ok == 1000 || ok%5000 == 0 && writes < 100000 {
				t.Logf("WAN accepted=%d elapsed=%.2f attemptsBeyondFirst=%d reads=%d", ok, time.Since(start).Seconds(), retries, readOK.Load())
			}
			if stage == len(events) {
				continue
			}
			f := &events[stage]
			if f.lost.IsZero() && ok >= f.after && r.endpoint == sites[0] {
				f.prior = head
				f.lost = time.Now()
				if f.name == "site" {
					control(0, "site", "")
				} else {
					control(0, "entrance", "")
					if f.name == "combined" {
						control(2, "site", "")
					}
				}
				t.Log("WAN injected", f.name, ok)
				continue
			}
			if f.lost.IsZero() {
				continue
			}
			if f.restored.IsZero() && r.endpoint == sites[1] && r.issued.After(f.lost) {
				if f.first.IsZero() {
					t.Logf("WAN first=%s attemptStartMs=%d confirmationMs=%d attemptCount=%d", f.name, r.issued.Sub(f.lost).Milliseconds(), r.received.Sub(r.issued).Milliseconds(), r.attempts)
				}
				if f.first.IsZero() || r.received.Before(f.first) {
					f.first = r.received
				}
				if r.began.After(f.lost) && (f.fresh.IsZero() || r.received.Before(f.fresh)) {
					f.fresh = r.received
				}
				f.during++
				if !f.fresh.IsZero() && f.during >= 500 && time.Since(f.lost) >= 2200*time.Millisecond {
					// The prefix hash covers all events through the highest observed
					// sequence. Compare before allowing either failed component to return.
					if !bytes.Equal(control(1, "proof", strconv.Itoa(f.prior)), []byte(completions[f.prior].Digest)) {
						t.Fatal("offline proof", f.prior)
					}
					f.restored = time.Now()
					control(0, "restore", "")
					if f.name == "combined" {
						control(2, "restore", "")
					}
				}
			} else if !f.restored.IsZero() && r.endpoint == sites[0] && r.began.After(f.restored) {
				// Retries of an old request cannot satisfy the new write objective.
				rto, back := f.fresh.Sub(f.lost), r.received.Sub(f.restored)
				t.Logf("WAN fault=%s through=%d offlineWrites=%d retryOrFreshMs=%d rtoMs=%d returnMs=%d rpoMissing=0", f.name, f.prior, f.during, f.first.Sub(f.lost).Milliseconds(), rto.Milliseconds(), back.Milliseconds())
				if rto <= 0 || rto >= 5*time.Second || back <= 0 || back >= 10*time.Second {
					t.Error("recovery objective missed", f.name)
				}
				stage++
			}
		}
	}
	elapsed := time.Since(start)
	cancel()
	workers.Wait()
	if writes >= 1000000 {
		for site := range 2 {
			control(site, "measured", "")
		}
		if len(steady) != wantSteady || !opened.IsZero() || duration <= 0 {
			t.Fatal("incomplete steady ranges")
		}
		slices.Sort(steady)
		t.Logf("WAN steady=%d elapsedMs=%d p99Ms=%d retries=%d", len(steady), duration.Milliseconds(), steady[len(steady)*99/100]/1000, extraAttempts)
	}
	if stage != len(events) || readErrors.Load() != 0 || recentReads.Load() == 0 {
		t.Fatal("unfinished failure sequence", stage)
	}
	for _, f := range events {
		var reads []int64
		extra := 0
		for _, q := range queries {
			if q.end.Before(f.lost) || !q.start.Before(f.lost.Add(10*time.Second)) {
				continue
			}
			reads = append(reads, q.end.Sub(q.start).Microseconds())
			extra += q.extra
		}
		if len(reads) == 0 || len(f.writes) == 0 || len(f.pending) == 0 || len(f.freshCalls) == 0 {
			t.Fatal("missing fault samples", f.name)
		}
		p99 := func(times []int64) int64 {
			slices.Sort(times)
			return times[len(times)*99/100] / 1000
		}
		t.Logf("WAN window=%s calls=%d p99Ms=%d worstMs=%d pending=%d pendingP99Ms=%d retried=%d retries=%d maxAttempts=%d queries=%d readP99Ms=%d readMaxMs=%d readRetries=%d after=%d freshCalls=%d freshP99Ms=%d",
			f.name, len(f.writes), p99(f.writes), slices.Max(f.writes)/1000, len(f.pending), p99(f.pending), f.affected, f.extra, f.maxAttempts,
			len(reads), p99(reads), slices.Max(reads)/1000, extra, f.after, len(f.freshCalls), p99(f.freshCalls))
	}
	slices.Sort(timings)
	t.Logf("WAN latestQueries=%d maxQueryMs=%d", recentReads.Load(), longestRead.Milliseconds())
	t.Logf("WAN clients=%d writes=%d elapsedMs=%d p99Ms=%d retries=%d queries=%d readRetries=%d failures=%d", concurrency, writes, elapsed.Milliseconds(), timings[len(timings)*99/100]/1000, retries, readOK.Load(), readRetries.Load(), readErrors.Load())
	sum := sha256.New()
	for i, r := range completions[1:] {
		if r.Sequence != i+1 {
			t.Fatal("receipt gap", i)
		}
		fmt.Fprintf(sum, "%d/%s/%s\n", r.Sequence, r.EventID, r.Digest)
	}
	return sum.Sum(nil)
}
