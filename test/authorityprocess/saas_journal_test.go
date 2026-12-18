package authorityprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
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
	"github.com/xiak/matrix/test/saashosting"
)

const journalLongWrites = 48 * protectedClients

type journalSite struct {
	outbound                     atomic.Int64
	role, dir, listener, private string
	env                          []string
	db                           *pgx.Conn
	team                         serviceTeam
	search                       trialSearch
	deny                         func()
	collect                      func() regionalSnapshot
	sample                       regionalSnapshot
	app                          *childProcess
	started                      time.Time
	containers                   []string
}

// TCP relays never terminate peer TLS. Both directions incur a 20 ms
// forwarding delay per read, including elections, retransmits and catch-up.
func delayingLink(t *testing.T, destination string) string {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	pump := func(to, from net.Conn) {
		defer to.Close()
		defer from.Close()
		buf := make([]byte, 128<<10)
		for {
			n, e := from.Read(buf)
			if n > 0 {
				time.Sleep(20 * time.Millisecond)
				if _, err := to.Write(buf[:n]); err != nil {
					return
				}
			}
			if e != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				r, e := net.DialTimeout("tcp", destination, time.Second)
				if e != nil {
					c.Close()
					return
				}
				go pump(c, r)
				pump(r, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// Preserve the existing file transport for the matched full-prefix run.
func localMail(ctx context.Context, from, to string, sent *atomic.Int64) {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return
	}
	defer ln.Close()
	// Only encrypted payloads cross the socket. Account for each write,
	// including attempts for which the receiving side could not prove delivery.
	relay := func(path, dst string) bool {
		raw, e := os.ReadFile(path)
		if e != nil {
			return false
		}
		out, e := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if e != nil {
			return false
		}
		defer out.Close()
		in, e := ln.Accept()
		if e != nil {
			return false
		}
		defer in.Close()
		deadline := time.Now().Add(3 * time.Second)
		_ = in.SetReadDeadline(deadline)
		_ = out.SetWriteDeadline(deadline)
		done := make(chan error, 1)
		go func() { n, e := out.Write(raw); sent.Add(int64(n)); done <- e }()
		data := make([]byte, len(raw))
		_, e = io.ReadFull(in, data)
		if <-done != nil || e != nil || !bytes.Equal(data, raw) {
			return false
		}
		return os.WriteFile(dst+".part", data, 0600) == nil && os.Rename(dst+".part", dst) == nil
	}
	for ctx.Err() == nil {
		entries, _ := os.ReadDir(filepath.Join(from, "out"))
		for _, f := range entries {
			if !strings.HasSuffix(f.Name(), ".batch") && !strings.HasSuffix(f.Name(), ".proof") {
				continue
			}
			dst := filepath.Join(to, "in", f.Name())
			if _, e := os.Stat(dst); !os.IsNotExist(e) {
				continue
			}
			time.Sleep(20 * time.Millisecond)
			if !relay(filepath.Join(from, "out", f.Name()), dst) {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (j *journalSite) fault(t *testing.T, whole bool) func() {
	pid := strconv.Itoa(j.app.command.Process.Pid)
	if err := exec.Command("kill", "-STOP", pid).Run(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	resume := func() {
		once.Do(func() {
			if whole {
				saashosting.Docker(t, append([]string{"unpause"}, j.containers...)...)
			}
			if e := exec.Command("kill", "-CONT", pid).Run(); e != nil {
				t.Error(e)
			}
		})
	}
	t.Cleanup(resume)
	if whole {
		saashosting.Docker(t, append([]string{"pause"}, j.containers...)...)
		for _, id := range j.containers {
			if saashosting.Docker(t, "inspect", "--format", "{{.State.Paused}}", id) != "true" {
				t.Fatal("fault missed a resource")
			}
		}
	}
	return resume
}

func exerciseJournalSites(t *testing.T, ctx context.Context, root, mode string, teams []serviceTeam, db url.URL, paas string, runtime managedProductRuntime) []string {
	type doc = map[string]any
	if mode != "baseline" && mode != "compare" && mode != "extended" {
		t.Fatal("unknown site study")
	}
	old := mode == "baseline"
	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	dir := t.TempDir()
	binary := buildAuthorityBinary(t, ctx, root, dir, "matrix-business-audit", "./app/service/businessaudit/cmd/matrix-business-audit")
	meter := buildAuthorityBinary(t, ctx, root, dir, "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	sites := []journalSite{{role: "primary"}, {role: "standby"}, {role: "edge"}}
	index := "matrix-" + sharedID("segment-index")[:24] + "-events"
	rev := sharedID("stream")
	token := testSecret()
	secrets := []string{token}
	writes := protectedWrites
	if mode == "extended" {
		writes = journalLongWrites
	}
	capacity := 4096
	if !old {
		capacity = 32768
	}
	plan := doc{"revision": rev, "tier": "professional", "maxPending": 4096, "retentionDays": 30, "eventsPerDay": capacity, "eventsPerSecond": 1024, "concurrentQueries": 8, "maxExport": 0, "maxEventBytes": 1024, "segmented": !old}
	contract := doc{"space": regionalSpace, "source": "contracts", "actions": []string{"contract.approved"}, "index": index, "plan": plan}
	keys := []string{testSecret(), testSecret()}
	secrets = append(secrets, keys...)
	var voters []doc
	for i := range sites {
		s := &sites[i]
		s.dir = t.TempDir()
		s.team = teams[i]
		region := s.role + "-zone"
		contract[s.role] = doc{"host": sharedID(s.role), "region": region}
		if !old {
			cert, private, _ := trialCertificate(t, true)
			s.private = string(private)
			s.listener = freeAddress(t)
			voters = append(voters, doc{"region": region, "address": delayingLink(t, s.listener), "certificate": string(cert)})
		}
	}
	if old {
		contract["policy"] = doc{"silenceSeconds": 26, "stabilitySeconds": 30}
	} else {
		contract["voters"] = voters
	}
	cert, key, trust := trialTLS(t)
	pemFile := writeProtectedFile(t, dir, "listener.pem", append(slices.Clone(cert), key...))
	certFile := writeProtectedFile(t, dir, "listener.crt", cert)
	keyFile := writeProtectedFile(t, dir, "listener.key", key)
	front := freeAddress(t)
	var route string
	var backends []string
	for i := range sites {
		s := &sites[i]
		admin := db
		admin.Host = *s.team.installation.Endpoint
		admin.User = url.UserPassword("matrix_service", string(s.team.password))
		c, e := pgx.Connect(ctx, admin.String())
		if e != nil {
			t.Fatal("journal database")
		}
		s.db = c
		t.Cleanup(func() { _ = c.Close(context.Background()) })
		password := testSecret()
		secrets = append(secrets, password)
		if _, e = c.Exec(ctx, "CREATE ROLE journal_runtime LOGIN PASSWORD '"+password+"'"); e != nil {
			t.Fatal("site role")
		}
		addr := admin
		addr.User = url.UserPassword("journal_runtime", password)
		cfg := doc{"role": s.role, "contract": contract, "dsn": addr.String()}
		if i < 2 {
			s.search = openSearchTrial(t, ctx, &s.team, paas, runtime)
			projection, deny, _, protected := regionalProjection(t, s.search, index)
			s.deny = deny
			secrets = append(secrets, protected...)
			cfg["projection"] = projection
		} else {
			s.team.stack = nil
		}
		if (i < 2) != old {
			cfg["credential"] = token
			cfg["expiresAt"] = time.Now().Add(time.Hour).UTC()
			listen := freeAddress(t)
			backends = append(backends, listen)
			s.env = append(s.env, "MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS="+listen, "MATRIX_BUSINESS_AUDIT_TLS_CERT_FILE="+certFile, "MATRIX_BUSINESS_AUDIT_TLS_KEY_FILE="+keyFile)
		}
		if old {
			var links []doc
			for k := range 2 {
				if i != 2 && i != k {
					continue
				}
				peer := sites[k].role
				linkdir := filepath.Join(s.dir, peer)
				for _, side := range []string{"in", "out"} {
					if e := os.MkdirAll(filepath.Join(linkdir, side), 0700); e != nil {
						t.Fatal(e)
					}
				}
				links = append(links, doc{"from": contract["edge"], "to": contract[peer], "directory": linkdir, "key": keys[k]})
				if i == 2 {
					other := filepath.Join(sites[k].dir, peer)
					go localMail(ctx, linkdir, other, &s.outbound)
					go localMail(ctx, other, linkdir, &sites[k].outbound)
				}
			}
			cfg["links"] = links
		} else {
			cfg["peerKey"] = s.private
			s.env = append(s.env, "MATRIX_BUSINESS_AUDIT_PEER_LISTEN="+s.listener)
		}
		for _, p := range append([]managedProductFixture{s.team.resource}, s.team.stack...) {
			service := strings.TrimPrefix(p.runtimeDirectory, "managed-")
			id := saashosting.Docker(t, "ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project="+localcontainer.ProjectName(p.tenantID, p.installationID), "--filter", "label=com.docker.compose.service="+service)
			if len(id) != 64 {
				t.Fatal("missing protected component")
			}
			s.containers = append(s.containers, id)
		}
		if i < 2 && len(s.containers) != 4 {
			t.Fatal("PG and full shared ELK required")
		}
		s.collect = ledgerAndELK(t, ctx, s.team, admin, meter)
		s.env = append(s.env, "MATRIX_BUSINESS_AUDIT_CONFIG_FILE="+writeProtectedFile(t, s.dir, "private", encodeTrial(t, cfg)), "MATRIX_BUSINESS_AUDIT_POLICY_DIR="+s.dir)
		setup := exec.CommandContext(ctx, binary, "provision-protection")
		setup.Env = append(slices.Clone(s.env), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE="+writeProtectedFile(t, s.dir, "admin", []byte(admin.String())))
		if err := setup.Run(); err != nil {
			t.Fatal("provision", s.role, err)
		}
		fingerprint := exec.CommandContext(ctx, binary, "protection-route")
		fingerprint.Env = s.env
		data, e := fingerprint.Output()
		if e != nil || len(data) != 65 || i > 0 && route != strings.TrimSpace(string(data)) {
			t.Fatal("binding", s.role)
		}
		route = strings.TrimSpace(string(data))
	}
	regionalQuote(t, ctx, root, dir, route)
	for i := range sites {
		sites[i].sample = sites[i].collect()
	}
	for i := range sites {
		s := &sites[i]
		cmd := exec.CommandContext(ctx, binary, "protect")
		cmd.Env = s.env
		s.started = time.Now()
		s.app = startChildCommand(t, cmd)
	}
	var servers strings.Builder
	for k, addr := range backends {
		if old {
			// Existing clients use the stable single entrance during site takeover,
			// including for reads while it has no healthy writer.
			fmt.Fprintf(&servers, "  server s%d %s ssl verify required ca-file %s\n", k, addr, certFile)
			continue
		}
		backup := ""
		if k > 0 {
			backup = " backup"
		}
		fmt.Fprintf(&servers, "  server s%d %s check inter 250ms fall 2 rise 3 on-marked-down shutdown-sessions ssl verify required ca-file %s%s\n", k, addr, certFile, backup)
	}
	config := fmt.Sprintf("global\n  maxconn 2048\ndefaults\n  mode http\n  timeout connect 700ms\n  timeout check 700ms\n  timeout client 40s\n  timeout server 35s\nfrontend intake\n  bind %s ssl crt %s ssl-min-ver TLSv1.3\n  default_backend sites\nbackend sites\n  option httpchk GET /ready\n  http-check expect status 204\n  http-response set-header X-Study-Site %%[srv_name]\n%s", front, pemFile, servers.String())
	balancer := startChildCommand(t, exec.CommandContext(ctx, "haproxy", "-db", "-f", writeProtectedFile(t, dir, "proxy.cfg", []byte(config))))
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13}, MaxIdleConns: 320, MaxIdleConnsPerHost: 256}
	defer transport.CloseIdleConnections()
	api := trialAPI{endpoint: "https://" + front, client: &http.Client{Transport: transport, Timeout: 32 * time.Second}}
	ready := func(addr string) bool {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/ready", nil)
		r, e := api.client.Do(req)
		if e != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 204
	}
	awaitRegional(t, balancer, func() bool {
		for i := range sites {
			assertAuthorityProcessRunning(t, sites[i].role, sites[i].app)
		}
		for _, addr := range backends {
			if !ready(addr) {
				return false
			}
		}
		return ready(front)
	})
	v := auditSubscriber{source: token, space: regionalSpace, revision: rev, tier: "professional", index: index, capacity: capacity}
	api.call(t, testSecret(), "usage", nil, 403)
	api.pulse(t, v, 1)
	t.Log("JOURNAL sites ready", mode)
	if old {
		marker := map[string]string{}
		var resume func()
		signal := func(name string, _ []byte) {
			if name == "inject" {
				marker["primary-lost"] = time.Now().UTC().Format(time.RFC3339Nano)
				resume = sites[0].fault(t, true)
			}
			if name == "restore" {
				resume()
				marker["primary-restored"] = time.Now().UTC().Format(time.RFC3339Nano)
			}
		}
		runProtectedLoad(t, ctx, sites[2].db, api, token, signal, func(k string) bool { return marker[k] != "" }, func(k string) string { return marker[k] })
	} else {
		journalTraffic(t, ctx, api, token, sites, writes)
	}
	api.auditUsage(t, v, writes+1)
	var digests []string
	for i := range sites {
		s := &sites[i]
		awaitRegional(t, s.app, func() bool { _, n, _ := recoveryProgress(t, ctx, s.db); return n == writes+1 })
		verifyRegionalLedger(t, ctx, s.db, writes+1)
		_, _, digest := recoveryProgress(t, ctx, s.db)
		if i > 0 && digest != digests[0] {
			t.Fatal("different retained history")
		}
		digests = append(digests, digest)
		if i < 2 {
			s.deny()
			var count struct{ Count int }
			if json.Unmarshal(s.search.native(t, "GET", s.search.es, "/"+index+"/_count", nil), &count) != nil || count.Count != writes+1 {
				t.Fatal("index totals", s.role, count.Count)
			}
		}
		t.Logf("JOURNAL verified site=%s count=%d", s.role, writes+1)
	}
	for i := range sites {
		s := &sites[i]
		end := s.collect()
		var sent int64
		if old {
			sent = s.outbound.Load()
			if sent <= 0 {
				t.Fatal("no encrypted TCP transfer")
			}
			t.Logf("JOURNAL traffic site=%s sealed=%d", s.role, sent)
		} else {
			if e := s.app.command.Process.Signal(os.Interrupt); e != nil {
				t.Fatal(e)
			}
			_ = s.app.wait(12 * time.Second)
			if !s.app.exited {
				t.Fatal("meter timeout")
			}
			captures := regexp.MustCompile("outboundBytes=([0-9]+) tlsBytes=([0-9]+)").FindStringSubmatch(s.app.output())
			if len(captures) != 3 {
				t.Fatal("missing sender traffic", s.role)
			}
			sent, _ = strconv.ParseInt(captures[2], 10, 64)
			if sent <= 0 {
				t.Fatal("network sample")
			}
			t.Logf("JOURNAL traffic site=%s protocol=%s tls=%d", s.role, captures[1], sent)
		}
		recordRegional(t, s.dir, s.role, s.team, s.sample, end, s.app, s.started, sent)
		usage, err := os.ReadFile(filepath.Join(s.dir, "usage.json"))
		if err != nil {
			t.Fatal(err)
		}
		writeProtectedFile(t, dir, s.role+"-usage.json", usage)
	}
	billJournal(t, ctx, dir, route)
	return secrets
}

func billJournal(t *testing.T, ctx context.Context, dir, route string) {
	type doc = map[string]any
	read := func(name string) doc {
		raw, e := os.ReadFile(filepath.Join(dir, name+".json"))
		var v doc
		if e != nil || json.Unmarshal(raw, &v) != nil {
			t.Fatal("missing cost receipt")
		}
		return v
	}
	quote := read("quote")
	var parts []doc
	for _, role := range []string{"primary", "standby", "edge"} {
		s := read(role + "-usage")
		s["route"] = route
		parts = append(parts, s)
	}
	file := writeProtectedFile(t, dir, "actual", encodeTrial(t, doc{"basis": quote["basis"], "sites": parts}))
	proc := exec.CommandContext(ctx, filepath.Join(dir, "matrix-commerce"), "migration-cost")
	proc.Env = []string{"MATRIX_COMMERCE_MIGRATION_FILE=" + filepath.Join(dir, "fees.json"), "MATRIX_COMMERCE_RECEIPT_FILE=" + file}
	data, err := proc.Output()
	var result doc
	if err != nil || json.Unmarshal(data, &result) != nil || result["basis"] != quote["basis"] || result["quoteMinor"] != quote["quoteMinor"] {
		t.Fatal("unbound statement", err)
	}
	delete(result, "basis")
	t.Logf("JOURNAL statement %s", encodeTrial(t, result))
	if result["grossBps"].(float64) < 3000 || result["overBudget"] != false || result["belowTarget"] != false {
		t.Fatal("guardrail")
	}
}

type recordedWrite struct {
	acknowledgedEvent
	site    string
	attempt time.Time
}
type interruption struct {
	name                        string
	start, first, restore, back time.Time
	prior                       int
	during                      int
}

func journalTraffic(t *testing.T, parent context.Context, api trialAPI, token string, sites []journalSite, writes int) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	const n = protectedClients
	completed := make(chan recordedWrite, 2*n)
	invalid := make(chan int, n)
	var retries atomic.Int64
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	initial := api.call(t, token, "receipts/event-001", nil, 200)
	started := time.Now()
	for k := range n {
		workers.Go(func() {
			for i := k; i < writes; i += n {
				id := fmt.Sprintf("audit-%05d", i)
				raw, _ := json.Marshal(map[string]string{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actorRef": "clerk", "action": "contract.approved", "targetRef": "invoice", "outcome": "success", "correlationId": id})
				begin := time.Now()
				for ctx.Err() == nil {
					attempt := time.Now()
					req, _ := http.NewRequestWithContext(ctx, "POST", api.endpoint+"/v1/events", bytes.NewReader(raw))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Authorization", "Bearer "+token)
					r, e := api.client.Do(req)
					code := 0
					var data []byte
					if e == nil {
						code = r.StatusCode
						data, e = io.ReadAll(io.LimitReader(r.Body, 8192))
						r.Body.Close()
					}
					at := time.Now()
					if e != nil || code == 0 || code == 503 || code == 502 || code == 504 {
						retries.Add(1)
						time.Sleep(250 * time.Millisecond)
						continue
					}
					var a protectionReceipt
					if code != 200 || json.Unmarshal(data, &a) != nil || a.EventID != id || a.Workspace != regionalSpace || a.Sequence < 2 || a.Sequence > writes+1 {
						invalid <- code
						return
					}
					select {
					case completed <- recordedWrite{acknowledgedEvent{a, at, begin, data}, r.Header.Get("X-Study-Site"), attempt}:
					case <-ctx.Done():
						return
					}
					break
				}
				if ctx.Err() != nil {
					return
				}
			}
		})
	}
	var cuts []*interruption
	bySeq := map[int]recordedWrite{}
	var fault *interruption
	var resume func()
	next := 384
	var probes, probeMiss int
	var referee, refereeFirst time.Time
	var resumeReferee func()
	tick := time.NewTicker(180 * time.Millisecond)
	defer tick.Stop()
	for len(bySeq) < writes {
		select {
		case <-ctx.Done():
			t.Fatal("load timed out", len(bySeq))
		case code := <-invalid:
			t.Fatal("unexpected response", code, len(bySeq))
		case <-tick.C:
			for i := range sites {
				assertAuthorityProcessRunning(t, sites[i].role, sites[i].app)
			}
			probe, stop := context.WithTimeout(ctx, 300*time.Millisecond)
			req, _ := http.NewRequestWithContext(probe, "GET", api.endpoint+"/v1/receipts/event-001", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, e := api.client.Do(req)
			probeMiss++
			if e == nil {
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 && err == nil {
					if !bytes.Equal(body, initial) {
						t.Fatal("receipt mutation")
					}
					probes++
					probeMiss--
				}
			}
			stop()
		case r := <-completed:
			if bySeq[r.Sequence].EventID != "" || r.site != "s0" && r.site != "s1" {
				t.Fatal("duplicate or unaudited ingress", r.Sequence, r.site)
			}
			bySeq[r.Sequence] = r
			if len(bySeq)%768 == 0 {
				t.Log("JOURNAL confirmed", len(bySeq), r.site)
				if fault != nil && !fault.restore.IsZero() {
					h := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
					schema := "audit_" + hex.EncodeToString(h[:12])
					var applied, committed, visible int64
					err := sites[0].db.QueryRow(ctx, "SELECT applied,committed,(site_state->>'through')::bigint FROM "+schema+".ballot,"+schema+".workspace").Scan(&applied, &committed, &visible)
					if err != nil {
						t.Fatal("returning site unavailable")
					}
					t.Logf("JOURNAL returning applied=%d committed=%d visible=%d", applied, committed, visible)
				}
			}
			if writes > protectedWrites && len(cuts) == 2 && fault == nil && len(bySeq) >= 7104 {
				if referee.IsZero() {
					referee = time.Now()
					resumeReferee = sites[2].fault(t, true)
				} else if r.Start.After(referee) && resumeReferee != nil {
					if refereeFirst.IsZero() {
						refereeFirst = r.At
					}
					if len(bySeq) >= 7680 && time.Since(referee) >= 3*time.Second {
						verifyDuringOutage(t, ctx, sites[0].db, bySeq, referee, initial)
						resumeReferee()
						resumeReferee = nil
						t.Logf("JOURNAL witnessWriteMs=%d", refereeFirst.Sub(referee).Milliseconds())
					}
				}
			}
			if fault == nil && len(bySeq) >= next && r.site == "s0" {
				name := "site"
				if writes > protectedWrites && len(cuts) == 0 {
					name = "entrance"
				}
				fault = &interruption{name: name, prior: len(bySeq), start: time.Now()}
				cuts = append(cuts, fault)
				resume = sites[0].fault(t, name == "site")
				t.Log("JOURNAL unavailable", name, fault.prior)
			}
			if fault == nil {
				continue
			}
			if r.At.Before(fault.start) {
				continue
			}
			if r.site == "s1" && r.attempt.After(fault.start) && fault.restore.IsZero() {
				if fault.first.IsZero() || r.At.Before(fault.first) {
					fault.first = r.At
				}
				fault.during++
				if fault.during >= 384 && time.Since(fault.start) >= 4*time.Second {
					verifyDuringOutage(t, ctx, sites[1].db, bySeq, fault.start, initial)
					resume()
					fault.restore = time.Now()
					t.Log("JOURNAL restoring", fault.name, len(bySeq))
				}
			}
			if r.site == "s0" && !fault.restore.IsZero() && r.Start.After(fault.restore) {
				fault.back = r.At
				t.Logf("JOURNAL fault=%s before=%d during=%d rtoMs=%d returnMs=%d", fault.name, fault.prior, fault.during, fault.first.Sub(fault.start).Milliseconds(), fault.back.Sub(fault.restore).Milliseconds())
				if writes > protectedWrites && len(cuts) == 1 {
					next = 4608
				} else {
					next = writes + 1
				}
				fault = nil
			}
		}
	}
	workers.Wait()
	if writes > protectedWrites && (refereeFirst.IsZero() || resumeReferee != nil || refereeFirst.Sub(referee) >= 10*time.Second) {
		t.Fatal("third voter outage not covered")
	}
	if fault != nil || len(cuts) == 0 || writes > protectedWrites && len(cuts) != 2 {
		t.Fatal("incomplete return during writes")
	}
	ended := time.Now()
	times := make([]int64, 0, len(bySeq))
	for _, r := range bySeq {
		times = append(times, r.At.Sub(r.Start).Milliseconds())
	}
	slices.Sort(times)
	t.Logf("JOURNAL clients=%d writes=%d elapsedMs=%d p99Ms=%d retries=%d probes=%d readFailures=%d", n, len(bySeq), ended.Sub(started).Milliseconds(), times[len(times)*99/100], retries.Load(), probes, probeMiss)
	h := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
	schema := "audit_" + hex.EncodeToString(h[:12])
	for i := range sites {
		s := &sites[i]
		awaitRegional(t, s.app, func() bool { _, n, _ := recoveryProgress(t, ctx, s.db); return n == writes+1 })
		rows, e := s.db.Query(ctx, "SELECT seq,digest,event_id FROM "+schema+".evidence ORDER BY seq")
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var seq int
			var id, digest string
			if rows.Scan(&seq, &digest, &id) != nil {
				t.Fatal("receipt scan")
			}
			if seq == 1 {
				var a protectionReceipt
				if json.Unmarshal(initial, &a) != nil || digest != a.Digest || id != a.EventID {
					t.Fatal("historical event lost")
				}
			} else {
				r := bySeq[seq]
				if r.EventID != id || r.Digest != digest {
					t.Fatal("unrecoverable receipt", s.role, seq)
				}
			}
			count++
		}
		if rows.Err() != nil || count != writes+1 {
			t.Fatal("lost rows")
		}
		var segments, maxSize int
		if e := s.db.QueryRow(ctx, "SELECT count(*),max(octet_length(payload)) FROM "+schema+".segments WHERE octet_length(payload)>0").Scan(&segments, &maxSize); e != nil || segments < (writes+256)/256 || maxSize > 512<<10 {
			t.Fatal("not segmented", segments, maxSize, e)
		}
		t.Logf("JOURNAL proof site=%s segments=%d maxBytes=%d rpoMissing=0", s.role, segments, maxSize)
	}
	for i := range 24 {
		r := bySeq[2+i*writes/24]
		if !bytes.Equal(r.Response, api.call(t, token, "receipts/"+r.EventID, nil, 200)) {
			t.Fatal("receipt changed after handback")
		}
	}
	for _, c := range cuts {
		var lastBefore time.Time
		for _, r := range bySeq {
			if r.At.Before(c.start) && r.At.After(lastBefore) {
				lastBefore = r.At
			}
		}
		if lastBefore.IsZero() || c.first.IsZero() {
			t.Fatal("outage outside traffic")
		}
		t.Logf("JOURNAL interruption=%s successGapMs=%d", c.name, c.first.Sub(lastBefore).Milliseconds())
		if c.first.Sub(c.start) >= 10*time.Second || c.first.Before(c.start) || c.back.Before(c.restore) {
			t.Error("write recovery missed target", c.name)
		}
	}
}

// Prove RPO on the serving side while its peer is still stopped.
func verifyDuringOutage(t *testing.T, ctx context.Context, db *pgx.Conn, got map[int]recordedWrite, at time.Time, first []byte) {
	var prior protectionReceipt
	if json.Unmarshal(first, &prior) != nil {
		t.Fatal("missing sentinel")
	}
	expected := map[int]protectionReceipt{1: prior}
	for seq, r := range got {
		if r.At.Before(at) {
			expected[seq] = r.protectionReceipt
		}
	}
	_, through, _ := recoveryProgress(t, ctx, db)
	n := len(expected)
	id := sha256.Sum256([]byte("business-audit/v1/" + regionalSpace))
	rows, e := db.Query(ctx, "SELECT seq,event_id,digest FROM audit_"+hex.EncodeToString(id[:12])+".evidence WHERE seq<=$1", through)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var key, digest string
		if e := rows.Scan(&seq, &key, &digest); e != nil {
			t.Fatal(e)
		}
		if want, ok := expected[seq]; ok && want.EventID == key && want.Digest == digest {
			delete(expected, seq)
		}
	}
	if rows.Err() != nil || len(expected) != 0 {
		t.Fatal("committed receipts unavailable before return", len(expected))
	}
	t.Logf("JOURNAL offlineVerified=%d confirmedThrough=%d missing=0", n, through)
}
