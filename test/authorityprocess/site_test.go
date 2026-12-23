package authorityprocess

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

// The disposable gateways have independent logs. No tenant is chosen from
// a forwarded host, request body, route, principal or caller-supplied header.
const apisixSiteImage = "matrix.local/matrix/apisix:sha256-e0a9df884bdc2f46d30aab35e4e3034e6214eb4f3ac40e65ed0ff0931826eb1f"

type linuxSite struct {
	firstReceipt                   string
	agent                          string
	bind                           func(string, int)
	t                              *testing.T
	ctx                            context.Context
	db                             *pgx.Conn
	scope, source, owner, reviewer string
	endpoint, gateway, product     string
	project, overlay, image, files string
	renew                          func(int)
	inputs                         map[string][]byte
}

func siteHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func siteTrust(t *testing.T, host string) func(int, bool) ([]byte, []byte, []byte, string) {
	now := time.Now()
	rootPub, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "temporary Linux site trial"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return func(n int, server bool) ([]byte, []byte, []byte, string) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(n)), Subject: pkix.Name{CommonName: "file observer"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(40 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			c.DNSNames = []string{host}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, ca, pub, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), hex.EncodeToString(sum[:])
	}
}

func (v *linuxSite) sql(q string, args ...any) {
	v.t.Helper()
	if _, err := v.db.Exec(v.ctx, q, args...); err != nil {
		v.t.Fatal(err)
	}
}

func (v *linuxSite) run(input *bytes.Buffer, args ...string) string {
	v.t.Helper()
	cmd := exec.CommandContext(v.ctx, "docker", append([]string{"compose", "-p", v.project, "-f", v.overlay, "-f", v.files}, args...)...)
	cmd.Env = append(os.Environ(), "MATRIX_SITE_IMAGE="+v.image)
	if input != nil {
		cmd.Stdin = input
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		v.t.Fatalf("site compose %s: %v %.600s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func (v *linuxSite) stage() {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, item := range []struct {
		path string
		uid  int
	}{{"fluent", 65532}, {"otel", 65532}, {"reader", 65532}, {"intake", 65532}, {"state", 65532}, {"logs", 636}, {"gateway", 636}} {
		mode := int64(0700)
		if item.path == "logs" {
			mode = 0755
		}
		if err := tw.WriteHeader(&tar.Header{Name: item.path + "/", Mode: mode, Typeflag: tar.TypeDir, Uid: item.uid, Gid: item.uid}); err != nil {
			v.t.Fatal(err)
		}
	}
	for path, content := range v.inputs {
		id := 65532
		if strings.HasPrefix(path, "gateway/") {
			id = 636
		}
		if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0400, Uid: id, Gid: id, Size: int64(len(content))}); err != nil {
			v.t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			v.t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		v.t.Fatal(err)
	}
	defer clear(buf.Bytes())
	v.run(&buf, "run", "--rm", "--no-deps", "-T", "stage")
}

func (v *linuxSite) control(key, cmd string, revision int64, want int) auditv1.SiteStatus {
	v.t.Helper()
	req := auditv1.SiteRequest{Name: "orders", Command: cmd, Revision: revision}
	if revision > 0 {
		req.RequestID = "site-" + siteHex(9)
	}
	res := performJSON(v.t, http.MethodPost, v.endpoint+"/v1/sites:execute", key, req)
	var out auditv1.SiteStatus
	if res.Status != want {
		v.t.Fatalf("site %s got %d want %d", cmd, res.Status, want)
	}
	if want == 200 {
		if json.Unmarshal(res.Body, &out) != nil || out.Source != v.source || out.Recent == nil {
			v.t.Fatal("unexpected site identity")
		}
	} else if bytes.Contains(res.Body, []byte(v.source)) || bytes.Contains(res.Body, []byte("receipt")) {
		v.t.Fatal("denial exposed site")
	}
	return out
}

// Keep the APISIX bundled writer as a measured control. Change only
// the dedicated access sink of this isolated data-plane listener.
func siteLogging() string {
	if os.Getenv("MATRIX_EVENT_SITE_DEFAULT_FLUSH") == "1" {
		return `nginx_config:
  worker_processes: 1
  error_log: /dev/stderr
  http:
    access_log: /capture/access.jsonl
    access_log_format_escape: json
    access_log_format: '{"id":"$request_id","at":"$time_iso8601","method":"$request_method","status":$status}'
`
	}
	return `nginx_config:
  worker_processes: 1
  error_log: /dev/stderr
  http:
    enable_access_log: false
  http_configuration_snippet: |
    log_format site_access escape=json '{"id":"$request_id","at":"$time_iso8601","method":"$request_method","status":$status}';
  http_server_configuration_snippet: |
    access_log /capture/access.jsonl site_access buffer=16k flush=100ms;
`
}

func (v *linuxSite) configure(root, paas string) {
	t := v.t
	dir := t.TempDir()
	v.overlay = filepath.Join(root, "deploy/events/site.yaml")
	host := "host.docker.internal"
	if runtime.GOOS == "linux" {
		host = "127.0.0.1"
	}
	addr := reserveProcessAddress(t)
	addr.close()
	_, port, _ := strings.Cut(addr.address, ":")
	v.gateway = "http://" + addr.address
	upstream, err := url.Parse(paas)
	if err != nil || upstream.Hostname() != "127.0.0.1" {
		t.Fatal("unexpected PaaS test address")
	}
	login := "site_" + newManagedHexSuffix(t)
	createProcessLogin(t, v.ctx, v.db, login, "matrix_site_intake")
	dsn, err := url.Parse(runtimeDSN(t, v.db.Config(), login, processDBPassword))
	if err != nil || dsn.Hostname() != "127.0.0.1" {
		t.Fatal("unexpected exchange address")
	}
	dsn.Host = host + ":" + dsn.Port()
	v.inputs["intake/dsn"] = []byte(dsn.String())
	listen, bind := "9080", "0.0.0.0"
	proxy := map[string]any{"image": apisixSiteImage, "user": "636:636", "environment": map[string]string{"APISIX_STAND_ALONE": "true"},
		"entrypoint":  []string{"/bin/sh", "-ec", "cp -f /pilot/config.yaml conf/config.yaml; cp -f /pilot/apisix.yaml conf/apisix.yaml; exec /docker-entrypoint.sh docker-start"},
		"working_dir": "/usr/local/apisix", "volumes": []string{"gateway-config:/pilot:ro", "site-logs:/capture"},
		"security_opt": []string{"no-new-privileges:true"}, "cap_drop": []string{"ALL"}}
	receiver := map[string]any{}
	if runtime.GOOS == "linux" {
		listen, bind = port, "127.0.0.1"
		proxy["network_mode"] = "host"
		// The native Linux harness needs its disposable PostgreSQL server
		// on the private bridge. Never fall through to localhost in intake.
		if os.Getenv("MATRIX_EVENT_TEST_DB_CONTAINER") == "" {
			t.Fatal("set MATRIX_EVENT_TEST_DB_CONTAINER to the dedicated PostgreSQL fixture on Linux")
		}
		dsn.Host = "trial-db:5432"
		v.inputs["intake/dsn"] = []byte(dsn.String())
	} else {
		proxy["ports"] = []string{addr.address + ":9080"}
		proxy["extra_hosts"] = []string{"host.docker.internal:host-gateway"}
		receiver["extra_hosts"] = []string{"host.docker.internal:host-gateway"}
	}
	v.inputs["gateway/config.yaml"] = []byte(fmt.Sprintf(`apisix:
  node_listen:
    - ip: %s
      port: %s
  ssl:
    enable: false
deployment:
  role: data_plane
  role_data_plane:
    config_provider: yaml
%s`, bind, listen, siteLogging()))
	v.inputs["gateway/apisix.yaml"] = []byte(fmt.Sprintf(`routes:
  - id: orders
    uri: /managed-services/*
    upstream:
      type: roundrobin
      nodes:
        "%s:%s": 1
#END
`, host, upstream.Port()))
	stage := map[string]any{"image": os.Getenv("MATRIX_EVENT_INIT_IMAGE"), "network_mode": "none", "entrypoint": []string{"tar", "-xpf", "-", "-C", "/mnt"},
		"volumes": []string{"site-fluent-private:/mnt/fluent", "site-otel-private:/mnt/otel", "site-intake-private:/mnt/intake", "site-reader-private:/mnt/reader", "site-logs:/mnt/logs", "site-state:/mnt/state", "gateway-config:/mnt/gateway"}}
	body, err := json.Marshal(map[string]any{"services": map[string]any{"stage": stage, "site-intake": receiver, "edge": proxy}, "volumes": map[string]any{"gateway-config": map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	v.files = writeProtectedFile(t, dir, "lab.json", body)
	t.Cleanup(func() {
		for _, b := range v.inputs {
			clear(b)
		}
		cmd := exec.Command("docker", "compose", "-p", v.project, "-f", v.overlay, "-f", v.files, "--profile", "*", "down", "-v", "-t", "2")
		cmd.Env = append(os.Environ(), "MATRIX_SITE_IMAGE="+v.image)
		if cmd.Run() != nil {
			t.Error("site teardown")
		}
	})
	v.stage()
	if runtime.GOOS == "linux" {
		dbName := os.Getenv("MATRIX_EVENT_TEST_DB_CONTAINER")
		network := v.project + "_default"
		v.run(nil, "create", "site-intake")
		eventCommand(t, v.ctx, "network", "connect", "--alias", "trial-db", network, dbName)
		t.Cleanup(func() { _ = exec.Command("docker", "network", "disconnect", network, dbName).Run() })
	}
	v.run(nil, "up", "-d", "edge", "site-intake", "site-reader", v.agent)
	deadline := time.Now().Add(24 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(v.gateway + "/site-ready"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 404 {
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("APISIX did not start: %.620s", v.run(nil, "logs", "--tail", "12", "edge"))
}

func commissionSites(t *testing.T, ctx context.Context, root string, db *pgx.Conn, endpoint, paas, installation string, principals, owners, tenants []string, reviewerID, reviewer, iam string) []*linuxSite {
	t.Helper()
	stage := t.TempDir()
	buildAuthorityLinuxBinary(t, ctx, root, stage, "matrix-site", "./app/service/audit/cmd/matrix-site")
	if err := os.WriteFile(filepath.Join(stage, "Dockerfile"), []byte("FROM scratch\nCOPY matrix-site /matrix-site\nUSER 65532:65532\nENTRYPOINT [\"/matrix-site\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tag := "matrix-site-" + newManagedHexSuffix(t) + ":test"
	eventCommand(t, ctx, "build", "-q", "-t", tag, stage)
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", tag).Run() })
	t.Log("site image", strings.TrimSpace(string(eventCommand(t, ctx, "image", "inspect", "--format", "{{.Id}}", tag))))
	issue := siteTrust(t, "site-intake")
	var sites []*linuxSite
	for i, key := range owners {
		if i > 0 {
			reviewerID, reviewer = siteReviewer(t, iam, key, tenants[i])
		}
		scope, _ := json.Marshal([2]string{installation, tenants[i]})
		v := &linuxSite{t: t, ctx: ctx, db: db, scope: string(scope), endpoint: endpoint, source: siteHex(16), owner: key, reviewer: reviewer,
			project: "mx05-" + newManagedHexSuffix(t), image: tag, inputs: map[string][]byte{}}
		v.sql("INSERT INTO site.sources(scope,source,name) VALUES($1,$2,'orders')", v.scope, v.source)
		v.sql("INSERT INTO site.grants VALUES($1,$2,true,true),($1,$3,false,true)", v.scope, principals[i], reviewerID)
		cert, pk, ca, _ := issue(20+i, true)
		v.inputs["intake/cert.pem"], v.inputs["intake/key.pem"], v.inputs["intake/ca.pem"] = cert, pk, ca
		v.inputs["reader/source"] = []byte(v.source)
		v.inputs["reader/journal-key"] = make([]byte, 32)
		rand.Read(v.inputs["reader/journal-key"])
		v.renew = func(epoch int) {
			cert, pk, ca, pin := issue(100*(i+1)+epoch, false)
			v.inputs["reader/cert.pem"], v.inputs["reader/key.pem"], v.inputs["reader/ca.pem"] = cert, pk, ca
			v.sql("INSERT INTO site.credentials(scope,source,epoch,fingerprint) VALUES($1,$2,$3,$4)", v.scope, v.source, epoch, pin)
		}
		v.renew(1)
		agentCert := siteTrust(t, "site-reader")
		cert, pk, ca, _ = agentCert(1, true)
		v.inputs["reader/ingress.pem"], v.inputs["reader/ingress-key.pem"], v.inputs["reader/agent-ca.pem"] = cert, pk, ca
		v.bind = func(agent string, epoch int) {
			dir := "fluent/"
			if agent == "site-otel" {
				dir = "otel/"
			}
			cert, pk, ca, pin := agentCert(10+epoch, false)
			v.inputs[dir+"cert.pem"], v.inputs[dir+"key.pem"], v.inputs[dir+"ca.pem"] = cert, pk, ca
			v.inputs["reader/agent"] = []byte(fmt.Sprintf("%d %s", epoch, pin))
			v.agent = agent
		}
		first := "site-fluent-bit"
		if (i == 1) != (os.Getenv("MATRIX_EVENT_FIRST_AGENT") == "otel") {
			first = "site-otel"
		}
		v.bind(first, 1)
		if !v.control(key, "status", 0, 200).CanRequest {
			t.Fatal("missing preprovisioned pin")
		}
		v.control(key, "request", 1, 200)
		v.control(key, "approve", 2, 403)
		if r := v.control(reviewer, "approve", 2, 200); r.State != "ACTIVE" || r.Epoch != 1 {
			t.Fatal("dual registration")
		}
		v.configure(root, paas)
		sites = append(sites, v)
	}
	return sites
}

func siteReviewer(t *testing.T, iam, key, tenant string) (string, string) {
	reviewer := createIAMUser(t, iam, key, "site.reviewer", "File reviewer", initialReaderPassword, "site-reviewer")
	user := loginIAM(t, iam, "site.reviewer@"+tenant, initialReaderPassword, "site-login")
	changePasswordIAM(t, iam, user.Credential, initialReaderPassword, changedReaderPassword, "site-password")
	grantEventReader(t, iam, key, reviewer.ID)
	return string(reviewer.ID), user.Credential
}

func (v *linuxSite) logLines() []string {
	v.t.Helper()
	data := v.run(nil, "exec", "-T", "edge", "cat", "/capture/access.jsonl")
	if data == "" {
		return nil
	}
	return strings.Split(data, "\n")
}

func (v *linuxSite) head() int64 {
	v.t.Helper()
	var n int64
	if err := v.db.QueryRow(v.ctx, "SELECT position FROM site.sources WHERE scope=$1 AND source=$2", v.scope, v.source).Scan(&n); err != nil {
		v.t.Fatal(err)
	}
	return n
}

func (v *linuxSite) wait(want int64) {
	v.t.Helper()
	for until := time.Now().Add(17 * time.Second); time.Now().Before(until); {
		if v.head() == want {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	v.t.Fatalf("expected %d, head %d; %.1250s", want, v.head(), v.run(nil, "logs", "--tail", "6", "site-reader", "site-intake", v.agent))
}

func (v *linuxSite) read() {
	v.t.Helper()
	r := performJSON(v.t, http.MethodGet, v.gateway+"/managed-services/v1/service-installations/"+v.product, v.owner, nil)
	if r.Status != 200 {
		v.t.Fatal("MySQL installation through APISIX", r.Status)
	}
}

func proveSiteRecovery(t *testing.T, ctx context.Context, sites []*linuxSite, first, second managedProductFixture, browser func(string, string)) {
	for i, v := range sites {
		v.product = []string{first.installationID, second.installationID}[i]
		n := int64(len(v.logLines()))
		v.wait(n)
		if s := v.control(v.owner, "verify", 0, 200); !s.Verified || s.Position != n {
			t.Fatal("prefix mismatch")
		}
		t.Log("confirmed APISIX MySQL operations", i, n)
	}

	a, b := sites[0], sites[1]
	for _, v := range sites {
		v.security()
	}
	if a.source == b.source {
		t.Fatal("reused site identity")
	}
	a.match(a.logLines(), true)
	b.match(b.logLines(), false)
	t.Log("matched every original APISIX request, including MySQL acceptance and denial")
	a.compare()
	a.swap(2)
	a.compare()
	a.swap(3)
	before := a.head()
	a.disconnect()
	for range 4 {
		a.read()
	}
	old := a.written(before + 4)
	// The retained file, not a steady agent or its own offset store, must
	// cover the four rows written while both centre and agent are absent.
	_ = a.snapshot(4)
	a.run(nil, "stop", "-t", "2", a.agent)
	a.run(nil, "exec", "-T", "edge", "/bin/sh", "-ec", "mv /capture/access.jsonl /capture/access.jsonl.1; kill -USR1 $(cat /usr/local/apisix/logs/nginx.pid); for i in 1 2 3 4 5; do if test -f /capture/access.jsonl; then exit 0; fi; sleep 1; done; exit 1")
	for range 4 {
		a.read()
	}
	a.written(4)
	a.run(nil, "up", "-d", "--force-recreate", a.agent)
	bpos := b.head()
	started := time.Now()
	b.read()
	b.wait(bpos + 1)
	t.Log("B confirmed while A disconnected", time.Since(started))
	if a.head() != before {
		t.Fatal("disconnected upload")
	}
	snapshot := a.snapshot(8)
	a.run(nil, "kill", "site-reader")
	start := time.Now()
	a.run(nil, "up", "-d", "--force-recreate", "site-intake", "site-reader")
	a.wait(before + 8)
	t.Log("recreated both roles after offline rotation, confirmed 8 in", time.Since(start))
	a.match(append(old, a.logLines()...), true)
	// Revert only the local encrypted receipt to model a lost ACK after
	// commit. The remote prefix must match every item before being adopted.
	a.run(nil, "stop", "-t", "2", "site-reader")
	a.inputs["state/progress"] = snapshot
	a.stage()
	delete(a.inputs, "state/progress")
	a.run(nil, "up", "-d", "--force-recreate", "site-reader")
	a.read()
	a.wait(before + 9)
	a.match(append(old, a.logLines()...), true)
	t.Log("lost receipt reconciled after restoring encrypted pending journal")
	a.disconnect()
	a.read()
	a.waitLog("DEFERRED")
	revoked := a.control(a.owner, "revoke", 3, 200)
	if revoked.CanRequest || revoked.State != "REVOKED" {
		t.Fatal("reused retired credential")
	}
	a.control(a.owner, "request", 4, 409)
	a.run(nil, "up", "-d", "--force-recreate", "site-intake")
	a.waitLog("DENIED")
	if a.head() != before+9 {
		t.Fatal("released after revocation")
	}
	a.run(nil, "stop", "-t", "2", "site-reader")
	a.renew(2)
	a.control(a.owner, "request", 4, 200)
	a.control(a.reviewer, "approve", 5, 200)
	// An otherwise trusted client certificate belonging to B must never
	// read the remote cursor or write any pending file data for A.
	cert, pk := a.inputs["reader/cert.pem"], a.inputs["reader/key.pem"]
	a.inputs["reader/cert.pem"], a.inputs["reader/key.pem"] = b.inputs["reader/cert.pem"], b.inputs["reader/key.pem"]
	a.stage()
	a.run(nil, "up", "-d", "--force-recreate", "site-reader")
	a.waitLog("DENIED")
	if a.head() != before+9 || b.head() != bpos+1 {
		t.Fatal("cross-tenant certificate passed")
	}
	a.run(nil, "stop", "-t", "2", "site-reader")
	a.inputs["reader/cert.pem"], a.inputs["reader/key.pem"] = cert, pk
	a.stage()
	a.run(nil, "up", "-d", "--force-recreate", "site-reader")
	a.wait(before + 10)
	t.Log("offline revocation and wrong account certificate rejected; approved epoch 2 resumed")
	a.match(append(old, a.logLines()...), true)
	b.match(b.logLines(), false)
	a.sql(`UPDATE site.records SET receipt=repeat('a',64) WHERE source=$1 AND seq=1 RETURNING seq`, a.source)
	a.control(a.owner, "verify", 0, 409)
	// Restore the exact original from the test snapshot. Only the isolated
	// fixture owner can change history. Production roles are append-only.
	a.sql(`UPDATE site.records SET receipt=$2 WHERE source=$1 AND seq=1`, a.source, a.firstReceipt)
	if !a.control(a.owner, "verify", 0, 200).Verified {
		t.Fatal("repair verification")
	}
	if browser != nil {
		browser("--t05", "")
	}
	a.run(nil, "exec", "-T", "edge", "/bin/sh", "-ec", ": > /capture/access.jsonl")
	a.read()
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); {
		s := a.control(a.owner, "verify", 0, 200)
		if s.Coverage == "GAP" && s.Verified && s.Position == before+10 {
			t.Log("truncation exposed an unresolved coverage gap while the received prefix still verified")
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("unreported truncation")

}

func (v *linuxSite) security() {
	t := v.t
	agent := v.run(nil, "ps", "-q", v.agent)
	details := strings.TrimSpace(string(eventCommand(t, v.ctx, "inspect", "--format", "{{.Config.User}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{len .NetworkSettings.Networks}} {{range .Mounts}}{{.Destination}}:{{.RW}} {{end}}", agent)))
	if !strings.HasPrefix(details, "65532:65532 false true [ALL] [no-new-privileges:true] 1 ") ||
		!strings.Contains(details, "/run/agent:false") || !strings.Contains(details, "/source:false") ||
		strings.Contains(details, ":true ") || strings.Contains(details, "/run/site:") || strings.Contains(details, "/state:") || len(strings.Fields(details)) != 9 {
		t.Fatal("unexpected agent trust boundary", details)
	}
	for _, role := range []string{"site-reader", "site-intake"} {
		cid := v.run(nil, "ps", "-q", role)
		flags := strings.TrimSpace(string(eventCommand(t, v.ctx, "inspect", "--format", "{{.Config.User}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{len .NetworkSettings.Networks}}", cid)))
		if !strings.HasPrefix(flags, "65532:65532 false true [ALL] [no-new-privileges:true] 100663296 500000000 ") {
			t.Fatalf("unexpected container limits: %s", flags)
		}
		if role == "site-reader" {
			mounts := strings.TrimSpace(string(eventCommand(t, v.ctx, "inspect", "--format", "{{range .Mounts}}{{.Destination}}:{{.RW}} {{end}}", cid)))
			if !strings.HasSuffix(flags, " 2") || !strings.Contains(mounts, "/source:false") || !strings.Contains(mounts, "/run/site:false") || !strings.Contains(mounts, "/state:true") || len(strings.Fields(mounts)) != 3 {
				t.Fatal("unexpected reader boundaries", mounts)
			}
		}
	}
}

func (v *linuxSite) match(lines []string, east bool) {
	v.t.Helper()
	v.wait(int64(len(lines)))
	rows, err := v.db.Query(v.ctx, `SELECT seq,evidence->>'RawDigest',evidence->>'RequestID',evidence->>'Method',(evidence->>'Status')::int,receipt,start_offset,end_offset, file_id FROM site.records WHERE scope=$1 AND source=$2 ORDER BY seq`, v.scope, v.source)
	if err != nil {
		v.t.Fatal(err)
	}
	defer rows.Close()
	index := 0
	offsets := map[string]int64{}
	accepted, denied := 0, 0
	for rows.Next() {
		var seq, start, end int64
		var raw, id, method, receipt, file string
		var status int
		if err = rows.Scan(&seq, &raw, &id, &method, &status, &receipt, &start, &end, &file); err != nil {
			v.t.Fatal(err)
		}
		if index >= len(lines) || seq != int64(index+1) {
			v.t.Fatal("sequence gap")
		}
		if index == 0 {
			v.firstReceipt = receipt
		}
		line := lines[index]
		sum := sha256.Sum256([]byte(line + "\n"))
		var orig struct {
			ID, Method string
			Status     int
		}
		if json.Unmarshal([]byte(line), &orig) != nil || raw != hex.EncodeToString(sum[:]) || orig.ID != id || orig.Status != status || orig.Method != method || offsets[file] != start || end-start != int64(len(line)+1) {
			v.t.Fatal("APISIX origin mismatch", seq)
		}
		if status == 202 {
			accepted++
		}
		if status == 403 {
			denied++
		}
		index++
		offsets[file] = end
	}
	if rows.Err() != nil || index != len(lines) || accepted != 1 || east && denied != 1 || !east && denied != 0 {
		v.t.Fatal("observations", index, accepted, denied)
	}
	s := v.control(v.owner, "verify", 0, 200)
	if !s.Verified || s.Position != int64(index) || s.Coverage == "GAP" {
		v.t.Fatal("failed verification")
	}
	v.t.Logf("independent comparison east=%t count=%d file generations=%d", east, index, len(offsets))
}

func (v *linuxSite) disconnect() {
	eventCommand(v.t, v.ctx, "network", "disconnect", v.project+"_site-link", v.run(nil, "ps", "-q", "site-intake"))
}

func (v *linuxSite) waitLog(expect string) {
	v.t.Helper()
	var last string
	for until := time.Now().Add(16 * time.Second); time.Now().Before(until); {
		last = v.run(nil, "logs", "--tail", "1", "site-reader")
		if strings.Contains(last, "Site transfer "+expect) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	v.t.Fatalf("waiting for %s saw %.160s", expect, last)
}

func (v *linuxSite) written(count int64) []string {
	v.t.Helper()
	for until := time.Now().Add(8 * time.Second); time.Now().Before(until); {
		if lines := v.logLines(); int64(len(lines)) == count {
			return lines
		}
		time.Sleep(100 * time.Millisecond)
	}
	v.t.Fatal("incomplete source segment", count)
	return nil
}

func (v *linuxSite) snapshot(count int) []byte {
	v.waitLog("DEFERRED")
	block, err := aes.NewCipher(v.inputs["reader/journal-key"])
	if err != nil {
		v.t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		v.t.Fatal(err)
	}
	dir := v.t.TempDir()
	for until := time.Now().Add(12 * time.Second); time.Now().Before(until); {
		path := filepath.Join(dir, siteHex(6))
		eventCommand(v.t, v.ctx, "cp", v.run(nil, "ps", "-q", "site-reader")+":/state/progress", path)
		data, err := os.ReadFile(path)
		if err != nil || bytes.Contains(data, []byte("RequestID")) || bytes.Contains(data, []byte("RawDigest")) {
			v.t.Fatal("pending checkpoint not sealed")
		}
		payload, err := aead.Open(nil, nil, data, []byte("linux.access.v1/"+v.source))
		var saved struct{ Pending []json.RawMessage }
		if err != nil || json.Unmarshal(payload, &saved) != nil {
			v.t.Fatal("failed to authenticate site snapshot")
		}
		clear(payload)
		if len(saved.Pending) == count {
			return data
		}
		time.Sleep(100 * time.Millisecond)
	}
	v.t.Fatal("pending snapshot did not cover the expected records")
	return nil
}

// Switch on the same mounted source with one durable, unconfirmed row and
// one row missed during the outage. No agent offset database is transferred.
func (v *linuxSite) swap(epoch int) {
	t := v.t
	t.Helper()
	old, next := v.agent, "site-otel"
	if old == next {
		next = "site-fluent-bit"
	}
	n := v.head()
	v.disconnect()
	v.read()
	_ = v.snapshot(1)
	v.run(nil, "stop", "-t", "2", old)
	v.run(nil, "kill", "site-reader")
	v.read()
	v.written(n + 2)
	v.bind(next, epoch)
	v.stage()
	v.run(nil, "up", "-d", "--force-recreate", "site-reader", "site-intake")
	v.wait(n + 1)
	// A restarted old process has a valid local certificate, but its pin
	// is no longer the active binding. It must not forward the missed row.
	v.run(nil, "start", old)
	time.Sleep(2 * time.Second)
	if v.head() != n+1 {
		t.Fatal("retired agent advanced the new binding")
	}
	v.run(nil, "stop", "-t", "2", old)
	begin := time.Now()
	v.run(nil, "up", "-d", "--force-recreate", next)
	v.wait(n + 2)
	elapsed := time.Since(begin)
	v.security()
	v.match(v.logLines(), true)
	t.Logf("T05a %s to %s epoch=%d, queued and missed rows confirmed once, old writer fenced, new agent catch-up %v", old, next, epoch, elapsed)
}

func (v *linuxSite) compare() {
	v.t.Log("measuring", v.agent)
	samples := 12
	if os.Getenv("MATRIX_EVENT_LONG_RUN") == "1" {
		samples = 100
	}
	measure := func(label string, times []time.Duration) {
		slices.Sort(times)
		n := len(times)
		v.t.Logf("T05 %s n=%d p50=%v p95=%v p99=%v", label, n, times[(n-1)/2], times[(95*n-1)/100], times[(99*n-1)/100])
	}
	// Keep the same APISIX writer, authenticated user and live MySQL resource
	// throughout. Stop only the reader. Measure catch-up outside the read cost.
	n := v.head()
	v.run(nil, "stop", "-t", "2", "site-reader")
	var offline, online, delay []time.Duration
	for i := 0; i < samples+5; i++ {
		start := time.Now()
		v.read()
		if i >= 5 {
			offline = append(offline, time.Since(start))
		}
	}
	measure("reader stopped", offline)
	if v.head() != n {
		v.t.Fatal("stopped reader advanced")
	}
	n += int64(samples + 5)
	begin := time.Now()
	v.run(nil, "start", "site-reader")
	v.wait(n)
	v.t.Logf("T05 caught up %d on start in %v", samples+5, time.Since(begin))
	for i := 0; i < samples+5; i++ {
		start := time.Now()
		v.read()
		received := time.Now()
		n++
		v.wait(n)
		if i >= 5 {
			online = append(online, received.Sub(start))
			delay = append(delay, time.Since(received))
		}
	}
	measure("reader active", online)
	measure("response to durable receipt", delay)
	for _, service := range []string{v.agent, "site-reader"} {
		t := v.t
		sample := eventCommand(t, v.ctx, "stats", "--no-stream", "--format", "{{.MemUsage}} {{.CPUPerc}}", v.run(nil, "ps", "-q", service))
		t.Log("container sample", service, strings.TrimSpace(string(sample)))
	}
}
