package authorityprocess

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	managed "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/app/adapter/managedservice/locallogstash"
	"github.com/xiak/matrix/test/saashosting"
)

func runtimeStudy() bool {
	return os.Getenv("MATRIX_SAAS_COST_STUDY") == "1" || auditExperiment() != ""
}

const windowSeconds = 30
const deployment = "deployment-real-compose"

func trialStudy(team serviceTeam, buyer string, meters map[string]any, start time.Time) (map[string]any, []string, []map[string]any) {
	// A synthetic tariff. Per-instance fees exclude CPU; only PostgreSQL
	// storage is billed separately. No other database snapshot is charged.
	prices := map[string]int64{"web": 3, "postgres": 2, "elasticsearch": 8, "logstash": 5, "kibana": 4}
	var keys []string
	var resources []map[string]string
	var rules []map[string]any
	for _, p := range append([]managedProductFixture{{installationID: deployment, runtimeDirectory: "web"}, team.resource}, team.stack...) {
		service := strings.TrimPrefix(p.runtimeDirectory, "managed-")
		add := func(unit string, minor, block int64) string {
			id := team.center() + "-" + service + "-" + unit
			keys = append(keys, id)
			meters[id] = map[string]any{"source": "runtime", "account": team.resource.tenantID, "product": team.name, "resource": p.installationID, "unit": unit, "environment": "sandbox", "rate": map[string]any{"version": "synthetic-window-v1", "minor": minor, "block": block}}
			rules = append(rules, map[string]any{"meter": id, "from": start, "until": start.AddDate(0, 1, 0), "weights": map[string]int{team.center(): 1}})
			return id
		}
		r := map[string]string{"service": service, "cpu": add("cpu-nanosecond", 6, time.Hour.Nanoseconds()), "running": add("instance-millisecond", prices[service], (10 * time.Hour).Milliseconds())}
		if service == "postgres" {
			r["storage"] = add("byte-millisecond", 25, (1<<30)*start.AddDate(0, 1, 0).Sub(start).Milliseconds())
		}
		resources = append(resources, r)
	}
	scope := map[string]any{"center": team.center(), "product": team.name, "environment": "sandbox", "seconds": windowSeconds, "resources": resources}
	return map[string]any{"buyer": buyer, "quote": "trial-" + team.name, "scope": scope}, keys, rules
}

func searchProducts(t *testing.T, r managedProductRuntime, account string) []managedProductFixture {
	ps := []managedProductFixture{managedElasticsearchFixture(t, "cost", r.images.elasticsearch), managedLogstashFixture(t, "cost", r.images.logstash), {
		name: "Kibana 8.19", serviceID: managed.KibanaServiceID, offeringID: managed.KibanaOfferingID, quotaShapeID: "kibana-small", engineVersion: "8.19.23", installationID: newManagedProductID(t, "cost", "kibana"), imageID: r.images.kibana, runtimeDirectory: "managed-kibana", credentialFile: "kibana-session-key"}}
	for i := range ps {
		ps[i].tenantID = account
	}
	return ps
}

func testSecret() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func encodeTrial(t *testing.T, x any) []byte {
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func trialImage(t *testing.T, ctx context.Context, root, app, name string) string {
	dir := t.TempDir()
	pkg := filepath.Join("app", "service", app, "cmd", "matrix-"+name)
	buildAuthorityLinuxBinary(t, ctx, root, dir, "matrix-"+name, "./"+filepath.ToSlash(pkg))
	buildAuthorityLinuxBinary(t, ctx, root, dir, "matrix-product-endpoint", "./app/service/paas/cmd/matrix-product-endpoint")
	for _, file := range []string{"Dockerfile", "serve.sh"} {
		data, err := os.ReadFile(filepath.Join(root, pkg, "testdata", file))
		if runtime.GOOS == "linux" && file == "Dockerfile" {
			// Linux bind mounts preserve the host's 0600 ownership. Run the
			// disposable workload as the unprivileged test user's numeric ID.
			if os.Getuid() <= 0 || os.Getgid() <= 0 {
				t.Fatal("Linux hosting tests require a non-root account")
			}
			data = append(data, []byte(fmt.Sprintf("\nUSER %d:%d\n", os.Getuid(), os.Getgid()))...)
		}
		if err != nil || os.WriteFile(filepath.Join(dir, file), data, 0600) != nil {
			t.Fatal("hosted image inputs")
		}
	}
	tag := "matrix-window-" + newManagedHexSuffix(t)
	cmd := exec.CommandContext(ctx, "docker", "build", "--pull=false", "--network=none", "-t", tag, dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("offline build: %v %s", err, output)
	}
	t.Cleanup(func() { saashosting.Docker(t, "image", "rm", tag) })
	return saashosting.Docker(t, "image", "inspect", "--format", "{{.Id}}", tag)
}

type trialSearch struct{ es, ls, kb, admin, writer, index string }

func (p trialSearch) native(t *testing.T, method, endpoint, path string, body any) []byte {
	t.Helper()
	var data []byte
	if body != nil {
		data = encodeTrial(t, body)
	}
	req, err := http.NewRequest(method, endpoint+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal("native client")
	}
	req.SetBasicAuth("elastic", p.admin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("kbn-xsrf", "trial")
	client := newProcessHTTPClient()
	client.Timeout = 15 * time.Second
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal("native read failed", path)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatal("native protocol", path, resp.StatusCode)
	}
	result, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal("native response")
	}
	return result
}

// Cleanup uses the provider session current at retirement time.
func openSearchTrial(t *testing.T, ctx context.Context, team *serviceTeam, paas string, runtime managedProductRuntime) trialSearch {
	var products trialSearch
	var ref *managed.ElasticsearchReference
	for _, p := range team.stack {
		t.Cleanup(func() { cleanupManagedProduct(t, p) })
		inst := orderTrialResource(t, ctx, paas, *team, p, ref)
		project := localcontainer.ProjectName(p.tenantID, p.installationID)
		t.Cleanup(func() {
			path := paas + "/managed-services/v1/service-installations/" + inst.ID + "/termination"
			if r := performJSONWithIdempotency(t, "POST", path, team.credential, "retire-"+inst.ID, nil); r.Status != 202 {
				t.Error("retire ELK", r.Status)
				return
			}
			waitManagedProductTerminated(t, ctx, paas, team.credential, p)
			assertManagedProductDeleted(t, ctx, runtime, p, project, *inst.Endpoint)
		})
		if ref != nil && (inst.Elasticsearch == nil || inst.Elasticsearch.InstallationID != ref.InstallationID) {
			t.Fatal("unbound ELK service")
		}
		t.Log(p.name, "ready in audit account")
		switch p.offeringID {
		case managed.ElasticsearchOfferingID:
			ref = &managed.ElasticsearchReference{InstallationID: inst.ID, ResourceVersion: inst.ResourceVersion}
			password, err := readManagedProductCredential(ctx, runtime, p, project)
			if err != nil {
				t.Fatal(err)
			}
			products.es, products.admin = *inst.Endpoint, string(password)
			clear(password)
		case managed.LogstashOfferingID:
			password, err := readManagedProductCredential(ctx, runtime, p, project)
			if err != nil {
				t.Fatal(err)
			}
			products.ls, products.writer = *inst.Endpoint, string(password)
			clear(password)
			products.index = locallogstash.Index(p.tenantID, inst.ID)
		case managed.KibanaOfferingID:
			products.kb = *inst.Endpoint
		}
	}
	return products
}

// On Linux there is no Docker Desktop loopback translation. Bind only to
// the local private bridge and accept only the named team's web container.
// No workload gets the host network, an engine socket or a published port.
func trialBridge(t *testing.T) net.IP {
	t.Helper()
	dev, err := net.InterfaceByName("docker0")
	if err != nil {
		t.Fatal("local Docker bridge required")
	}
	addrs, err := dev.Addrs()
	if err == nil {
		for _, addr := range addrs {
			if v, ok := addr.(*net.IPNet); ok && v.IP.To4() != nil && v.IP.IsPrivate() {
				return v.IP
			}
		}
	}
	t.Fatal("no private bridge address")
	return nil
}

func trialGateway(t *testing.T, team, local string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(local)
	if err != nil || host != "127.0.0.1" || port == "" || team == "" {
		t.Fatal("expected local provider endpoint")
	}
	if runtime.GOOS != "linux" {
		return net.JoinHostPort("host.docker.internal", port)
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(trialBridge(t).String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() { cancel(); ln.Close() })
	go func() {
		peer := ""
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			if peer == "" {
				// The container is first known when the app starts. Require
				// exactly one resource with the team and component labels.
				query, stop := context.WithTimeout(ctx, 5*time.Second)
				raw, e := exec.CommandContext(query, "docker", "ps", "-q", "--filter", "label=com.xiak.matrix.tenant-id="+team, "--filter", "label=com.xiak.matrix.component=web").Output()
				ids := strings.Fields(string(raw))
				if e == nil && len(ids) == 1 {
					addr, e := exec.CommandContext(query, "docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", ids[0]).Output()
					if e == nil {
						peer = strings.TrimSpace(string(addr))
					}
				}
				stop()
			}
			ip, _, err := net.SplitHostPort(client.RemoteAddr().String())
			if err != nil || ip == "" || ip != peer {
				client.Close()
				continue
			}
			go func() {
				defer client.Close()
				up, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", local)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { io.Copy(up, client); up.Close() }()
				io.Copy(client, up)
			}()
		}
	}()
	return ln.Addr().String()
}

// The hosted application verifies TLS to a fixed loopback-only test
// endpoint. Each relay has one provider destination, never a client URL.
func trialRelay(t *testing.T, team, endpoint string, cert tls.Certificate) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil {
		t.Fatal("unexpected service endpoint")
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = newProcessHTTPClient().Transport
	srv := httptest.NewUnstartedServer(proxy)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return "https://" + trialGateway(t, team, srv.Listener.Addr().String())
}

func (p trialSearch) projection(t *testing.T, team string, cert tls.Certificate, verify string) map[string]any {
	username := "window-verify"
	p.native(t, "PUT", p.es, "/_security/role/"+username, map[string]any{"indices": []any{map[string]any{"names": []string{p.index}, "privileges": []string{"read"}}}})
	p.native(t, "PUT", p.es, "/_security/user/"+username, map[string]any{"password": verify, "roles": []string{username}})
	return map[string]any{"input": trialRelay(t, team, p.ls, cert), "search": trialRelay(t, team, p.es, cert), "index": p.index,
		"ingest": map[string]string{"username": "matrix", "password": p.writer}, "verify": map[string]string{"username": username, "password": verify}}
}

func (p trialSearch) verify(t *testing.T, api trialAPI, key string) {
	t.Helper()
	var usage struct{ Accepted, Pending, ConfirmedThrough int }
	for range 50 {
		if json.Unmarshal(api.call(t, key, "usage", nil, 200), &usage) != nil {
			t.Fatal("usage")
		}
		if usage.Accepted > 0 && usage.Pending == 0 && usage.ConfirmedThrough == usage.Accepted {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if usage.Pending != 0 || usage.ConfirmedThrough != usage.Accepted {
		t.Fatal("unconfirmed ELK delivery", usage)
	}
	p.native(t, "POST", p.es, "/"+p.index+"/_refresh", nil)
	var count struct{ Count int }
	if json.Unmarshal(p.native(t, "GET", p.es, "/"+p.index+"/_count", nil), &count) != nil || count.Count != usage.Accepted {
		t.Fatal("index count")
	}
	type view struct {
		Data struct{ ID, Title string } `json:"data_view"`
	}
	var created, read view
	body := map[string]any{"data_view": map[string]string{"title": p.index, "name": "Trial audit"}}
	if json.Unmarshal(p.native(t, "POST", p.kb, "/api/data_views/data_view", body), &created) != nil || created.Data.ID == "" ||
		json.Unmarshal(p.native(t, "GET", p.kb, "/api/data_views/data_view/"+created.Data.ID, nil), &read) != nil || created.Data != read.Data || read.Data.Title != p.index {
		t.Fatal("Kibana data view")
	}
	t.Logf("Logstash confirmed %d, Elasticsearch count %d, Kibana view matched", usage.ConfirmedThrough, count.Count)
}

func hostedTrial(t *testing.T, ctx context.Context, root, dir string, team, other serviceTeam, address url.URL, c *commercialTrial, paas string, runtime managedProductRuntime, next func()) []string {
	t.Helper()
	plan := c.quote(t, team)
	admin, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("team store")
	}
	defer admin.Close(ctx)
	name := team.name
	app, role := "tenancy", "tenancy_runtime"
	if name == "business-audit" {
		app, role = "businessaudit", "audit_beta"
	}
	password, source, aux, meterKey := testSecret(), testSecret(), testSecret(), testSecret()
	for user, secret := range map[string]string{role: password, "commerce_meter": meterKey} {
		if _, err := admin.Exec(ctx, "CREATE ROLE "+user+" LOGIN PASSWORD '"+secret+"'"); err != nil {
			t.Fatal("store role")
		}
	}
	binary := buildAuthorityBinary(t, ctx, root, dir, "matrix-"+name, "./app/service/"+app+"/cmd/matrix-"+name)
	image := trialImage(t, ctx, root, app, name)
	meter := buildAuthorityBinary(t, ctx, root, t.TempDir(), "matrix-runtime-meter", "./app/service/commerce/cmd/matrix-runtime-meter")
	provision := exec.CommandContext(ctx, binary, "provision")
	owner := writeProtectedFile(t, dir, "owner-"+name, []byte(address.String()))
	address.User = url.UserPassword("commerce_meter", meterKey)
	meterDB := address.String()
	address.User = url.UserPassword(role, password)
	address.Host = trialGateway(t, team.resource.tenantID, address.Host)
	cert, private, trust := trialTLS(t)
	files := map[string][]byte{"cert": cert, "private": private}
	settings := map[string]string{}
	var search trialSearch
	var policyDir string
	if name == "tenancy" {
		files["db"], files["plan"] = []byte(address.String()), plan
		files["auth"] = encodeTrial(t, map[string]string{"operator": source, "application": aux})
		settings["MATRIX_TENANCY_LISTEN_ADDRESS"] = ":8443"
		settings["MATRIX_TENANCY_INSTANCE"] = "acceptance-teams"
		settings["MATRIX_TENANCY_AUDIENCE"] = "contract"
		provision.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_TENANCY_INSTANCE=acceptance-teams", "MATRIX_TENANCY_AUDIENCE=contract", "MATRIX_TENANCY_DATABASE_DSN_FILE=" + owner, "MATRIX_TENANCY_PLAN_FILE=" + writeProtectedFile(t, dir, "hosted-plan", plan)}
	} else {
		search = openSearchTrial(t, ctx, &team, paas, runtime)
		tlsCert, err := tls.X509KeyPair(cert, private)
		if err != nil {
			t.Fatal(err)
		}
		sourceConfig := map[string]any{"id": "contracts", "credential": source, "audience": "business-audit-ingest", "expiresAt": time.Now().Add(time.Hour), "actions": []string{"contract.approved"}}
		files["config"] = encodeTrial(t, map[string]any{"workspaces": []any{map[string]any{"id": "beta", "dsn": address.String(), "plan": plan, "projection": search.projection(t, team.resource.tenantID, tlsCert, aux), "sources": []any{sourceConfig}}}})
		policyDir = t.TempDir()
		provision.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE=" + owner, "MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + policyDir, "MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + writeProtectedFile(t, dir, "hosted-config", files["config"])}
		settings["MATRIX_BUSINESS_AUDIT_LISTEN_ADDRESS"] = ":8443"
		settings["SSL_CERT_FILE"] = "/run/secrets/cert"
	}
	if err := provision.Run(); err != nil {
		t.Fatal("provision selected contract", name, err)
	}
	if policyDir != "" {
		entries, err := os.ReadDir(policyDir)
		if err != nil || len(entries) != 1 {
			t.Fatal("policy mount")
		}
		settings["TEST_POLICY_NAME"] = entries[0].Name()
		files["terms"], err = os.ReadFile(filepath.Join(policyDir, entries[0].Name()))
		if err != nil {
			t.Fatal("terms")
		}
	}
	client := newProcessHTTPClient()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}
	defer client.CloseIdleConnections()
	saashosting.Exercise(t, ctx, team.resource.tenantID, image, settings, files, func(base, _ string) {
		api := trialAPI{endpoint: base, client: client}
		for range 80 {
			if resp, err := client.Get(base + "/ready"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == 204 {
					break
				}
			}
			time.Sleep(125 * time.Millisecond)
		}
		api.call(t, c.buyer.key, "usage", nil, 403)
		collect := trialMeter(t, ctx, meter, image, meterDB, team)
		if next != nil {
			exerciseSelectedProduct(t, api, team, other, source, plan)
			var selected struct {
				Revision    string
				Enterprises int
			}
			if json.Unmarshal(plan, &selected) != nil {
				t.Fatal("tenant receipt")
			}
			c.hosts = append(c.hosts, tenantHost{team, api, source, selected.Revision, selected.Enterprises, collect})
			next()
			return
		}
		before := collect()
		start := time.Now().UTC().Truncate(time.Microsecond)
		exerciseSelectedProduct(t, api, team, other, source, plan)
		if name == "business-audit" {
			search.verify(t, api, source)
		}
		end := start.Add(windowSeconds * time.Second)
		if delay := time.Until(end); delay > 0 {
			time.Sleep(delay)
		} else {
			t.Fatal("business probe exceeded window")
		}
		after := collect()
		var chosen struct{ Revision string }
		if json.Unmarshal(plan, &chosen) != nil {
			t.Fatal("plan revision")
		}
		c.verifyMargin(t, team, start, before, after, chosen.Revision)
	})
	secrets := []string{password, source, aux, meterKey}
	if name == "business-audit" {
		if search.admin == "" || search.writer == "" {
			t.Fatal("missing ELK security probe inputs")
		}
		secrets = append(secrets, search.admin, search.writer)
	}
	return secrets
}

func trialMeter(t *testing.T, ctx context.Context, meter, image, dsn string, team serviceTeam) func() json.RawMessage {
	filter := func(labels ...string) string {
		args := []string{"ps", "--no-trunc", "-q"}
		for _, l := range labels {
			args = append(args, "--filter", "label="+l)
		}
		id := saashosting.Docker(t, args...)
		if len(id) != 64 {
			t.Fatal("ambiguous resource")
		}
		return id
	}
	account := team.resource.tenantID
	var targets []map[string]string
	if image != "" {
		targets = []map[string]string{{"account": account, "resource": deployment, "generation": "1", "image": image, "component": "web",
			"container": filter("com.xiak.matrix.tenant-id="+account, "com.xiak.matrix.deployment-id="+deployment)}}
	}
	for _, p := range append([]managedProductFixture{team.resource}, team.stack...) {
		service := strings.TrimPrefix(p.runtimeDirectory, "managed-")
		id := filter("com.docker.compose.project="+localcontainer.ProjectName(account, p.installationID), "com.docker.compose.service="+service)
		target := map[string]string{"account": account, "resource": p.installationID, "component": service, "offering": p.offeringID, "image": p.imageID, "container": id}
		if service == "postgres" {
			target["database"] = dsn
		}
		targets = append(targets, target)
	}
	config := writeProtectedFile(t, t.TempDir(), "targets", encodeTrial(t, map[string]any{"targets": targets}))
	collect := func() json.RawMessage {
		cmd := exec.CommandContext(ctx, meter)
		cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_RUNTIME_METER_FILE=" + config}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		if err != nil || !json.Valid(raw) || bytes.Contains(raw, []byte(dsn)) {
			t.Error("runtime meter failed", err)
			return nil
		}
		return raw
	}
	// Fail before a long warm-up if the host cannot read this component.
	// Readiness observations are never submitted as calibration or billing.
	if poolTrial() != "" && collect() == nil {
		t.Fatal("pool meter preflight failed", team.name)
	}
	return collect
}

type trialCharge struct {
	Meter, Service, Unit string
	Quantity, Nano       int64
	Rate                 struct{ Block, Minor int64 }
}

func (line trialCharge) verify(t *testing.T, seconds int64) {
	t.Helper()
	if line.Rate.Block <= 0 || line.Rate.Minor <= 0 || line.Quantity < 0 {
		t.Fatal("invalid meter or rate", line.Service)
	}
	v := new(big.Int).Mul(big.NewInt(line.Quantity), big.NewInt(line.Rate.Minor*10000000))
	n := v.Add(v, big.NewInt(line.Rate.Block/2)).Quo(v, big.NewInt(line.Rate.Block))
	if !n.IsInt64() || n.Int64() != line.Nano || line.Unit == "instance-millisecond" && line.Quantity != seconds*1000 {
		t.Fatal("rate", line.Service)
	}
	t.Logf("meter %s %s %d nano-CNY=%d", line.Service, line.Unit, line.Quantity, line.Nano)
}

func (c *commercialTrial) verifyMargin(t *testing.T, team serviceTeam, start time.Time, before, after json.RawMessage, revision string) {
	t.Helper()
	seconds := int64(windowSeconds)
	if placementTrial() {
		seconds = steadySeconds
	}
	path := "studies/" + team.center()
	body := map[string]any{"start": start, "revision": revision, "before": before, "after": after}
	c.api.call(t, c.buyer.key, path+"/observations", body, 403)
	c.api.call(t, c.collector.key, path+"/margin", nil, 403)
	c.api.call(t, c.buyer.key, path+"/margin", nil, 403)
	c.api.call(t, c.finance.key, path+"/margin", nil, 422)
	c.api.call(t, team.credential, path+"/margin", nil, 403)
	body["after"] = map[string]any{}
	c.api.call(t, c.collector.key, path+"/observations", body, 422)
	body["after"] = after
	body["revision"] = strings.Repeat("0", 64)
	c.api.call(t, c.collector.key, path+"/observations", body, 409)
	body["revision"] = revision
	for range 2 {
		c.api.call(t, c.collector.key, path+"/observations", body, 204)
	}
	var m struct {
		GrossNano, CostNano, RevenueNano, MonthlyMinor, GrossBPS, MonthSeconds int64
		Revision                                                               string
		Charges                                                                []trialCharge
	}
	raw := c.api.call(t, c.finance.key, path+"/margin", nil, 200)
	if json.Unmarshal(raw, &m) != nil || m.Revision != revision || len(m.Charges) != 5+len(team.stack)*2 || m.RevenueNano <= 0 || m.CostNano <= 0 ||
		m.RevenueNano != (m.MonthlyMinor*10000000*seconds+m.MonthSeconds/2)/m.MonthSeconds || m.GrossNano != m.RevenueNano-m.CostNano {
		t.Fatal("margin")
	}
	total := int64(0)
	for _, line := range m.Charges {
		line.verify(t, seconds)
		total += line.Nano
	}
	var statement struct {
		Incomplete bool
		Summary    struct{ RuntimeNano int64 }
		Items      []struct{ Measurement *struct{ Quantity int64 } }
	}
	if json.Unmarshal(c.api.call(t, team.credential, "costs", nil, 200), &statement) != nil || statement.Incomplete || statement.Summary.RuntimeNano != total || len(statement.Items) != len(m.Charges) || total != m.CostNano {
		t.Fatal("team statement")
	}
	t.Logf("trial %s monthlyFen=%d window=%ds monthSeconds=%d revenueNano=%d costNano=%d grossNano=%d grossBPS=%d", team.center(), m.MonthlyMinor, seconds, m.MonthSeconds, m.RevenueNano, m.CostNano, m.GrossNano, m.GrossBPS)
}
