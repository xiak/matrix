package authorityprocess

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type trialAPI struct {
	certificate []byte
	endpoint    string
	client      *http.Client
	child       *childProcess
}

func (a trialAPI) call(t *testing.T, key, path string, body any, want int) []byte {
	t.Helper()
	method := "GET"
	if body != nil {
		method = "POST"
	}
	r := performJSONWithHeadersUsingClient(t, a.client, method, a.endpoint+"/v1/"+path, key, "", body, nil)
	if r.Status != want {
		var status struct{ Error string }
		_ = json.Unmarshal(r.Body, &status)
		t.Fatalf("%s %s expected %d got %d (%s)", method, path, want, r.Status, status.Error)
	}
	return r.Body
}

func trialTLS(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	return trialCertificate(t, false)
}
func trialCertificate(t *testing.T, peer bool) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	var key crypto.Signer
	var err error
	if os.Getenv("MATRIX_SOLUTION_BROWSER") != "" {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		_, key, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{"host.docker.internal"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if peer {
		cert.ExtKeyUsage = append(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if runtime.GOOS == "linux" && runtimeStudy() && os.Getenv("MATRIX_SERVICE_TEAMS_TEST_DSN") != "" {
		cert.IPAddresses = append(cert.IPAddresses, trialBridge(t))
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	if !trust.AppendCertsFromPEM(chain) {
		t.Fatal("certificate")
	}
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), trust
}
func runTrialAPI(t *testing.T, ctx context.Context, binary, prefix string, env []string) trialAPI {
	t.Helper()
	dir := t.TempDir()
	chain, private, trust := trialTLS(t)
	addr := reserveProcessAddress(t)
	defer addr.close()
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = append(append([]string{"SystemRoot=" + os.Getenv("SystemRoot")}, env...),
		prefix+"LISTEN_ADDRESS="+addr.address,
		prefix+"TLS_KEY_FILE="+writeProtectedFile(t, dir, "key", private),
		prefix+"TLS_CERT_FILE="+writeProtectedFile(t, dir, "cert", chain))
	addr.release(t)
	child := startChildCommand(t, cmd)
	client := newProcessHTTPClient()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}
	t.Cleanup(client.CloseIdleConnections)
	endpoint := "https://" + addr.address
	for range 200 {
		assertAuthorityProcessRunning(t, prefix, child)
		if resp, err := client.Get(endpoint + "/ready"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 204 {
				return trialAPI{endpoint: endpoint, client: client, child: child, certificate: chain}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("trial startup", prefix)
	return trialAPI{}
}

// A long physical fleet exercise can outlast the ordinary session.
// Authenticate again with the rotated secret and check that the original
// mandate still belongs to exactly the same principal. No IAM overrides.
func fleetLogin(iam, login, password, label, principal string) func(*testing.T) string {
	if !elasticTrial() {
		return nil
	}
	return func(t *testing.T) string {
		t.Helper()
		session := loginIAM(t, iam, login, password, "resume-"+label)
		if string(session.Session.PrincipalID) != principal {
			t.Fatal("principal changed on login")
		}
		return session.Credential
	}
}

type trialParty struct {
	newSession              func(*testing.T) string
	account, principal, key string
}

func (p trialParty) grant() map[string]any {
	return map[string]any{"account": p.account, "principal": p.principal, "until": time.Now().Add(time.Hour)}
}

func trialIdentity(t *testing.T, iam, operator, label string) (trialParty, []string) {
	name := "trial-" + label + "-" + newManagedHexSuffix(t)
	initial, rotated := "Init7!"+newManagedHexSuffix(t), "Use9!"+newManagedHexSuffix(t)
	if r := performJSON(t, "POST", iam+"/v1/accounts", operator, map[string]any{"id": name, "displayName": label, "rootLoginName": name, "rootDisplayName": "Trial user", "initialPassword": initial, "requestId": "account-" + label}); r.Status != 201 {
		t.Fatal("create trial party", r.Status)
	}
	session := loginIAM(t, iam, name, initial, "login-"+label)
	changePasswordIAM(t, iam, session.Credential, initial, rotated, "rotate-"+label)
	principal := string(session.Session.PrincipalID)
	return trialParty{account: name, principal: principal, key: session.Credential, newSession: fleetLogin(iam, name, rotated, label, principal)}, []string{initial, rotated, session.Credential}
}

type commercialTrial struct {
	transfer                         *movementTrial
	overflow, delegate               trialParty
	browser                          func(*testing.T, bool)
	renewals                         []func(*testing.T, bool)
	poolMembers                      map[string]string
	hosts                            []tenantHost
	plans                            map[string]placementPlan
	solution                         map[string]json.RawMessage
	api                              trialAPI
	buyer, other, collector, finance trialParty
	binary                           string
	cost                             int64
}

func newCommercialTrial(t *testing.T, ctx context.Context, root, dir, iam, operator string, teams []serviceTeam) (*commercialTrial, []string) {
	t.Helper()
	buyer, credentials := trialIdentity(t, iam, operator, "buyer")
	other, second := trialIdentity(t, iam, operator, "other")
	collector, third := trialIdentity(t, iam, operator, "collector")
	finance, fourth := trialIdentity(t, iam, operator, "finance")
	credentials = append(credentials, fourth...)
	credentials = append(append(credentials, second...), third...)
	grants := []map[string]any{buyer.grant(), other.grant(), collector.grant(), finance.grant()}
	products := []string{"tenancy", "business-audit"}
	grants[0]["products"], grants[1]["products"] = products, products
	grants[2]["collect"], grants[3]["finance"] = products, true
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	centers, meters := map[string]any{}, map[string]any{}
	var assignments, offers []map[string]any
	studies := map[string]any{}
	pricing := map[string]any{}
	var meterKeys []string
	for _, team := range teams {
		name := team.name
		raw, err := os.ReadFile(filepath.Join(root, "app", "service", strings.ReplaceAll(name, "-", ""), "testdata", "trial-offer.json"))
		if err != nil {
			t.Fatal(err)
		}
		var offer map[string]any
		if json.Unmarshal(raw, &offer) != nil || offer["product"] != name {
			t.Fatal("trial offer")
		}
		// Issue the synthetic card for the current isolated experiment only.
		offer["from"], offer["until"] = now.Add(-time.Minute), now.Add(time.Hour)
		if name == "business-audit" && auditExperiment() == "" {
			// Keep the original quota probe out of the customer catalog.
			delete(offer, "pricingVersion")
			offer["revision"], offer["isolation"] = "pilot-v1", "dedicated-db"
			offer["profiles"] = json.RawMessage(`[{
  "id": "sandbox",
  "evidence": "saas-resource-accounts-business-audit",
  "limits": {
    "eventsPerDay": {"min": 1, "max": 2, "step": 1, "preset": 1},
    "retentionDays": {"min": 30, "max": 30, "step": 1, "preset": 30},
    "eventsPerSecond": {"min": 2, "max": 2, "step": 1, "preset": 2},
    "maxPending": {"min": 3, "max": 3, "step": 1, "preset": 3},
    "maxEventBytes": {"min": 1024, "max": 1024, "step": 1, "preset": 1024},
    "concurrentQueries": {"min": 2, "max": 2, "step": 1, "preset": 2},
    "maxExport": {"min": 0, "max": 0, "step": 1, "preset": 0}
  }
}]`)
		}
		if team.allocation == "" {
			offers = append(offers, offer)
		}
		party := trialParty{account: team.resource.tenantID, principal: team.principal, key: team.credential}
		g := party.grant()
		g["center"] = team.center()
		if name == "business-audit" && poolTrial() != "" {
			g["releasePools"] = []string{team.center()}
			if team.center() == standbyPool {
				g["maintainPools"] = []string{standbyPool}
			}
		}
		grants = append(grants, g)
		centers[team.center()] = map[string]any{"account": party.account, "payer": "company", "budgetMinor": 1000}
		if runtimeStudy() {
			customer := buyer.account
			if team.allocation != "" {
				customer = other.account
			}
			study, keys, rules := trialStudy(team, customer, meters, start)
			if placementTrial() {
				study["scope"].(map[string]any)["seconds"] = steadySeconds
			}
			if auditExperiment() != "" && name == "business-audit" {
				configureAuditStudy(t, root, study, pricing, buyer, other)
			}
			studies[team.center()] = study
			assignments = append(assignments, rules...)
			meterKeys = append(meterKeys, keys...)
			continue
		}
		for _, unit := range []string{"database-byte-sample", "cpu-second"} {
			meter := name
			m := map[string]any{"source": "managed-pg", "account": party.account, "resource": team.installation.ID, "product": name, "environment": "sandbox", "unit": unit}
			if unit == "cpu-second" {
				meter += "-cpu"
			} else {
				m["rate"] = map[string]any{"version": "synthetic-size-v1", "minor": 100, "block": 1048576}
			}
			meters[meter] = m
			assignments = append(assignments, map[string]any{"meter": meter, "from": start, "until": start.AddDate(0, 1, 0), "weights": map[string]int{name: 1}})
		}
	}
	book := map[string]any{"period": now.Format("2006-01"), "currency": "CNY", "version": "showback-1", "centers": centers, "meters": meters, "assignments": assignments}
	if runtimeStudy() {
		grants[2]["collect"] = meterKeys
	}
	config := map[string]any{"offers": offers, "book": book, "grants": grants, "studies": studies, "pricing": pricing}
	var adviser, secondAdviser, overflow, delegate trialParty
	if os.Getenv("MATRIX_SOLUTION_STUDY") == "1" {
		if !runtimeStudy() {
			t.Fatal("solution acceptance requires metering")
		}
		var private []string
		adviser, private = trialIdentity(t, iam, operator, "adviser")
		credentials = append(credentials, private...)
		g := adviser.grant()
		g["products"], g["advises"] = products, buyer.account
		config["grants"] = append(grants, g)
		config["workbench"] = map[string]any{
			"alias": "retail-pilot", "targetBps": 3000,
			"template": map[string]any{"version": "retail-v1", "region": "local-primary", "isolation": "dedicated-db",
				"pairs": []map[string]any{{"tenancy": "sandbox", "audit": "sandbox", "evidence": "onboarding-audit-v1", "maxPeakSeconds": 1, "onlineDays": 30}}},
			"reservations": map[string]any{"web": map[string]int{"milliCpu": 2}, "postgres": map[string]int{"milliCpu": 2, "baseBytes": 8388608},
				"elasticsearch": map[string]int{"milliCpu": 5}, "logstash": map[string]int{"milliCpu": 5}, "kibana": map[string]int{"milliCpu": 5}},
		}
		if placementTrial() {
			if twoSharedBuyers() {
				secondAdviser, private = trialIdentity(t, iam, operator, "second-adviser")
				credentials = append(credentials, private...)
				grant := secondAdviser.grant()
				grant["products"], grant["advises"] = products, other.account
				config["grants"] = append(config["grants"].([]map[string]any), grant)
			}
			raw, err := os.ReadFile(filepath.Join(root, "app", "service", "commerce", "testdata", "retail-workbench.json"))
			if err != nil || !json.Valid(raw) {
				t.Fatal("approved workbench configuration")
			}
			if poolTrial() != "" {
				var wb map[string]any
				if json.Unmarshal(raw, &wb) != nil {
					t.Fatal("pool workbench")
				}
				delete(wb["elk"].(map[string]any), "sharedProfiles")
				if elasticTrial() {
					elk := wb["elk"].(map[string]any)
					elk["elastic"] = []string{standbyPool}
					elk["idleSeconds"] = 30
					if predictiveTrial() {
						elk["prediction"] = map[string]int{"leadSeconds": 1200, "warmSeconds": 1200, "mergeBps": 8000}
					}
					overflow, private = trialIdentity(t, iam, operator, "overflow")
					credentials = append(credentials, private...)
					delegate, private = trialIdentity(t, iam, operator, "delegate")
					credentials = append(credentials, private...)
					account, mandate := overflow.grant(), delegate.grant()
					account["products"], mandate["products"], mandate["advises"] = products, products, overflow.account
					config["grants"] = append(config["grants"].([]map[string]any), account, mandate)
				}
				config["workbench"] = wb
			} else {
				config["workbench"] = json.RawMessage(raw)
			}
		}
	}
	policy, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	api, binary, pw := provisionTrialCommerce(t, ctx, root, dir, iam, policy)
	api.call(t, operator, "costs", nil, 403)
	api.call(t, buyer.key, "costs", nil, 403)
	api.call(t, teams[0].credential, "offers", nil, 403)
	var list []any
	if json.Unmarshal(api.call(t, buyer.key, "offers", nil, 200), &list) != nil || len(list) != 2 {
		t.Fatal("catalog")
	}
	trial := &commercialTrial{overflow: overflow, delegate: delegate, api: api, buyer: buyer, other: other, collector: collector, finance: finance, binary: binary}
	if adviser.key != "" {
		if placementTrial() {
			trial.acceptPlacements(t, adviser, secondAdviser)
		} else {
			trial.acceptSolution(t, adviser)
		}
		if browser := os.Getenv("MATRIX_SOLUTION_BROWSER"); browser != "" {
			trial.browser = func(t *testing.T, calibrated bool) {
				// Only ephemeral test principals cross this private pipe. Pin the
				// exact loopback certificate without modifying the OS trust store.
				input, err := json.Marshal(map[string]any{"endpoint": api.endpoint, "cert": string(api.certificate), "sa": adviser.key, "buyer": buyer.key, "tiers": placementTrial(), "pool": poolTrial(), "calibrated": calibrated})
				if err != nil {
					t.Fatal(err)
				}
				defer clear(input)
				ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "node", filepath.Join(root, "test", "authorityprocess", "testdata", "workbench.cjs"), browser, os.Getenv("MATRIX_SOLUTION_SCREENSHOTS"))
				cmd.Env = []string{}
				for _, k := range []string{"PATH", "NODE_PATH", "SystemRoot", "TEMP", "TMP", "USERPROFILE", "HOME", "LOCALAPPDATA"} {
					cmd.Env = append(cmd.Env, k+"="+os.Getenv(k))
				}
				cmd.Stdin = bytes.NewReader(input)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("workbench browser failed at %s", safeBrowserStep(out))
				}
				if poolTrial() == "" {
					t.Log("workbench browser passed graph, comparison, buyer acceptance and export")
				} else {
					t.Logf("workbench browser checked capacity, renewal and placement calibrated=%t", calibrated)
				}
			}
			if !elasticTrial() {
				trial.browser(t, false)
			}
		}
	}
	return trial, append(credentials, pw)
}

func provisionTrialCommerce(t *testing.T, ctx context.Context, root, dir, iam string, policy []byte) (trialAPI, string, string) {
	t.Helper()
	conn, err := pgx.ParseConfig(os.Getenv("MATRIX_SERVICE_TEAMS_TEST_DSN"))
	if err != nil {
		t.Fatal("test database config")
	}
	db, err := pgx.ConnectConfig(ctx, conn)
	if err != nil {
		t.Fatal("test database")
	}
	defer db.Close(ctx)
	var secret [32]byte
	rand.Read(secret[:])
	pw := hex.EncodeToString(secret[:])
	if _, err := db.Exec(ctx, "CREATE ROLE commerce_runtime LOGIN PASSWORD '"+pw+"'"); err != nil {
		t.Fatal("commerce role")
	}
	if _, err := db.Exec(ctx, "CREATE DATABASE trial_commerce"); err != nil {
		t.Fatal("commerce database")
	}
	conn.Database = "trial_commerce"
	dsn := func() []byte {
		addr := url.URL{Scheme: "postgresql", Host: net.JoinHostPort(conn.Host, strconv.Itoa(int(conn.Port))), User: url.UserPassword(conn.User, conn.Password), Path: "/" + conn.Database, RawQuery: "sslmode=disable"}
		return []byte(addr.String())
	}
	binary := buildAuthorityBinary(t, ctx, root, dir, "matrix-commerce", "./app/service/commerce/cmd/matrix-commerce")
	config := "MATRIX_COMMERCE_POLICY_FILE=" + writeProtectedFile(t, dir, "commercial-policy", policy)
	cmd := exec.CommandContext(ctx, binary, "provision")
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), config, "MATRIX_COMMERCE_DATABASE_DSN_FILE=" + writeProtectedFile(t, dir, "trial-admin", dsn())}
	if err := cmd.Run(); err != nil {
		t.Fatal("commerce provisioning", err)
	}
	conn.User, conn.Password = "commerce_runtime", pw
	env := []string{config, "MATRIX_COMMERCE_IAM_ENDPOINT=" + iam, "MATRIX_COMMERCE_DATABASE_DSN_FILE=" + writeProtectedFile(t, dir, "trial-conn", dsn())}
	api := runTrialAPI(t, ctx, binary, "MATRIX_COMMERCE_", env)
	return api, binary, pw
}

func (c *commercialTrial) quote(t *testing.T, team serviceTeam) json.RawMessage {
	t.Helper()
	name := team.name
	if c.solution != nil {
		v := c.solution[team.center()]
		if len(v) == 0 {
			t.Fatal("missing accepted commercial line")
		}
		return v
	}
	values := map[string]int{"enterprises": 2, "retentionHours": 24}
	target := int64(1920)
	capacity := "enterprises"
	if name == "business-audit" {
		values = map[string]int{"eventsPerDay": 2, "retentionDays": 30, "eventsPerSecond": 2, "maxEventBytes": 1024, "maxPending": 3, "concurrentQueries": 2, "maxExport": 0}
		target = 900
		capacity = "eventsPerDay"
	}
	request := map[string]any{"product": name, "revision": "pilot-v1", "region": "local-primary", "currency": "CNY", "isolation": "dedicated-db", "mode": "recommend", "needs": values, "budgetMinor": target - 1}
	key := c.buyer.key
	var items []struct {
		Fingerprint                  string
		TotalMinor, BudgetDeltaMinor int64
		Estimates                    map[string]int64
	}
	eval := func() {
		if json.Unmarshal(c.api.call(t, key, "evaluations", request, 200), &items) != nil || len(items) != 1 || items[0].Fingerprint == "" {
			t.Fatal("evaluation", name)
		}
	}
	eval()
	if items[0].TotalMinor != target || items[0].BudgetDeltaMinor != 1 {
		t.Fatal("recommendation")
	}
	values[capacity] = 1
	request["mode"], request["profile"] = "preset", "sandbox"
	eval()
	if items[0].TotalMinor >= target {
		t.Fatal("preset")
	}
	values[capacity] = 3
	c.api.call(t, key, "evaluations", request, 422)
	values[capacity] = 2
	request["mode"], request["selection"] = "custom", values
	eval()
	if items[0].TotalMinor != target || name == "business-audit" && items[0].Estimates["retainedRawLimit"] != 61440 {
		t.Fatal("price or capacity")
	}
	if os.Getenv("MATRIX_SERVICE_TEAMS_TEST_PRESET") == "1" {
		values[capacity] = 1
		delete(request, "selection")
		request["mode"] = "preset"
		target = map[string]int64{"tenancy": 1020, "business-audit": 650}[name]
		eval()
		if items[0].TotalMinor != target {
			t.Fatal("preset quote")
		}
	}
	id := "trial-" + name
	issue := map[string]any{"id": id, "request": request, "fingerprint": "old"}
	c.api.call(t, key, "quotes", issue, 409)
	issue["fingerprint"] = items[0].Fingerprint
	snapshot := c.api.call(t, key, "quotes", issue, 200)
	if !bytes.Equal(snapshot, c.api.call(t, key, "quotes", issue, 200)) || bytes.Contains(snapshot, []byte(team.installation.ID)) || bytes.Contains(snapshot, []byte("budgetMinor\":1000")) || bytes.Contains(snapshot, []byte("synthetic-size")) {
		t.Fatal("duplicate or private price data")
	}
	var priced struct {
		Trial struct {
			Result struct {
				TotalMinor int64
				Lines      []struct{ PriceMinor, Quantity, NetMinor int64 }
			}
		}
	}
	if json.Unmarshal(snapshot, &priced) != nil || priced.Trial.Result.TotalMinor != target {
		t.Fatal("quote drift")
	}
	sum := int64(0)
	for _, line := range priced.Trial.Result.Lines {
		if line.Quantity*line.PriceMinor != line.NetMinor {
			t.Fatal("unexpected offer line")
		}
		sum += line.NetMinor
	}
	if sum != target {
		t.Fatal("customer price does not reconcile")
	}
	path := "quotes/" + id
	c.api.call(t, c.other.key, path, nil, 404)
	c.api.call(t, team.credential, path, nil, 403)
	c.api.call(t, c.other.key, path+"/confirm", map[string]any{"fingerprint": items[0].Fingerprint}, 404)
	confirm := map[string]any{"fingerprint": items[0].Fingerprint}
	result := c.api.call(t, key, path+"/confirm", confirm, 200)
	if !bytes.Equal(result, c.api.call(t, key, path+"/confirm", confirm, 200)) {
		t.Fatal("duplicate confirmation")
	}
	var accepted struct {
		Product    string
		Parameters json.RawMessage
	}
	var bound struct{ Revision string }
	if json.Unmarshal(result, &accepted) != nil || accepted.Product != name || json.Unmarshal(accepted.Parameters, &bound) != nil || bound.Revision != items[0].Fingerprint {
		t.Fatal("contract handoff")
	}
	t.Logf("%s selected revision %.12s monthly trial %d minor CNY", name, bound.Revision, target)
	return accepted.Parameters
}

func (c *commercialTrial) measure(t *testing.T, team, other serviceTeam, raw []byte) {
	var f map[string]any
	if json.Unmarshal(raw, &f) != nil {
		t.Fatal("invalid resource meter")
	}
	n, ok := f["quantity"].(float64)
	if !ok || f["resource"] != team.installation.ID || f["account"] != team.resource.tenantID {
		t.Fatal("measurement scope")
	}
	size := int64(n)
	t.Helper()
	if size <= 0 {
		t.Fatal("database size")
	}
	name := team.name
	teamView := func() []byte { return c.api.call(t, team.credential, "costs", nil, 200) }
	if before := teamView(); !bytes.Contains(before, []byte("missing_measurement")) || bytes.Contains(before, []byte(other.installation.ID)) {
		t.Fatal("missing fact or account isolation")
	}
	c.api.call(t, c.collector.key, "costs", nil, 403)
	c.api.call(t, c.finance.key, "measurements", f, 403)
	f["resource"] = other.installation.ID
	c.api.call(t, c.collector.key, "measurements", f, 400)
	f["resource"] = team.installation.ID
	c.api.call(t, team.credential, "measurements", f, 403)
	c.api.call(t, c.buyer.key, "measurements", f, 403)
	for range 2 {
		c.api.call(t, c.collector.key, "measurements", f, 204)
	}
	f["quantity"] = size + 1
	c.api.call(t, c.collector.key, "measurements", f, 409)
	f["id"] = "duplicate-" + name
	c.api.call(t, c.collector.key, "measurements", f, 409)
	v := teamView()
	var report struct {
		Center     string
		Incomplete bool
		Summary    struct{ Net, Variance int64 }
		Items      []struct {
			Resource, Gap string
			Measurement   *struct {
				Quantity    int64
				From, Until time.Time
			}
		}
	}
	expected := (size*100 + 524288) / 1048576
	if json.Unmarshal(v, &report) != nil || !report.Incomplete || report.Center != name || report.Summary.Net != expected || report.Summary.Variance != expected-1000 ||
		len(report.Items) != 2 || report.Items[0].Resource != team.installation.ID || report.Items[0].Measurement == nil || report.Items[0].Measurement.Quantity != size || !report.Items[0].Measurement.Until.After(report.Items[0].Measurement.From) || report.Items[1].Gap != "missing_measurement" || bytes.Contains(v, []byte(other.installation.ID)) {
		t.Fatal("team cost projection", name)
	}
	c.cost += expected
	var consolidated struct{ Priced, Unallocated int64 }
	if json.Unmarshal(c.api.call(t, c.finance.key, "costs", nil, 200), &consolidated) != nil || consolidated.Priced != c.cost || consolidated.Unallocated != 0 {
		t.Fatal("unbalanced book")
	}
	t.Logf("%s observed %d bytes, allocated %d minor CNY, variance %+d, cpu-second missing", name, size, expected, report.Summary.Variance)
}

func exerciseSelectedProduct(t *testing.T, api trialAPI, team serviceTeam, other serviceTeam, source string, plan json.RawMessage) {
	t.Helper()
	api.call(t, other.credential, "usage", nil, 403)
	var want, got map[string]any
	if json.Unmarshal(plan, &want) != nil {
		t.Fatal("selected contract")
	}
	var u struct {
		Plan                                      json.RawMessage
		Occupied, Accepted, Remaining, EventBytes int64
	}
	limit := 2
	if os.Getenv("MATRIX_SERVICE_TEAMS_TEST_PRESET") == "1" {
		limit = 1
	}
	if placementTrial() && team.name == "tenancy" {
		limit = int(want["enterprises"].(float64))
	}
	for n := 0; n <= limit; n++ {
		status := 200
		if n == limit {
			status = 429
		}
		id := []string{"one", "two", "three"}[n]
		path := "enterprises"
		body := map[string]any{"id": id, "name": id}
		if team.name == "business-audit" {
			path = "events"
			body = map[string]any{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339), "actorRef": "agent", "action": "contract.approved", "targetRef": "invoice", "outcome": "success", "correlationId": "approve"}
		}
		result := api.call(t, source, path, body, status)
		if n == 0 {
			api.call(t, source, path, body, 200)
		}
		if n == limit && !bytes.Contains(result, []byte(map[string]string{"tenancy": "enterprise_quota", "business-audit": "daily_limit"}[team.name])) {
			t.Fatal("wrong limit")
		}
	}
	if json.Unmarshal(api.call(t, source, "usage", nil, 200), &u) != nil || json.Unmarshal(u.Plan, &got) != nil || !maps.Equal(got, want) {
		t.Fatal("plan changed during delivery", team.name)
	}
	if team.name == "tenancy" && u.Occupied != int64(limit) || team.name == "business-audit" && (u.Accepted != int64(limit) || u.Remaining != 0 || u.EventBytes <= 0) {
		t.Fatal("usage")
	}
	t.Logf("%s service quota enforced, occupied=%d accepted=%d bytes=%d excess=429", team.name, u.Occupied, u.Accepted, u.EventBytes)
}

func (c *commercialTrial) acceptSolution(t *testing.T, sa trialParty) {
	t.Helper()
	type doc = map[string]any
	a := c.api
	a.call(t, c.buyer.key, "workbench", nil, 403)
	a.call(t, sa.key, "workbench", nil, 200)
	needs := doc{"enterprises": 1, "retentionHours": 24, "eventsPerDay": 1, "typicalBytes": 169, "maxEventBytes": 1024, "eventsPerSecond": 1, "peakSeconds": 1, "onlineDays": 7, "retentionDays": 30, "concurrentQueries": 1, "maxExport": 0}
	brief := doc{"template": "retail-v1", "environment": "sandbox", "region": "local-primary", "isolation": "dedicated-db", "recovery": "best-effort", "needs": needs, "budgetMinor": 2500}
	compact := doc{"identity": "application", "tenancy": doc{"mode": "recommend"}, "audit": doc{"mode": "recommend"}}
	reserve := doc{"identity": "enterprise",
		"tenancy": doc{"mode": "custom", "profile": "sandbox", "selection": doc{"enterprises": 2, "retentionHours": 24}},
		"audit":   doc{"mode": "custom", "profile": "sandbox", "selection": doc{"eventsPerDay": 2, "retentionDays": 30, "eventsPerSecond": 2, "maxPending": 3, "maxEventBytes": 1024, "concurrentQueries": 2, "maxExport": 0}}}
	req := doc{"brief": brief, "options": []doc{compact, reserve}}
	compare := func(expect int) []byte { return a.call(t, sa.key, "workbench/compare", req, expect) }
	delete(needs, "maxExport")
	compare(400)
	needs["maxExport"] = 0
	needs["peakSeconds"] = 2
	compare(422)
	needs["peakSeconds"] = 1
	needs["enterprises"] = 3
	compare(422)
	needs["enterprises"] = 1
	req["buyer"] = c.other.account
	compare(400)
	delete(req, "buyer")
	type plan struct {
		MonthlyMinor, BudgetDeltaMinor int64
		Links                          [][3]string
		RawBytes                       map[string]int
		Items                          []struct {
			Product  string
			Selected struct {
				Fingerprint string
				TotalMinor  int64
			}
		}
	}
	var both []struct {
		Plan                plan
		CostNano, GrossNano int64
		Digest              string
		Resources           []struct{ Forecast struct{ TotalNano int64 } }
	}
	raw := compare(200)
	if json.Unmarshal(raw, &both) != nil || len(both) != 2 || both[0].Digest == both[1].Digest || !bytes.Equal(raw, compare(200)) {
		t.Fatal("solution comparison drift")
	}
	for i, p := range both {
		b := p.Plan
		if len(b.Items) != 2 || len(p.Resources) != 2 || b.MonthlyMinor != []int64{1670, 2820}[i] || b.BudgetDeltaMinor != b.MonthlyMinor-2500 || b.Items[0].Selected.TotalMinor+b.Items[1].Selected.TotalMinor != b.MonthlyMinor || p.CostNano <= 0 || p.CostNano != p.Resources[0].Forecast.TotalNano+p.Resources[1].Forecast.TotalNano || p.GrossNano != b.MonthlyMinor*10000000-p.CostNano || b.RawBytes["daily"] != 169 || b.RawBytes["online"] != 1183 || b.RawBytes["retained"] != 5070 || len(b.Links) != 3 || b.Links[2][0] != []string{"client", "tenancy"}[i] {
			t.Fatal("invalid solution economics", i)
		}
		t.Logf("retail option %d monthlyMinor=%d costNano=%d grossNano=%d deltaMinor=%d", i, b.MonthlyMinor, p.CostNano, p.GrossNano, b.BudgetDeltaMinor)
	}
	selected := 1
	if os.Getenv("MATRIX_SERVICE_TEAMS_TEST_PRESET") == "1" {
		selected = 0
	}
	submit := doc{"id": "trial", "brief": brief, "option": []doc{compact, reserve}[selected], "digest": both[1-selected].Digest}
	a.call(t, sa.key, "solutions", submit, 409)
	submit["digest"] = both[selected].Digest
	export := a.call(t, sa.key, "solutions", submit, 200)
	if !bytes.Equal(export, a.call(t, sa.key, "solutions", submit, 200)) || !bytes.Equal(export, a.call(t, c.buyer.key, "solutions/trial", nil, 200)) {
		t.Fatal("unstable customer export")
	}
	for _, k := range []string{c.buyer.account, c.other.account, sa.principal, sa.account, "costNano", "grossNano", "synthetic-window", "resources", "forecast", "principal", "postgres", "instance-millisecond"} {
		if bytes.Contains(export, []byte(k)) {
			t.Fatal("private data in customer projection")
		}
	}
	var signed struct {
		Fingerprint string
		Plan        plan
	}
	if json.Unmarshal(export, &signed) != nil || signed.Fingerprint == "" || signed.Plan.MonthlyMinor != both[selected].Plan.MonthlyMinor {
		t.Fatal("buyer proposal")
	}
	path := "solutions/trial/accept"
	accept := doc{"fingerprint": signed.Fingerprint}
	a.call(t, sa.key, path, accept, 403)
	a.call(t, c.other.key, "solutions/trial", nil, 404)
	a.call(t, c.other.key, path, accept, 404)
	a.call(t, c.buyer.key, path, doc{"fingerprint": "obsolete"}, 409)
	a.call(t, c.buyer.key, "quotes/trial-tenancy", nil, 404)
	confirmed := a.call(t, c.buyer.key, path, accept, 200)
	if !bytes.Equal(confirmed, a.call(t, c.buyer.key, path, accept, 200)) {
		t.Fatal("repeated acceptance")
	}
	c.solution = map[string]json.RawMessage{}
	for _, item := range signed.Plan.Items {
		q := "quotes/trial-" + item.Product
		var r struct{ Confirmed time.Time }
		if json.Unmarshal(a.call(t, c.buyer.key, q, nil, 200), &r) != nil || r.Confirmed.IsZero() {
			t.Fatal("missing buyer receipt")
		}
		var h struct {
			Parameters json.RawMessage
			Confirmed  time.Time
			Product    string
		}
		if json.Unmarshal(a.call(t, c.buyer.key, q+"/confirm", doc{"fingerprint": item.Selected.Fingerprint}, 200), &h) != nil || !r.Confirmed.Equal(h.Confirmed) || h.Product != item.Product {
			t.Fatal("incorrect handoff")
		}
		var param struct{ Revision string }
		if json.Unmarshal(h.Parameters, &param) != nil || param.Revision != item.Selected.Fingerprint {
			t.Fatal("stale quote handoff")
		}
		c.solution[item.Product] = h.Parameters
	}
	t.Logf("accepted option %d, submitted both exact receipts; customer isolation verified", selected)
}

func safeBrowserStep(out []byte) string {
	for _, step := range []string{"launch", "open", "login", "graph", "comparison", "quote", "buyer", "accept", "export", "mobile"} {
		if bytes.Contains(out, []byte("gate-"+step+"!")) {
			return step
		}
	}
	return "startup"
}
