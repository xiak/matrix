package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/data/identity"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

// Each application has a separate executable, credentials and managed
// database. Only the public HTTPS contract crosses the product boundary.
type productAPI struct {
	ownerContext            context.Context
	prefix, binary, address string
	values                  map[string]string
	client                  *http.Client
	cert                    string
	server                  *exec.Cmd
}

func input(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if text, ok := v.(string); ok {
		data = []byte(text)
	}
	file := filepath.Join(t.TempDir(), "input")
	if err != nil || os.WriteFile(file, data, 0600) != nil {
		t.Fatal("test secret")
	}
	return file
}
func product(t *testing.T, name string) *productAPI {
	t.Helper()
	p := &productAPI{ownerContext: t.Context(), binary: os.Getenv("MATRIX_TEST_" + name + "_BINARY"), prefix: "MATRIX_" + name + "_", values: map[string]string{}}
	if !filepath.IsAbs(p.binary) {
		t.Fatal("missing product executable")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.address = listener.Addr().String()
	listener.Close()
	p.values["LISTEN_ADDRESS"] = p.address
	p.values["TLS_CERT_FILE"] = os.Getenv("MATRIX_TEST_CERT")
	p.values["TLS_KEY_FILE"] = os.Getenv("MATRIX_TEST_PRIVATE")
	cert, err := os.ReadFile(p.values["TLS_CERT_FILE"])
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(cert) {
		t.Fatal("loopback certificate")
	}
	p.cert = string(cert)
	p.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(p.stop)
	return p
}
func (p *productAPI) command(ctx context.Context, overrides map[string]string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, p.binary, args...)
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	for k, v := range p.values {
		if _, ok := overrides[k]; !ok {
			cmd.Env = append(cmd.Env, p.prefix+k+"="+v)
		}
	}
	for k, v := range overrides {
		cmd.Env = append(cmd.Env, p.prefix+k+"="+v)
	}
	return cmd
}
func (p *productAPI) stop() {
	p.client.CloseIdleConnections()
	if p.server != nil {
		_ = p.server.Process.Kill()
		_ = p.server.Wait()
		p.server = nil
	}
}
func (p *productAPI) start(t *testing.T) {
	t.Helper()
	p.server = p.command(p.ownerContext, nil)
	if err := p.server.Start(); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		resp, err := p.client.Get("https://" + p.address + "/ready")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 204 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s failed readiness", p.prefix)
}

func (p *productAPI) post(t *testing.T, path, key string, v any, want int) map[string]any {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", "https://"+p.address+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		t.Fatal("service unavailable", path)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		t.Fatalf("%s got %d want %d", path, res.StatusCode, want)
	}
	var obj map[string]any
	if want == 200 && json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&obj) != nil {
		t.Fatal("response", path)
	}
	return obj
}

type tenantApp struct {
	*productAPI
	owner, secret, instance string
}

func startTenancy(t *testing.T) *tenantApp {
	t.Helper()
	db := provisionProducts(t)
	p := product(t, "TENANCY")
	a := &tenantApp{p, fixtureKey(), fixtureKey(), "acceptance-" + fixtureKey()[:12]}
	password := fixtureKey()
	if _, err := db.admin.Exec(t.Context(), "CREATE ROLE tenancy_runtime LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal("tenancy role")
	}
	p.values["INSTANCE"] = a.instance
	p.values["AUDIENCE"] = "contract"
	p.values["RETENTION_HOURS"] = "24"
	if err := p.command(t.Context(), map[string]string{"DATABASE_DSN_FILE": input(t, db.address.String())}, "provision").Run(); err != nil {
		t.Fatal("tenancy provision", err)
	}
	dsn := db.address
	dsn.User = url.UserPassword("tenancy_runtime", password)
	p.values["DATABASE_DSN_FILE"] = input(t, dsn.String())
	p.values["CREDENTIALS_FILE"] = input(t, map[string]string{"application": a.secret, "operator": a.owner})
	p.start(t)
	return a
}

func (a *tenantApp) enroll(t *testing.T, space, subject string) func(*testing.T, int) string {
	t.Helper()
	invite := a.post(t, "enterprises/"+space+"/invitations", a.owner, map[string]string{"subject": subject}, 200)
	password := fixtureKey()
	a.post(t, "enroll", "", map[string]any{"invitation": invite["invitation"], "password": password}, 204)
	return func(t *testing.T, want int) string {
		t.Helper()
		token, _ := a.post(t, "login", "", map[string]string{"enterprise": space, "subject": subject, "password": password}, want)["token"].(string)
		if want == 200 && token == "" {
			t.Fatal("login")
		}
		return token
	}
}

func (a *tenantApp) binding(id string) identity.Binding {
	return identity.Binding{Kind: "tenancy", Revision: "tenancy-v1", Endpoint: "https://" + a.address + "/v1/introspect", Issuer: a.instance, Audience: "contract", Enterprise: id, Credential: a.secret, TrustPEM: a.cert, Grants: []domain.Grant{
		{Subject: "owner", Permissions: []domain.Permission{domain.LinkIdentity}},
		{Subject: "reader", Permissions: []domain.Permission{domain.InspectEvidence, domain.RequestExport}},
		{Subject: "approver", Permissions: []domain.Permission{domain.ApproveExport}},
	}}
}

type auditApp struct {
	tenants map[string]*tenantFixture
	*productAPI
	database *products
	ownerDSN string
	configs  []any
}

func (a *auditApp) add(t *testing.T, bindings ...identity.Binding) string {
	t.Helper()
	id := bindings[0].Enterprise
	tenant := a.database.tenant(t, id, bindings[0].ID())
	a.tenants[id] = tenant
	_, proof, seed := tenant.reviewer(t, bindings...)
	record := tenant.receive(t, 42)
	tenant.drain(t, 1)
	tenant.native(t, "POST", "/"+tenant.cfg.Index+"/_refresh", tenant.admin, nil, 200)
	if err := proof.Seal(id, "approval", []domain.Record{record}, seed); err != nil {
		t.Fatal(err)
	}
	clear(seed)
	s, err := tenant.ledger.Active(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	key := fixtureKey()
	review := reviewConfig{Identity: bindings[0], Alternates: bindings[1:], Checkpoints: proof, Query: tenant.query, ExportKeyFile: input(t, fixtureKey())}
	a.configs = append(a.configs, map[string]any{"id": id, "dsn": tenant.ledger.Pool.Config().ConnString(), "plan": s.Terms, "review": review, "projection": tenant.cfg,
		"sources": []any{map[string]any{"id": "approval", "credential": key, "expiresAt": time.Now().Add(time.Hour), "audience": "business-audit-ingest", "actions": []string{"contract.approved"}}}})
	a.values["CONFIG_FILE"] = input(t, map[string]any{"workspaces": a.configs})
	return key
}
func newAuditApp(t *testing.T) *auditApp {
	p := provisionProducts(t)
	api := product(t, "BUSINESS_AUDIT")
	api.values["POLICY_DIR"] = p.policies
	return &auditApp{productAPI: api, database: p, ownerDSN: input(t, p.address.String()), tenants: map[string]*tenantFixture{}}
}
func (a *auditApp) change(t *testing.T, command, id string, body any, success bool) domain.Subscription {
	t.Helper()
	out, err := a.command(t.Context(), map[string]string{"PROVISION_DSN_FILE": a.ownerDSN, "CHANGE_FILE": input(t, body)}, command, id).Output()
	if (err == nil) != success {
		t.Fatalf("unexpected %s success %t", command, err == nil)
	}
	var s domain.Subscription
	if success && (json.Unmarshal(out, &s) != nil || s.Space != id) {
		t.Fatal("missing subscription receipt")
	}
	return s
}
func (a *auditApp) search(t *testing.T, id, token string, want int) {
	t.Helper()
	result := a.post(t, "workspaces/"+id+"/search", token, usecase.Query{Filter: domain.Filter{Source: "approval"}, Limit: 10}, want)
	if want == 200 && (result["matched"] != float64(1) || result["verifiedThrough"] != float64(1)) {
		t.Fatal("existing verified history")
	}
}

func TestManagedCombination(t *testing.T) {
	if env("TEST_COMBINATION") != "1" {
		t.Skip("requires both SaaS binaries and managed resources")
	}
	tenancy := startTenancy(t)
	for _, id := range []string{"beta", "gamma"} {
		tenancy.post(t, "enterprises", tenancy.owner, map[string]string{"id": id, "name": "Customer"}, 200)
	}
	reader := tenancy.enroll(t, "beta", "reader")
	owner := tenancy.enroll(t, "beta", "owner")
	approver := tenancy.enroll(t, "beta", "approver")
	foreign := tenancy.enroll(t, "gamma", "reader")
	foreignOwner := tenancy.enroll(t, "gamma", "owner")
	external := customer(t)
	old := external.binding("beta")
	old.Grants = append(old.Grants, domain.Grant{Subject: "owner", Permissions: []domain.Permission{domain.LinkIdentity}})
	enterprise := tenancy.binding("beta")
	enterprise.Grants = append(enterprise.Grants, domain.Grant{Subject: "temporary", Permissions: []domain.Permission{domain.InspectEvidence, domain.RequestExport}})
	temporary := tenancy.enroll(t, "beta", "temporary")
	externalToken := external.issue("beta", "reader")
	externalOwner := external.issue("beta", "owner")
	t.Log("independent tenancy process and managed role ready, two enterprises with same member names")
	t.Run("audit-first", func(t *testing.T) {
		audit := newAuditApp(t)
		writer := audit.add(t, old, enterprise)
		audit.start(t)
		enrolled := reader(t, 200)
		audit.search(t, "beta", externalToken, 200)
		audit.search(t, "beta", enrolled, 403)
		// The old source remains selected until both grants and the exact
		// approved mapping have been validated.
		bind := map[string]any{"space": "beta", "expectedGeneration": 1, "reference": "link-beta", "priorRevision": old.Revision, "targetRevision": enterprise.Revision, "previousToken": externalOwner, "targetToken": foreignOwner(t, 200)}
		audit.change(t, "bind", "beta", bind, false)
		bind["targetToken"] = enrolled
		audit.change(t, "bind", "beta", bind, false)
		audit.search(t, "beta", externalToken, 200)
		bind["targetToken"] = owner(t, 200)
		linked := audit.change(t, "bind", "beta", bind, true)
		if linked.Generation != 2 || linked.Identity != enterprise.ID() || audit.change(t, "bind", "beta", bind, true) != linked {
			t.Fatal("binding replay")
		}
		audit.search(t, "beta", externalToken, 403)
		audit.search(t, "beta", foreign(t, 200), 403)
		audit.search(t, "beta", bind["targetToken"].(string), 403)
		audit.search(t, "beta", enrolled, 200)
		tenancy.stop()
		audit.search(t, "beta", enrolled, 403)
		audit.search(t, "beta", externalToken, 403)
		tenancy.start(t)
		audit.search(t, "beta", enrolled, 200)
		tenancy.post(t, "enterprises/beta/lifecycle", tenancy.owner, map[string]any{"action": "pause", "version": 1}, 200)
		audit.search(t, "beta", enrolled, 403)
		foreign(t, 200)
		tenancy.post(t, "enterprises/beta/lifecycle", tenancy.owner, map[string]any{"action": "resume", "version": 2}, 200)
		audit.search(t, "beta", enrolled, 403)
		enrolled = reader(t, 200)
		audit.search(t, "beta", enrolled, 200)
		audit.stop()
		audit.start(t)
		audit.search(t, "beta", enrolled, 200)
		closeRequest := domain.Change{Space: "beta", Action: "close", Expected: 2, Reference: "customer-exit"}
		if audit.change(t, "subscription", "beta", closeRequest, true).State != "closed" {
			t.Fatal("close audit")
		}
		audit.search(t, "beta", enrolled, 403)
		audit.post(t, "events", writer, domain.Event{}, 403)
		tenancy.post(t, "introspect", tenancy.secret, map[string]string{"token": enrolled}, 200)
		reader(t, 200)
		t.Log("joined, trusted both parties, rejected cross-enterprise and old credentials, restarted each process, closed audit only")
	})
	t.Run("tenancy-first", func(t *testing.T) {
		audit := newAuditApp(t)
		audit.add(t, enterprise, old)
		audit.add(t, tenancy.binding("gamma"))
		audit.start(t)
		beta, gamma := reader(t, 200), foreign(t, 200)
		temporaryToken := temporary(t, 200)
		audit.search(t, "beta", temporaryToken, 200)
		tenancy.post(t, "enterprises/beta/revocations", tenancy.owner, map[string]string{"subject": "temporary"}, 204)
		audit.search(t, "beta", temporaryToken, 403)
		temporary(t, 403)
		audit.search(t, "beta", beta, 200)
		audit.search(t, "gamma", gamma, 200)
		audit.search(t, "gamma", beta, 403)
		path := "workspaces/beta/exports"
		order := audit.post(t, path, beta, domain.Filter{Source: "approval"}, 200)
		id := order["id"].(string)
		approveToken := approver(t, 200)
		audit.post(t, path+"/"+id+"/approve", approveToken, struct{}{}, 400)
		audit.post(t, path+"/"+id+"/approve", approveToken, map[string]bool{"confirm": true}, 200)
		audit.post(t, "workspaces/gamma/exports/"+id+"/download", gamma, struct{}{}, 403)
		bind := map[string]any{"space": "beta", "expectedGeneration": 1, "reference": "migrate-beta", "priorRevision": enterprise.Revision, "targetRevision": old.Revision, "previousToken": owner(t, 200), "targetToken": externalOwner}
		audit.change(t, "bind", "beta", bind, true)
		audit.search(t, "beta", beta, 403)
		audit.search(t, "beta", externalToken, 200)
		audit.post(t, path+"/"+id+"/download", externalToken, struct{}{}, 403)
		audit.post(t, path+"/"+id+"/download", beta, struct{}{}, 403)
		audit.search(t, "gamma", gamma, 200)
		closeInput := map[string]any{"instance": tenancy.instance, "confirmStop": true}
		tenancy.post(t, "subscription/close", tenancy.owner, closeInput, 200)
		reader(t, 403)
		audit.search(t, "beta", externalToken, 200)
		audit.search(t, "gamma", gamma, 403)
		audit.search(t, "gamma", external.issue("gamma", "reader"), 403)
		audit.stop()
		audit.start(t)
		audit.search(t, "beta", externalToken, 200)
		audit.search(t, "gamma", gamma, 403)
		if audit.change(t, "bind", "beta", bind, true).Generation != 2 {
			t.Fatal("lost response retry")
		}
		for _, tn := range audit.tenants {
			rows, err := tn.ledger.Records(t.Context(), "approval")
			if err != nil || len(rows) != 1 || rows[0].Receipt.EventID != "evt-42" {
				t.Fatal("tenancy exit removed audit evidence", err)
			}
		}
		t.Log("tenancy stopped, migrated beta verified prior evidence, gamma denied without fallback, export approvals did not transfer")
	})
}
