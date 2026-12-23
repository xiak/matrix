package publication_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

func (x *trial) request(endpoint, key, path string, v any) (int, []byte, error) {
	method := "GET"
	var body io.Reader
	if v != nil {
		method = "POST"
		if v != true {
			body = bytes.NewReader(raw(v))
		}
	}
	req, e := http.NewRequest(method, endpoint+"/v1/"+path, body)
	if e != nil {
		return 0, nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	r, e := x.client.Do(req)
	if e != nil {
		return 0, nil, e
	}
	defer r.Body.Close()
	out, e := io.ReadAll(r.Body)
	return r.StatusCode, out, e
}
func (x *trial) call(endpoint, key, path string, v any, want int) []byte {
	x.t.Helper()
	status, out, e := x.request(endpoint, key, path, v)
	check(x.t, e)
	if status != want {
		var code struct{ Error string }
		_ = json.Unmarshal(out, &code)
		x.t.Fatalf("%s: got %d (%s), want %d", path, status, code.Error, want)
	}
	return out
}

type center struct {
	*trial
	admin, runtime *pgxpool.Pool
	policy         usecase.Policy
	endpoint       string
	identities     map[string]string
	builds         []publication.Manifest
	keys           []string
	revision       int64
}

func (x *trial) registry(admin, runtime *pgxpool.Pool, images []string, economics *usecase.DeliveryPolicy) *center {
	now := time.Now().UTC().Truncate(time.Second)
	price := int64(5)
	p := usecase.Policy{Offers: []quote.Offer{{Product: "notify", Seller: "team", Revision: "v1", Region: "local", Isolation: "dedicated", Terms: "trial", Approval: "ok", RateVersion: "p1", Currency: "CNY", From: now.Add(-time.Hour), Until: now.Add(time.Hour), Dimensions: []quote.Dimension{{ID: "bundle", Unit: "each", PriceMinor: &price}}, Profiles: []quote.Profile{{ID: "trial", Evidence: "e1", Limits: map[string]quote.Limit{"bundle": {Min: 1, Max: 2, Step: 1, Preset: 1}}}}}},
		Book: cost.Book{Period: now.Format("2006-01"), Currency: "CNY", Version: "b1", Centers: map[string]cost.Center{"team": {Account: "team", Payer: "team"}}, Meters: map[string]cost.Meter{"router": {Source: "runtime", Account: "team", Resource: "router", Product: "notify", Environment: "lab", Unit: "cpu-nanosecond"}}}}
	c := &center{trial: x, identities: map[string]string{}}
	pub := &usecase.Publishing{Inventory: publication.Inventory{Builds: map[string]publication.Manifest{}, Bindings: map[string]publication.Binding{}}, Runtimes: map[string]string{}}
	for _, user := range []string{"dev", "reviewer", "audit", "tenancy", "other"} {
		g := usecase.Grant{Account: "team", Principal: user, Until: now.Add(time.Hour), Develop: user == "dev", Review: user == "reviewer" || user == "dev"}
		if !g.Review {
			g.Account = user
			g.Consume = []string{user}
			tenant := "beta"
			if user == "tenancy" {
				tenant = "acme"
			}
			pub.Bindings[user] = publication.Binding{Account: user, ID: user, Consumer: user, Tenant: tenant, Provider: "team", Product: "notify", Environment: "lab"}
		}
		p.Grants = append(p.Grants, g)
		c.identities[user] = secret()
	}
	for j, img := range images {
		m := publication.Manifest{Contract: publication.Contract{Provider: "team", Product: "notify", Version: fmt.Sprintf("1.%d.0", j), Environment: "lab", Interface: digest("messages-v1"), Endpoint: "https://" + []string{"router", "next"}[j] + ":8443", Input: "event.v1", Output: "receipt.v1", Support: "messaging", Plan: "trial", Unit: "message", PerMinute: 20000, Bundle: 10000, PriceMinor: price, Until: now.Add(time.Hour)}, Application: "matrix-notification", Artifact: strings.TrimPrefix(img, "sha256:"), Bindings: map[string]string{"redis": x.containers["redis"], "rabbitmq": x.containers["broker"]}, Evidence: fmt.Sprintf("test-%d", j), From: now.Add(-time.Minute), Expires: now.Add(55 * time.Minute)}
		if os.Getenv("MATRIX_POOL_COSTS") == "recovery" {
			m.Endpoint = "https://front:8443"
		}
		if economics != nil && economics.Pool != nil {
			m.PerMinute = economics.Pool.Capacity.Limits["messages-per-minute"]
		}
		key := secret()
		c.builds = append(c.builds, m)
		c.keys = append(c.keys, key)
		pub.Builds[m.Key()] = m
		pub.Runtimes[m.Key()] = digest(key)
	}
	if economics != nil {
		key := c.builds[0].Key()
		pub.Delivery = map[string]usecase.DeliveryPolicy{key: *economics}
		if economics.Pool != nil {
			for _, name := range []string{"audit", "tenancy"} {
				p.Book.Centers[name] = cost.Center{Account: name, Payer: name}
				user := name + "-finance"
				c.identities[user] = secret()
				p.Grants = append(p.Grants, usecase.Grant{Principal: user, Account: name, Center: name, DeliveryStatements: []string{name}, Until: now.Add(time.Hour)})
			}
		}
		c.identities["accountant"], c.identities["collector"] = secret(), secret()
		p.Grants = append(p.Grants, usecase.Grant{Principal: "accountant", Account: "team", Center: "team", Until: now.Add(time.Hour)}, usecase.Grant{Principal: "collector", Account: "team", DeliveryMeters: []string{key}, Until: now.Add(time.Hour)})
	}
	ctx := x.t.Context()
	// First provision a commerce installation without publishing. Reopen it
	// twice with the optional policy and the same retained cost period.
	grants := p.Grants
	var retained quote.Trial
	for _, cfg := range []*usecase.Publishing{nil, pub, pub} {
		p.Publishing = cfg
		p.Grants = grants
		if cfg == nil {
			p.Grants = []usecase.Grant{{Account: "team", Principal: "dev", Until: now.Add(time.Hour), Products: []string{"notify"}}}
		}
		if !p.Valid() {
			x.t.Fatalf("policy invalid, publishing=%t book=%t inventory=%t offer=%t", cfg != nil, p.Book.Valid(), pub.Valid(), p.Offers[0].Valid())
		}
		var decoded usecase.Policy
		check(x.t, contractjson.DecodeObjectBytes(raw(p), 1<<20, &decoded))
		owner, e := postgres.New(admin, decoded)
		check(x.t, e)
		check(x.t, owner.Provision(ctx))
		access, err := postgres.New(runtime, p)
		check(x.t, err)
		if cfg == nil {
			r := quote.Request{Product: "notify", Revision: "v1", Currency: "CNY", Region: "local", Isolation: "dedicated", Needs: quote.Values{"bundle": 1}, Mode: "recommend"}
			options, err := p.Offers[0].Evaluate(r, now)
			check(x.t, err)
			retained, err = p.Offers[0].Issue(quote.Selection{Request: r, ID: "before", Fingerprint: options[0].Fingerprint}, "team", "dev", now)
			check(x.t, err)
			_, err = access.Issue(ctx, retained)
			check(x.t, err)
			_, err = access.Confirm(ctx, retained, "dev")
			check(x.t, err)
		} else {
			got, err := access.Lookup(ctx, "team", "before")
			check(x.t, err)
			if got.Confirmed == nil || got.Trial.Result.Fingerprint != retained.Result.Fingerprint {
				x.t.Fatal("lost original purchase confirmation")
			}
		}
	}
	c.admin, c.runtime, c.policy = admin, runtime, p
	c.serveRegistry()
	return c
}

func (c *center) serveRegistry() {
	x, p := c.trial, c.policy
	ctx := x.t.Context()
	db, e := postgres.New(c.runtime, p)
	if x.writers != nil {
		db, e = x.writers.Bind(p)
	}
	check(x.t, e)
	check(x.t, db.Check(ctx))
	h := nethttp.New(usecase.Service{Policy: p, DB: db, Now: time.Now}, func(ctx context.Context, token string) (string, string, error) {
		for _, g := range p.Grants {
			if token == c.identities[g.Principal] {
				return g.Account, g.Principal, nil
			}
		}
		return "", "", usecase.Denied
	}, db.Check)
	c.endpoint = x.serve(h)
}
func (c *center) change(user, action string, i, status int) {
	c.t.Helper()
	m := c.builds[i]
	cmd := publication.Change{Revision: c.revision, Action: action, Key: m.Key(), Fingerprint: m.Fingerprint()}
	if user != "dev" && user != "reviewer" {
		cmd.Binding = user
		cmd.Fingerprint = ""
	}
	if action == "draft" {
		cmd.Spec = &publication.Specification{Name: "消息通知中心", Quota: m.PerMinute}
	}
	c.call(c.endpoint, c.identities[user], "products", cmd, status)
	if status == 204 {
		c.revision++
	}
}
func (x *trial) consumer(name, token, key string) string {
	return x.consumerChannel(name, token, key, "inbox")
}
func (x *trial) consumerChannel(name, token, key, channel string) string {
	audit := name == "audit"
	files := map[string][]byte{}
	values := map[string]string{}
	app, prefix := "matrix-tenancy", "TENANCY"
	tenant := "acme"
	if audit {
		tenant = "beta"
	}
	binding := doc{"tenant": tenant, "subscription": name, "endpoint": "https://router:8443", "credential": token, "channel": channel, "since": time.Now().Add(-time.Minute).UTC()}
	extra := []string{}
	if os.Getenv("MATRIX_POOL_COSTS") == "recovery" {
		binding["endpoint"] = x.entry[0]
		if x.entry[1] != "" {
			binding["alternate"] = x.entry[1]
		}
		files["ENTRANCE_TRUST"] = x.entryTrust
		extra = append(extra, "-e", "SSL_CERT_FILE=/tmp/private/ENTRANCE_TRUST")
	} else {
		binding["alternate"] = "https://next:8443"
	}
	if audit {
		app = "matrix-business-audit"
		prefix = "BUSINESS_AUDIT"
		plan := doc{"revision": "v1", "eventsPerDay": 100, "eventsPerSecond": 100, "maxEventBytes": 4096, "maxPending": 100, "retentionDays": 7, "concurrentQueries": 2}
		ws := doc{"id": tenant, "dsn": x.dsn("audit_beta", name), "plan": plan, "notifications": binding, "sources": []doc{{"id": "contracts", "credential": key, "audience": "business-audit-ingest", "expiresAt": time.Now().Add(time.Hour).UTC(), "actions": []string{"contract.approved"}}}}
		files["CONFIG_FILE"] = raw(doc{"workspaces": []doc{ws}})
		files["PROVISION_DSN_FILE"] = []byte(x.dsn("postgres", name))
		volume := x.docker("volume", "create", x.network+"-policy")
		x.t.Cleanup(func() { x.docker("volume", "rm", volume) })
		extra = append(extra, "-v", volume+":/policy")
		x.docker("run", "--pull=never", "--rm", "--network", "none", "-v", volume+":/policy", "postgres:16-alpine", "sh", "-ec", "chown 65532:65532 /policy && chmod 700 /policy")
		values["POLICY_DIR"] = "/policy"
	} else {
		values["INSTANCE"] = "t13"
		values["AUDIENCE"] = "contract"
		values["RETENTION_HOURS"] = "24"
		files["DATABASE_DSN_FILE"] = []byte(x.dsn("postgres", name))
	}
	img := x.image(app, "1.0.0")
	opts := append(x.options(prefix, files, values), extra...)
	args := append([]string{"run", "--rm", "--network", x.network}, opts...)
	x.docker(append(args, img, "provision")...)
	delete(files, "PROVISION_DSN_FILE")
	delete(values, "PROVISION_DSN_FILE")
	if !audit {
		files["DATABASE_DSN_FILE"] = []byte(x.dsn("tenancy_runtime", name))
		files["CREDENTIALS_FILE"] = raw(doc{"operator": key, "application": secret()})
		files["NOTIFICATIONS_FILE"] = raw(doc{"bindings": []doc{binding}})
	}
	endpoint := "https://" + x.start(name, 8443, append(x.options(prefix, files, values), extra...), img)
	x.ready(name, endpoint)
	return endpoint
}
func TestInternalPublication(t *testing.T) {
	dir := os.Getenv("MATRIX_PUBLICATION_BIN")
	if dir == "" {
		t.Skip("requires isolated Docker Desktop and Linux SaaS binaries")
	}
	x, owner, runtime := newTrial(t, dir)
	pw := x.startResources()
	images := []string{x.image("matrix-notification", "1.0.0"), x.image("matrix-notification", "1.1.0")}
	c := x.registry(owner, runtime, images, nil)
	keys := map[string]string{"audit": secret(), "tenancy": secret(), "other": secret()}
	for i := range images {
		if i == 0 {
			m := c.builds[i]
			draft := publication.Change{Action: "draft", Key: m.Key(), Fingerprint: m.Fingerprint(), Spec: &publication.Specification{Name: "消息通知中心", Quota: m.PerMinute}}
			codes := make(chan int, 2)
			for range 2 {
				go func() { code, _, _ := x.request(c.endpoint, c.identities["dev"], "products", draft); codes <- code }()
			}
			one, two := <-codes, <-codes
			if min(one, two) != 204 || max(one, two) != 409 {
				t.Fatal("competing revisions", one, two)
			}
			c.revision++
		} else {
			c.change("dev", "draft", i, 204)
		}
		c.change("dev", "submit", i, 204)
		c.change("dev", "approve", i, 403)
		c.change("reviewer", "approve", i, 204)
	}
	for name := range keys {
		c.change(name, "subscribe", 0, 204)
	}
	if bytes.Contains(x.call(c.endpoint, c.identities["audit"], "products", nil, 200), []byte("rabbitmq")) {
		t.Fatal("private inventory exposed")
	}
	t.Log("two versions approved, independent subscriptions active")
	auditKey, tenantKey := secret(), secret()
	audit := x.consumer("audit", keys["audit"], auditKey)
	tenants := x.consumer("tenancy", keys["tenancy"], tenantKey)
	event := func(id, result string) doc {
		return doc{"eventId": id, "occurredAt": time.Now().UTC().Format(time.RFC3339), "actorRef": "agent", "action": "contract.approved", "targetRef": "invoice", "outcome": result, "correlationId": "approve"}
	}
	x.call(audit, auditKey, "events", event("one", "failure"), 200)
	x.call(audit, auditKey, "events", event("two", "success"), 200)
	x.call(tenants, tenantKey, "enterprises", doc{"id": "acme", "name": "Acme"}, 200)
	x.call(tenants, tenantKey, "enterprises/acme/invitations", doc{"subject": "member"}, 200)
	t.Log("both source products committed with router offline")
	routes := map[string]doc{}
	for name, key := range keys {
		b := cBinding(name)
		routes[name] = doc{"consumer": name, "tenant": b, "digest": digest(key), "kinds": []string{"audit.failure", "audit.denied"}}
	}
	routes["tenancy"]["kinds"] = []string{"tenant.invitation"}
	sinks := x.receivers()
	routes["tenancy"]["mailbox"] = "sink@example.invalid"
	routes["audit"]["webhook"] = sinks.webhook
	routes["audit"]["secret"] = sinks.secret
	start := func(i int) string {
		return c.startRouter(i, images[i], pw, sinks, routes)
	}
	router := start(0)
	for _, name := range []string{"audit", "tenancy"} {
		got := x.waitFor(router, keys[name], "messages", "delivered")
		if strings.Contains(string(got), "agent") || strings.Contains(string(got), "member") || bytes.Count(got, []byte("delivered\"")) > 2 {
			t.Fatal("template or filtering")
		}
		t.Log(name, "delivered")
	}
	x.channels(sinks, router, keys)
	c.portals(doc{"router": router, "developer": c.identities["dev"], "subscription": keys["audit"]})
	x.stop("broker")
	msg := doc{"id": "survivor", "kind": "audit.failure", "channel": "inbox"}
	x.call(router, keys["audit"], "messages", msg, 200)
	x.waitFor(router, keys["audit"], "messages/survivor", "pending")
	x.stop("router")
	x.stop("redis")
	recovery := time.Now()
	x.docker("start", x.containers["redis"], x.containers["broker"])
	router = x.restart("router")
	x.ready("router", router)
	// A running container and a live HTTP inbox do not prove RabbitMQ
	// has recovered its durable queues. Observe broker readiness separately.
	broker := x.docker("port", x.containers["broker"], "5672")
	for {
		conn, err := amqp.DialConfig("amqp://notify:"+pw+"@"+broker+"/", amqp.Config{Dial: amqp.DefaultDial(3 * time.Second)})
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Since(recovery) > 2*time.Minute {
			t.Fatal("broker did not restore AMQP within two minutes")
		}
		time.Sleep(time.Second)
	}
	t.Logf("broker readiness confirmed after %s", time.Since(recovery))
	x.waitFor(router, keys["audit"], "messages/survivor", "delivered")
	t.Logf("retained delivery confirmed after %s including cold restart", time.Since(recovery))
	x.call(router, keys["tenancy"], "messages/survivor", nil, 404)
	x.call(router, keys["other"], "messages/survivor", nil, 404)
	x.call(router, keys["other"], "messages", msg, 200)
	x.waitFor(router, keys["other"], "messages/survivor", "delivered")
	t.Log("queue outage plus Redis and router restart recovered; same message ID isolated")
	c.measure(router, keys["audit"])
	next := start(1)
	c.change("audit", "upgrade", 1, 204)
	x.call(router, keys["audit"], "messages", nil, 403)
	x.call(next, keys["tenancy"], "messages", nil, 403)
	x.call(router, keys["tenancy"], "messages/mail", nil, 200)
	x.call(next, keys["audit"], "messages/survivor", nil, 200)
	x.call(audit, auditKey, "events", event("three", "denied"), 200)
	x.waitKind(next, keys["audit"], "audit.denied")
	c.change("dev", "close", 0, 204)
	c.change("dev", "retire", 0, 409)
	c.change("audit", "rollback", 0, 204)
	x.call(next, keys["audit"], "messages", nil, 403)
	x.call(router, keys["audit"], "messages/survivor", nil, 200)
	c.change("audit", "pause", 0, 204)
	x.call(router, keys["audit"], "messages", nil, 403)
	c.change("audit", "resume", 0, 204)
	c.change("audit", "cancel", 0, 204)
	x.call(router, keys["audit"], "messages", nil, 403)
	x.call(audit, auditKey, "events", event("four", "failure"), 200)
	x.call(router, keys["tenancy"], "messages/mail", nil, 200)
	c.change("tenancy", "cancel", 0, 204)
	x.call(router, keys["tenancy"], "messages", nil, 403)
	x.call(tenants, tenantKey, "enterprises/acme", nil, 200)
	c.change("other", "cancel", 0, 204)
	c.change("dev", "retire", 0, 204)
	c.change("dev", "close", 1, 204)
	c.change("dev", "retire", 1, 204)
	for _, key := range []string{"audit", "tenancy"} {
		if x.docker("exec", x.containers["redis"], "redis-cli", "--raw", "EXISTS", "notification:{"+key+"}:receipts") != "1" {
			t.Fatal("lost retained messages")
		}
	}
	t.Log("upgraded only audit, rolled back after closing sales, paused, resumed, cancelled independently and retired both versions")
}
func (c *center) portals(config doc) {
	if browser := os.Getenv("MATRIX_SOLUTION_BROWSER"); browser != "" {
		config["cert"], config["commerce"], config["buyer"] = string(c.trust), c.endpoint, c.identities["audit"]
		cmd := exec.CommandContext(c.t.Context(), "node", "testdata/portals.cjs", browser, os.Getenv("MATRIX_PUBLICATION_SCREENSHOTS"))
		cmd.Stdin = bytes.NewReader(raw(config))
		if out, err := cmd.CombinedOutput(); err != nil {
			c.t.Fatalf("browser failed: %.150s", out)
		}
		c.t.Log("browser verified product workspace and role isolation")
	}
}

func TestPublicationPolicyContract(t *testing.T) {
	var got usecase.Policy
	build := publication.Manifest{Contract: publication.Contract{Product: "notify", Provider: "team", Version: "1.0.0"}}
	v := usecase.Policy{Publishing: &usecase.Publishing{Inventory: publication.Inventory{Builds: map[string]publication.Manifest{build.Key(): build}}}}
	check(t, contractjson.DecodeObjectBytes(raw(v), 1<<20, &got))
	if got.Publishing.Builds[build.Key()].Contract != build.Contract {
		t.Fatal("contract lost")
	}
}
func (x *trial) waitKind(url, key, kind string) {
	for range 90 {
		var list []struct{ Kind, State string }
		check(x.t, json.Unmarshal(x.call(url, key, "messages", nil, 200), &list))
		for _, r := range list {
			if r.Kind == kind && r.State == "delivered" {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	x.t.Fatal("unconfirmed source notification", kind)
}
func cBinding(name string) string {
	if name == "tenancy" {
		return "acme"
	}
	return "beta"
}
func (x *trial) waitFor(url, key, path, state string) []byte {
	x.t.Helper()
	var status int
	var out []byte
	for range 150 {
		status, out, _ = x.request(url, key, path, nil)
		if status == 200 && bytes.Contains(out, []byte(`"state":"`+state+`"`)) {
			return out
		}
		time.Sleep(300 * time.Millisecond)
	}
	x.t.Fatalf("missing %s for %s (HTTP %d, %d bytes)", state, path, status, len(out))
	return nil
}
