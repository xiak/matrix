package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/identity"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/witness"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

// A customer application with its own TLS session service. This fixture is
// independent of Matrix IAM and the optional enterprise membership product.
type existingApp struct {
	server   *httptest.Server
	secret   string
	sessions sync.Map
}
type login struct {
	enterprise, subject string
	expires             int64
}

func customer(t *testing.T) *existingApp {
	app := &existingApp{secret: fixtureKey()}
	app.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, password, ok := r.BasicAuth()
		if !ok || r.Method != "POST" || client != "audit" || password != app.secret || r.URL.Path != "/introspect" {
			w.WriteHeader(403)
			return
		}
		raw, active := app.sessions.Load(r.FormValue("token"))
		if !active {
			_, _ = w.Write([]byte(`{"active":false}`))
			return
		}
		s := raw.(login)
		_ = json.NewEncoder(w).Encode(map[string]any{"active": s.expires > time.Now().Unix(), "sub": s.subject, "enterprise": s.enterprise, "exp": s.expires, "aud": "contract", "iss": "https://contracts.test"})
	}))
	t.Cleanup(app.server.Close)
	return app
}
func (a *existingApp) issue(enterprise, subject string) string {
	token := fixtureKey()
	a.sessions.Store(token, login{enterprise, subject, time.Now().Add(20 * time.Minute).Unix()})
	return token
}
func (a *existingApp) binding(space string) identity.Binding {
	return identity.Binding{Kind: "oauth", Revision: "customer-v1", Enterprise: space, Issuer: "https://contracts.test", Audience: "contract", Endpoint: a.server.URL + "/introspect", Client: "audit", Credential: a.secret,
		TrustPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.server.Certificate().Raw})),
		Grants:   []domain.Grant{{Subject: "reader", Permissions: []domain.Permission{domain.InspectEvidence, domain.RequestExport}}, {Subject: "approver", Permissions: []domain.Permission{domain.ApproveExport}}}}
}

func (tn *tenantFixture) reviewer(t *testing.T, b ...identity.Binding) (usecase.Reviewer, witness.Directory, []byte) {
	t.Helper()
	query := elk.Access{Username: "query-" + tn.id, Password: fixtureKey()}
	tn.native(t, "PUT", "/_security/role/"+query.Username, tn.admin, map[string]any{"indices": []any{map[string]any{"names": []string{tn.cfg.Index}, "privileges": []string{"read"}}}}, 200)
	tn.native(t, "PUT", "/_security/user/"+query.Username, tn.admin, map[string]any{"roles": []string{query.Username}, "password": query.Password}, 200)
	tn.query = query
	search, err := tn.projection.Reader(query)
	if err != nil {
		t.Fatal(err)
	}
	provider, closeProviders, err := newLinks(tn.ledger, b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeProviders)
	pub, sig, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := witness.Directory{Root: t.TempDir(), Public: hex.EncodeToString(pub)}
	return usecase.Reviewer{Slots: new(usecase.QuerySlots), Space: tn.id, Sources: []string{tn.intake.Source.ID}, Identity: provider, Store: tn.ledger, Index: search, Witness: dir, CursorKey: []byte(fixtureKey())}, dir, sig.Seed()
}

func TestManagedReview(t *testing.T) {
	p := provisionProducts(t)
	app := customer(t)
	reviewers := map[string]usecase.Reviewer{}
	var sources []nethttp.Registration
	var workspaces []*tenantFixture
	for _, id := range []string{"beta", "gamma"} {
		tn := p.tenant(t, id, app.binding(id).ID())
		workspaces = append(workspaces, tn)
		actor := app.issue(id, "reader")
		rev, dir, seed := tn.reviewer(t, app.binding(id))
		reviewers[id] = rev
		sources = append(sources, nethttp.Registration{Credential: fixtureKey(), Audience: "business-audit-ingest", ExpiresAt: time.Now().Add(time.Hour), Intake: tn.intake})
		for n := 42; n <= 44; n++ {
			tn.receive(t, n)
		}
		tn.drain(t, 3)
		tn.native(t, "POST", "/"+tn.cfg.Index+"/_refresh", tn.admin, nil, 200)
		query := usecase.Query{Filter: domain.Filter{Source: "approval"}, Limit: 1}
		page, err := rev.Search(t.Context(), actor, query)
		if err != nil || page.Verified != 0 || page.Visible != 3 || page.Matched != 3 || page.Next == "" {
			t.Fatal("expected complete unsigned search", err, page.Visible, page.Matched)
		}
		evidence, err := tn.ledger.Records(t.Context(), "approval")
		if err != nil {
			t.Fatal(err)
		}
		if err := dir.Seal(id, "approval", evidence, seed); err != nil {
			t.Fatal(err)
		}
		clear(seed)
		t.Log(id, "three retained and indexed, verified independent checkpoint")
	}
	reviewersA, reviewersB := reviewers["beta"], reviewers["gamma"]
	if reviewersA.Space == reviewersB.Space || workspaces[0].cfg.Search == workspaces[1].cfg.Search {
		t.Fatal("isolation")
	}
	workspaces[0].native(t, "GET", "/"+workspaces[1].cfg.Index+"/_count", workspaces[1].cfg.Verify, nil, 401)
	handler, err := nethttp.New(sources, workspaces[0].ledger.Pool.Ping, reviewers, nil)
	if err != nil {
		t.Fatal(err)
	}
	service := httptest.NewTLSServer(handler)
	defer service.Close()
	call := func(id, token string, q usecase.Query, want int) usecase.Page {
		t.Helper()
		raw, _ := json.Marshal(q)
		req, _ := http.NewRequest("POST", service.URL+"/v1/workspaces/"+id+"/search", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := service.Client().Do(req)
		if err != nil {
			t.Fatal("request failed")
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("want %d got %d", want, res.StatusCode)
		}
		var page usecase.Page
		if want == 200 && json.NewDecoder(res.Body).Decode(&page) != nil {
			t.Fatal("page")
		}
		return page
	}
	beta, gamma := app.issue("beta", "reader"), app.issue("gamma", "reader")
	q := usecase.Query{Filter: domain.Filter{Source: "approval", Action: "contract.approved"}, Limit: 1}
	a := call("beta", beta, q, 200)
	b := call("gamma", gamma, q, 200)
	if a.Verified != 3 || a.Outcomes["success"] != 3 || b.Verified != 3 || len(a.Rows) != 1 || len(b.Rows) != 1 || a.Rows[0].Event.ID != "evt-42" || b.Rows[0].Receipt.Digest == a.Rows[0].Receipt.Digest || !strings.HasPrefix(a.Rows[0].Receipt.Space, "beta") {
		t.Fatal("receipt scope")
	}
	call("gamma", beta, q, 403)
	call("beta", sources[0].Credential, q, 403)
	call("beta", app.issue("beta", "approver"), q, 403)
	q.Cursor = a.Next
	if second := call("beta", beta, q, 200); len(second.Rows) != 1 || second.Rows[0].Receipt.Sequence != 2 {
		t.Fatal("pagination")
	}
	call("gamma", gamma, q, 403)
	q.Filter.Actor = "changed"
	call("beta", beta, q, 403)
	app.sessions.Delete(beta)
	q.Cursor = ""
	q.Filter.Actor = ""
	call("beta", beta, q, 403)
	call("gamma", gamma, q, 200)
	t.Log("two enterprise credentials, data, pagination and live revocation isolated")
}
