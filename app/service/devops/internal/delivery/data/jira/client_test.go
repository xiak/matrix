package jira

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type testGrant struct {
	v    uint64
	data []byte
}
type memoryVault struct {
	mu      sync.Mutex
	records map[string]testGrant
}

func key(p port.JiraPrincipal, d string) string { return string(p.Tenant) + ":" + p.Member + ":" + d }
func (v *memoryVault) JiraGrant(_ context.Context, p port.JiraPrincipal, d string) (uint64, []byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	g := v.records[key(p, d)]
	return g.v, bytes.Clone(g.data), nil
}
func (v *memoryVault) ReplaceJiraGrant(_ context.Context, p port.JiraPrincipal, d string, version uint64, b []byte, op, actor, decision string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	id := key(p, d)
	if v.records[id].v != version {
		return domain.ErrJiraChanged
	}
	v.records[id] = testGrant{version + 1, bytes.Clone(b)}
	return nil
}

func TestJiraAuthorizationScopeAndTransition(t *testing.T) {
	ctx := t.Context()
	var exchanges, refreshes, writes atomic.Int32
	var challenge atomic.Value
	var moved, deny, unknown atomic.Bool
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasPrefix(r.URL.Path, "/jira/rest/") || strings.Contains(r.URL.RawQuery, "secret") {
			t.Error("bad route")
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/jira/rest/oauth2/latest/token" {
			if r.Method != "POST" || r.URL.RawQuery != "" || r.PostFormValue("client_id") != "matrix-client" || r.PostFormValue("client_secret") != "test-only-secret" || r.PostFormValue("redirect_uri") != "https://console.example/console/jira-return/" {
				t.Error("invalid code exchange")
				w.WriteHeader(400)
				return
			}
			duration, scope, next := 3600, "READ", "rotate-2"
			switch r.PostFormValue("grant_type") {
			case "authorization_code":
				exchanges.Add(1)
				h := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
				if base64.RawURLEncoding.EncodeToString(h[:]) != challenge.Load() {
					t.Error("challenge mismatch")
				}
				next = "rotate-1"
				if r.PostFormValue("code") == "test-write" {
					scope = "WRITE"
				} else {
					duration = 30
				}
			case "refresh_token":
				refreshes.Add(1)
				if r.PostFormValue("refresh_token") != "rotate-1" {
					t.Error("wrong rotation")
				}
				time.Sleep(50 * time.Millisecond)
			default:
				t.Error("grant type")
				w.WriteHeader(400)
				return
			}
			fmt.Fprintf(w, `{"access_token":"memory-access","refresh_token":"%s","expires_in":%d,"token_type":"Bearer","scope":"%s"}`, next, duration, scope)
			return
		}
		if r.Header.Get("Authorization") != "Bearer memory-access" {
			t.Error("unexpected credential")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/jira/rest/api/2/myself":
			fmt.Fprint(w, `{"key":"user-91","displayName":"Test User","active":true}`)
		case "/jira/rest/api/2/project/1":
			fmt.Fprint(w, `{"key":"DEV","id":"1"}`)
		case "/jira/rest/api/2/project/2":
			if deny.Load() {
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, `{"key":"OPS","id":"2"}`)
		case "/jira/rest/api/2/issue/DEV-1":
			if deny.Load() {
				w.WriteHeader(404)
				return
			}
			state := `"id":"10","name":"Open"`
			if moved.Load() {
				state = `"id":"11","name":"Done"`
			}
			fmt.Fprintf(w, `{"id":"100","key":"DEV-1","fields":{"project":{"key":"DEV","id":"1"},"status":{%s},"updated":"2026-05-03T09:05:06.123+0800","summary":"title","description":"A\r\nB"}}`, state)
		case "/jira/rest/api/2/issue/100/transitions":
			if r.Method == "POST" {
				var v struct{ Transition struct{ ID string } }
				if json.NewDecoder(r.Body).Decode(&v) != nil || v.Transition.ID != "31" {
					t.Error("move")
				}
				writes.Add(1)
				if unknown.Load() {
					w.WriteHeader(502)
					return
				}
				moved.Store(true)
				w.WriteHeader(204)
				return
			}
			fmt.Fprint(w, `{"transitions":[{"id":"31","name":"Finish","to":{"id":"11","name":"Done"},"fields":{}}]}`)
		default:
			t.Error("outside installed route")
			w.WriteHeader(400)
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(handler))
	defer server.Close()
	config := Application{Tenant: "tenant", Project: "one", Base: server.URL + "/jira", JiraProject: "1", ProjectKey: "DEV", OnlyIssue: "DEV-1", ClientID: "matrix-client", ClientSecret: "test-only-secret", Redirect: "https://console.example/console/jira-return/", Key: bytes.Repeat([]byte{1}, 32), AllowTransitions: true}
	other := config
	other.Project = "two"
	other.JiraProject = "2"
	other.ProjectKey = "OPS"
	other.OnlyIssue = ""
	v := &memoryVault{records: map[string]testGrant{}}
	initClient := func() *Client {
		doc, err := json.Marshal(map[string][]Application{"applications": {config, other}})
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(v, doc)
		if err != nil {
			t.Fatal(err)
		}
		c.http.Transport = server.Client().Transport
		return c
	}
	c := initClient()
	person := port.JiraPrincipal{Tenant: "tenant", Project: "one", Member: "alice"}
	team := person
	team.Member = ""
	second := person
	second.Project = "two"
	auth := port.Authorization{TenantID: person.Tenant, Subject: devops.SubjectRef{ID: "alice", Kind: devops.SubjectUser}, DecisionID: "decision"}
	start := func(p port.JiraPrincipal, scope, code string) port.JiraAccount {
		var z uint64
		q := port.JiraAccountCommand{Team: p.Member == "", Action: "AUTHORIZE", Expected: &z}
		pending, err := c.Account(ctx, p, auth, q)
		dest, _ := url.Parse(pending.AuthorizeURL)
		if err != nil || dest == nil || dest.Query().Get("scope") != scope || dest.Query().Get("state") != pending.State || dest.Query().Get("code_challenge_method") != "S256" || !strings.HasPrefix(pending.AuthorizeURL, config.Base+"/rest/oauth2/latest/authorize?") {
			t.Fatal("authorize", err)
		}
		challenge.Store(dest.Query().Get("code_challenge"))
		q.Action = "EXCHANGE"
		q.Code = code
		q.Expected = &pending.Version
		count := exchanges.Load()
		for _, state := range []string{"", strings.Repeat("e", 64)} {
			q.State = state
			if _, err := c.Account(ctx, p, auth, q); err != domain.ErrJiraChanged || exchanges.Load() != count {
				t.Fatal("missing or mismatched state reached the provider")
			}
		}
		q.State = pending.State
		if _, err := c.Account(ctx, second, auth, q); err == nil {
			t.Fatal("project switched during exchange")
		}
		linked, err := c.Account(ctx, p, auth, q)
		if err != nil || linked.Status != "CONNECTED" || linked.Key != "user-91" || linked.AllowsTransition != (scope == "WRITE") {
			t.Fatal("link failed", err)
		}
		if _, err := c.Account(ctx, p, auth, q); err != domain.ErrJiraChanged {
			t.Fatal("reused code")
		}
		for _, g := range v.records {
			for _, s := range []string{"memory-access", "rotate-1", pending.State, code, "test-only-secret"} {
				if bytes.Contains(g.data, []byte(s)) {
					t.Fatal("plaintext in vault")
				}
			}
		}
		return linked
	}
	// A pending authorization belongs to the initiating user and expires
	// even if it is the most recent write for the binding.
	expired := port.JiraPrincipal{Tenant: "tenant", Project: "one", Member: "eve"}
	eve := auth
	eve.Subject.ID = "eve"
	s, err := c.open(ctx, expired)
	if err != nil {
		t.Fatal(err)
	}
	state := strings.Repeat("a", 64)
	if err := s.replace(ctx, grant{Project: "one", Initiator: "eve", State: state, Verifier: "unconsumed", Until: time.Now().Unix() - 1}, "AUTHORIZE"); err != nil {
		t.Fatal(err)
	}
	exchange := port.JiraAccountCommand{Action: "EXCHANGE", Expected: &s.v, Code: "unconsumed", State: state}
	if _, err := c.Account(ctx, expired, eve, exchange); err != domain.ErrJiraChanged || exchanges.Load() != 0 {
		t.Fatal("expired grant was used")
	}
	if _, err := c.Account(ctx, expired, auth, exchange); err != domain.ErrJiraDenied {
		t.Fatal("different initiator accepted")
	}
	start(person, "READ", "test-read")
	clone := initClient()
	results := make(chan error, 8)
	for n := range 8 {
		go func() {
			v, err := []*Client{c, clone}[n%2].Account(ctx, []port.JiraPrincipal{person, second}[n%2], auth, port.JiraAccountCommand{Action: "STATUS"})
			if err == nil && v.Status != "CONNECTED" {
				err = domain.ErrJiraChanged
			}
			results <- err
		}()
	}
	for range 8 {
		if e := <-results; e != nil {
			t.Fatal("shared site refresh", e)
		}
	}
	if refreshes.Load() != 1 || exchanges.Load() != 1 {
		t.Fatal("multiple exchanges")
	}
	for _, p := range []port.JiraPrincipal{team, second, {Tenant: "tenant", Project: "one", Member: "bob"}, {Tenant: "unrelated", Project: "one", Member: "alice"}} {
		if _, _, err := c.Issue(ctx, p, "DEV-1", true); err == nil {
			t.Fatal("scope crossed")
		}
	}
	if _, _, err := c.Issue(ctx, person, "DEV-2", false); err == nil {
		t.Fatal("issue not allowlisted")
	}
	j, options, err := c.Issue(ctx, person, "DEV-1", true)
	if err != nil || !j.Valid() || len(options) != 0 || j.Description != "A\nB" || j.Revision.Updated.Hour() != 1 {
		t.Fatal("unexpected personal issue", err)
	}
	connection := start(team, "WRITE", "test-write")
	issue, moves, err := c.Issue(ctx, team, "DEV-1", true)
	if err != nil || len(moves) != 1 || issue.Revision.Grant == j.Revision.Grant {
		t.Fatal("wrong team grant")
	}
	for _, p := range []port.JiraPrincipal{person, team} {
		if _, err := c.Transition(ctx, p, j.Revision, moves[0]); err == nil || writes.Load() != 0 {
			t.Fatal("personal grant promoted")
		}
	}
	toggle := func(op string, n uint64) port.JiraAccount {
		now, err := c.Account(ctx, team, auth, port.JiraAccountCommand{Action: op, Expected: &n, Team: true})
		if err != nil {
			t.Fatal(op, err)
		}
		return now
	}
	paused := toggle("PAUSE", connection.Version)
	if _, _, err := c.Issue(ctx, team, "DEV-1", false); err == nil {
		t.Fatal("paused service read")
	}
	resumed := toggle("RESUME", paused.Version)
	out, err := c.Transition(ctx, team, issue.Revision, moves[0])
	if err != nil || out.Revision.StatusID != "11" || writes.Load() != 1 {
		t.Fatal("receipt", err)
	}
	if _, err := c.Transition(ctx, team, issue.Revision, moves[0]); err == nil || writes.Load() != 1 {
		t.Fatal("stale move")
	}
	moved.Store(false)
	unknown.Store(true)
	if _, err := c.Transition(ctx, team, issue.Revision, moves[0]); err != domain.ErrJiraUncertain || writes.Load() != 2 {
		t.Fatal("ambiguous post")
	}
	toggle("DISCONNECT", resumed.Version)
	if _, _, err := c.Issue(ctx, team, "DEV-1", false); err == nil {
		t.Fatal("disconnected")
	}
	if _, _, err := c.Issue(ctx, person, "DEV-1", false); err != nil {
		t.Fatal("lost personal access")
	}
	deny.Store(true)
	if _, err := c.Account(ctx, second, auth, port.JiraAccountCommand{Action: "STATUS"}); err != domain.ErrJiraDenied {
		t.Fatal("project denial was confused with global revocation", err)
	}
	if v, err := c.Account(ctx, person, auth, port.JiraAccountCommand{Action: "STATUS"}); err != nil || v.Status != "CONNECTED" || v.OnlyIssue != "DEV-1" {
		t.Fatal("other project invalidated the shared grant", err)
	}
	if _, _, err := c.Issue(ctx, person, "DEV-1", false); err != domain.ErrJiraDenied {
		t.Fatal("outdated issue")
	}
}

func TestJiraInstalledTeamCredentialIsExplicitAndVersioned(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer installed-") {
			t.Error("unexpected credential use")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/api/2/myself":
			fmt.Fprint(w, `{"key":"team-user","displayName":"Team","active":true}`)
		case "/rest/api/2/project/2":
			fmt.Fprint(w, `{"key":"OPS","id":"2"}`)
		case "/rest/api/2/issue/OPS-5":
			fmt.Fprint(w, `{"id":"15","key":"OPS-5","fields":{"project":{"key":"OPS","id":"2"},"status":{"id":"12","name":"Ready"},"updated":"2026-05-03T01:05:06Z","summary":"test"}}`)
		default:
			t.Error("read-only service queried a write endpoint")
			w.WriteHeader(403)
		}
	}))
	defer server.Close()
	app := Application{Tenant: "tenant", Project: "two", Base: server.URL, JiraProject: "2", ProjectKey: "OPS", OnlyIssue: "OPS-5", ClientID: "matrix-client", ClientSecret: "demo-client", Redirect: "https://console.example/console/jira-return/", Key: bytes.Repeat([]byte{2}, 32), ServiceToken: "installed-first"}
	store := &memoryVault{records: map[string]testGrant{}}
	install := func(list ...Application) (*Client, error) {
		document, err := json.Marshal(map[string][]Application{"applications": list})
		if err != nil {
			t.Fatal(err)
		}
		return New(store, document)
	}
	for _, invalid := range []func(*Application){
		func(a *Application) { a.Base = "http://jira.example" },
		func(a *Application) { a.Redirect = "http://console.example/console/jira-return/" },
		func(a *Application) { a.OnlyIssue = "OTHER-5" },
		func(a *Application) { a.Key = make([]byte, 32) },
		func(a *Application) { a.ServiceToken = "invalid\ncredential" },
	} {
		bad := app
		invalid(&bad)
		if _, err := install(bad); err == nil {
			t.Fatal("invalid installation allowed")
		}
	}
	if _, err := install(app, app); err == nil {
		t.Fatal("duplicate project installation")
	}
	other := app
	other.Project = "another"
	other.Key = bytes.Repeat([]byte{1}, 32)
	if _, err := install(app, other); err == nil {
		t.Fatal("shared personal grant has incompatible key")
	}
	team := port.JiraPrincipal{Tenant: app.Tenant, Project: app.Project}
	login := port.Authorization{TenantID: team.Tenant, Subject: devops.SubjectRef{ID: "alice", Kind: devops.SubjectUser}, DecisionID: "decision"}
	// A team may connect a single managed service without registering an
	// interactive application. Incomplete OAuth settings must not fall back.
	managed := app
	managed.ClientID, managed.ClientSecret, managed.Redirect = "", "", ""
	for _, mutate := range []func(*Application){
		func(a *Application) { a.ClientID = app.ClientID },
		func(a *Application) { a.ClientSecret = app.ClientSecret },
		func(a *Application) { a.Redirect = app.Redirect },
		func(a *Application) { a.ServiceToken = "" },
	} {
		bad := managed
		mutate(&bad)
		if _, err := install(bad); err == nil {
			t.Fatal("partial authorization route accepted")
		}
	}
	other = managed
	other.Project = "independent"
	other.Key = bytes.Repeat([]byte{3}, 32)
	c, err := install(managed, other)
	if err != nil {
		t.Fatal("unrelated service connections must not share a personal grant", err)
	}
	personal := team
	personal.Member = login.Subject.ID
	for _, operation := range []string{"STATUS", "AUTHORIZE", "EXCHANGE"} {
		if _, err := c.Account(t.Context(), personal, login, port.JiraAccountCommand{Action: operation}); err != domain.ErrJiraDenied {
			t.Fatal("service credential exposed through personal route", operation, err)
		}
	}
	if _, _, err := c.Issue(t.Context(), personal, managed.OnlyIssue, false); err != domain.ErrJiraDenied || requests.Load() != 0 {
		t.Fatal("personal import reached the service account")
	}
	for name, app := range map[string]Application{"service": managed, "service_and_personal": app} {
		t.Run(name, func(t *testing.T) {
			requests.Store(0)
			c, err := install(app)
			if err != nil {
				t.Fatal(err)
			}
			c.http.Transport = server.Client().Transport
			manage := func(op string, expected uint64) (port.JiraAccount, error) {
				return c.Account(t.Context(), team, login, port.JiraAccountCommand{Action: op, Team: true, Expected: &expected})
			}
			if _, err := manage("AUTHORIZE", 0); err == nil {
				t.Fatal("managed connection accepted oauth")
			}
			if _, _, err := c.Issue(t.Context(), team, "OPS-5", true); err == nil || requests.Load() != 0 {
				t.Fatal("implicit use before enable")
			}
			v, err := manage("ENABLE", 0)
			if err != nil || v.Status != "CONNECTED" || !v.Managed || v.AllowsTransition {
				t.Fatal("enable read-only", err)
			}
			old, moves, err := c.Issue(t.Context(), team, "OPS-5", true)
			if err != nil || !old.Valid() || len(moves) != 0 {
				t.Fatal("unexpected service scope", err)
			}
			prior := requests.Load()
			app.ServiceToken = "installed-next"
			c, err = install(app)
			if err != nil {
				t.Fatal(err)
			}
			c.http.Transport = server.Client().Transport
			if _, _, err := c.Issue(t.Context(), team, "OPS-5", false); err != domain.ErrJiraChanged || requests.Load() != prior {
				t.Fatal("replaced service token was automatically trusted")
			}
			state, err := manage("STATUS", 0)
			if err != nil || state.Status != "INVALID" || state.Version != v.Version || requests.Load() != prior {
				t.Fatal("rotation not visible to team")
			}
			if _, err := manage("ENABLE", v.Version); err == nil {
				t.Fatal("overwrote current connection")
			}
			off, err := manage("DISCONNECT", v.Version)
			if err != nil || off.Status != "UNLINKED" {
				t.Fatal("disconnect", err)
			}
			if _, err := manage("ENABLE", off.Version); err != nil {
				t.Fatal(err)
			}
			current, _, err := c.Issue(t.Context(), team, "OPS-5", false)
			if err != nil || !current.Valid() || old.Revision.Grant == current.Revision.Grant {
				t.Fatal("operation can cross service identities")
			}
		})
	}
}
