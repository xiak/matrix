// Package jira implements an operator-installed, project-limited connection
// to Jira's OAuth 2 provider and REST API v2, including non-root contexts.
package jira

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Application is installed by the operator. A service token is optional.
// A service-only installation omits all three OAuth fields and denies personal access.
type Application struct {
	Tenant           devops.TenantID   `json:"tenantId"`
	Project          devops.ResourceID `json:"projectId"`
	Base             string            `json:"baseUrl"`
	JiraProject      string            `json:"jiraProjectId"`
	ProjectKey       string            `json:"projectKey"`
	OnlyIssue        string            `json:"onlyIssue,omitempty"`
	ClientID         string            `json:"clientId"`
	ClientSecret     string            `json:"clientSecret"`
	Redirect         string            `json:"redirectUri"`
	Key              []byte            `json:"key"`
	AllowTransitions bool              `json:"allowTransitions,omitempty"`
	ServiceToken     string            `json:"serviceToken,omitempty"`
}

type Client struct {
	routes map[port.JiraPrincipal]*route
	store  port.JiraVault
	http   *http.Client
}
type route struct {
	Application
	binding, personal string
	box               cipher.AEAD
}

const callback = "/console/jira-return/"

var pathPattern = regexp.MustCompile("^(/[a-zA-Z0-9_-]+)*$")
var opaque = regexp.MustCompile("^[!-~]+$")
var clientName = regexp.MustCompile("^[a-zA-Z0-9._~-]{6,256}$")

func New(store port.JiraVault, document []byte) (*Client, error) {
	var cfg struct {
		Applications []Application `json:"applications"`
	}
	if store == nil || devops.Decode(bytes.NewReader(document), &cfg) != nil || len(cfg.Applications) < 1 || len(cfg.Applications) > 256 {
		return nil, domain.ErrInvalidRequirement
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxIdleConns: 16, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32768, DisableCompression: true}
	c := &Client{routes: map[port.JiraPrincipal]*route{}, store: store, http: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	personalKeys := map[string]Application{}
	for _, a := range cfg.Applications {
		u, err := url.Parse(a.Base)
		p := port.JiraPrincipal{Tenant: a.Tenant, Project: a.Project}
		serviceOnly := a.ServiceToken != "" && a.ClientID == "" && a.ClientSecret == "" && a.Redirect == ""
		if !serviceOnly && (!clientName.MatchString(a.ClientID) || !validOpaque(a.ClientSecret) ||
			!strings.HasSuffix(a.Redirect, callback) || devops.ValidateEndpointOrigin(strings.TrimSuffix(a.Redirect, callback)) != nil) {
			return nil, domain.ErrInvalidRequirement
		}
		if err != nil || !pathPattern.MatchString(u.Path) || devops.ValidateEndpointOrigin(u.Scheme+"://"+u.Host) != nil || a.Base != u.Scheme+"://"+u.Host+u.Path ||
			devops.ValidateResourceScope(devops.ResourceScope{TenantID: p.Tenant}) != nil || devops.ValidateID("project", string(p.Project)) != nil ||
			!domain.ValidJiraID(a.JiraProject) || !domain.ValidJiraProject(a.ProjectKey) || a.OnlyIssue != "" && (!domain.ValidJiraKey(a.OnlyIssue) || !strings.HasPrefix(a.OnlyIssue, a.ProjectKey+"-")) ||
			a.ServiceToken != "" && !validOpaque(a.ServiceToken) ||
			len(a.Key) != 32 || bytes.Equal(a.Key, make([]byte, 32)) || c.routes[p] != nil {
			return nil, domain.ErrInvalidRequirement
		}
		// One authorization per tenant, user and installed application. Project
		// routing and policy are still resolved for every request.
		var personal string
		if !serviceOnly {
			scope, _ := json.Marshal([]any{"jira-personal-v1", p.Tenant, a.Base, a.ClientID, a.Redirect})
			personal = domain.ContentDigest(scope)
			if prev, ok := personalKeys[personal]; ok && (!bytes.Equal(a.Key, prev.Key) || prev.ClientSecret != a.ClientSecret) {
				return nil, domain.ErrInvalidRequirement
			}
			personalKeys[personal] = a
		}
		block, err := aes.NewCipher(a.Key)
		if err != nil {
			return nil, err
		}
		box, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		a.Key = nil
		b, _ := json.Marshal([]any{"jira-v1", p, a.Base, a.JiraProject, a.ProjectKey, a.OnlyIssue, a.ClientID, a.Redirect, a.AllowTransitions, a.ServiceToken != ""})
		c.routes[p] = &route{Application: a, binding: domain.ContentDigest(b), personal: personal, box: box}
	}
	return c, nil
}

// Do not propagate vendor response bodies, headers, authorization codes or
// client errors containing the URL to the caller or to task logs.
func (c *Client) call(ctx context.Context, r *route, method, path, access, media string, body []byte, output any) error {
	req, err := http.NewRequestWithContext(ctx, method, r.Base+path, bytes.NewReader(body))
	if err != nil {
		return domain.ErrJiraUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return domain.ErrJiraUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 401, 403, 404:
		return domain.ErrJiraDenied
	case 400, 409, 422:
		return domain.ErrJiraChanged
	}
	if output == nil {
		if res.StatusCode != 204 {
			return domain.ErrJiraUnavailable
		}
		return nil
	}
	t, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != 200 || t != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return domain.ErrJiraUnavailable
	}
	const limit = 512 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(data)
	if err != nil || len(data) > limit || !utf8.Valid(data) || json.Unmarshal(data, output) != nil {
		return domain.ErrJiraUnavailable
	}
	return nil
}

type identity struct {
	Key    string `json:"key"`
	Name   string `json:"displayName"`
	Active bool   `json:"active"`
}

func (s *session) who(ctx context.Context, token string) (identity, error) {
	var me identity
	err := s.client.call(ctx, s.route, "GET", "/rest/api/2/myself", token, "", nil, &me)
	if err != nil {
		return me, err
	}
	if !me.Active || len(me.Key) > 255 || len(me.Name) > 512 || me.Name == "" || me.Key == "" || strings.ContainsAny(me.Key+me.Name, "\r\n\x00") {
		return identity{}, domain.ErrJiraDenied
	}
	return me, nil
}
func (s *session) identify(ctx context.Context, token string) (identity, error) {
	me, err := s.who(ctx, token)
	if err != nil {
		return identity{}, err
	}
	var p struct{ ID, Key string }
	err = s.client.call(ctx, s.route, "GET", "/rest/api/2/project/"+s.route.JiraProject, token, "", nil, &p)
	if err != nil {
		return me, err
	}
	if p.ID != s.route.JiraProject || p.Key != s.route.ProjectKey {
		return me, domain.ErrJiraChanged
	}
	return me, nil
}

func (s *session) read(ctx context.Context, key string, moves bool) (domain.JiraIssue, []domain.JiraMove, error) {
	r := s.route
	var empty domain.JiraIssue
	if !domain.ValidJiraKey(key) || !strings.HasPrefix(key, r.ProjectKey+"-") || r.OnlyIssue != "" && key != r.OnlyIssue {
		return empty, nil, domain.ErrJiraDenied
	}
	token, err := s.active(ctx)
	if err != nil {
		return empty, nil, err
	}
	var raw struct {
		ID, Key string
		Fields  struct {
			Summary, Description, Updated string
			Project                       struct{ ID, Key string }
			Status                        struct{ ID, Name string }
		}
	}
	path := "/rest/api/2/issue/" + key
	if err = s.client.call(ctx, r, "GET", path+"?fields=summary,description,project,status,updated", token, "", nil, &raw); err != nil {
		return empty, nil, err
	}
	f := raw.Fields
	at, err := time.Parse("2006-01-02T15:04:05.999999999-0700", f.Updated)
	if err != nil {
		at, err = time.Parse(time.RFC3339Nano, f.Updated)
	}
	if err != nil || raw.Key != key || f.Project.ID != r.JiraProject || f.Project.Key != r.ProjectKey {
		return empty, nil, domain.ErrJiraChanged
	}
	v := domain.JiraIssue{Revision: domain.TicketRevision{Connection: r.binding, Grant: s.g.Generation, ProjectID: r.JiraProject, ID: raw.ID, Key: key, StatusID: f.Status.ID, Status: f.Status.Name, Updated: at.UTC()}, Summary: strings.TrimSpace(f.Summary), Description: strings.TrimSpace(strings.ReplaceAll(f.Description, "\r\n", "\n"))}
	v.Revision.Digest = v.Digest()
	if !v.Valid() {
		return empty, nil, domain.ErrJiraChanged
	}
	options := []domain.JiraMove{}
	if moves && s.writes() {
		var result struct {
			Transitions []struct {
				ID, Name string
				To       struct{ ID, Name string }
				Fields   map[string]struct{ Required bool }
			}
		}
		if err = s.client.call(ctx, r, "GET", "/rest/api/2/issue/"+raw.ID+"/transitions?expand=transitions.fields", token, "", nil, &result); err != nil {
			return empty, nil, err
		}
		if result.Transitions == nil || len(result.Transitions) > 128 {
			return empty, nil, domain.ErrJiraChanged
		}
		seen := map[string]bool{}
		for _, t := range result.Transitions {
			m := domain.JiraMove{ID: t.ID, Name: t.Name, TargetID: t.To.ID, Target: t.To.Name, RequiresInput: t.Fields == nil}
			for _, f := range t.Fields {
				m.RequiresInput = m.RequiresInput || f.Required
			}
			if !m.Valid() || seen[m.ID] {
				return empty, nil, domain.ErrJiraChanged
			}
			seen[m.ID] = true
			options = append(options, m)
		}
	}
	if !s.current(ctx) {
		return empty, nil, domain.ErrJiraChanged
	}
	return v, options, nil
}

func (c *Client) Issue(ctx context.Context, p port.JiraPrincipal, key string, moves bool) (domain.JiraIssue, []domain.JiraMove, error) {
	s, err := c.open(ctx, p)
	if err != nil {
		return domain.JiraIssue{}, nil, err
	}
	return s.read(ctx, key, moves)
}

// Called only after the durable claim. Never send a POST again when its
// outcome is unknown. A successful HTTP response alone is not a receipt.
func (c *Client) Transition(ctx context.Context, p port.JiraPrincipal, before domain.TicketRevision, m domain.JiraMove) (domain.JiraIssue, error) {
	var empty domain.JiraIssue
	if p.Member != "" || !before.Valid() || !m.Valid() || m.RequiresInput {
		return empty, domain.ErrJiraDenied
	}
	s, err := c.open(ctx, p)
	if err != nil {
		return empty, err
	}
	if !s.writes() {
		return empty, domain.ErrJiraDenied
	}
	j, options, err := s.read(ctx, before.Key, true)
	if err != nil {
		return empty, err
	}
	move, err := j.Resolve(options, m.Target)
	if err != nil || m != move || j.Revision != before {
		return empty, domain.ErrJiraChanged
	}
	b, _ := json.Marshal(map[string]any{"transition": map[string]string{"id": m.ID}})
	if !s.current(ctx) {
		return empty, domain.ErrJiraChanged
	}
	err = c.call(ctx, s.route, "POST", "/rest/api/2/issue/"+before.ID+"/transitions", s.access(), "application/json", b, nil)
	if err == domain.ErrJiraDenied || err == domain.ErrJiraChanged {
		return empty, err
	}
	if err != nil {
		return empty, domain.ErrJiraUncertain
	}
	out, _, err := s.read(ctx, before.Key, false)
	if err != nil || !out.Revision.SameIssue(before) || out.Revision.StatusID != m.TargetID || out.Revision.Status != m.Target || out.Revision.Updated.Before(before.Updated) {
		return empty, domain.ErrJiraUncertain
	}
	return out, nil
}

func validOpaque(s string) bool { return len(s) >= 8 && len(s) <= 8192 && opaque.MatchString(s) }
