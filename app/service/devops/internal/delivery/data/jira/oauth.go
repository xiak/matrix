package jira

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type grant struct {
	Project         devops.ResourceID
	Initiator       string
	RefreshingUntil int64
	State, Verifier string
	Until           int64
	Access, Refresh string
	Expires         int64
	Owner           identity
	Generation      string
	Paused          bool
	ServiceSeal     string
}
type session struct {
	client          *Client
	route           *route
	p               port.JiraPrincipal
	v               uint64
	g               grant
	actor, decision string
}

func (c *Client) open(ctx context.Context, p port.JiraPrincipal) (*session, error) {
	// A refresh is single-use across processes. Wait briefly for the winning
	// compare-and-swap to publish its replacement. Never reuse its refresh token.
	for delay := 25 * time.Millisecond; ; delay = min(500*time.Millisecond, delay*2) {
		s, err := c.load(ctx, p)
		if err != nil || s.g.RefreshingUntil == 0 {
			return s, err
		}
		if s.g.RefreshingUntil <= time.Now().Unix() {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return nil, domain.ErrJiraUnavailable
		case <-time.After(delay):
		}
	}
}
func (s *session) binding() string {
	if s.p.Member != "" {
		return s.route.personal
	}
	return s.route.binding
}
func (c *Client) load(ctx context.Context, p port.JiraPrincipal) (*session, error) {
	key := p
	key.Member = ""
	r := c.routes[key]
	if r == nil || p.Member != "" && (r.personal == "" || devops.ValidateID("user", p.Member) != nil) {
		return nil, domain.ErrJiraDenied
	}
	s := &session{client: c, route: r, p: p}
	v, raw, err := c.store.JiraGrant(ctx, p, s.binding())
	if err != nil {
		return nil, err
	}
	s.v = v
	if len(raw) == 0 {
		return s, nil
	}
	if v == 0 || len(raw) < r.box.Overhead() || len(raw) > 65536 {
		return nil, domain.ErrJiraChanged
	}
	plain, err := r.box.Open(nil, nil, raw, s.aad(v))
	defer clear(plain)
	if err != nil || json.Unmarshal(plain, &s.g) != nil {
		return nil, domain.ErrJiraChanged
	}
	return s, nil
}
func (s *session) aad(v uint64) []byte {
	b, _ := json.Marshal([]any{"jira/grant/v1", s.p.Tenant, s.p.Member, s.binding(), v})
	return b
}
func (s *session) current(ctx context.Context) bool {
	v, _, err := s.client.store.JiraGrant(ctx, s.p, s.binding())
	return err == nil && v == s.v
}
func (s *session) replace(ctx context.Context, g grant, op string) error {
	var raw []byte
	if g != (grant{}) {
		plain, err := json.Marshal(g)
		if err != nil {
			return domain.ErrJiraChanged
		}
		defer clear(plain)
		raw = s.route.box.Seal(nil, nil, plain, s.aad(s.v+1))
	}
	if err := s.client.store.ReplaceJiraGrant(ctx, s.p, s.binding(), s.v, raw, op, s.actor, s.decision); err != nil {
		return err
	}
	s.v++
	s.g = g
	return nil
}
func (s *session) managed() bool { return s.p.Member == "" && s.route.ServiceToken != "" }
func (s *session) writes() bool  { return s.p.Member == "" && s.route.AllowTransitions }
func (s *session) scope() string {
	if s.writes() {
		return "WRITE"
	}
	return "READ"
}
func (s *session) access() string {
	if s.managed() {
		return s.route.ServiceToken
	}
	return s.g.Access
}
func (s *session) serviceSeal() string {
	sum := sha256.Sum256([]byte(s.route.ServiceToken))
	return hex.EncodeToString(sum[:])
}
func (s *session) active(ctx context.Context) (string, error) {
	if s.g.Generation == "" || s.g.Paused {
		return "", domain.ErrJiraDenied
	}
	if s.managed() {
		if !hmac.Equal([]byte(s.serviceSeal()), []byte(s.g.ServiceSeal)) {
			return "", domain.ErrJiraChanged
		}
	} else if s.g.Expires <= time.Now().Unix()+45 {
		if !validOpaque(s.g.Refresh) {
			return "", domain.ErrJiraDenied
		}
		if err := s.issue(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.g.Refresh}}, true); err != nil {
			return "", err
		}
	}
	if !validOpaque(s.access()) || !s.current(ctx) {
		return "", domain.ErrJiraChanged
	}
	return s.access(), nil
}
func random() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

var grantCode = regexp.MustCompile("^[a-zA-Z0-9._~+/=-]+$")

func (s *session) issue(ctx context.Context, q url.Values, refresh bool) error {
	prior := s.g
	op := "EXCHANGE"
	if refresh {
		op = "REFRESH"
	}
	// Atomically consume the verifier (or rotating refresh token) before I/O.
	// A concurrent disconnect advances the version and fences the response.
	var pending grant
	if refresh {
		pending.RefreshingUntil = time.Now().Unix() + 35
	}
	if err := s.replace(ctx, pending, op); err != nil {
		if refresh && err == domain.ErrJiraChanged {
			winner, e := s.client.open(ctx, s.p)
			if e == nil && winner.g.Generation == prior.Generation && winner.g.Expires > time.Now().Unix()+45 && winner.g.Paused == prior.Paused {
				s.g, s.v = winner.g, winner.v
				return nil
			}
		}
		return err
	}
	r := s.route
	q.Set("client_id", r.ClientID)
	q.Set("client_secret", r.ClientSecret)
	q.Set("redirect_uri", r.Redirect)
	var reply struct {
		Access   string `json:"access_token"`
		Refresh  string `json:"refresh_token"`
		Type     string `json:"token_type"`
		Duration int64  `json:"expires_in"`
		Scope    string `json:"scope"`
	}
	b := []byte(q.Encode())
	defer clear(b)
	if err := s.client.call(ctx, r, "POST", "/rest/oauth2/latest/token", "", "application/x-www-form-urlencoded", b, &reply); err != nil {
		return err
	}
	if !strings.EqualFold(reply.Type, "bearer") || reply.Duration < 1 || reply.Duration > 86400 || !validOpaque(reply.Access) || !validOpaque(reply.Refresh) ||
		refresh && reply.Refresh == prior.Refresh || reply.Scope != "" && reply.Scope != s.scope() && !(s.writes() && (reply.Scope == "READ WRITE" || reply.Scope == "WRITE READ")) {
		return domain.ErrJiraDenied
	}
	identify := s.identify
	if refresh {
		identify = s.who
	}
	owner, err := identify(ctx, reply.Access)
	if err != nil {
		return err
	}
	g := grant{Generation: domain.ContentDigest(random()), Access: reply.Access, Refresh: reply.Refresh, Expires: time.Now().Unix() + reply.Duration, Owner: owner}
	if refresh {
		if prior.Owner.Key != owner.Key {
			return domain.ErrJiraChanged
		}
		g.Generation = prior.Generation
		g.Paused = prior.Paused
	}
	return s.replace(ctx, g, op+"_CONFIRMED")
}

func (c *Client) Account(ctx context.Context, p port.JiraPrincipal, a port.Authorization, q port.JiraAccountCommand) (port.JiraAccount, error) {
	var zero port.JiraAccount
	if a.TenantID != p.Tenant || a.Subject.Kind != devops.SubjectUser || a.Subject.ID == "" || p.Member != "" && a.Subject.ID != p.Member || q.Team != (p.Member == "") || a.DecisionID == "" {
		return zero, domain.ErrJiraDenied
	}
	s, err := c.open(ctx, p)
	if err != nil {
		return zero, err
	}
	s.actor, s.decision = a.Subject.ID, a.DecisionID
	r := s.route
	result := port.JiraAccount{BaseURL: r.Base, OnlyIssue: r.OnlyIssue, Connection: r.binding, ProjectID: r.JiraProject, ProjectKey: r.ProjectKey, Team: q.Team, AllowsTransition: s.writes(), Managed: s.managed()}
	if q.Action != "STATUS" && (q.Expected == nil || *q.Expected != s.v) {
		return zero, domain.ErrJiraChanged
	}
	switch q.Action {
	case "STATUS":
		if s.g.RefreshingUntil != 0 {
			result.Status = "INVALID"
		}
		if s.g.Generation != "" && !s.g.Paused {
			token, err := s.active(ctx)
			var me identity
			if err == nil {
				me, err = s.identify(ctx, token)
			}
			if err != nil && err != domain.ErrJiraDenied && err != domain.ErrJiraChanged {
				return zero, err
			}
			if !s.current(ctx) {
				return zero, domain.ErrJiraChanged
			}
			// A single project's visibility may change independently of the
			// user's tenant-wide account. Do not invite them to unlink it.
			if err != nil && me.Key != "" && me.Key == s.g.Owner.Key {
				return zero, err
			}
			if err != nil || me.Key != s.g.Owner.Key {
				result.Status = "INVALID"
			} else {
				s.g.Owner = me
			}
		}
	case "AUTHORIZE":
		if s.managed() || s.g.Generation != "" {
			return zero, domain.ErrJiraChanged
		}
		verifier := base64.RawURLEncoding.EncodeToString(random())
		h := sha256.Sum256([]byte(verifier))
		state := hex.EncodeToString(random())
		values := url.Values{"client_id": {r.ClientID}, "redirect_uri": {r.Redirect}, "scope": {s.scope()}, "response_type": {"code"}, "state": {state}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}}
		if err := s.replace(ctx, grant{Project: p.Project, Initiator: s.actor, State: state, Verifier: verifier, Until: time.Now().Unix() + 300}, q.Action); err != nil {
			return zero, err
		}
		result.Status, result.State, result.Redirect = "PENDING", state, r.Redirect
		result.AuthorizeURL = r.Base + "/rest/oauth2/latest/authorize?" + values.Encode()
	case "EXCHANGE":
		if s.managed() || s.g.Initiator != s.actor || s.g.Project != p.Project || s.g.Until <= time.Now().Unix() || len(q.State) != 64 || !hmac.Equal([]byte(q.State), []byte(s.g.State)) || len(q.Code) < 6 || len(q.Code) > 2048 || !grantCode.MatchString(q.Code) {
			return zero, domain.ErrJiraChanged
		}
		if err := s.issue(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {q.Code}, "code_verifier": {s.g.Verifier}}, false); err != nil {
			return zero, err
		}
	case "ENABLE":
		if !s.managed() || s.g.Generation != "" {
			return zero, domain.ErrJiraChanged
		}
		owner, err := s.identify(ctx, r.ServiceToken)
		if err != nil {
			return zero, err
		}
		if err := s.replace(ctx, grant{Owner: owner, Generation: domain.ContentDigest(random()), ServiceSeal: s.serviceSeal()}, q.Action); err != nil {
			return zero, err
		}
	case "PAUSE", "RESUME":
		if !q.Team || s.g.Generation == "" || s.g.Paused != (q.Action == "RESUME") {
			return zero, domain.ErrJiraChanged
		}
		g := s.g
		g.Paused = !g.Paused
		if !g.Paused {
			if s.managed() && g.ServiceSeal != s.serviceSeal() {
				return zero, domain.ErrJiraChanged
			}
			if !s.managed() && g.Expires <= time.Now().Unix()+45 {
				if err := s.issue(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {g.Refresh}}, true); err != nil {
					return zero, err
				}
				g = s.g
				g.Paused = false
			}
			owner, err := s.identify(ctx, s.access())
			if err != nil {
				return zero, err
			}
			if owner.Key != g.Owner.Key {
				return zero, domain.ErrJiraChanged
			}
			g.Owner = owner
		}
		if err := s.replace(ctx, g, q.Action); err != nil {
			return zero, err
		}
	case "DISCONNECT":
		if err := s.replace(ctx, grant{}, q.Action); err != nil {
			return zero, err
		}
	default:
		return zero, domain.ErrInvalidRequirement
	}
	result.Version = s.v
	if result.Status == "" {
		result.Status = "UNLINKED"
		if s.g.Generation != "" {
			result.Status = "CONNECTED"
			result.Key = s.g.Owner.Key
			result.Display = s.g.Owner.Name
			if s.g.Paused {
				result.Status = "PAUSED"
			}
		}
	}
	return result, nil
}
