package gitlab

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcehttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// GrantStore derives the subject and connection from a live observer ticket.
// A nil revision reads. Every write, including revocation, compares revisions.
type GrantStore interface {
	GitLabGrant(context.Context, devops.TenantID, string, *int64, []byte) (int64, []byte, error)
}

type gitLabGrant struct {
	State, Verifier  string
	PendingUntil     int64
	Access, Refresh  string
	UserID, Username string
	ExpiresAt        int64
}

type consent struct {
	store    GrantStore
	app      sourcecredential.GitLabApplication
	scope    devops.TenantID
	ticket   string
	binding  []byte
	revision int64
	box      cipher.AEAD
	grant    gitLabGrant
}

func (o *Observer) application(ctx context.Context, c devops.SourceConnection) (sourcecredential.GitLabApplication, error) {
	ref, err := sourcecredential.GitLabAPIReference(c.Metadata.ID, c.Spec.EndpointOrigin, c.Spec.GitLabOAuthRef)
	if err != nil {
		return sourcecredential.GitLabApplication{}, err
	}
	m, err := o.apps.Resolve(ctx, c.Metadata.Scope, ref)
	defer m.Clear()
	if err != nil || len(m.Previous) != 0 {
		return sourcecredential.GitLabApplication{}, errors.New("GitLab OAuth configuration unavailable")
	}
	return sourcecredential.ParseGitLabApplication(m.Current)
}

func (o *Observer) consent(ctx context.Context, c devops.SourceConnection, q domain.RepositoryLookup) (*consent, error) {
	app, err := o.application(ctx, c)
	if err != nil {
		return nil, err
	}
	defer clear(app.Key)
	block, err := aes.NewCipher(app.Key)
	if err != nil {
		return nil, err
	}
	app.Key = nil
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	g := &consent{store: o.grants, app: app, scope: c.Metadata.Scope.TenantID, ticket: q.Ticket, box: aead}
	g.binding, _ = json.Marshal([]string{"gitlab/v1", string(g.scope), string(q.Project), string(c.Metadata.ID), c.Spec.EndpointOrigin, string(c.Spec.GitLabOAuthRef), q.Actor, app.ClientID, app.RedirectURI})
	v, data, err := o.grants.GitLabGrant(ctx, g.scope, q.Ticket, nil, nil)
	if err != nil {
		return nil, err
	}
	g.revision = v
	if v == 0 && len(data) == 0 {
		return g, nil
	}
	plain, err := g.box.Open(nil, nil, data, g.context(v))
	defer clear(plain)
	if err != nil || json.Unmarshal(plain, &g.grant) != nil {
		return g, errors.New("grant cannot be opened")
	}
	return g, nil
}

func (g *consent) context(v int64) []byte {
	return strconv.AppendInt(g.binding[:len(g.binding):len(g.binding)], v, 10)
}
func (g *consent) replace(ctx context.Context, next gitLabGrant) bool {
	raw, err := json.Marshal(next)
	if err != nil {
		return false
	}
	defer clear(raw)
	sealed := g.box.Seal(nil, nil, raw, g.context(g.revision+1))
	v, _, err := g.store.GitLabGrant(ctx, g.scope, g.ticket, &g.revision, sealed)
	if err != nil || v != g.revision+1 {
		return false
	}
	g.revision, g.grant = v, next
	return true
}
func (g *consent) current(ctx context.Context) bool {
	v, _, err := g.store.GitLabGrant(ctx, g.scope, g.ticket, nil, nil)
	return err == nil && v == g.revision
}

func account(a devops.GitLabAccount) domain.RepositoryObservation {
	return domain.RepositoryObservation{Account: &a, Status: domain.SourceReadable}
}
func rejected(status string) domain.RepositoryObservation {
	return domain.RepositoryObservation{Status: status}
}

func (g *consent) begin(ctx context.Context) domain.RepositoryObservation {
	if g.grant.Access != "" {
		return rejected(domain.SourceChanged)
	}
	var state, random [32]byte
	rand.Read(state[:])
	rand.Read(random[:])
	next := gitLabGrant{State: hex.EncodeToString(state[:]), Verifier: base64.RawURLEncoding.EncodeToString(random[:]), PendingUntil: time.Now().Add(5 * time.Minute).Unix()}
	if !g.replace(ctx, next) {
		return rejected(domain.SourceChanged)
	}
	digest := sha256.Sum256([]byte(next.Verifier))
	return account(devops.GitLabAccount{Status: "AUTHORIZE", ClientID: g.app.ClientID, RedirectURI: g.app.RedirectURI, State: next.State, Challenge: base64.RawURLEncoding.EncodeToString(digest[:])})
}

// OAuth messages are form posts to fixed paths on the registered TLS origin.
// A code, verifier, token or remote error body never appears in an error or URL.
func (s *session) form(ctx context.Context, path string, values url.Values, target any) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.origin+"/oauth/"+path, strings.NewReader(values.Encode()))
	if err != nil {
		return domain.SourceUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return s.oauthResponse(req, target)
}

func (s *session) oauthResponse(req *http.Request, target any) string {
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return domain.SourceUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest:
		return domain.SourceDenied
	case http.StatusTooManyRequests:
		return domain.SourceThrottled
	case http.StatusOK:
	default:
		return domain.SourceUnavailable
	}
	if !sourcehttp.ValidJSONMediaType(resp.Header.Get("Content-Type")) {
		return domain.SourceUnavailable
	}
	const limit = 16 * 1024
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(buf)
	if err != nil || len(buf) > limit || sourcehttp.RejectAmbiguousJSON(buf) != nil || json.Unmarshal(buf, target) != nil {
		return domain.SourceUnavailable
	}
	return domain.SourceReadable
}

func (g *consent) revoke(ctx context.Context, s *session, token string) bool {
	var ack map[string]json.RawMessage
	return token == "" || s.form(ctx, "revoke", url.Values{"client_id": {g.app.ClientID}, "token": {token}}, &ack) == domain.SourceReadable && ack != nil && len(ack) == 0
}

var bearerValue = regexp.MustCompile(`^[a-zA-Z0-9._~-]{20,512}$`)

// Some GitLab PKCE responses omit scope. Check the token at the same
// provider, using a bearer header only, before accessing any user resource.
func (g *consent) tokenOwner(ctx context.Context, s *session, token string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.origin+"/oauth/token/info", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var info struct {
		ID          int64    `json:"resource_owner_id"`
		Scope       []string `json:"scope"`
		Application struct {
			UID string `json:"uid"`
		} `json:"application"`
	}
	if s.oauthResponse(req, &info) != domain.SourceReadable || info.Application.UID != g.app.ClientID || info.ID <= 0 ||
		len(info.Scope) != 1 || info.Scope[0] != "read_api" {
		return ""
	}
	return strconv.FormatInt(info.ID, 10)
}

func (g *consent) issue(ctx context.Context, s *session, request *devops.GitLabAccountRequest) (gitLabGrant, string) {
	previous := g.grant
	values := url.Values{"client_id": {g.app.ClientID}, "redirect_uri": {g.app.RedirectURI}}
	if request != nil && request.Action == "EXCHANGE" {
		if previous.Access != "" || previous.PendingUntil <= time.Now().Unix() || previous.State != request.State || previous.Verifier == "" {
			return gitLabGrant{}, domain.SourceDenied
		}
		values.Set("grant_type", "authorization_code")
		values.Set("code", request.Code)
		values.Set("code_verifier", previous.Verifier)
	} else {
		values.Set("grant_type", "refresh_token")
		values.Set("refresh_token", previous.Refresh)
	}
	// Consume a pending code or rotating refresh token before contacting GitLab.
	// A competing exchange or disconnect cannot resurrect a consumed grant.
	if !g.replace(ctx, gitLabGrant{}) {
		return gitLabGrant{}, domain.SourceChanged
	}
	var token struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
		Scope   string `json:"scope"`
		Seconds int64  `json:"expires_in"`
		Created int64  `json:"created_at"`
	}
	status := s.form(ctx, "token", values, &token)
	if status != domain.SourceReadable {
		return gitLabGrant{}, status
	}
	now := time.Now().Unix()
	if !bearerValue.MatchString(token.Access) || !bearerValue.MatchString(token.Refresh) || token.Refresh == previous.Refresh ||
		!strings.EqualFold(token.Type, "Bearer") || token.Scope != "" && token.Scope != "read_api" || token.Seconds < 1 || token.Seconds > 86400 || token.Created <= now-token.Seconds || token.Created > now+60 {
		if bearerValue.MatchString(token.Access) {
			g.revoke(ctx, s, token.Access)
		}
		return gitLabGrant{}, domain.SourceDenied
	}
	if token.Scope == "" {
		id := g.tokenOwner(ctx, s, token.Access)
		if id == "" || previous.UserID != "" && previous.UserID != id {
			g.revoke(ctx, s, token.Access)
			return gitLabGrant{}, domain.SourceDenied
		}
		previous.UserID = id
	}
	return gitLabGrant{Access: token.Access, Refresh: token.Refresh, ExpiresAt: token.Created + token.Seconds, UserID: previous.UserID}, domain.SourceReadable
}

func (g *consent) identify(ctx context.Context, s *session, q *devops.GitLabAccountRequest) (devops.GitLabAccount, string) {
	grant := g.grant
	issue := q != nil && q.Action == "EXCHANGE" || grant.Access != "" && grant.ExpiresAt <= time.Now().Unix()+60
	if issue {
		var status string
		grant, status = g.issue(ctx, s, q)
		if status != domain.SourceReadable {
			return devops.GitLabAccount{}, status
		}
	}
	if grant.Access == "" {
		return devops.GitLabAccount{Status: "UNLINKED"}, domain.SourceReadable
	}
	s.credential.Current = []byte(grant.Access)
	var user struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		State    string `json:"state"`
	}
	status, _ := s.get(ctx, "user", &user, 0)
	a := devops.GitLabAccount{Status: "LINKED", UserID: strconv.FormatInt(user.ID, 10), Username: user.Username, ExpiresAt: grant.ExpiresAt}
	if status == domain.SourceReadable && (user.State != "active" || !a.ValidFor(devops.GitLabAccountRequest{Action: "STATUS"}) || grant.UserID != "" && grant.UserID != a.UserID) {
		status = domain.SourceDenied
	}
	if status != domain.SourceReadable {
		if issue {
			g.revoke(ctx, s, grant.Access)
		} else if status == domain.SourceDenied && g.replace(ctx, gitLabGrant{}) {
			g.revoke(ctx, s, grant.Access)
			return devops.GitLabAccount{Status: "UNLINKED"}, domain.SourceReadable
		}
		return devops.GitLabAccount{}, status
	}
	if issue {
		grant.UserID, grant.Username = a.UserID, a.Username
		if !g.replace(ctx, grant) {
			g.revoke(ctx, s, grant.Access)
			return devops.GitLabAccount{}, domain.SourceChanged
		}
	}
	return a, domain.SourceReadable
}

func (o *Observer) personalLookup(ctx context.Context, c devops.SourceConnection, q domain.RepositoryLookup) domain.RepositoryObservation {
	if _, managed := sourcetrust.PublicOrigin(c.Spec.EndpointOrigin); managed {
		return rejected(domain.SourceUnsupported)
	}
	g, err := o.consent(ctx, c, q)
	disconnect := q.Account != nil && q.Account.Action == "DISCONNECT"
	if g == nil || err != nil && !disconnect {
		return rejected(domain.SourceUnavailable)
	}
	if disconnect {
		old := g.grant
		if !g.replace(ctx, gitLabGrant{}) {
			return rejected(domain.SourceChanged)
		}
		if err != nil {
			return account(devops.GitLabAccount{Status: "REVOKE_UNCONFIRMED"})
		}
		if old.Access == "" {
			return account(devops.GitLabAccount{Status: "UNLINKED"})
		}
		g.grant = old
	}
	if q.Account != nil && q.Account.Action == "AUTHORIZE" {
		return g.begin(ctx)
	}
	roots, custom, err := o.trust.Resolve(ctx, c.Metadata.Scope, c.Spec.EndpointOrigin)
	if err != nil || custom != (roots != nil) || custom && len(roots.Subjects()) == 0 {
		if disconnect {
			return account(devops.GitLabAccount{Status: "REVOKE_UNCONFIRMED"})
		}
		return rejected(domain.SourceUnavailable)
	}
	s := &session{client: sourcehttp.ReadClient(roots), origin: c.Spec.EndpointOrigin, personal: true}
	defer s.close()
	if disconnect {
		if !g.revoke(ctx, s, g.grant.Access) {
			return account(devops.GitLabAccount{Status: "REVOKE_UNCONFIRMED"})
		}
		return account(devops.GitLabAccount{Status: "UNLINKED"})
	}
	a, status := g.identify(ctx, s, q.Account)
	if status != domain.SourceReadable {
		return rejected(status)
	}
	if q.Account != nil {
		if !g.current(ctx) {
			return rejected(domain.SourceChanged)
		}
		return account(a)
	}
	if a.Status != "LINKED" {
		return rejected(domain.SourceDenied)
	}
	// The team fixes the maximum visible set. Every candidate must also have
	// a matching stable ID, current default branch and membership for this user.
	out := o.teamLookup(ctx, c, q)
	if out.Status != domain.SourceReadable {
		return out
	}
	visible := out.Items[:0]
	for _, r := range out.Items {
		status := s.confirm(ctx, r)
		switch status {
		case domain.SourceReadable:
			visible = append(visible, r)
		case domain.SourceChanged, domain.SourceDenied:
			if q.Confirm != nil || q.RepositoryPath != "" {
				return rejected(status)
			}
		default:
			return rejected(status)
		}
	}
	if !g.current(ctx) {
		return rejected(domain.SourceChanged)
	}
	out.Items = visible
	return out
}
