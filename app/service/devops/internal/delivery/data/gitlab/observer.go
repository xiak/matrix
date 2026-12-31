// Package gitlab verifies GitLab REST v4 identities for repository
// discovery, MR checks and commit status publication.
package gitlab

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcehttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

type CredentialResolver interface {
	Resolve(context.Context, devops.ResourceScope, devops.ResourceID) (sourcecredential.Material, error)
}
type TrustResolver interface {
	Resolve(context.Context, devops.ResourceScope, string) (*x509.CertPool, bool, error)
}

type Observer struct {
	credentials CredentialResolver
	trust       TrustResolver
	apps        CredentialResolver
	grants      GrantStore
}

func NewObserver(credentials CredentialResolver, trust TrustResolver, apps CredentialResolver, grants GrantStore) (*Observer, error) {
	if credentials == nil || trust == nil || apps == nil || grants == nil {
		return nil, errors.New("GitLab source resolvers are required")
	}
	return &Observer{credentials: credentials, trust: trust, apps: apps, grants: grants}, nil
}

func (*Observer) ID() devops.ResourceID { return devops.GitLabAdapterID }

type session struct {
	client     *http.Client
	roots      *x509.CertPool
	origin     string
	credential sourcecredential.Material
	personal   bool
}

func (s *session) close() {
	s.client.CloseIdleConnections()
	s.credential.Clear()
}

func (o *Observer) open(ctx context.Context, c devops.SourceConnection) (*session, devops.SourceConnectionHealthReason) {
	if c.Spec.GitLabAccess == devops.GitLabPaused {
		return nil, devops.SourceConnectionReasonProviderUnsupported
	}
	if c.Spec.GitLabAccess == devops.GitLabPersonal {
		app, err := o.application(ctx, c)
		clear(app.Key)
		if err != nil {
			return nil, devops.SourceConnectionReasonSecretUnavailable
		}
	}
	return openService(ctx, c, o.credentials, o.trust, "")
}

// A write resolves a different material under a repository-specific reference.
// The service path never reads an account grant.
func openService(ctx context.Context, c devops.SourceConnection, credentials CredentialResolver, trust TrustResolver, reportRepository devops.ResourceID) (*session, devops.SourceConnectionHealthReason) {
	if c.Spec.AdapterID != devops.GitLabAdapterID || c.Spec.GitLabAccess == devops.GitLabPaused || devops.ValidateSourceConnection(c) != nil {
		return nil, devops.SourceConnectionReasonProviderUnsupported
	}
	origin := c.Spec.EndpointOrigin
	if _, managed := sourcetrust.PublicOrigin(origin); managed {
		return nil, devops.SourceConnectionReasonProviderUnsupported
	}
	ref, err := sourcecredential.GitLabAPIReference(c.Metadata.ID, origin, c.Spec.FetchCredentialRef)
	if reportRepository != "" {
		ref, err = sourcecredential.GitLabReportReference(c.Metadata.ID, origin, c.Spec.FetchCredentialRef, reportRepository)
	}
	if err != nil {
		return nil, devops.SourceConnectionReasonSecretUnavailable
	}
	return openReference(ctx, c, credentials, trust, ref)
}

func openReference(ctx context.Context, c devops.SourceConnection, credentials CredentialResolver, trust TrustResolver, ref devops.ResourceID) (*session, devops.SourceConnectionHealthReason) {
	origin, scope := c.Spec.EndpointOrigin, c.Metadata.Scope
	roots, custom, err := trust.Resolve(ctx, scope, origin)
	if err != nil || custom != (roots != nil) || custom && len(roots.Subjects()) == 0 {
		return nil, devops.SourceConnectionReasonProviderUnavailable
	}
	material, err := credentials.Resolve(ctx, scope, ref)
	if err != nil || len(material.Current) == 0 || len(material.Previous) != 0 {
		material.Clear()
		return nil, devops.SourceConnectionReasonSecretUnavailable
	}
	return &session{client: sourcehttp.ReadClient(roots), roots: roots, origin: origin, credential: material}, ""
}

// The server may omit pagination counts. A Link is only a continuation
// signal. Neither that URL nor a project URL is ever a request destination.
func (s *session) get(ctx context.Context, path string, target any, page uint64) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.origin+"/api/v4/"+path, nil)
	if err != nil {
		return domain.SourceUnavailable, false
	}
	req.Header.Set("Accept", "application/json")
	if s.personal {
		req.Header.Set("Authorization", "Bearer "+string(s.credential.Current))
	} else {
		req.Header.Set("PRIVATE-TOKEN", string(s.credential.Current))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return domain.SourceUnavailable, false
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return domain.SourceDenied, false
	case http.StatusTooManyRequests:
		return domain.SourceThrottled, false
	case http.StatusNotFound:
		return domain.SourceChanged, false
	case http.StatusOK:
	default:
		return domain.SourceUnavailable, false
	}
	if !readJSON(resp, target) {
		return domain.SourceUnavailable, false
	}
	more := strings.Contains(strings.Join(resp.Header.Values("Link"), ","), `rel="next"`)
	next := resp.Header.Values("X-Next-Page")
	if len(next) > 1 || len(next) == 1 && next[0] != "" && next[0] != strconv.FormatUint(page+1, 10) {
		return domain.SourceUnavailable, false
	}
	if len(next) == 1 && next[0] != "" {
		more = true
	}
	if page == 0 && more || page != 0 && !pageMatches(resp.Header, page) {
		return domain.SourceUnavailable, false
	}
	return domain.SourceReadable, more
}

func readJSON(resp *http.Response, target any) bool {
	if !sourcehttp.ValidJSONMediaType(resp.Header.Get("Content-Type")) {
		return false
	}
	// Full GitLab project metadata includes permissions and optional settings.
	const limit = 512 * 1024
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(data)
	if err != nil || len(data) > limit || sourcehttp.RejectAmbiguousJSON(data) != nil || json.Unmarshal(data, target) != nil {
		return false
	}
	return true
}

func pageMatches(h http.Header, page uint64) bool {
	for k, want := range map[string]uint64{"X-Page": page, "X-Per-Page": devops.RepositoryDiscoveryPageSize} {
		if v := h.Values(k); len(v) > 1 || len(v) == 1 && v[0] != strconv.FormatUint(want, 10) {
			return false
		}
	}
	return true
}

func (o *Observer) ObserveSourceConnection(ctx context.Context, c devops.SourceConnection) (domain.SourceConnectionHealthObservation, error) {
	if o == nil || ctx == nil || c.Spec.AdapterID != o.ID() || devops.ValidateSourceConnection(c) != nil {
		return domain.SourceConnectionHealthObservation{}, errors.New("invalid GitLab source connection")
	}
	s, reason := o.open(ctx, c)
	if s != nil {
		defer s.close()
		var user struct {
			ID    int64  `json:"id"`
			State string `json:"state"`
		}
		status, _ := s.get(ctx, "user", &user, 0)
		switch {
		case status == domain.SourceDenied || status == domain.SourceReadable && user.ID > 0 && user.State != "active":
			reason = devops.SourceConnectionReasonCredentialRejected
		case status == domain.SourceReadable && user.ID > 0 && user.State == "active":
			return domain.SourceConnectionHealthObservation{Health: devops.SourceConnectionReady, Reason: devops.SourceConnectionReasonObserved}, nil
		default:
			reason = devops.SourceConnectionReasonProviderUnavailable
		}
	}
	return domain.SourceConnectionHealthObservation{Health: devops.SourceConnectionUnavailable, Reason: reason}, ctx.Err()
}

type access struct {
	Level int `json:"access_level"`
}
type project struct {
	ID               int64  `json:"id"`
	Path             string `json:"path_with_namespace"`
	DefaultBranch    string `json:"default_branch"`
	Archived         *bool  `json:"archived"`
	Empty            *bool  `json:"empty_repo"`
	RepositoryAccess string `json:"repository_access_level"`
	Permissions      struct {
		Project access `json:"project_access"`
		Group   access `json:"group_access"`
	} `json:"permissions"`
}

func (p project) spec(connection devops.ResourceID) (devops.RepositoryBindingSpec, string) {
	r := devops.RepositoryBindingSpec{SourceConnectionID: connection, ExternalRepositoryID: devops.ResourceID(strconv.FormatInt(p.ID, 10)), RepositoryPath: p.Path, TrustedDefaultBranch: p.DefaultBranch}
	switch {
	case p.ID <= 0 || p.Path == "" || p.Archived == nil || p.Empty == nil:
		return r, domain.SourceUnavailable
	case *p.Archived || *p.Empty || p.DefaultBranch == "" || p.RepositoryAccess == "disabled":
		return r, domain.SourceDenied
	case p.RepositoryAccess != "enabled" && p.RepositoryAccess != "private":
		return r, domain.SourceUnavailable
	case devops.ValidateRepositoryBindingSpec(r) != nil:
		return r, domain.SourceUnsupported
	default:
		return r, domain.SourceReadable
	}
}

var objectID = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)

// A visible project may be empty or have a disabled or restricted repository.
// Require a readable current default branch. Never consume a web or clone URL.
func (s *session) defaultBranch(ctx context.Context, r devops.RepositoryBindingSpec) (string, string) {
	return s.branchTip(ctx, r, r.TrustedDefaultBranch, true)
}

func (s *session) branchTip(ctx context.Context, r devops.RepositoryBindingSpec, branch string, primary bool) (string, string) {
	tip, status, _ := s.lookupBranch(ctx, r, branch, primary)
	return tip, status
}

// Creation is allowed only after an explicit not-found reply. A mismatched
// identity also means SourceChanged, but is never evidence of absence.
func (s *session) lookupBranch(ctx context.Context, r devops.RepositoryBindingSpec, branch string, primary bool) (string, string, bool) {
	var b struct {
		Name    string `json:"name"`
		Default *bool  `json:"default"`
		Commit  struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	status, _ := s.get(ctx, "projects/"+string(r.ExternalRepositoryID)+"/repository/branches/"+url.PathEscape(branch), &b, 0)
	if status != domain.SourceReadable {
		return "", status, status == domain.SourceChanged
	}
	if b.Default == nil || !objectID.MatchString(b.Commit.ID) || strings.Trim(b.Commit.ID, "0") == "" {
		return "", domain.SourceUnavailable, false
	}
	if *b.Default != primary || b.Name != branch {
		return "", domain.SourceChanged, false
	}
	return b.Commit.ID, domain.SourceReadable, false
}

func (s *session) verifyProject(ctx context.Context, r devops.RepositoryBindingSpec, required int) (string, string) {
	var p project
	status, _ := s.get(ctx, "projects/"+string(r.ExternalRepositoryID), &p, 0)
	if status != domain.SourceReadable {
		return "", status
	}
	actual, status := p.spec(r.SourceConnectionID)
	if status == domain.SourceUnavailable {
		return "", status
	}
	if actual != r {
		return "", domain.SourceChanged
	}
	if status != domain.SourceReadable {
		return "", status
	}
	if max(p.Permissions.Project.Level, p.Permissions.Group.Level) < required {
		return "", domain.SourceDenied
	}
	return s.defaultBranch(ctx, r)
}

func (s *session) branch(ctx context.Context, r devops.RepositoryBindingSpec) string {
	_, status := s.defaultBranch(ctx, r)
	return status
}
func (s *session) confirm(ctx context.Context, r devops.RepositoryBindingSpec) string {
	_, status := s.verifyProject(ctx, r, 20)
	return status
}

func (o *Observer) ReadRepositories(ctx context.Context, c devops.SourceConnection, q domain.RepositoryLookup) domain.RepositoryObservation {
	fail := func(status string) domain.RepositoryObservation { return domain.RepositoryObservation{Status: status} }
	if o == nil || ctx == nil || c.Spec.AdapterID != o.ID() || devops.ValidateSourceConnection(c) != nil || !q.Valid(c.Metadata.ID) || q.Confirm != nil && !devops.RepositoryMatchesSource(o.ID(), *q.Confirm) {
		return fail(domain.SourceUnsupported)
	}
	if q.MergeRequest != 0 || q.SourceBranch != "" {
		s, _ := openService(ctx, c, o.credentials, o.trust, "")
		if s == nil {
			return fail(domain.SourceUnavailable)
		}
		defer s.close()
		if q.SourceBranch != "" {
			return s.openChange(ctx, *q.Confirm, q.SourceBranch)
		}
		change, _, status := s.mergeRequest(ctx, *q.Confirm, q.MergeRequest, 20)
		if status != domain.SourceReadable {
			return fail(status)
		}
		return domain.RepositoryObservation{Status: status, Items: []devops.RepositoryBindingSpec{*q.Confirm}, Change: &change}
	}
	if q.Account != nil || c.Spec.GitLabAccess == devops.GitLabPersonal {
		if q.Actor == "" || q.Project == "" || q.Ticket == "" || c.Spec.GitLabAccess != devops.GitLabPersonal && (q.Account == nil || q.Account.Action != "DISCONNECT") {
			return fail(domain.SourceDenied)
		}
		return o.personalLookup(ctx, c, q)
	}
	if c.Spec.GitLabAccess == devops.GitLabPaused || q.Actor != "" {
		return fail(domain.SourceDenied)
	}
	return o.teamLookup(ctx, c, q)
}

func (o *Observer) teamLookup(ctx context.Context, c devops.SourceConnection, q domain.RepositoryLookup) domain.RepositoryObservation {
	fail := func(status string) domain.RepositoryObservation { return domain.RepositoryObservation{Status: status} }
	s, _ := o.open(ctx, c)
	if s == nil {
		return fail(domain.SourceUnavailable)
	}
	defer s.close()
	out := domain.RepositoryObservation{Status: domain.SourceReadable}
	if q.Confirm != nil {
		if status := s.confirm(ctx, *q.Confirm); status != domain.SourceReadable {
			return fail(status)
		}
		out.Items = []devops.RepositoryBindingSpec{*q.Confirm}
		return out
	}
	if q.RepositoryPath != "" {
		var p project
		status, _ := s.get(ctx, "projects/"+url.PathEscape(q.RepositoryPath), &p, 0)
		if status != domain.SourceReadable {
			return fail(status)
		}
		spec, status := p.spec(c.Metadata.ID)
		if status != domain.SourceReadable {
			return fail(status)
		}
		if spec.RepositoryPath != q.RepositoryPath {
			return fail(domain.SourceChanged)
		}
		if max(p.Permissions.Project.Level, p.Permissions.Group.Level) < 20 {
			return fail(domain.SourceDenied)
		}
		if status = s.branch(ctx, spec); status != domain.SourceReadable {
			return fail(status)
		}
		out.Items = []devops.RepositoryBindingSpec{spec}
		return out
	}
	path := "projects?membership=true&min_access_level=20&archived=false&order_by=id&sort=asc&page=" + strconv.FormatUint(q.Page, 10) + "&per_page=" + strconv.Itoa(devops.RepositoryDiscoveryPageSize)
	var rows []project
	status, more := s.get(ctx, path, &rows, q.Page)
	if status == domain.SourceChanged {
		return fail(domain.SourceUnavailable)
	}
	if status != domain.SourceReadable {
		return fail(status)
	}
	if rows == nil || len(rows) > devops.RepositoryDiscoveryPageSize || more && len(rows) == 0 {
		return fail(domain.SourceUnavailable)
	}
	out.HasMore = more
	for i, p := range rows {
		if i > 0 && p.ID <= rows[i-1].ID {
			return fail(domain.SourceUnavailable)
		}
		r, status := p.spec(c.Metadata.ID)
		if status == domain.SourceDenied || status == domain.SourceUnsupported {
			continue
		}
		if status != domain.SourceReadable {
			return fail(status)
		}
		switch status = s.branch(ctx, r); status {
		case domain.SourceReadable:
			out.Items = append(out.Items, r)
		case domain.SourceChanged:
			continue
		default:
			return fail(status)
		}
	}
	if !out.Valid(c.Metadata.ID, q) {
		return fail(domain.SourceUnavailable)
	}
	return out
}

func (o *Observer) ObserveRepositoryBinding(ctx context.Context, c devops.SourceConnection, b devops.RepositoryBinding) (domain.RepositoryBindingHealthObservation, error) {
	if o == nil || ctx == nil || c.Spec.AdapterID != o.ID() || devops.ValidateSourceConnection(c) != nil || devops.ValidateRepositoryBinding(b) != nil || b.Metadata.Scope != c.Metadata.Scope || b.Spec.SourceConnectionID != c.Metadata.ID {
		return domain.RepositoryBindingHealthObservation{}, errors.New("invalid GitLab repository binding")
	}
	status := domain.SourceUnsupported
	if devops.RepositoryMatchesSource(o.ID(), b.Spec) {
		// Background health belongs to the team. It never borrows a member's grant.
		status = o.teamLookup(ctx, c, domain.RepositoryLookup{Confirm: &b.Spec}).Status
	}
	reason := devops.RepositoryBindingReasonRepositoryUnavailable
	switch status {
	case domain.SourceReadable:
		return domain.RepositoryBindingHealthObservation{Health: devops.RepositoryBindingReady, Reason: devops.RepositoryBindingReasonObserved}, nil
	case domain.SourceChanged, domain.SourceUnsupported:
		reason = devops.RepositoryBindingReasonIdentityMismatch
	case domain.SourceDenied:
		reason = devops.RepositoryBindingReasonFetchPermissionDenied
	}
	return domain.RepositoryBindingHealthObservation{Health: devops.RepositoryBindingUnavailable, Reason: reason}, ctx.Err()
}
