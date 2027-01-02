package pipelineconfiguration

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

var (
	ErrRepositoryChanged     = errors.New("repository or source changed")
	ErrRepositoryUnavailable = errors.New("repository discovery unavailable")
	ErrRepositoryThrottled   = errors.New("repository discovery throttled")
	ErrRepositoryUnsupported = errors.New("repository discovery unsupported")
)

type RepositoryDiscovery interface {
	LookupRepositories(context.Context, devops.SourceConnection, domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error)
}
type RepositoryAuthorization func(iam.Action, iam.ResourceKind, devops.ResourceID) (port.Authorization, error)
type DiscoverRepositoriesQuery struct {
	Address             *devops.RepositoryAddress
	ProjectRead         port.Authorization
	ProjectID, SourceID devops.ResourceID
	Page                uint64
	Authorize           RepositoryAuthorization
}

// The product grant to read one connection does not delegate its remote
// account. Validate the entire purpose, project and original session together.
func (q DiscoverRepositoriesQuery) permit(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
	a := q.ProjectRead
	if q.Authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, q.ProjectID) != nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	return q.Authorize.check(a, action, kind, id)
}

func (authorize RepositoryAuthorization) check(a port.Authorization, action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
	p, err := authorize(action, kind, id)
	if err != nil {
		return port.Authorization{}, err
	}
	if !sameLookupActor(a, p) || port.ValidateAuthorizationForRequest(p, action, kind, id) != nil {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	return p, nil
}

func sameLookupActor(a, b port.Authorization) bool {
	return a.TenantID == b.TenantID && a.Subject == b.Subject && a.RequestID == b.RequestID && a.CorrelationID == b.CorrelationID && a.TraceParent == b.TraceParent
}

func (q DiscoverRepositoriesQuery) access() (port.Authorization, error) {
	if _, err := q.permit(iam.ActionDevOpsRepositoryBindingList, iam.ResourceDevOpsProject, q.ProjectID); err != nil {
		return port.Authorization{}, err
	}
	return q.Authorize.source(q.ProjectRead, q.SourceID)
}

func (authorize RepositoryAuthorization) source(owner port.Authorization, id devops.ResourceID) (port.Authorization, error) {
	if _, err := authorize.check(owner, iam.ActionDevOpsSourceConnectionDiscover, iam.ResourceSourceConnection, id); err != nil {
		return port.Authorization{}, err
	}
	return authorize.check(owner, iam.ActionDevOpsSourceConnectionRead, iam.ResourceSourceConnection, id)
}

// Browser hosts may differ from service endpoints behind a private relay.
// These mappings never participate in discovery, OAuth, fetch, or writes.
type GitLabSite struct {
	Tenant       devops.TenantID   `json:"tenantId"`
	Source       devops.ResourceID `json:"sourceConnectionId"`
	Endpoint     string            `json:"endpointOrigin"`
	Web          string            `json:"webOrigin"`
	IntranetHTTP bool              `json:"intranetHTTP,omitempty"`
}
type siteKey struct {
	tenant devops.TenantID
	source devops.ResourceID
}

func indexGitLabSites(entries []GitLabSite) (map[siteKey]GitLabSite, error) {
	m := make(map[siteKey]GitLabSite)
	for _, entry := range entries {
		key := siteKey{entry.Tenant, entry.Source}
		web := entry.Web
		if entry.IntranetHTTP && strings.HasPrefix(web, "http://") {
			web = "https://" + strings.TrimPrefix(web, "http://")
		}
		if entry.IntranetHTTP != strings.HasPrefix(entry.Web, "http://") || devops.ValidateResourceScope(devops.ResourceScope{TenantID: entry.Tenant}) != nil ||
			devops.ValidateID("source", string(entry.Source)) != nil || devops.ValidateEndpointOrigin(entry.Endpoint) != nil || devops.ValidateEndpointOrigin(web) != nil || m[key].Source != "" {
			return nil, errors.New("invalid or duplicate GitLab browser site")
		}
		m[key] = entry
	}
	return m, nil
}

// GitLabWeb is optional enrichment after a successful scoped read. A missing
// permission or a replaced repository leaves the immutable evidence intact.
func (u *Usecase) GitLabWeb(ctx context.Context, q DiscoverRepositoriesQuery, id devops.ResourceID, digest string) *devops.GitLabWeb {
	if devops.ValidateID("binding", string(id)) != nil || devops.ValidateDigest("bindingDigest", digest) != nil {
		return nil
	}
	a, err := q.permit(iam.ActionDevOpsRepositoryBindingRead, iam.ResourceRepositoryBinding, id)
	if err != nil {
		return nil
	}
	b, err := u.GetRepositoryBinding(ctx, GetRepositoryBindingQuery{Authorization: a, RepositoryBindingID: id})
	if err != nil || b.Metadata.ID != id || b.Metadata.Scope.TenantID != q.ProjectRead.TenantID || b.ProjectID != q.ProjectID || b.ContentDigest != digest || devops.ValidateRepositoryBinding(b) != nil {
		return nil
	}
	return u.bindingWeb(ctx, q, b, make(map[devops.ResourceID]string))
}

func (u *Usecase) bindingWeb(ctx context.Context, q DiscoverRepositoriesQuery, b devops.RepositoryBinding, seen map[devops.ResourceID]string) *devops.GitLabWeb {
	if b.Status.Health != devops.RepositoryBindingReady || !devops.RepositoryMatchesSource(devops.GitLabAdapterID, b.Spec) {
		return nil
	}
	id := b.Spec.SourceConnectionID
	origin, known := seen[id]
	if !known {
		seen[id] = ""
		a, err := q.permit(iam.ActionDevOpsSourceConnectionRead, iam.ResourceSourceConnection, id)
		if err != nil {
			return nil
		}
		c, err := u.GetSourceConnection(ctx, GetSourceConnectionQuery{Authorization: a, SourceConnectionID: id})
		if err != nil || c.Metadata.ID != id || c.Metadata.Scope != b.Metadata.Scope || c.Spec.AdapterID != devops.GitLabAdapterID || c.Status.Health != devops.SourceConnectionReady || devops.ValidateSourceConnection(c) != nil {
			return nil
		}
		origin = c.Spec.EndpointOrigin
		if site, ok := u.sites[siteKey{a.TenantID, id}]; ok {
			if canonicalOrigin(site.Endpoint) != canonicalOrigin(origin) {
				return nil
			}
			origin = site.Web
		} else {
			target, err := url.Parse(origin)
			if err != nil {
				return nil
			}
			if _, err := netip.ParseAddr(target.Hostname()); err == nil {
				return nil
			}
		}
		seen[id] = origin
	}
	if origin == "" {
		return nil
	}
	return &devops.GitLabWeb{Origin: origin, IntranetHTTP: strings.HasPrefix(origin, "http://"), BindingID: b.Metadata.ID, BindingDigest: b.ContentDigest, RepositoryPath: b.Spec.RepositoryPath}
}

func canonicalOrigin(origin string) string { return strings.TrimSuffix(origin, ":443") }

func (u *Usecase) DiscoverRepositories(ctx context.Context, q DiscoverRepositoriesQuery) (devops.RepositoryCandidates, error) {
	request := domain.RepositoryLookup{Page: q.Page}
	var empty devops.RepositoryCandidates
	if a := q.Address; a != nil {
		if !a.Valid() {
			return empty, ErrInvalidArgument
		}
		request.RepositoryPath = a.RepositoryPath
	}
	if devops.ValidateID("source", string(q.SourceID)) != nil || !request.Valid(q.SourceID) {
		return empty, ErrInvalidArgument
	}
	grant, err := q.access()
	if err != nil {
		return empty, err
	}
	result, err := u.readRepositories(ctx, q, grant, request, 0)
	return result.candidates, err
}

// The selection may have stayed open for several observation cycles. A
// later configuration write, including a rotation back to the original
// credential references, invalidates the selection. A health tick does not.
func requireConnectionVersion(ctx context.Context, tx Transaction, c devops.SourceConnection, observed uint64) error {
	if observed == 0 || c.Metadata.ResourceVersion == observed {
		return nil
	}
	if observed > c.Metadata.ResourceVersion {
		return ErrRepositoryChanged
	}
	revision, err := tx.SourceConfigurationVersion(ctx, c.Metadata.ID)
	if err != nil {
		return err
	}
	if revision == 0 || revision > observed {
		return ErrRepositoryChanged
	}
	return nil
}

// GitLabAccount uses the same project and source grants as discovery. The
// browser never supplies the Matrix subject or receives provider credentials.
func (u *Usecase) GitLabAccount(ctx context.Context, q DiscoverRepositoriesQuery, request devops.GitLabAccountRequest) (devops.GitLabAccountView, error) {
	if !request.Valid() || q.Address != nil || q.Page != 0 || devops.ValidateID("source", string(q.SourceID)) != nil {
		return devops.GitLabAccountView{}, ErrInvalidArgument
	}
	grant, err := q.access()
	if err != nil {
		return devops.GitLabAccountView{}, err
	}
	result, err := u.readRepositories(ctx, q, grant, domain.RepositoryLookup{Account: &request}, 0)
	return result.account, err
}

type lookupResult struct {
	candidates devops.RepositoryCandidates
	account    devops.GitLabAccountView
}

func (u *Usecase) readRepositories(ctx context.Context, q DiscoverRepositoriesQuery, grant port.Authorization, request domain.RepositoryLookup, version uint64) (lookupResult, error) {
	var empty lookupResult
	if _, err := u.GetProject(ctx, GetProjectQuery{Authorization: q.ProjectRead, ProjectID: q.ProjectID}); err != nil {
		return empty, err
	}
	load := func(p port.Authorization, since uint64) (devops.SourceConnection, error) {
		return readConfiguration(ctx, u, p, iam.ActionDevOpsSourceConnectionRead, iam.ResourceSourceConnection, q.SourceID,
			func(ctx context.Context, tx Transaction) (devops.SourceConnection, bool, error) {
				c, found, e := tx.LoadSourceConnection(ctx, q.SourceID)
				if e != nil || !found {
					return c, found, e
				}
				if devops.ValidateSourceConnection(c) != nil || c.Metadata.ID != q.SourceID || c.Metadata.Scope.TenantID != p.TenantID {
					return c, false, ErrRepositoryChanged
				}
				return c, true, requireConnectionVersion(ctx, tx, c, since)
			})
	}
	c, err := load(grant, version)
	if err != nil {
		return empty, err
	}
	// Match the approved connection again after directory selection. The observer
	// only receives the validated path and the stored connection.
	if a := q.Address; a != nil && (canonicalOrigin(a.EndpointOrigin) != canonicalOrigin(c.Spec.EndpointOrigin) || a.Provider != devops.RepositoryProvider(c.Spec.AdapterID) ||
		a.Provider == devops.RepositoryProviderGitLab && c.Spec.GitLabAccess != devops.GitLabPersonal) {
		return empty, ErrRepositoryChanged
	}
	if u.config.Discoveries == nil {
		return empty, ErrRepositoryUnavailable
	}
	if request.Account != nil || c.Spec.GitLabAccess == devops.GitLabPersonal {
		if c.Spec.AdapterID != devops.GitLabAdapterID {
			return empty, ErrRepositoryUnsupported
		}
		request.Actor = q.ProjectRead.Subject.ID
		request.Project = q.ProjectID
	}
	if c.Spec.GitLabAccess == devops.GitLabPaused && (request.Account == nil || request.Account.Action != "DISCONNECT") {
		return empty, ErrRepositoryChanged
	}
	result, at, err := u.config.Discoveries.LookupRepositories(ctx, c, request)
	if err != nil || !result.Valid(q.SourceID, request) {
		return empty, ErrRepositoryUnavailable
	}
	if _, err = q.permit(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, q.ProjectID); err != nil {
		return empty, err
	}
	grant, err = q.access()
	if err != nil {
		return empty, err
	}
	current, err := load(grant, c.Metadata.ResourceVersion)
	if err != nil {
		return empty, err
	}
	if current.Spec != c.Spec {
		return empty, ErrRepositoryChanged
	}
	switch result.Status {
	case domain.SourceDenied:
		return empty, port.ErrPermissionDenied
	case domain.SourceChanged:
		return empty, ErrRepositoryChanged
	case domain.SourceThrottled:
		return empty, ErrRepositoryThrottled
	case domain.SourceUnsupported:
		return empty, ErrRepositoryUnsupported
	case domain.SourceReadable:
	default:
		return empty, ErrRepositoryUnavailable
	}
	if at.IsZero() || at.Before(c.Metadata.CreatedAt) {
		return empty, ErrRepositoryUnavailable
	}
	if request.Account != nil {
		return lookupResult{account: devops.GitLabAccountView{Scope: c.Metadata.Scope, ProjectID: q.ProjectID, SourceConnectionID: q.SourceID, EndpointOrigin: c.Spec.EndpointOrigin, Account: *result.Account}}, nil
	}
	return lookupResult{candidates: devops.RepositoryCandidates{Scope: c.Metadata.Scope, ProjectID: q.ProjectID, SourceConnectionID: q.SourceID, SourceConnectionVersion: c.Metadata.ResourceVersion, ObservedAt: at.UTC(), Page: q.Page, HasMore: result.HasMore, Items: append([]devops.RepositoryBindingSpec{}, result.Items...)}}, nil
}

func (u *Usecase) bindingConfirmation(command CreateRepositoryBindingCommand) (func(context.Context) error, error) {
	a, r := command.Authorization, command.Request
	if command.Authorize == nil {
		return nil, port.ErrAuthorizationUnavailable
	}
	project, e := command.Authorize(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID)
	if e != nil {
		return nil, e
	}
	if !sameLookupActor(a, project) {
		return nil, port.ErrAuthorizationUnavailable
	}
	q := DiscoverRepositoriesQuery{ProjectRead: project, ProjectID: r.ProjectID, SourceID: r.Spec.SourceConnectionID, Authorize: command.Authorize}
	// A retry must still be authorized, even if the old receipt is sufficient.
	grant, e := q.access()
	if e != nil {
		return nil, e
	}
	return func(ctx context.Context) error {
		if _, err := u.readRepositories(ctx, q, grant, domain.RepositoryLookup{Confirm: &r.Spec}, *r.SourceConnectionVersion); err != nil {
			return err
		}
		_, err := q.permit(iam.ActionDevOpsRepositoryBindingCreate, iam.ResourceRepositoryBinding, r.ID)
		return err
	}, nil
}
