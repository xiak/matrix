package iamhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	jitter "math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/internal/authorityhttp"
)

var _ port.PoolDelegations = (*Client)(nil)

func (client *Client) ObserverTemplate(ctx context.Context, credential string) (iam.ServiceRoleTemplate, error) {
	var empty iam.ServiceRoleTemplate
	bearer, err := parseBearer(credential)
	if err != nil {
		return empty, port.ErrUnauthenticated
	}
	res, err := client.http.Do(ctx, http.MethodGet, "/v1/service-role-templates", nil, "", bearer, iam.Secret{})
	if err != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return empty, authorizationStatusError(res.StatusCode)
	}
	var directory iam.ServiceRoleTemplateList
	if !authorityhttp.ResponseIsJSON(res) || contractjson.DecodeObject(res.Body, iam.MaxServiceRoleTemplateListBytes, &directory) != nil ||
		iam.ValidateServiceRoleTemplateList(directory) != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	for _, t := range directory.Items {
		if t.ID == "devops.executor-pool-observer" && t.Status == iam.ServiceRoleTemplateActive && t.Version == 1 &&
			t.Spec.Product == iam.ProductDevOps && t.Spec.ServicePurpose == iam.ServiceDevOps &&
			t.Spec.PolicyVersion.PolicyID == iam.SystemPolicyDevOpsPoolObserver && t.Spec.MaxSessionDurationSeconds == 60 &&
			len(t.Spec.Workloads) == 1 && t.Spec.Workloads[0] == (iam.ServiceRoleWorkloadSpec{ResourceKind: iam.ResourceDevOpsExecutorPool,
			BindAction: iam.ActionDevOpsExecutorPoolRoleBind, UnbindAction: iam.ActionDevOpsExecutorPoolRoleUnbind}) &&
			iam.CheckServiceRoleTemplate(t, iam.AllAuthorizationProfiles()) == nil {
			return t, nil
		}
	}
	return empty, port.ErrAuthorizationUnavailable
}

func (client *Client) poolCommand(ctx context.Context, method, route, credential string, command, result any) error {
	var subject iam.Secret
	var err error
	if credential != "" {
		subject, err = parseBearer(credential)
		if err != nil {
			return port.ErrUnauthenticated
		}
	}
	body, err := json.Marshal(command)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	res, err := client.http.Do(ctx, method, route, bytes.NewReader(body), "application/json", client.serviceCredential, subject)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return authorizationStatusError(res.StatusCode)
	}
	if !authorityhttp.ResponseIsJSON(res) || iam.DecodeRequest(res.Body, result) != nil {
		return port.ErrAuthorizationUnavailable
	}
	return nil
}

func (client *Client) BindObserver(ctx context.Context, credential string, command iam.CreateWorkloadRoleBindingRequest) (iam.WorkloadRoleBinding, error) {
	var empty iam.WorkloadRoleBinding
	if credential == "" || command.Authorization.Action != iam.ActionDevOpsExecutorPoolRoleBind || iam.ValidateCreateWorkloadRoleBindingRequest(command) != nil {
		return empty, port.ErrPermissionDenied
	}
	var result iam.ServiceLinkedRoleAccess
	if err := client.poolCommand(ctx, http.MethodPost, "/v1/internal/workload-role-bindings", credential, command, &result); err != nil {
		return empty, err
	}
	if iam.ValidateServiceLinkedRoleAccess(result) != nil || result.Relation.Template != command.Template ||
		result.Relation.ServicePrincipal.Purpose != iam.ServiceDevOps || result.Relation.PermissionCeiling.PolicyID != iam.SystemPolicyDevOpsPoolObserver ||
		len(result.Bindings) != 1 || result.Bindings[0].Workload != command.Authorization.Resource {
		return empty, port.ErrAuthorizationUnavailable
	}
	return result.Bindings[0], nil
}

func (client *Client) RevokeObserver(ctx context.Context, credential string, id iam.WorkloadRoleBindingID, command iam.RevokeWorkloadRoleBindingRequest) (iam.WorkloadRoleBinding, error) {
	var empty, binding iam.WorkloadRoleBinding
	if credential == "" || iam.ValidateID("binding", string(id)) != nil || command.Authorization.Action != iam.ActionDevOpsExecutorPoolRoleUnbind ||
		iam.ValidateRevokeWorkloadRoleBindingRequest(command) != nil {
		return empty, port.ErrPermissionDenied
	}
	if err := client.poolCommand(ctx, http.MethodDelete, "/v1/internal/workload-role-bindings/"+string(id), credential, command, &binding); err != nil {
		return empty, err
	}
	if iam.ValidateWorkloadRoleBinding(binding) != nil || binding.ID != id || binding.Workload != command.Authorization.Resource ||
		binding.Status != iam.WorkloadRoleBindingRevoked {
		return empty, port.ErrAuthorizationUnavailable
	}
	client.observers.revoke(binding)
	return binding, nil
}

// Only the short-lived credential can be shared. Every observation, including
// concurrent calls, requires its own decision from the current IAM authority.
// The client fixes the service identity. The complete binding fixes the tenant,
// role, policy template, pool (including its signer) and grant generation.
type observerSessions struct {
	mu        sync.Mutex
	active    map[iam.WorkloadRoleBinding]*observerSession
	perTenant map[iam.AccountID]int
}

// An entry is immutable after ready closes, except for its eviction timer.
type observerSession struct {
	ready     chan struct{}
	issued    iam.AssumeRoleResponse
	err       error
	refreshAt time.Time
	eviction  *time.Timer
}

// Bound both in-flight exchanges and material retained by one service replica.
// A single tenant cannot exhaust the shared budget. Requests for an existing
// entry use no additional slot. Admission never displaces another tenant.
const (
	maxObserverSessions          = 1024
	maxObserverSessionsPerTenant = 64
)

func (c *observerSessions) dropLocked(b iam.WorkloadRoleBinding, entry *observerSession) {
	if c.active[b] != entry {
		return
	}
	delete(c.active, b)
	if entry.eviction != nil {
		entry.eviction.Stop()
	}
	c.perTenant[b.AccountID]--
	if c.perTenant[b.AccountID] == 0 {
		delete(c.perTenant, b.AccountID)
	}
}

func (c *observerSessions) drop(b iam.WorkloadRoleBinding, entry *observerSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropLocked(b, entry)
}

func (c *observerSessions) revoke(b iam.WorkloadRoleBinding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.active {
		if key.AccountID == b.AccountID && key.ID == b.ID {
			c.dropLocked(key, entry)
		}
	}
}

func (c *observerSessions) current(b iam.WorkloadRoleBinding, entry *observerSession) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active[b] == entry && time.Now().Before(entry.refreshAt)
}

func (client *Client) observationSession(ctx context.Context, b iam.WorkloadRoleBinding) (*observerSession, bool, error) {
	c := &client.observers
	c.mu.Lock()
	if entry := c.active[b]; entry != nil {
		cached := !entry.refreshAt.IsZero()
		if !cached || time.Now().Before(entry.refreshAt) {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, false, port.ErrAuthorizationUnavailable
			case <-entry.ready:
				return entry, cached, entry.err
			}
		}
		c.dropLocked(b, entry)
	}
	if len(c.active) >= maxObserverSessions || c.perTenant[b.AccountID] >= maxObserverSessionsPerTenant {
		c.mu.Unlock()
		return nil, false, port.ErrAuthorizationUnavailable
	}
	if c.active == nil {
		c.active = make(map[iam.WorkloadRoleBinding]*observerSession)
		c.perTenant = make(map[iam.AccountID]int)
	}
	entry := &observerSession{ready: make(chan struct{})}
	c.active[b] = entry
	c.perTenant[b.AccountID]++
	c.mu.Unlock()

	// Never hold the session lock during the exchange. Reserve at least
	// one IAM request timeout, with jitter to spread simultaneous renewals.
	req := iam.AssumeServiceRoleRequest{BindingID: b.ID, RequestID: "observe-" + rand.Text()}
	start := time.Now()
	var issued iam.AssumeRoleResponse
	err := client.poolCommand(ctx, http.MethodPost, "/v1/internal/service-role-sessions", "", req, &issued)
	s := issued.Session
	now := time.Now()
	margin := 5*time.Second + time.Duration(jitter.Int64N(int64(5*time.Second)))
	ttl := min(s.ExpiresAt.Sub(now), time.Minute-now.Sub(start)) - margin
	if err == nil && (iam.ValidateAssumeRoleResponse(issued) != nil || issued.Outcome != "APPLIED" ||
		s.SourceServicePrincipalID != "service-devops" || s.AccountID != b.AccountID || s.RoleID != b.RoleID ||
		s.ExpiresAt.Sub(s.IssuedAt) != time.Minute || s.IssuedAt.After(now.Add(5*time.Second)) || ttl <= 0) {
		err = port.ErrAuthorizationUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active[b] != entry {
		err = port.ErrPermissionDenied
	}
	if err != nil {
		c.dropLocked(b, entry)
		entry.err = err
	} else {
		entry.issued = issued
		entry.refreshAt = now.Add(ttl)
		entry.eviction = time.AfterFunc(ttl, func() { c.drop(b, entry) })
	}
	close(entry.ready)
	return entry, false, err
}

func (client *Client) ObservePool(ctx context.Context, binding iam.WorkloadRoleBinding) (iam.AuthorizationDecision, error) {
	var empty iam.AuthorizationDecision
	if client == nil || client.http == nil || ctx == nil || ctx.Err() != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	if iam.ValidateWorkloadRoleBinding(binding) != nil || binding.Status != iam.WorkloadRoleBindingActive ||
		binding.Workload.Kind != iam.ResourceDevOpsExecutorPool || binding.Template.ID != "devops.executor-pool-observer" || binding.Template.Version != 1 {
		return empty, port.ErrPermissionDenied
	}
	for attempt := 0; ; attempt++ {
		entry, cached, err := client.observationSession(ctx, binding)
		if err != nil {
			return empty, err
		}
		if !client.observers.current(binding, entry) {
			return empty, port.ErrAuthorizationUnavailable
		}
		d, err := client.authorizeObservation(ctx, binding, entry.issued)
		if err == nil {
			// A local unbind or rotation may have overtaken a slow IAM response.
			if !client.observers.current(binding, entry) {
				return empty, port.ErrAuthorizationUnavailable
			}
			return d, nil
		}
		if ctx.Err() != nil {
			return empty, port.ErrAuthorizationUnavailable
		}
		client.observers.drop(binding, entry)
		// One new assumption may recover a stale cached credential. Newly
		// issued credentials, explicit denials and outages never cause a loop.
		if !cached || attempt != 0 || !errors.Is(err, port.ErrUnauthenticated) {
			return empty, err
		}
	}
}

func (client *Client) authorizeObservation(ctx context.Context, binding iam.WorkloadRoleBinding, issued iam.AssumeRoleResponse) (iam.AuthorizationDecision, error) {
	var empty iam.AuthorizationDecision
	s := issued.Session
	id := "observe-" + rand.Text()
	q, err := iam.NewAuthorizationRequest(iam.ActionDevOpsExecutorPoolDiscover, binding.Workload, iam.AuthorizationResourceInstance, "", id+"-read", id)
	if err != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	d, err := client.decide(ctx, issued.Credential, q)
	if err != nil {
		return empty, err
	}
	if !d.Allowed {
		return empty, port.ErrActionDenied
	}
	ref := iam.RoleSessionReference{SessionID: s.ID, SourceServicePrincipalID: s.SourceServicePrincipalID}
	if d.TenantID != binding.AccountID || d.Subject == nil || d.Subject.Type != iam.SubjectRole || d.Subject.ID != string(binding.RoleID) ||
		d.Subject.RoleSession == nil || *d.Subject.RoleSession != ref || d.DecidedAt.Before(s.IssuedAt) || !d.DecidedAt.Before(s.ExpiresAt) {
		return empty, port.ErrAuthorizationUnavailable
	}
	return d, nil
}
