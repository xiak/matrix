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

var _ port.WorkloadDelegations = (*Client)(nil)

func (client *Client) WorkloadTemplate(ctx context.Context, credential string, action iam.Action) (iam.ServiceRoleTemplate, error) {
	var empty iam.ServiceRoleTemplate
	role, known := port.WorkloadRole(action)
	if !known {
		return empty, port.ErrPermissionDenied
	}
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
		if t.ID == role.Template && t.Status == iam.ServiceRoleTemplateActive && t.Version == role.CurrentVersion() &&
			t.Spec.Product == iam.ProductDevOps && t.Spec.ServicePurpose == iam.ServiceDevOps &&
			t.Spec.PolicyVersion.PolicyID == role.Policy && t.Spec.MaxSessionDurationSeconds == 60 &&
			len(t.Spec.Workloads) == 1 && t.Spec.Workloads[0] == (iam.ServiceRoleWorkloadSpec{ResourceKind: role.ResourceKind(),
			BindAction: role.Bind, UnbindAction: role.Unbind}) &&
			iam.CheckServiceRoleTemplate(t, iam.AllAuthorizationProfiles()) == nil {
			return t, nil
		}
	}
	return empty, port.ErrAuthorizationUnavailable
}

func (client *Client) workloadCommand(ctx context.Context, method, route, credential string, command, result any) error {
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
	// A revoked intent or a mismatched binding requires an explicit refresh.
	// Never retry or mint a fresh idempotency key on the caller's behalf.
	if res.StatusCode == http.StatusConflict || res.StatusCode == http.StatusUnprocessableEntity {
		switch command.(type) {
		case iam.CreateWorkloadRoleBindingRequest, iam.RevokeWorkloadRoleBindingRequest:
			return port.ErrBindingConflict
		}
	}
	if res.StatusCode != http.StatusOK {
		return authorizationStatusError(res.StatusCode)
	}
	if !authorityhttp.ResponseIsJSON(res) || iam.DecodeRequest(res.Body, result) != nil {
		return port.ErrAuthorizationUnavailable
	}
	return nil
}

func roleByTemplate(ref iam.ServiceRoleTemplateReference) (port.WorkloadRoleSpec, bool) {
	for _, purpose := range []iam.Action{iam.ActionDevOpsRouteHostingRelease, iam.ActionDevOpsRouteHostingRollback, iam.ActionDevOpsRouteHostingObserve, iam.ActionDevOpsRoutePublicationRead, iam.ActionDevOpsRoutePublicationWrite, iam.ActionDevOpsRouteBuildClaim, iam.ActionDevOpsRouteBuildReceipt, iam.ActionDevOpsRouteDiscover, iam.ActionDevOpsRouteHeartbeat, iam.ActionDevOpsExecutorPoolDiscover, iam.ActionDevOpsExecutorPoolHeartbeat, iam.ActionDevOpsExecutorPoolClaim, iam.ActionDevOpsExecutorPoolReceipt} {
		if spec, ok := port.WorkloadRole(purpose); ok && spec.Recognizes(ref) {
			return spec, true
		}
	}
	return port.WorkloadRoleSpec{}, false
}

func (client *Client) ResolveWorkloadBinding(ctx context.Context, credential string, q iam.ResolveWorkloadRoleBindingRequest) (iam.WorkloadRoleBindingResolution, error) {
	var empty, result iam.WorkloadRoleBindingResolution
	if spec, ok := roleByTemplate(q.Template); !ok || credential == "" || iam.ValidateResolveWorkloadRoleBindingRequest(q) != nil || q.Workload.Kind != spec.ResourceKind() {
		return empty, port.ErrPermissionDenied
	}
	if err := client.workloadCommand(ctx, http.MethodPost, "/v1/internal/workload-role-bindings:resolve", credential, q, &result); err != nil {
		return empty, err
	}
	if iam.ValidateWorkloadRoleBindingResolution(result) != nil || result.Template != q.Template || result.Workload != q.Workload {
		return empty, port.ErrAuthorizationUnavailable
	}
	return result, nil
}

func (client *Client) BindWorkloadRole(ctx context.Context, credential string, command iam.CreateWorkloadRoleBindingRequest) (iam.WorkloadRoleBinding, error) {
	var empty iam.WorkloadRoleBinding
	role, known := roleByTemplate(command.Template)
	if !known || command.Template.Version != role.CurrentVersion() || credential == "" || command.Authorization.Resource.Kind != role.ResourceKind() || command.Authorization.Action != role.Bind || iam.ValidateCreateWorkloadRoleBindingRequest(command) != nil {
		return empty, port.ErrPermissionDenied
	}
	var result iam.ServiceLinkedRoleAccess
	if err := client.workloadCommand(ctx, http.MethodPost, "/v1/internal/workload-role-bindings", credential, command, &result); err != nil {
		return empty, err
	}
	if iam.ValidateServiceLinkedRoleAccess(result) != nil || result.Relation.Template != command.Template ||
		result.Relation.ServicePrincipal.Purpose != iam.ServiceDevOps || result.Relation.PermissionCeiling.PolicyID != role.Policy ||
		len(result.Bindings) != 1 || result.Bindings[0].Workload != command.Authorization.Resource {
		return empty, port.ErrAuthorizationUnavailable
	}
	return result.Bindings[0], nil
}

func (client *Client) RevokeWorkloadRole(ctx context.Context, credential string, id iam.WorkloadRoleBindingID, command iam.RevokeWorkloadRoleBindingRequest) (iam.WorkloadRoleBinding, error) {
	var empty, binding iam.WorkloadRoleBinding
	if credential == "" || iam.ValidateID("binding", string(id)) != nil || (command.Authorization.Action != iam.ActionDevOpsRouteUnbind && command.Authorization.Action != iam.ActionDevOpsRouteHostingReleaseUnbind && command.Authorization.Action != iam.ActionDevOpsRouteHostingRollbackUnbind &&
		command.Authorization.Action != iam.ActionDevOpsRouteHostingObserveUnbind &&
		command.Authorization.Action != iam.ActionDevOpsRoutePublicationReadUnbind && command.Authorization.Action != iam.ActionDevOpsRoutePublicationWriteUnbind && command.Authorization.Action != iam.ActionDevOpsRouteBuildClaimUnbind && command.Authorization.Action != iam.ActionDevOpsRouteBuildReceiptUnbind && command.Authorization.Action != iam.ActionDevOpsRouteHeartbeatUnbind && command.Authorization.Action != iam.ActionDevOpsExecutorPoolRoleUnbind && command.Authorization.Action != iam.ActionDevOpsExecutorPoolHeartbeatUnbind &&
		command.Authorization.Action != iam.ActionDevOpsExecutorPoolClaimUnbind && command.Authorization.Action != iam.ActionDevOpsExecutorPoolReceiptUnbind) ||
		iam.ValidateRevokeWorkloadRoleBindingRequest(command) != nil {
		return empty, port.ErrPermissionDenied
	}
	if err := client.workloadCommand(ctx, http.MethodDelete, "/v1/internal/workload-role-bindings/"+string(id), credential, command, &binding); err != nil {
		return empty, err
	}
	if role, ok := roleByTemplate(binding.Template); !ok || command.Authorization.Resource.Kind != role.ResourceKind() || command.Authorization.Action != role.Unbind || iam.ValidateWorkloadRoleBinding(binding) != nil || binding.ID != id || binding.Workload != command.Authorization.Resource ||
		binding.Status != iam.WorkloadRoleBindingRevoked {
		return empty, port.ErrAuthorizationUnavailable
	}
	client.observers.revoke(binding)
	return binding, nil
}

// Only the short-lived credential can be shared. Every observation, including
// concurrent calls, requires its own decision from the current IAM authority.
// The client fixes the service identity. The complete binding fixes the tenant,
// role, policy template, workload (including its signer) and grant generation.
type observerSessions struct {
	mu        sync.Mutex
	active    map[iam.WorkloadRoleBinding]*observerSession
	perTenant map[iam.AccountID]int
}

// ready closes once the credential is published. At refreshAt no new reads
// start on this session. Readers already at IAM may finish until expiresAt,
// unless an explicit invalidation removes the entry first.
type observerSession struct {
	drained   chan struct{}
	readers   int
	expiresAt time.Time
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
	close(entry.drained)
	if entry.eviction != nil {
		entry.eviction.Stop()
	}
	c.perTenant[b.AccountID]--
	if c.perTenant[b.AccountID] == 0 {
		delete(c.perTenant, b.AccountID)
	}
}

func (c *observerSessions) expireIdle(b iam.WorkloadRoleBinding, entry *observerSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry.readers == 0 {
		c.dropLocked(b, entry)
	}
}

// A rotation drains the readers of this binding only. Authorization errors,
// expiry and revocation always win, even if a late response says allowed.
func (c *observerSessions) finish(b iam.WorkloadRoleBinding, entry *observerSession, invalidate bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry.readers--
	now := time.Now()
	valid := c.active[b] == entry && now.Before(entry.expiresAt)
	if invalidate || entry.readers == 0 && !entry.refreshAt.IsZero() && !now.Before(entry.refreshAt) {
		c.dropLocked(b, entry)
	}
	return valid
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

func (client *Client) observationSession(ctx context.Context, b iam.WorkloadRoleBinding) (*observerSession, bool, error) {
	c := &client.observers
	for {
		c.mu.Lock()
		entry := c.active[b]
		if entry == nil {
			break
		}
		cached := !entry.refreshAt.IsZero()
		if !cached || time.Now().Before(entry.refreshAt) {
			entry.readers++
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				c.finish(b, entry, false)
				return nil, false, port.ErrAuthorizationUnavailable
			case <-entry.ready:
				return entry, cached, entry.err
			}
		}
		if entry.readers == 0 {
			c.dropLocked(b, entry)
			break
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, false, port.ErrAuthorizationUnavailable
		case <-entry.drained:
		}
	}
	if len(c.active) >= maxObserverSessions || c.perTenant[b.AccountID] >= maxObserverSessionsPerTenant {
		c.mu.Unlock()
		return nil, false, port.ErrAuthorizationUnavailable
	}
	if c.active == nil {
		c.active = make(map[iam.WorkloadRoleBinding]*observerSession)
		c.perTenant = make(map[iam.AccountID]int)
	}
	entry := &observerSession{ready: make(chan struct{}), drained: make(chan struct{}), readers: 1}
	c.active[b] = entry
	c.perTenant[b.AccountID]++
	c.mu.Unlock()

	// Never hold the session lock during the exchange. Reserve at least
	// one IAM request timeout, with jitter to spread simultaneous renewals.
	issued, now, ttl, margin, err := client.issueWorkloadSession(ctx, b, "pool-"+rand.Text())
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
		entry.expiresAt = now.Add(ttl + margin)
		entry.eviction = time.AfterFunc(ttl, func() { c.expireIdle(b, entry) })
	}
	close(entry.ready)
	return entry, false, err
}

func (client *Client) issueWorkloadSession(ctx context.Context, b iam.WorkloadRoleBinding, id string) (iam.AssumeRoleResponse, time.Time, time.Duration, time.Duration, error) {
	req := iam.AssumeServiceRoleRequest{BindingID: b.ID, RequestID: id}
	start := time.Now()
	var issued iam.AssumeRoleResponse
	err := client.workloadCommand(ctx, http.MethodPost, "/v1/internal/service-role-sessions", "", req, &issued)
	s := issued.Session
	now := time.Now()
	margin := 5*time.Second + time.Duration(jitter.Int64N(int64(5*time.Second)))
	ttl := min(s.ExpiresAt.Sub(now), time.Minute-now.Sub(start)) - margin
	if err == nil && (iam.ValidateAssumeRoleResponse(issued) != nil || issued.Outcome != "APPLIED" ||
		s.SourceServicePrincipalID != "service-devops" || s.AccountID != b.AccountID || s.RoleID != b.RoleID ||
		s.ExpiresAt.Sub(s.IssuedAt) != time.Minute || s.IssuedAt.After(now.Add(5*time.Second)) || ttl <= 0) {
		err = port.ErrAuthorizationUnavailable
	}
	return issued, now, ttl, margin, err
}

// Task grants are deliberately absent from the reusable observation cache.
// The authority validates the live task on both sides of this exchange.
func (client *Client) AuthorizeTask(ctx context.Context, b iam.WorkloadRoleBinding, action iam.Action, digest string) (iam.AuthorizationDecision, error) {
	var empty iam.AuthorizationDecision
	if client == nil || client.http == nil || ctx == nil || ctx.Err() != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	role, ok := port.WorkloadRole(action)
	if !ok || (action != iam.ActionDevOpsExecutorPoolClaim && action != iam.ActionDevOpsExecutorPoolReceipt &&
		action != iam.ActionDevOpsRouteHostingRelease && action != iam.ActionDevOpsRouteHostingRollback && action != iam.ActionDevOpsRouteHostingObserve && action != iam.ActionDevOpsRoutePublicationRead && action != iam.ActionDevOpsRoutePublicationWrite &&
		action != iam.ActionDevOpsRouteBuildClaim && action != iam.ActionDevOpsRouteBuildReceipt) ||
		iam.ValidateDigest("challenge", digest) != nil || iam.ValidateWorkloadRoleBinding(b) != nil || b.Status != iam.WorkloadRoleBindingActive ||
		b.Workload.Kind != role.ResourceKind() || !role.Recognizes(b.Template) {
		return empty, port.ErrPermissionDenied
	}
	id := "slot-" + digest[len("sha256:"):]
	issued, _, _, _, err := client.issueWorkloadSession(ctx, b, id)
	if err != nil {
		return empty, err
	}
	return client.authorizeWorkload(ctx, b, issued, action, id)
}

func (client *Client) AuthorizeWorkload(ctx context.Context, binding iam.WorkloadRoleBinding, action iam.Action) (iam.AuthorizationDecision, error) {
	var empty iam.AuthorizationDecision
	if client == nil || client.http == nil || ctx == nil || ctx.Err() != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	// A pool-wide, reusable session is never a task permit.
	if action != iam.ActionDevOpsRouteDiscover && action != iam.ActionDevOpsRouteHeartbeat && action != iam.ActionDevOpsExecutorPoolDiscover && action != iam.ActionDevOpsExecutorPoolHeartbeat {
		return empty, port.ErrPermissionDenied
	}
	if role, ok := port.WorkloadRole(action); !ok || iam.ValidateWorkloadRoleBinding(binding) != nil || binding.Status != iam.WorkloadRoleBindingActive ||
		binding.Workload.Kind != role.ResourceKind() || !role.Recognizes(binding.Template) {
		return empty, port.ErrPermissionDenied
	}
	for attempt := 0; ; attempt++ {
		entry, cached, err := client.observationSession(ctx, binding)
		if err != nil {
			return empty, err
		}
		d, err := client.authorizeWorkload(ctx, binding, entry.issued, action, "pool-"+rand.Text())
		valid := client.observers.finish(binding, entry, err != nil && ctx.Err() == nil)
		if ctx.Err() != nil {
			return empty, port.ErrAuthorizationUnavailable
		}
		if err == nil {
			if !valid {
				return empty, port.ErrAuthorizationUnavailable
			}
			return d, nil
		}
		// One new assumption may recover a stale cached credential. Newly
		// issued credentials, explicit denials and outages never cause a loop.
		if !cached || attempt != 0 || !errors.Is(err, port.ErrUnauthenticated) {
			return empty, err
		}
	}
}

func (client *Client) authorizeWorkload(ctx context.Context, binding iam.WorkloadRoleBinding, issued iam.AssumeRoleResponse, action iam.Action, id string) (iam.AuthorizationDecision, error) {
	var empty iam.AuthorizationDecision
	s := issued.Session
	q, err := iam.NewAuthorizationRequest(action, binding.Workload, iam.AuthorizationResourceInstance, "", id+"-decision", id)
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
