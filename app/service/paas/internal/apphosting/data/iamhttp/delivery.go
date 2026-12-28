package iamhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/authorityhttp"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
)

var _ port.DeliveryWriter = (*Client)(nil)

func (c *Client) deliveryCommand(ctx context.Context, method, path string, caller, subject iam.Secret, input, output any) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	defer clear(raw)
	res, err := c.http.Do(ctx, method, path, bytes.NewReader(raw), "application/json", caller, subject)
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return authorizationStatusError(res.StatusCode)
	}
	if !authorityhttp.ResponseIsJSON(res) || iam.DecodeRequest(res.Body, output) != nil {
		return port.ErrAuthorizationUnavailable
	}
	return nil
}

func (c *Client) deploymentReference(ctx context.Context, user iam.Secret, role port.DeploymentRole) (iam.ServiceRoleTemplateReference, error) {
	var none iam.ServiceRoleTemplateReference
	res, err := c.http.Do(ctx, http.MethodGet, "/v1/service-role-templates", nil, "", user, iam.Secret{})
	if err != nil {
		return none, port.ErrAuthorizationUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return none, authorizationStatusError(res.StatusCode)
	}
	var catalog iam.ServiceRoleTemplateList
	if !authorityhttp.ResponseIsJSON(res) ||
		contractjson.DecodeObject(res.Body, iam.MaxServiceRoleTemplateListBytes, &catalog) != nil ||
		iam.ValidateServiceRoleTemplateList(catalog) != nil {
		return none, port.ErrAuthorizationUnavailable
	}
	want := iam.ServiceRoleWorkloadSpec{ResourceKind: iam.ResourceDeployment, BindAction: role.Bind, UnbindAction: role.Unbind}
	for _, t := range catalog.Items {
		if t.ID == role.Template && t.Version == role.Version && t.Status == iam.ServiceRoleTemplateActive &&
			t.Spec.Product == iam.ProductPaaS && t.Spec.ServicePurpose == iam.ServicePaaS &&
			t.Spec.PolicyVersion.PolicyID == role.Policy &&
			t.Spec.MaxSessionDurationSeconds == 60 && len(t.Spec.Workloads) == 1 && t.Spec.Workloads[0] == want &&
			iam.CheckServiceRoleTemplate(t, iam.AllAuthorizationProfiles()) == nil {
			return t.Reference(), nil
		}
	}
	return none, port.ErrAuthorizationUnavailable
}

func (c *Client) ResolveDeploymentRole(ctx context.Context, credential string, id paas.ResourceID, purpose string) (iam.WorkloadRoleBindingResolution, error) {
	var none iam.WorkloadRoleBindingResolution
	user, err := parseBearer(credential)
	if err != nil {
		return none, port.ErrUnauthenticated
	}
	role, ok := port.RoleForDelivery(purpose)
	if !ok {
		return none, port.ErrPermissionDenied
	}
	ref, err := c.deploymentReference(ctx, user, role)
	if err != nil {
		return none, err
	}
	current, err := c.resolveDeploymentBinding(ctx, user, id, ref)
	if err != nil || current.Binding != nil {
		return current, err
	}
	if old, ok := role.Previous(); ok {
		previous, err := c.resolveDeploymentBinding(ctx, user, id, old)
		if err != nil {
			return none, err
		}
		if previous.AccountID != current.AccountID {
			return none, port.ErrAuthorizationUnavailable
		}
		if previous.Binding != nil {
			return previous, nil
		}
	}
	return current, nil
}

func (c *Client) resolveDeploymentBinding(ctx context.Context, user iam.Secret, id paas.ResourceID, ref iam.ServiceRoleTemplateReference) (iam.WorkloadRoleBindingResolution, error) {
	var none, v iam.WorkloadRoleBindingResolution
	q := iam.ResolveWorkloadRoleBindingRequest{Template: ref, Workload: iam.ResourceReference{Kind: iam.ResourceDeployment, ID: string(id)}}
	if iam.ValidateResolveWorkloadRoleBindingRequest(q) != nil {
		return none, port.ErrPermissionDenied
	}
	if err := c.deliveryCommand(ctx, http.MethodPost, "/v1/internal/workload-role-bindings:resolve", c.serviceCredential, user, q, &v); err != nil {
		return none, err
	}
	if iam.ValidateWorkloadRoleBindingResolution(v) != nil || v.Template != ref || v.Workload != q.Workload {
		return none, port.ErrAuthorizationUnavailable
	}
	return v, nil
}

func (c *Client) BindDeploymentRole(ctx context.Context, input port.DeploymentConsentRequest, q iam.WorkloadRoleBindingResolution) (iam.WorkloadRoleBinding, error) {
	var empty iam.WorkloadRoleBinding
	key := input.Key
	user, err := parseBearer(input.Credential)
	if err != nil {
		return empty, port.ErrUnauthenticated
	}
	role, ok := port.RoleForDelivery(input.Purpose)
	request, err := iam.WorkloadRoleCommandRequestID(iam.WorkloadRoleCommandBind, key)
	if err != nil || iam.ValidateWorkloadRoleBindingResolution(q) != nil || q.Workload.Kind != iam.ResourceDeployment ||
		!ok || q.Template.ID != role.Template || q.Template.Version != role.Version {
		return empty, port.ErrPermissionDenied
	}
	grant, err := iam.NewAuthorizationRequest(role.Bind, q.Workload, iam.AuthorizationResourceInstance, "", request, key)
	if err == nil {
		grant, err = iam.BindAuthorizationSourceIP(grant, input.SourceIP)
	}
	if err != nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	cmd := iam.CreateWorkloadRoleBindingRequest{IdempotencyKey: key, Template: q.Template, Authorization: grant}
	var a iam.ServiceLinkedRoleAccess
	if err = c.deliveryCommand(ctx, http.MethodPost, "/v1/internal/workload-role-bindings", c.serviceCredential, user, cmd, &a); err != nil {
		return empty, err
	}
	if iam.ValidateServiceLinkedRoleAccess(a) != nil || a.Relation.Template != q.Template ||
		a.Relation.ServicePrincipal.Purpose != iam.ServicePaaS ||
		a.Relation.ServicePrincipal.InstallationID != c.installationID ||
		a.Relation.ServicePrincipal.PrincipalID != "service-paas" ||
		a.Relation.PermissionCeiling.PolicyID != role.Policy || len(a.Bindings) != 1 {
		return empty, port.ErrAuthorizationUnavailable
	}
	b := a.Bindings[0]
	if !activeDeploymentRole(b, role) || b.AccountID != q.AccountID || b.Workload != q.Workload || b.Template != q.Template ||
		q.Binding != nil && q.Binding.ID != b.ID {
		return empty, port.ErrAuthorizationUnavailable
	}
	return b, nil
}

func activeDeploymentRole(b iam.WorkloadRoleBinding, role port.DeploymentRole) bool {
	return iam.ValidateWorkloadRoleBinding(b) == nil && b.Status == iam.WorkloadRoleBindingActive &&
		role.Recognizes(b.Template) && b.Workload.Kind == iam.ResourceDeployment
}

func (c *Client) RevokeDeploymentRole(ctx context.Context, input port.DeploymentConsentRequest, b iam.WorkloadRoleBinding) error {
	key := input.Key
	user, err := parseBearer(input.Credential)
	if err != nil {
		return port.ErrUnauthenticated
	}
	role, ok := port.RoleForDelivery(input.Purpose)
	request, err := iam.WorkloadRoleCommandRequestID(iam.WorkloadRoleCommandUnbind, key)
	if err != nil || !ok || !activeDeploymentRole(b, role) {
		return port.ErrPermissionDenied
	}
	grant, err := iam.NewAuthorizationRequest(role.Unbind, b.Workload, iam.AuthorizationResourceInstance, "", request, key)
	if err == nil {
		grant, err = iam.BindAuthorizationSourceIP(grant, input.SourceIP)
	}
	if err != nil {
		return port.ErrAuthorizationUnavailable
	}
	cmd := iam.RevokeWorkloadRoleBindingRequest{IdempotencyKey: key, ResourceVersion: b.ResourceVersion, Authorization: grant}
	var v iam.WorkloadRoleBinding
	if err = c.deliveryCommand(ctx, http.MethodDelete, "/v1/internal/workload-role-bindings/"+string(b.ID), c.serviceCredential, user, cmd, &v); err != nil {
		return err
	}
	if iam.ValidateWorkloadRoleBinding(v) != nil || v.ID != b.ID || v.AccountID != b.AccountID ||
		v.Template != b.Template || v.Workload != b.Workload || v.RoleID != b.RoleID ||
		v.Status != iam.WorkloadRoleBindingRevoked {
		return port.ErrAuthorizationUnavailable
	}
	return nil
}

func (c *Client) WithDeploymentObserver(ctx context.Context, b port.DeploymentRoleScope, correlation string, read func(port.Authorization) error) error {
	if read == nil {
		return port.ErrPermissionDenied
	}
	return c.withDeploymentRole(ctx, b, correlation, func(check roleDecision) error {
		before, err := check(iam.ActionPaaSDeliveryObserve, "-read")
		if err != nil {
			return err
		}
		if err = read(before); err != nil {
			return err
		}
		// No buffered facts may leave after a revocation.
		_, err = check(iam.ActionPaaSDeliveryObserve, "-confirm")
		return err
	})
}

func (c *Client) WithDeploymentWriter(ctx context.Context, b port.DeploymentRoleScope, purpose, correlation string, apply func(port.Authorization, port.Authorization) error) error {
	role, ok := port.RoleForDelivery(purpose)
	if !ok || purpose == port.ObserveDelivery || apply == nil {
		return port.ErrPermissionDenied
	}
	return c.withDeploymentRole(ctx, b, correlation, func(check roleDecision) error {
		var create port.Authorization
		var err error
		if purpose == paas.DeliveryRelease {
			create, err = check(iam.ActionPaaSDeliveryReleaseRevision, "-revision")
			if err != nil {
				return err
			}
		}
		write, err := check(role.Action, "-apply")
		if err != nil {
			return err
		}
		return apply(write, create)
	})
}

type roleDecision func(iam.Action, string) (port.Authorization, error)

// Never return credentials. Unconfirmed logout suppresses the result, even
// if an operation was committed. Its receipt can be read by intent later.
func (c *Client) withDeploymentRole(ctx context.Context, b port.DeploymentRoleScope, correlation string, run func(roleDecision) error) (err error) {
	if b.Workload.Kind != iam.ResourceDeployment ||
		iam.ValidateID("bindingId", string(b.ID)) != nil || iam.ValidateID("deploymentId", b.Workload.ID) != nil ||
		iam.ValidateID("accountId", string(b.AccountID)) != nil || iam.ValidateID("roleId", string(b.RoleID)) != nil || iam.ValidateID("correlationId", correlation) != nil {
		return port.ErrPermissionDenied
	}
	key := "delivery-" + rand.Text()
	req := iam.AssumeServiceRoleRequest{BindingID: b.ID, RequestID: key}
	var ticket iam.AssumeRoleResponse
	if err = c.deliveryCommand(ctx, http.MethodPost, "/v1/internal/service-role-sessions", c.serviceCredential, iam.Secret{}, req, &ticket); err != nil {
		if errors.Is(err, port.ErrUnauthenticated) {
			return port.ErrAuthorizationUnavailable
		}
		return err
	}
	s := ticket.Session
	if !ticket.Credential.Present() {
		return port.ErrAuthorizationUnavailable
	}
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		var closed iam.RoleSession
		e := c.deliveryCommand(end, http.MethodPost, "/v1/auth/role-session:logout", ticket.Credential, iam.Secret{}, iam.LogoutRequest{RequestID: key + "-end"}, &closed)
		if e != nil || iam.ValidateRoleSession(closed) != nil || closed.RevokedAt == nil || closed.ID != s.ID ||
			closed.RoleID != s.RoleID || closed.AccountID != s.AccountID ||
			closed.SourceServicePrincipalID != s.SourceServicePrincipalID || !closed.IssuedAt.Equal(s.IssuedAt) ||
			!closed.ExpiresAt.Equal(s.ExpiresAt) {
			err = port.ErrAuthorizationUnavailable
		}
	}()
	if iam.ValidateAssumeRoleResponse(ticket) != nil || ticket.Outcome != "APPLIED" || s.AccountID != b.AccountID ||
		s.RoleID != b.RoleID || s.SourceServicePrincipalID != "service-paas" || s.ExpiresAt.Sub(s.IssuedAt) != time.Minute ||
		!time.Now().Before(s.ExpiresAt) {
		return port.ErrAuthorizationUnavailable
	}
	authorize := func(action iam.Action, suffix string) (port.Authorization, error) {
		if !time.Now().Before(s.ExpiresAt) {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		q, err := iam.NewAuthorizationRequest(action, b.Workload, iam.AuthorizationResourceInstance, "", key+suffix, correlation)
		if err != nil {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}
		var d iam.AuthorizationDecision
		if err = c.deliveryCommand(ctx, http.MethodPost, "/v1/authorize", c.serviceCredential, ticket.Credential, q, &d); err != nil {
			// Revoking a service session does not invalidate the console login.
			if errors.Is(err, port.ErrUnauthenticated) {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return port.Authorization{}, err
		}
		if iam.CheckAuthorizationDecisionForRequest(d, q) != nil {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}
		if !d.Allowed {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		if d.TenantID != b.AccountID || d.Subject == nil || d.Subject.Type != iam.SubjectRole ||
			d.Subject.ID != string(b.RoleID) || d.Subject.RoleSession == nil ||
			*d.Subject.RoleSession != (iam.RoleSessionReference{SessionID: s.ID, SourceServicePrincipalID: s.SourceServicePrincipalID}) ||
			d.DecidedAt.Before(s.IssuedAt) || !d.DecidedAt.Before(s.ExpiresAt) {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}
		return authorizationFromDecision(d)
	}

	return run(authorize)
}
