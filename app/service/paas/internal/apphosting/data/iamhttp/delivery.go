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

var _ port.DeploymentRoleAuthority = (*Client)(nil)

const observerTemplate iam.ServiceRoleTemplateID = "paas.deployment-delivery-observer"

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

func (c *Client) observerReference(ctx context.Context, user iam.Secret) (iam.ServiceRoleTemplateReference, error) {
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
	want := iam.ServiceRoleWorkloadSpec{ResourceKind: iam.ResourceDeployment, BindAction: iam.ActionPaaSDeliveryBind, UnbindAction: iam.ActionPaaSDeliveryUnbind}
	for _, t := range catalog.Items {
		if t.ID == observerTemplate && t.Version == 1 && t.Status == iam.ServiceRoleTemplateActive &&
			t.Spec.Product == iam.ProductPaaS && t.Spec.ServicePurpose == iam.ServicePaaS &&
			t.Spec.PolicyVersion.PolicyID == iam.SystemPolicyPaaSDeploymentDeliveryObserver &&
			t.Spec.MaxSessionDurationSeconds == 60 && len(t.Spec.Workloads) == 1 && t.Spec.Workloads[0] == want &&
			iam.CheckServiceRoleTemplate(t, iam.AllAuthorizationProfiles()) == nil {
			return t.Reference(), nil
		}
	}
	return none, port.ErrAuthorizationUnavailable
}

func (c *Client) ResolveDeploymentObserver(ctx context.Context, credential string, id paas.ResourceID) (iam.WorkloadRoleBindingResolution, error) {
	var none, v iam.WorkloadRoleBindingResolution
	user, err := parseBearer(credential)
	if err != nil {
		return none, port.ErrUnauthenticated
	}
	ref, err := c.observerReference(ctx, user)
	if err != nil {
		return none, err
	}
	q := iam.ResolveWorkloadRoleBindingRequest{Template: ref, Workload: iam.ResourceReference{Kind: iam.ResourceDeployment, ID: string(id)}}
	if iam.ValidateResolveWorkloadRoleBindingRequest(q) != nil {
		return none, port.ErrPermissionDenied
	}
	if err = c.deliveryCommand(ctx, http.MethodPost, "/v1/internal/workload-role-bindings:resolve", c.serviceCredential, user, q, &v); err != nil {
		return none, err
	}
	if iam.ValidateWorkloadRoleBindingResolution(v) != nil || v.Template != ref || v.Workload != q.Workload {
		return none, port.ErrAuthorizationUnavailable
	}
	return v, nil
}

func (c *Client) BindDeploymentObserver(ctx context.Context, input port.DeploymentConsentRequest, q iam.WorkloadRoleBindingResolution) (iam.WorkloadRoleBinding, error) {
	var empty iam.WorkloadRoleBinding
	key := input.Key
	user, err := parseBearer(input.Credential)
	if err != nil {
		return empty, port.ErrUnauthenticated
	}
	request, err := iam.WorkloadRoleCommandRequestID(iam.WorkloadRoleCommandBind, key)
	if err != nil || iam.ValidateWorkloadRoleBindingResolution(q) != nil || q.Workload.Kind != iam.ResourceDeployment ||
		q.Template.ID != observerTemplate || q.Template.Version != 1 {
		return empty, port.ErrPermissionDenied
	}
	grant, err := iam.NewAuthorizationRequest(iam.ActionPaaSDeliveryBind, q.Workload, iam.AuthorizationResourceInstance, "", request, key)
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
		a.Relation.PermissionCeiling.PolicyID != iam.SystemPolicyPaaSDeploymentDeliveryObserver || len(a.Bindings) != 1 {
		return empty, port.ErrAuthorizationUnavailable
	}
	b := a.Bindings[0]
	if !activeObserver(b) || b.AccountID != q.AccountID || b.Workload != q.Workload || b.Template != q.Template ||
		q.Binding != nil && q.Binding.ID != b.ID {
		return empty, port.ErrAuthorizationUnavailable
	}
	return b, nil
}

func activeObserver(b iam.WorkloadRoleBinding) bool {
	return iam.ValidateWorkloadRoleBinding(b) == nil && b.Status == iam.WorkloadRoleBindingActive &&
		b.Template.ID == observerTemplate && b.Template.Version == 1 && b.Workload.Kind == iam.ResourceDeployment
}

func (c *Client) RevokeDeploymentObserver(ctx context.Context, input port.DeploymentConsentRequest, b iam.WorkloadRoleBinding) error {
	key := input.Key
	user, err := parseBearer(input.Credential)
	if err != nil {
		return port.ErrUnauthenticated
	}
	request, err := iam.WorkloadRoleCommandRequestID(iam.WorkloadRoleCommandUnbind, key)
	if err != nil || !activeObserver(b) {
		return port.ErrPermissionDenied
	}
	grant, err := iam.NewAuthorizationRequest(iam.ActionPaaSDeliveryUnbind, b.Workload, iam.AuthorizationResourceInstance, "", request, key)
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

// Never put a target session in a response, a shared cache, or a request to
// another product. A non-confirmed exit invalidates the entire observation.
func (c *Client) WithDeploymentObserver(ctx context.Context, b port.DeploymentObserverScope, correlation string, read func(port.Authorization) error) (err error) {
	if read == nil || b.Workload.Kind != iam.ResourceDeployment ||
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
	authorize := func(suffix string) (port.Authorization, error) {
		if !time.Now().Before(s.ExpiresAt) {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		q, err := iam.NewAuthorizationRequest(iam.ActionPaaSDeliveryObserve, b.Workload, iam.AuthorizationResourceInstance, "", key+suffix, correlation)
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

	before, err := authorize("-read")
	if err != nil {
		return err
	}
	if err = read(before); err != nil {
		return err
	}
	// Recheck after reading. A withdrawn role or expired session must not let
	// already buffered deployment facts escape to the caller.
	_, err = authorize("-confirm")
	return err
}
