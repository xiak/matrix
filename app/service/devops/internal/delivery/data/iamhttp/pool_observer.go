package iamhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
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
	return binding, nil
}

// ObservePool uses a new short-lived service session for a manual discovery.
// No role secret leaves this adapter. IAM revalidates live consent on /authorize.
func (client *Client) ObservePool(ctx context.Context, binding iam.WorkloadRoleBinding) (iam.AuthorizationDecision, error) {
	var empty iam.AuthorizationDecision
	if iam.ValidateWorkloadRoleBinding(binding) != nil || binding.Status != iam.WorkloadRoleBindingActive ||
		binding.Workload.Kind != iam.ResourceDevOpsExecutorPool || binding.Template.ID != "devops.executor-pool-observer" || binding.Template.Version != 1 {
		return empty, port.ErrPermissionDenied
	}
	request := iam.AssumeServiceRoleRequest{BindingID: binding.ID, RequestID: "observe-" + rand.Text()}
	var issued iam.AssumeRoleResponse
	if err := client.poolCommand(ctx, http.MethodPost, "/v1/internal/service-role-sessions", "", request, &issued); err != nil {
		return empty, err
	}
	s := issued.Session
	if iam.ValidateAssumeRoleResponse(issued) != nil || issued.Outcome != "APPLIED" || s.SourceServicePrincipalID != "service-devops" ||
		s.AccountID != binding.AccountID || s.RoleID != binding.RoleID || s.ExpiresAt.Sub(s.IssuedAt) != time.Minute {
		return empty, port.ErrAuthorizationUnavailable
	}
	q, err := iam.NewAuthorizationRequest(iam.ActionDevOpsExecutorPoolDiscover, binding.Workload, iam.AuthorizationResourceInstance, "", request.RequestID+"-read", request.RequestID)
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
