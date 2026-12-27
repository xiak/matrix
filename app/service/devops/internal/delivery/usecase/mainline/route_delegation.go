package mainline

import (
	"context"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Read access to an assigned route carries no registry or hosting authority.
type RouteObservationReader interface {
	ReadDelegatedRoute(context.Context, domain.DeliveryRoute, iam.AuthorizationDecision) (RouteObservation, error)
}

type RouteObservation struct {
	Version uint64 `json:"assignmentVersion"`
	Paused  bool   `json:"paused"`
	Online  bool   `json:"online"`
	Ready   bool   `json:"ready"`
}

type RouteDelegationPlan struct {
	Status            string                           `json:"status"`
	Binding           iam.WorkloadRoleBindingID        `json:"bindingId,omitempty"`
	Workload          string                           `json:"workloadId"`
	Template          iam.ServiceRoleTemplateReference `json:"template"`
	Seconds           uint32                           `json:"sessionSeconds"`
	Permission        iam.Action                       `json:"permission"`
	Project           devops.ResourceID                `json:"projectId"`
	Pipeline          devops.ResourceID                `json:"pipelineId"`
	Revision          string                           `json:"revisionDigest"`
	Version           uint64                           `json:"assignmentVersion"`
	Executor          devops.ResourceID                `json:"executorId"`
	Profile           string                           `json:"profileDigest"`
	RepositoryBinding devops.ResourceID                `json:"repositoryBindingId"`
	Connection        devops.ResourceID                `json:"sourceConnectionId"`
	Package           string                           `json:"package"`
	Repository        string                           `json:"repository"`
	RegistryPin       string                           `json:"registryPin"`
	Target            domain.DeliveryTarget            `json:"target,omitzero"`
}

type RouteDelegationCommand struct {
	Action         string                    `json:"action"`
	Workload       string                    `json:"workloadId"`
	Version        uint64                    `json:"expectedVersion"`
	TemplateDigest string                    `json:"templateDigest,omitempty"`
	Binding        iam.WorkloadRoleBindingID `json:"bindingId,omitempty"`
}

type RouteDelegationReceipt struct {
	Workload     string                        `json:"workloadId"`
	Binding      iam.WorkloadRoleBindingID     `json:"bindingId"`
	Status       iam.WorkloadRoleBindingStatus `json:"status"`
	Verification string                        `json:"verification,omitempty"`
	Observation  *RouteObservation             `json:"observation,omitempty"`
}

func (l Ledger) deliveryIdentity(ctx context.Context, a port.Authorization, pipeline devops.ResourceID) (domain.DeliveryRoute, iam.ResourceReference, error) {
	var route domain.DeliveryRoute
	var ref iam.ResourceReference
	if a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, pipeline) != nil {
		return route, ref, domain.ErrPublicationDenied
	}
	if l.Store == nil || l.Delegations == nil || l.RouteReader == nil {
		return route, ref, port.ErrAuthorizationUnavailable
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		route, err = tx.DeliveryRoute(ctx)
		return err
	})
	if err != nil {
		return route, ref, err
	}
	id, err := route.ID()
	if err != nil || route.Pool.Tenant != a.TenantID || route.Pool.Owner != a.Subject || route.Assignment.Pipeline != pipeline {
		return route, ref, domain.ErrPublicationDenied
	}
	return route, iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}, nil
}

func (l Ledger) PlanRouteRole(ctx context.Context, a port.Authorization, pipeline devops.ResourceID, credential string) (RouteDelegationPlan, error) {
	var plan RouteDelegationPlan
	route, workload, err := l.deliveryIdentity(ctx, a, pipeline)
	if err != nil {
		return plan, err
	}
	template, err := l.Delegations.WorkloadTemplate(ctx, credential, iam.ActionDevOpsRouteDiscover)
	if err != nil {
		return plan, err
	}
	resolved, err := l.exactWorkloadBinding(ctx, credential, a.TenantID, workload, template.Reference())
	if err != nil {
		return plan, err
	}
	assignment := route.Assignment
	d := assignment.Enrollment.Destination
	plan = RouteDelegationPlan{Status: resolved.Status, Workload: workload.ID, Template: resolved.Template, Seconds: template.Spec.MaxSessionDurationSeconds, Permission: iam.ActionDevOpsRouteDiscover,
		Project: d.ProjectID, Pipeline: pipeline, Revision: d.RevisionDigest, Version: assignment.Version, Executor: assignment.Command.ExecutorID, Profile: assignment.Command.ProfileDigest,
		RepositoryBinding: route.BindingID, Connection: route.Pool.Connection, Package: d.Package, Repository: d.Repository, RegistryPin: d.RegistryPin, Target: assignment.Enrollment.Target}
	if resolved.Binding != nil {
		plan.Binding = resolved.Binding.ID
	}
	return plan, nil
}

func (l Ledger) DelegateRouteRole(ctx context.Context, read, activate port.Authorization, pipeline devops.ResourceID, credential, key string, cmd RouteDelegationCommand) (RouteDelegationReceipt, error) {
	var empty RouteDelegationReceipt
	bind, check := cmd.Action == "BIND", cmd.Action == "CHECK"
	if key == "" || !poolReference(cmd.Workload, "route-") || cmd.Version == 0 || cmd.Version > devops.MaximumContractInteger ||
		(bind && (cmd.Binding != "" || iam.ValidateDigest("templateDigest", cmd.TemplateDigest) != nil)) ||
		(!bind && (!check && cmd.Action != "REVOKE" || cmd.TemplateDigest != "" || !poolReference(string(cmd.Binding), "wrb-"))) {
		return empty, domain.ErrInvalidFlow
	}
	if bind && l.SalesClosed || port.ValidateAuthorizationForRequest(activate, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, pipeline) != nil ||
		read.TenantID != activate.TenantID || read.Subject != activate.Subject {
		return empty, domain.ErrPublicationDenied
	}
	route, workload, err := l.deliveryIdentity(ctx, read, pipeline)
	if err != nil {
		return empty, err
	}
	if workload.ID != cmd.Workload || route.Assignment.Version != cmd.Version {
		return empty, ErrStale
	}
	role, _ := port.WorkloadRole(iam.ActionDevOpsRouteDiscover)
	var binding iam.WorkloadRoleBinding
	if !check {
		kind, action := iam.WorkloadRoleCommandUnbind, role.Unbind
		if bind {
			kind, action = iam.WorkloadRoleCommandBind, role.Bind
		}
		intent := domain.ContentDigest([]byte("matrix.devops.delivery-route.v1\x00" + workload.ID + "\x00" + key))
		requestID, err := iam.WorkloadRoleCommandRequestID(kind, intent)
		if err != nil {
			return empty, domain.ErrInvalidFlow
		}
		request, err := iam.NewAuthorizationRequest(action, workload, iam.AuthorizationResourceInstance, "", requestID, intent)
		if err != nil {
			return empty, port.ErrAuthorizationUnavailable
		}
		if bind {
			template, err := l.Delegations.WorkloadTemplate(ctx, credential, iam.ActionDevOpsRouteDiscover)
			if err != nil {
				return empty, err
			}
			if template.ContentDigest != cmd.TemplateDigest {
				return empty, ErrStale
			}
			binding, err = l.Delegations.BindWorkloadRole(ctx, credential, iam.CreateWorkloadRoleBindingRequest{IdempotencyKey: intent, Template: template.Reference(), Authorization: request})
			if errors.Is(err, port.ErrBindingConflict) {
				return empty, ErrStale
			}
			if err != nil {
				return empty, err
			}
			if binding.Template != template.Reference() {
				return empty, port.ErrAuthorizationUnavailable
			}
		} else {
			binding, err = l.Delegations.RevokeWorkloadRole(ctx, credential, cmd.Binding, iam.RevokeWorkloadRoleBindingRequest{IdempotencyKey: intent, ResourceVersion: 1, Authorization: request})
			if errors.Is(err, port.ErrBindingConflict) {
				return empty, ErrStale
			}
			if err != nil {
				return empty, err
			}
		}
		if iam.ValidateWorkloadRoleBinding(binding) != nil || !role.Recognizes(binding.Template) || !poolReference(string(binding.ID), "wrb-") || binding.Workload != workload || binding.AccountID != iam.AccountID(read.TenantID) {
			return empty, port.ErrAuthorizationUnavailable
		}
		if !bind {
			if binding.ID != cmd.Binding || binding.Status != iam.WorkloadRoleBindingRevoked {
				return empty, port.ErrAuthorizationUnavailable
			}
			return RouteDelegationReceipt{Workload: workload.ID, Binding: binding.ID, Status: binding.Status}, nil
		}
	}
	// Do not treat a historical idempotent bind receipt as a current grant.
	template := binding.Template
	if check {
		current, err := l.Delegations.WorkloadTemplate(ctx, credential, iam.ActionDevOpsRouteDiscover)
		if err != nil {
			return empty, err
		}
		template = current.Reference()
	}
	resolved, err := l.exactWorkloadBinding(ctx, credential, read.TenantID, workload, template)
	if err != nil {
		return empty, err
	}
	if resolved.Binding == nil || check && resolved.Binding.ID != cmd.Binding || bind && *resolved.Binding != binding {
		return empty, ErrStale
	}
	binding = *resolved.Binding
	receipt := RouteDelegationReceipt{Workload: workload.ID, Binding: binding.ID, Status: binding.Status}
	status, err := l.DiscoverDeliveryRoute(ctx, route, binding)
	switch {
	case err == nil:
		receipt.Verification, receipt.Observation = "VERIFIED", &status
	case errors.Is(err, ErrStale):
		return empty, ErrStale
	case errors.Is(err, port.ErrPermissionDenied), errors.Is(err, domain.ErrPublicationDenied):
		receipt.Verification = "DENIED"
	default:
		receipt.Verification = "UNAVAILABLE"
	}
	return receipt, nil
}

// DiscoverDeliveryRoute has no user token. Renewing a short session cannot
// replace the decision or the authoritative assignment read on each call.
func (l Ledger) DiscoverDeliveryRoute(ctx context.Context, route domain.DeliveryRoute, binding iam.WorkloadRoleBinding) (RouteObservation, error) {
	var empty RouteObservation
	id, err := route.ID()
	role, _ := port.WorkloadRole(iam.ActionDevOpsRouteDiscover)
	if err != nil || iam.ValidateWorkloadRoleBinding(binding) != nil || binding.Status != iam.WorkloadRoleBindingActive ||
		!role.Recognizes(binding.Template) || binding.AccountID != iam.AccountID(route.Pool.Tenant) ||
		binding.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) {
		return empty, domain.ErrPublicationDenied
	}
	if l.Delegations == nil || l.RouteReader == nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	decision, err := l.Delegations.AuthorizeWorkload(ctx, binding, iam.ActionDevOpsRouteDiscover)
	if err != nil {
		return empty, err
	}
	if !decision.Allowed || decision.Subject == nil || decision.Subject.Type != iam.SubjectRole || decision.Subject.ID != string(binding.RoleID) ||
		decision.Subject.RoleSession == nil || decision.Subject.RoleSession.SourceServicePrincipalID != "service-devops" ||
		decision.TenantID != binding.AccountID || decision.Action != iam.ActionDevOpsRouteDiscover || decision.Resource != binding.Workload ||
		decision.ResourceMode != iam.AuthorizationResourceInstance || iam.ValidateAuthorizationDecision(decision) != nil {
		return empty, domain.ErrPublicationDenied
	}
	observed, err := l.RouteReader.ReadDelegatedRoute(ctx, route, decision)
	if err != nil {
		return empty, err
	}
	if observed.Version != route.Assignment.Version || route.Assignment.Command.Paused != observed.Paused || observed.Ready && (!observed.Online || observed.Paused) {
		return empty, domain.ErrPublicationDenied
	}
	return observed, nil
}
