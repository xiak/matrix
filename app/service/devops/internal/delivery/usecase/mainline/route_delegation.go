package mainline

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func routeTaskPurpose(a iam.Action) bool {
	return buildPurpose(a) || a == iam.ActionDevOpsRoutePublicationRead || a == iam.ActionDevOpsRoutePublicationWrite
}
func (l Ledger) taskConfigured(pool domain.PoolWorkload, a iam.Action) bool {
	if buildPurpose(a) {
		return l.buildConfigured(pool)
	}
	id, err := pool.ID()
	return err == nil && routeTaskPurpose(a) && l.routeConfigured(pool) && l.Publications != nil && l.Publisher != nil && l.Publisher.Configured(id)
}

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
	TargetScope       *paas.DeliveryPermitScope        `json:"targetScope,omitempty"`
	TargetBinding     string                           `json:"targetBindingId,omitempty"`
	State             string                           `json:"state,omitempty"`
	ObservedAt        time.Time                        `json:"observedAt,omitzero"`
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
	TargetScope    *paas.DeliveryPermitScope `json:"targetScope,omitempty"`
	TargetBinding  string                    `json:"targetBindingId,omitempty"`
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

func (l Ledger) PlanRouteRole(ctx context.Context, a port.Authorization, pipeline devops.ResourceID, credential string, purpose iam.Action) (RouteDelegationPlan, error) {
	var plan RouteDelegationPlan
	if purpose != iam.ActionDevOpsRouteDiscover && purpose != iam.ActionDevOpsRouteHeartbeat && !HostingPermission(purpose) && !routeTaskPurpose(purpose) {
		return plan, domain.ErrInvalidFlow
	}
	route, workload, err := l.deliveryIdentity(ctx, a, pipeline)
	if err != nil {
		return plan, err
	}
	if HostingPermission(purpose) && (route.Assignment.Enrollment.Target == (domain.DeliveryTarget{}) || l.HostingStore == nil || effectPurpose(purpose) != "" && l.Effects == nil) {
		return plan, ErrStale
	}
	template, err := l.Delegations.WorkloadTemplate(ctx, credential, purpose)
	if err != nil {
		return plan, err
	}
	resolved, err := l.resolveWorkloadBinding(ctx, credential, a.TenantID, workload, template.Reference(), purpose)
	if err != nil {
		return plan, err
	}
	assignment := route.Assignment
	d := assignment.Enrollment.Destination
	plan = RouteDelegationPlan{Status: resolved.Status, Workload: workload.ID, Template: resolved.Template, Seconds: template.Spec.MaxSessionDurationSeconds, Permission: purpose,
		Project: d.ProjectID, Pipeline: pipeline, Revision: d.RevisionDigest, Version: assignment.Version, Executor: assignment.Command.ExecutorID, Profile: assignment.Command.ProfileDigest,
		RepositoryBinding: route.BindingID, Connection: route.Pool.Connection, Package: d.Package, Repository: d.Repository, RegistryPin: d.RegistryPin, Target: assignment.Enrollment.Target}
	if resolved.Binding != nil {
		plan.Binding = resolved.Binding.ID
		if HostingPermission(purpose) {
			plan.TargetBinding, plan.TargetScope, err = l.pairedTarget(ctx, route, *resolved.Binding, purpose)
			if err != nil {
				return RouteDelegationPlan{}, err
			}
			if plan.TargetBinding == "" {
				plan.Status = "INCOMPLETE"
			}
		}
	}
	if purpose == iam.ActionDevOpsRouteHeartbeat {
		plan.State = "UNCONFIGURED"
		if l.routeConfigured(route.Pool) {
			snapshot, err := l.Readiness.RouteStatus(ctx, route)
			if err != nil {
				return RouteDelegationPlan{}, err
			}
			plan.State, plan.ObservedAt = snapshot.display(plan.Binding)
		}
	}
	return plan, nil
}

func (l Ledger) DelegateRouteRole(ctx context.Context, read, activate port.Authorization, pipeline devops.ResourceID, credential, key string, cmd RouteDelegationCommand, purpose iam.Action) (RouteDelegationReceipt, error) {
	var empty RouteDelegationReceipt
	role, known := port.WorkloadRole(purpose)
	if !known || role.ResourceKind() != iam.ResourceDevOpsDeliveryRoute {
		return empty, domain.ErrInvalidFlow
	}
	renewal := purpose == iam.ActionDevOpsRouteHeartbeat
	bind, check, resume := cmd.Action == "BIND", cmd.Action == "CHECK" && purpose == iam.ActionDevOpsRouteDiscover, cmd.Action == "RESUME" && renewal
	hosting := HostingPermission(purpose)
	write := effectPurpose(purpose) != ""
	if (bind && write) != (cmd.TargetScope != nil) {
		return empty, domain.ErrInvalidFlow
	}
	if hosting && bind {
		if !poolReference(cmd.TargetBinding, "wrb-") {
			return empty, domain.ErrInvalidFlow
		}
	} else if cmd.TargetBinding != "" {
		return empty, domain.ErrInvalidFlow
	}
	if key == "" || !poolReference(cmd.Workload, "route-") || cmd.Version == 0 || cmd.Version > devops.MaximumContractInteger ||
		(bind && (cmd.Binding != "" || iam.ValidateDigest("templateDigest", cmd.TemplateDigest) != nil)) ||
		(!bind && (!check && !resume && cmd.Action != "REVOKE" || cmd.TemplateDigest != "" || !poolReference(string(cmd.Binding), "wrb-"))) {
		return empty, domain.ErrInvalidFlow
	}
	if (bind || resume) && l.SalesClosed || port.ValidateAuthorizationForRequest(activate, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, pipeline) != nil ||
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
	if hosting {
		if route.Assignment.Enrollment.Target == (domain.DeliveryTarget{}) {
			return empty, ErrStale
		}
		if write {
			if l.Effects == nil || bind && !l.effectConfigured(route.Pool) {
				return empty, port.ErrAuthorizationUnavailable
			}
			if bind && !matchesPermit(route, purpose, *cmd.TargetScope, time.Now()) {
				return empty, ErrStale
			}
		}
		if l.HostingStore == nil || bind && (l.Hosting == nil || !l.routeConfigured(route.Pool) || devops.ValidateID("installationId", l.Installation) != nil) {
			return empty, port.ErrAuthorizationUnavailable
		}
	}
	if routeTaskPurpose(purpose) && (l.BuildRoutes == nil || bind && !l.taskConfigured(route.Pool, purpose)) {
		return empty, ErrStale
	}
	var snapshot RouteHeartbeatStatus
	if renewal {
		if l.Readiness == nil {
			return empty, port.ErrAuthorizationUnavailable
		}
		if (bind || resume) && !l.routeConfigured(route.Pool) {
			return empty, ErrStale
		}
		if bind || resume {
			snapshot, err = l.Readiness.RouteStatus(ctx, route)
			if err != nil {
				return empty, err
			}
		}
	}
	var binding iam.WorkloadRoleBinding
	if !check && !resume {
		kind, action := iam.WorkloadRoleCommandUnbind, role.Unbind
		if bind {
			kind, action = iam.WorkloadRoleCommandBind, role.Bind
		}
		scope := "matrix.devops.delivery-route.v1"
		if renewal {
			scope = "matrix.devops.delivery-route.heartbeat.v1"
		}
		if routeTaskPurpose(purpose) {
			scope = "matrix." + string(purpose) + ".v1"
		}
		if hosting {
			scope = "matrix." + string(purpose) + ".v1\x00" + cmd.TargetBinding
			if cmd.TargetScope != nil {
				raw, _ := json.Marshal(cmd.TargetScope)
				scope += "\x00" + domain.ContentDigest(raw)
			}
		}
		intent := domain.ContentDigest([]byte(scope + "\x00" + workload.ID + "\x00" + key))
		requestID, err := iam.WorkloadRoleCommandRequestID(kind, intent)
		if err != nil {
			return empty, domain.ErrInvalidFlow
		}
		request, err := iam.NewAuthorizationRequest(action, workload, iam.AuthorizationResourceInstance, "", requestID, intent)
		if err != nil {
			return empty, port.ErrAuthorizationUnavailable
		}
		if bind {
			template, err := l.Delegations.WorkloadTemplate(ctx, credential, purpose)
			if err != nil {
				return empty, err
			}
			if template.ContentDigest != cmd.TemplateDigest {
				return empty, ErrStale
			}
			if role.CurrentVersion() > 1 || hosting {
				current, err := l.resolveWorkloadBinding(ctx, credential, read.TenantID, workload, template.Reference(), purpose)
				if err != nil {
					return empty, err
				}
				if hosting && current.Binding != nil {
					target, paired, e := l.pairedTarget(ctx, route, *current.Binding, purpose)
					if e != nil {
						return empty, e
					}
					if target != cmd.TargetBinding || write && (paired == nil || *paired != *cmd.TargetScope) {
						return empty, ErrStale
					}
				}
				if current.Template != template.Reference() {
					return empty, ErrStale
				}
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
			if hosting {
				return l.pairHosting(ctx, route, binding, "", nil, purpose)
			}
			if routeTaskPurpose(purpose) {
				return l.recordTaskRole(ctx, route, purpose, binding)
			}
			if renewal {
				return l.registerReadiness(ctx, route, binding, snapshot, cmd.Action, key)
			}
			return RouteDelegationReceipt{Workload: workload.ID, Binding: binding.ID, Status: binding.Status}, nil
		}
	}
	// Do not treat a historical idempotent bind receipt as a current grant.
	template := binding.Template
	if check || resume {
		current, err := l.Delegations.WorkloadTemplate(ctx, credential, purpose)
		if err != nil {
			return empty, err
		}
		template = current.Reference()
	}
	resolved, err := l.resolveWorkloadBinding(ctx, credential, read.TenantID, workload, template, purpose)
	if err != nil {
		return empty, err
	}
	if resolved.Binding == nil || (check || resume) && resolved.Binding.ID != cmd.Binding || bind && *resolved.Binding != binding {
		return empty, ErrStale
	}
	binding = *resolved.Binding
	if hosting {
		return l.pairHosting(ctx, route, binding, cmd.TargetBinding, cmd.TargetScope, purpose)
	}
	if routeTaskPurpose(purpose) {
		return l.recordTaskRole(ctx, route, purpose, binding)
	}
	if renewal {
		if resume {
			grant, err := l.Delegations.Authorize(ctx, port.AuthorizationRequest{Credential: credential, Action: role.Bind, Resource: workload, RequestID: "resume-" + rand.Text(), CorrelationID: read.CorrelationID})
			if err != nil {
				return empty, err
			}
			if grant.TenantID != read.TenantID || grant.Subject != read.Subject || port.ValidateAuthorizationForRequest(grant, role.Bind, iam.ResourceDevOpsDeliveryRoute, devops.ResourceID(workload.ID)) != nil {
				return empty, domain.ErrPublicationDenied
			}
		}
		return l.registerReadiness(ctx, route, binding, snapshot, cmd.Action, key)
	}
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
