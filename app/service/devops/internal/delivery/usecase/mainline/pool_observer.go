package mainline

import (
	"context"
	"errors"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// This port deliberately has no Catalog, SavePool or executor methods.
type PoolObservationReader interface {
	ReadDelegatedPool(context.Context, domain.PoolWorkload, iam.AuthorizationDecision) (PoolObservation, error)
}

type PoolObservation struct {
	Pool        devops.ResourceID `json:"poolId"`
	Version     uint64            `json:"version"`
	Parallelism int               `json:"parallelism"`
	Paused      bool              `json:"paused"`
	Online      bool              `json:"online"`
}

type PoolDelegationPlan struct {
	Pool       devops.ResourceID                `json:"poolId"`
	Workload   string                           `json:"workloadId"`
	Template   iam.ServiceRoleTemplateReference `json:"template"`
	Seconds    uint32                           `json:"sessionSeconds"`
	Permission iam.Action                       `json:"permission"`
}

type PoolDelegationCommand struct {
	Action         string                    `json:"action"`
	Workload       string                    `json:"workloadId"`
	TemplateDigest string                    `json:"templateDigest,omitempty"`
	Binding        iam.WorkloadRoleBindingID `json:"bindingId,omitempty"`
}

type PoolDelegationReceipt struct {
	Workload     string                        `json:"workloadId"`
	Binding      iam.WorkloadRoleBindingID     `json:"bindingId"`
	Status       iam.WorkloadRoleBindingStatus `json:"status"`
	Verification string                        `json:"verification"`
	Observation  *PoolObservation              `json:"observation,omitempty"`
}

func (l Ledger) poolIdentity(ctx context.Context, a port.Authorization, connection devops.ResourceID, action iam.Action) (domain.PoolWorkload, error) {
	var identity domain.PoolWorkload
	if port.ValidateAuthorizationForRequest(a, action, iam.ResourceSourceConnection, connection) != nil || a.Subject.Kind != devops.SubjectUser {
		return identity, domain.ErrPublicationDenied
	}
	if l.PoolGrants == nil || l.PoolReader == nil {
		return identity, port.ErrAuthorizationUnavailable
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		c, err := tx.Catalog(ctx)
		if err != nil {
			return err
		}
		if c.Capacity.Scope.TenantID != a.TenantID || c.Capacity.Connection != connection || c.Policy.Version == 0 {
			return ErrStale
		}
		identity = domain.PoolWorkload{Tenant: a.TenantID, Connection: connection, Owner: a.Subject, Pool: c.Policy.ID, Signer: c.Capacity.PublicKey}
		return nil
	})
	return identity, err
}

func (l Ledger) PlanObserver(ctx context.Context, a port.Authorization, connection devops.ResourceID, credential string) (PoolDelegationPlan, error) {
	var plan PoolDelegationPlan
	pool, err := l.poolIdentity(ctx, a, connection, iam.ActionDevOpsSourceConnectionRead)
	if err != nil {
		return plan, err
	}
	workload, err := pool.ID()
	if err != nil {
		return plan, err
	}
	template, err := l.PoolGrants.ObserverTemplate(ctx, credential)
	if err != nil {
		return plan, err
	}
	return PoolDelegationPlan{Pool: pool.Pool, Workload: workload, Template: template.Reference(), Seconds: template.Spec.MaxSessionDurationSeconds, Permission: iam.ActionDevOpsExecutorPoolDiscover}, nil
}

func poolReference(value, prefix string) bool {
	digest, ok := strings.CutPrefix(value, prefix)
	return ok && iam.ValidateDigest("reference", "sha256:"+digest) == nil
}

// IAM alone owns consent. A retry uses the same issuer key. No subscription
// or local row can keep a revoked binding alive.
func (l Ledger) DelegateObserver(ctx context.Context, a port.Authorization, connection devops.ResourceID, credential, key string, cmd PoolDelegationCommand) (PoolDelegationReceipt, error) {
	var out PoolDelegationReceipt
	bind := cmd.Action == "BIND"
	if (bind && (cmd.Binding != "" || iam.ValidateDigest("templateDigest", cmd.TemplateDigest) != nil)) ||
		(!bind && (cmd.Action != "REVOKE" || !poolReference(string(cmd.Binding), "wrb-") || cmd.TemplateDigest != "")) ||
		!poolReference(cmd.Workload, "pool-") || key == "" {
		return out, domain.ErrInvalidFlow
	}
	if bind && l.SalesClosed {
		return out, domain.ErrPublicationDenied
	}
	pool, err := l.poolIdentity(ctx, a, connection, iam.ActionDevOpsSourceConnectionUpdate)
	if err != nil {
		return out, err
	}
	id, err := pool.ID()
	if err != nil || id != cmd.Workload {
		return out, ErrStale
	}
	kind, action := iam.WorkloadRoleCommandUnbind, iam.ActionDevOpsExecutorPoolRoleUnbind
	if bind {
		kind, action = iam.WorkloadRoleCommandBind, iam.ActionDevOpsExecutorPoolRoleBind
	}
	// Realm-prefix the public key before entering IAM's shared command space.
	intent := domain.ContentDigest([]byte("matrix.devops.pool-consent.v1\x00" + id + "\x00" + key))
	requestID, err := iam.WorkloadRoleCommandRequestID(kind, intent)
	if err != nil {
		return out, domain.ErrInvalidFlow
	}
	request, err := iam.NewAuthorizationRequest(action, iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}, iam.AuthorizationResourceInstance, "", requestID, intent)
	if err != nil {
		return out, port.ErrAuthorizationUnavailable
	}
	var binding iam.WorkloadRoleBinding
	if bind {
		template, err := l.PoolGrants.ObserverTemplate(ctx, credential)
		if err != nil {
			return out, err
		}
		if cmd.TemplateDigest != template.ContentDigest {
			return out, ErrStale
		}
		binding, err = l.PoolGrants.BindObserver(ctx, credential, iam.CreateWorkloadRoleBindingRequest{IdempotencyKey: intent, Template: template.Reference(), Authorization: request})
		if err != nil {
			return out, err
		}
		if binding.Template != template.Reference() {
			return out, port.ErrAuthorizationUnavailable
		}
	} else {
		binding, err = l.PoolGrants.RevokeObserver(ctx, credential, cmd.Binding, iam.RevokeWorkloadRoleBindingRequest{IdempotencyKey: intent, ResourceVersion: 1, Authorization: request})
		if err != nil {
			return out, err
		}
	}
	if iam.ValidateWorkloadRoleBinding(binding) != nil || !poolReference(string(binding.ID), "wrb-") || string(binding.AccountID) != string(a.TenantID) || binding.Workload != request.Resource ||
		(!bind && (binding.ID != cmd.Binding || binding.Status != iam.WorkloadRoleBindingRevoked)) {
		return out, port.ErrAuthorizationUnavailable
	}
	out = PoolDelegationReceipt{Workload: id, Binding: binding.ID, Status: binding.Status, Verification: "NOT_APPLICABLE"}
	if binding.Status == iam.WorkloadRoleBindingActive {
		// A failed probe must never hide an already committed binding.
		out.Verification = "UNAVAILABLE"
		observed, err := l.DiscoverPool(ctx, pool, binding)
		if err == nil {
			out.Verification = "VERIFIED"
			out.Observation = &observed
		} else if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, domain.ErrPublicationDenied) {
			out.Verification = "DENIED"
		}
	}
	return out, nil
}

// DiscoverPool is service-side only. It consumes no human credential and
// authorizes the same immutable workload again on every observation.
func (l Ledger) DiscoverPool(ctx context.Context, pool domain.PoolWorkload, binding iam.WorkloadRoleBinding) (PoolObservation, error) {
	var empty PoolObservation
	id, err := pool.ID()
	if err != nil || iam.ValidateWorkloadRoleBinding(binding) != nil || binding.Status != iam.WorkloadRoleBindingActive ||
		string(binding.AccountID) != string(pool.Tenant) || binding.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}) {
		return empty, domain.ErrPublicationDenied
	}
	if l.PoolGrants == nil || l.PoolReader == nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	decision, err := l.PoolGrants.ObservePool(ctx, binding)
	if err != nil {
		return empty, err
	}
	if !decision.Allowed || decision.Subject == nil || decision.Subject.Type != iam.SubjectRole || decision.Subject.ID != string(binding.RoleID) ||
		decision.TenantID != binding.AccountID || decision.Action != iam.ActionDevOpsExecutorPoolDiscover ||
		decision.Resource != binding.Workload || decision.ResourceMode != iam.AuthorizationResourceInstance || iam.ValidateAuthorizationDecision(decision) != nil {
		return empty, domain.ErrPublicationDenied
	}
	return l.PoolReader.ReadDelegatedPool(ctx, pool, decision)
}
