package mainline

import (
	"context"
	"crypto/rand"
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

// Only installation-managed routes can be probed. An absent route differs
// from a configured gateway that cannot attest its live connections.
type NodeReports interface {
	ProbeNodes(context.Context, domain.NodeChallenge) (domain.NodeReport, bool, error)
}

type NodeObservation struct {
	Status     string    `json:"status"`
	Selected   int       `json:"selected,omitempty"`
	Connected  *int      `json:"connected,omitempty"`
	ObservedAt time.Time `json:"observedAt,omitzero"`
}

type PoolObservation struct {
	SelectedIDs string            `json:"-"`
	Nodes       *NodeObservation  `json:"nodes,omitempty"`
	Pool        devops.ResourceID `json:"poolId"`
	Version     uint64            `json:"version"`
	Parallelism int               `json:"parallelism"`
	Paused      bool              `json:"paused"`
	Online      bool              `json:"online"`
}

type PoolDelegationPlan struct {
	State      string                           `json:"state,omitempty"`
	ObservedAt time.Time                        `json:"observedAt,omitzero"`
	Status     string                           `json:"status"`
	Binding    iam.WorkloadRoleBindingID        `json:"bindingId,omitempty"`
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
	Verification string                        `json:"verification,omitempty"`
	Observation  *PoolObservation              `json:"observation,omitempty"`
}

func (l Ledger) poolIdentity(ctx context.Context, a port.Authorization, connection devops.ResourceID, action iam.Action) (domain.PoolWorkload, error) {
	var identity domain.PoolWorkload
	if port.ValidateAuthorizationForRequest(a, action, iam.ResourceSourceConnection, connection) != nil || a.Subject.Kind != devops.SubjectUser {
		return identity, domain.ErrPublicationDenied
	}
	if l.Delegations == nil || l.PoolReader == nil {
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

func (l Ledger) PlanPoolRole(ctx context.Context, a port.Authorization, connection devops.ResourceID, credential string, purpose iam.Action) (PoolDelegationPlan, error) {
	var plan PoolDelegationPlan
	pool, err := l.poolIdentity(ctx, a, connection, iam.ActionDevOpsSourceConnectionRead)
	if err != nil {
		return plan, err
	}
	workload, err := pool.ID()
	if err != nil {
		return plan, err
	}
	template, err := l.Delegations.WorkloadTemplate(ctx, credential, purpose)
	if err != nil {
		return plan, err
	}
	r, err := l.resolvePoolBinding(ctx, credential, pool, workload, template.Reference(), purpose)
	if err != nil {
		return plan, err
	}
	plan = PoolDelegationPlan{Pool: pool.Pool, Workload: workload, Template: template.Reference(), Seconds: template.Spec.MaxSessionDurationSeconds, Permission: purpose, Status: r.Status}
	if r.Binding != nil {
		plan.Template = r.Template
		plan.Binding = r.Binding.ID
	}
	if purpose == iam.ActionDevOpsExecutorPoolHeartbeat {
		plan.State = "UNCONFIGURED"
		if l.heartbeatConfigured(pool) {
			state, err := l.Renewals.HeartbeatStatus(ctx, pool)
			if err != nil {
				return PoolDelegationPlan{}, err
			}
			plan.State, plan.ObservedAt = state.Display(plan.Binding)
		}
	}
	return plan, nil
}

func (l Ledger) resolvePoolBinding(ctx context.Context, credential string, pool domain.PoolWorkload, id string, template iam.ServiceRoleTemplateReference, purpose iam.Action) (iam.WorkloadRoleBindingResolution, error) {
	return l.resolveWorkloadBinding(ctx, credential, pool.Tenant, iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}, template, purpose)
}

func (l Ledger) resolveWorkloadBinding(ctx context.Context, credential string, tenant devops.TenantID, workload iam.ResourceReference, template iam.ServiceRoleTemplateReference, purpose iam.Action) (iam.WorkloadRoleBindingResolution, error) {
	role, ok := port.WorkloadRole(purpose)
	if !ok || role.ResourceKind() != workload.Kind || role.Template != template.ID || template.Version != role.CurrentVersion() {
		return iam.WorkloadRoleBindingResolution{}, port.ErrAuthorizationUnavailable
	}
	current, err := l.exactWorkloadBinding(ctx, credential, tenant, workload, template)
	if err != nil || current.Binding != nil {
		return current, err
	}
	// A retained older role has a distinct identity. Never hide that consent
	// or create a second active grant during a profile transition.
	for {
		previous, ok := role.Previous(template.Version)
		if !ok {
			return current, nil
		}
		result, err := l.exactWorkloadBinding(ctx, credential, tenant, workload, previous)
		if err != nil || result.Binding != nil {
			return result, err
		}
		template = previous
	}
}

func (l Ledger) exactWorkloadBinding(ctx context.Context, credential string, tenant devops.TenantID, workload iam.ResourceReference, template iam.ServiceRoleTemplateReference) (iam.WorkloadRoleBindingResolution, error) {
	q := iam.ResolveWorkloadRoleBindingRequest{Template: template, Workload: workload}
	r, err := l.Delegations.ResolveWorkloadBinding(ctx, credential, q)
	if err != nil {
		return iam.WorkloadRoleBindingResolution{}, err
	}
	if iam.ValidateWorkloadRoleBindingResolution(r) != nil || r.AccountID != iam.AccountID(tenant) || r.Workload != q.Workload || r.Template != template || (r.Binding != nil && !poolReference(string(r.Binding.ID), "wrb-")) {
		return iam.WorkloadRoleBindingResolution{}, port.ErrAuthorizationUnavailable
	}
	return r, nil
}

func poolReference(value, prefix string) bool {
	digest, ok := strings.CutPrefix(value, prefix)
	return ok && iam.ValidateDigest("reference", "sha256:"+digest) == nil
}

// IAM alone owns consent. A retry uses the same issuer key. No subscription
// or local row can keep a revoked binding alive.
func (l Ledger) DelegatePoolRole(ctx context.Context, a port.Authorization, connection devops.ResourceID, credential, key string, cmd PoolDelegationCommand, purpose iam.Action) (PoolDelegationReceipt, error) {
	var out PoolDelegationReceipt
	bind := cmd.Action == "BIND"
	role, known := port.WorkloadRole(purpose)
	renewal := purpose == iam.ActionDevOpsExecutorPoolHeartbeat
	check := cmd.Action == "CHECK" && purpose == iam.ActionDevOpsExecutorPoolDiscover
	resume := cmd.Action == "RESUME" && renewal
	if !known || role.ResourceKind() != iam.ResourceDevOpsExecutorPool {
		return out, domain.ErrInvalidFlow
	}
	if (bind && (cmd.Binding != "" || iam.ValidateDigest("templateDigest", cmd.TemplateDigest) != nil)) ||
		(!bind && (cmd.Action != "REVOKE" && !check && !resume || !poolReference(string(cmd.Binding), "wrb-") || cmd.TemplateDigest != "")) ||
		!poolReference(cmd.Workload, "pool-") || key == "" {
		return out, domain.ErrInvalidFlow
	}
	if (purpose == iam.ActionDevOpsExecutorPoolClaim || purpose == iam.ActionDevOpsExecutorPoolReceipt) && l.Verifications == nil {
		return out, port.ErrAuthorizationUnavailable
	}
	if (bind || resume) && l.SalesClosed {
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
	if renewal && (bind || resume) && !l.heartbeatConfigured(pool) {
		return out, ErrStale
	}
	var snapshot HeartbeatStatus
	if renewal && (bind || resume) {
		snapshot, err = l.Renewals.HeartbeatStatus(ctx, pool)
		if err != nil {
			return out, err
		}
	}
	if check || resume {
		template, err := l.Delegations.WorkloadTemplate(ctx, credential, purpose)
		if err != nil {
			return out, err
		}
		r, err := l.resolvePoolBinding(ctx, credential, pool, id, template.Reference(), purpose)
		if err != nil {
			return out, err
		}
		if r.Binding == nil || r.Binding.ID != cmd.Binding {
			return out, ErrStale
		}
		if resume {
			// A fresh USER decision is required even for an existing binding.
			grant, err := l.Delegations.Authorize(ctx, port.AuthorizationRequest{Credential: credential, Action: role.Bind, Resource: r.Workload,
				RequestID: "resume-" + rand.Text(), CorrelationID: a.CorrelationID})
			if err != nil {
				return out, err
			}
			if grant.TenantID != a.TenantID || grant.Subject != a.Subject || port.ValidateAuthorizationForRequest(grant, role.Bind, iam.ResourceDevOpsExecutorPool, devops.ResourceID(id)) != nil {
				return out, domain.ErrPublicationDenied
			}
			return l.recordRenewal(ctx, pool, *r.Binding, snapshot, cmd.Action, key)
		}
		return l.poolReceipt(ctx, pool, *r.Binding), nil
	}
	kind, action := iam.WorkloadRoleCommandUnbind, role.Unbind
	if bind {
		kind, action = iam.WorkloadRoleCommandBind, role.Bind
	}
	// Realm-prefix the public key before entering IAM's shared command space.
	realm := "matrix.devops.pool-consent.v1"
	switch purpose {
	case iam.ActionDevOpsExecutorPoolHeartbeat:
		realm = "matrix.devops.pool-heartbeat.v1"
	case iam.ActionDevOpsExecutorPoolClaim:
		realm = "matrix.devops.pool-claim.v1"
	case iam.ActionDevOpsExecutorPoolReceipt:
		realm = "matrix.devops.pool-receipt.v1"
	}
	intent := domain.ContentDigest([]byte(realm + "\x00" + id + "\x00" + key))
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
		template, err := l.Delegations.WorkloadTemplate(ctx, credential, purpose)
		if err != nil {
			return out, err
		}
		if cmd.TemplateDigest != template.ContentDigest {
			return out, ErrStale
		}
		if role.CurrentVersion() > 1 {
			current, err := l.resolvePoolBinding(ctx, credential, pool, id, template.Reference(), purpose)
			if err != nil {
				return out, err
			}
			if current.Template != template.Reference() {
				return out, ErrStale
			}
		}
		binding, err = l.Delegations.BindWorkloadRole(ctx, credential, iam.CreateWorkloadRoleBindingRequest{IdempotencyKey: intent, Template: template.Reference(), Authorization: request})
		if errors.Is(err, port.ErrBindingConflict) {
			return out, ErrStale
		}
		if err != nil {
			return out, err
		}
		if binding.Template != template.Reference() {
			return out, port.ErrAuthorizationUnavailable
		}
		if purpose != iam.ActionDevOpsExecutorPoolDiscover {
			// IAM can replay an immutable command receipt after revocation.
			// Never persist a stale receipt over a newer active registration.
			current, err := l.exactWorkloadBinding(ctx, credential, pool.Tenant, iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}, template.Reference())
			if err != nil {
				return out, err
			}
			if current.Binding == nil || *current.Binding != binding {
				return out, ErrStale
			}
		}
	} else {
		binding, err = l.Delegations.RevokeWorkloadRole(ctx, credential, cmd.Binding, iam.RevokeWorkloadRoleBindingRequest{IdempotencyKey: intent, ResourceVersion: 1, Authorization: request})
		if errors.Is(err, port.ErrBindingConflict) {
			return out, ErrStale
		}
		if err != nil {
			return out, err
		}
	}
	if iam.ValidateWorkloadRoleBinding(binding) != nil || !role.Recognizes(binding.Template) || !poolReference(string(binding.ID), "wrb-") || string(binding.AccountID) != string(a.TenantID) || binding.Workload != request.Resource ||
		(!bind && (binding.ID != cmd.Binding || binding.Status != iam.WorkloadRoleBindingRevoked)) {
		return out, port.ErrAuthorizationUnavailable
	}
	if renewal {
		return l.recordRenewal(ctx, pool, binding, snapshot, cmd.Action, key)
	}
	if purpose != iam.ActionDevOpsExecutorPoolDiscover {
		if err := l.Verifications.RecordVerificationGrant(ctx, pool, binding, purpose); err != nil {
			return out, err
		}
		return PoolDelegationReceipt{Workload: id, Binding: binding.ID, Status: binding.Status}, nil
	}
	return l.poolReceipt(ctx, pool, binding), nil
}

func (l Ledger) poolReceipt(ctx context.Context, pool domain.PoolWorkload, binding iam.WorkloadRoleBinding) PoolDelegationReceipt {
	out := PoolDelegationReceipt{Workload: binding.Workload.ID, Binding: binding.ID, Status: binding.Status, Verification: "NOT_APPLICABLE"}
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
	return out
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
	if l.Delegations == nil || l.PoolReader == nil {
		return empty, port.ErrAuthorizationUnavailable
	}
	state, err := l.readAuthorizedPool(ctx, pool, binding)
	if err != nil || l.NodeReports == nil || state.SelectedIDs == "" {
		return state, err
	}
	q := domain.NodeChallenge{Workload: id, Version: state.Version, Selected: state.SelectedIDs, Nonce: domain.ContentDigest([]byte(rand.Text()))}
	if !q.ValidFor(pool) {
		return empty, domain.ErrPublicationDenied
	}
	// Never wait for the gateway inside a tenant transaction. Do not hold
	// a connection, lease or IAM decision open while the probe is running.
	brief, cancel := context.WithTimeout(ctx, 3*time.Second)
	report, configured, probeErr := l.NodeReports.ProbeNodes(brief, q)
	expired := brief.Err() != nil
	cancel()
	if !configured && probeErr == nil {
		return state, nil
	}

	// The operator can revoke the binding or edit the selection during mTLS.
	// A signed but stale response must not override the new authority.
	current, err := l.readAuthorizedPool(ctx, pool, binding)
	if err != nil {
		return empty, err
	}
	if current.Version != state.Version || current.SelectedIDs != state.SelectedIDs || current.Pool != state.Pool {
		return empty, ErrStale
	}
	current.Nodes = &NodeObservation{Status: "UNAVAILABLE"}
	if configured && !expired && probeErr == nil && report.Verify(pool, q, time.Now()) == nil {
		current.Nodes = &NodeObservation{Status: "VERIFIED", Selected: strings.Count(q.Selected, ",") + 1, Connected: &report.Connected, ObservedAt: report.ObservedAt.UTC()}
	}
	return current, nil
}

func (l Ledger) readAuthorizedPool(ctx context.Context, pool domain.PoolWorkload, binding iam.WorkloadRoleBinding) (PoolObservation, error) {
	var empty PoolObservation
	decision, err := l.Delegations.AuthorizeWorkload(ctx, binding, iam.ActionDevOpsExecutorPoolDiscover)
	if err != nil {
		return empty, err
	}
	if !decision.Allowed || decision.Subject == nil || decision.Subject.Type != iam.SubjectRole || decision.Subject.ID != string(binding.RoleID) ||
		decision.TenantID != binding.AccountID || decision.Action != iam.ActionDevOpsExecutorPoolDiscover ||
		decision.Resource != binding.Workload || decision.ResourceMode != iam.AuthorizationResourceInstance || iam.ValidateAuthorizationDecision(decision) != nil {
		return empty, domain.ErrPublicationDenied
	}
	observed, err := l.PoolReader.ReadDelegatedPool(ctx, pool, decision)
	if err != nil {
		return empty, err
	}
	if observed.Pool != pool.Pool || observed.Version == 0 || !devops.ValidPoolNodes(pool.Tenant, observed.SelectedIDs) || observed.Nodes != nil {
		return empty, domain.ErrPublicationDenied
	}
	return observed, nil
}
