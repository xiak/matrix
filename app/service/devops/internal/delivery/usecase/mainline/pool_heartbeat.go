package mainline

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// The scheduler can only request a new attestation for a preinstalled route.
// It has no user credential, task assignment, artifact or deployment port.
type HeartbeatGateway interface {
	Configured(string) bool
	Attest(context.Context, domain.HeartbeatChallenge) (domain.CapacityRenewal, error)
}

type HeartbeatStore interface {
	HeartbeatStatus(context.Context, domain.PoolWorkload) (HeartbeatStatus, error)
	RegisterHeartbeat(context.Context, domain.PoolWorkload, iam.WorkloadRoleBinding, HeartbeatStatus, string) error
	ClaimHeartbeat(context.Context, domain.PoolWorkload, uint64) (HeartbeatClaim, bool, error)
	BlockHeartbeat(context.Context, domain.PoolWorkload, HeartbeatClaim) error
	CommitHeartbeat(context.Context, HeartbeatProof) error
}

// Generation fences requests crossing a revoke, resume or competing replica.
// Only the non-secret IAM binding is durable. A row never grants authority.
type HeartbeatStatus struct {
	Generation               int64
	Binding                  iam.WorkloadRoleBindingID
	Paused, Blocked, Current bool
	ObservedAt               time.Time
	LastIntent               string
}

func (s HeartbeatStatus) Display(binding iam.WorkloadRoleBindingID) (string, time.Time) {
	switch {
	case binding == "":
		return "INACTIVE", time.Time{}
	case s.Binding != binding || s.Blocked:
		return "BLOCKED", time.Time{}
	case s.Paused:
		return "PAUSED", time.Time{}
	case s.ObservedAt.IsZero():
		return "PENDING", time.Time{}
	case s.Current:
		return "CURRENT", s.ObservedAt.UTC()
	default:
		return "STALE", s.ObservedAt.UTC()
	}
}

type HeartbeatClaim struct {
	Generation int64
	Binding    iam.WorkloadRoleBinding
	Policy     domain.PoolPolicy
	Capacity   domain.Capacity
}

func (l Ledger) heartbeatConfigured(pool domain.PoolWorkload) bool {
	id, err := pool.ID()
	return err == nil && l.Renewals != nil && l.Heartbeats != nil && l.Heartbeats.Configured(id)
}

func (l Ledger) recordRenewal(ctx context.Context, pool domain.PoolWorkload, binding iam.WorkloadRoleBinding, before HeartbeatStatus, action, key string) (PoolDelegationReceipt, error) {
	out := PoolDelegationReceipt{Workload: binding.Workload.ID, Binding: binding.ID, Status: binding.Status}
	if l.Renewals == nil {
		return PoolDelegationReceipt{}, port.ErrAuthorizationUnavailable
	}
	intent := domain.ContentDigest([]byte("matrix.devops.capacity.v1\x00" + string(binding.ID) + "\x00" + action + "\x00" + key))
	switch action {
	case "BIND", "RESUME":
		if binding.Status != iam.WorkloadRoleBindingActive {
			return PoolDelegationReceipt{}, ErrStale
		}
		// Losing a response is not new consent. In particular replaying a
		// successful BIND must never re-arm a subsequently blocked worker.
		if before.LastIntent == intent || action == "BIND" && before.Binding == binding.ID {
			return out, nil
		}
		if action == "RESUME" && before.Binding == binding.ID && !before.Blocked {
			return PoolDelegationReceipt{}, ErrStale
		}
	case "REVOKE":
		if binding.Status != iam.WorkloadRoleBindingRevoked {
			return PoolDelegationReceipt{}, ErrStale
		}
	default:
		return PoolDelegationReceipt{}, domain.ErrInvalidFlow
	}
	if err := l.Renewals.RegisterHeartbeat(ctx, pool, binding, before, intent); err != nil {
		return PoolDelegationReceipt{}, err
	}
	return out, nil
}

// A fresh role decision is mandatory both before egress and after it. Cache
// the short session only; never cache a previous allow, even for one cycle.
func (l Ledger) heartbeatDecision(ctx context.Context, pool domain.PoolWorkload, c HeartbeatClaim) (iam.AuthorizationDecision, error) {
	id, err := pool.ID()
	spec, _ := port.WorkloadRole(iam.ActionDevOpsExecutorPoolHeartbeat)
	b := c.Binding
	if err != nil || iam.ValidateWorkloadRoleBinding(b) != nil || b.Status != iam.WorkloadRoleBindingActive ||
		!spec.Recognizes(b.Template) || string(b.AccountID) != string(pool.Tenant) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}) {
		return iam.AuthorizationDecision{}, domain.ErrPublicationDenied
	}
	d, err := l.Delegations.AuthorizeWorkload(ctx, b, iam.ActionDevOpsExecutorPoolHeartbeat)
	if err != nil {
		if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated) {
			if saveErr := l.Renewals.BlockHeartbeat(ctx, pool, c); saveErr != nil {
				return iam.AuthorizationDecision{}, saveErr
			}
		}
		return iam.AuthorizationDecision{}, err
	}
	if !d.Allowed || iam.ValidateAuthorizationDecision(d) != nil || d.Subject == nil || d.Subject.Type != iam.SubjectRole ||
		d.Subject.RoleSession == nil || d.Subject.RoleSession.SourceServicePrincipalID != "service-devops" || d.Subject.ID != string(b.RoleID) ||
		d.TenantID != b.AccountID || d.Action != iam.ActionDevOpsExecutorPoolHeartbeat || d.Resource != b.Workload || d.ResourceMode != iam.AuthorizationResourceInstance {
		return iam.AuthorizationDecision{}, domain.ErrPublicationDenied
	}
	return d, nil
}

// HeartbeatProof is transient. Policy resumption and its evidence must be
// committed in a single user-authorized transaction, after all network I/O.
type HeartbeatProof struct {
	Pool      domain.PoolWorkload
	Claim     HeartbeatClaim
	Challenge domain.HeartbeatChallenge
	Report    domain.CapacityRenewal
	Decision  iam.AuthorizationDecision
}

func (l Ledger) RenewCapacity(ctx context.Context, pool domain.PoolWorkload) error {
	proof, err := l.attestCapacity(ctx, pool, 0)
	if err != nil || proof == nil {
		return err
	}
	if err := l.Renewals.CommitHeartbeat(ctx, *proof); err != nil {
		return err
	}
	// A scheduling failure cannot roll back or re-issue a signed heartbeat.
	err = l.scheduleVerification(ctx, *proof)
	l.renewRoutes(ctx, *proof)
	return err
}

func (l Ledger) attestCapacity(ctx context.Context, pool domain.PoolWorkload, resumeVersion uint64) (*HeartbeatProof, error) {
	if l.SalesClosed || l.Delegations == nil || !l.heartbeatConfigured(pool) {
		return nil, domain.ErrPublicationDenied
	}
	claim, due, err := l.Renewals.ClaimHeartbeat(ctx, pool, resumeVersion)
	if err != nil || !due {
		return nil, err
	}
	if claim.Policy.Paused != (resumeVersion != 0) || resumeVersion != 0 && claim.Policy.Version != resumeVersion || claim.Policy.ID != pool.Pool || claim.Capacity.PublicKey != pool.Signer ||
		claim.Capacity.Scope.TenantID != pool.Tenant || claim.Capacity.Connection != pool.Connection || claim.Capacity.Validate(sourcev1.ManagedRepository) != nil ||
		!claim.Capacity.Supports(claim.Policy) {
		return nil, ErrStale
	}
	if _, err = l.heartbeatDecision(ctx, pool, claim); err != nil {
		return nil, err
	}
	q := domain.HeartbeatChallenge{Resume: resumeVersion != 0, Workload: claim.Binding.Workload.ID, BindingDigest: domain.ContentDigest([]byte(claim.Binding.ID)),
		CapacityDigest: claim.Capacity.Digest(), Version: claim.Policy.Version, Nonce: domain.ContentDigest([]byte(rand.Text()))}
	if !q.ValidFor(pool) {
		return nil, ErrStale
	}
	brief, cancel := context.WithTimeout(ctx, 4*time.Second)
	answer, err := l.Heartbeats.Attest(brief, q)
	expired := brief.Err() != nil
	cancel()
	if expired || err != nil {
		return nil, ErrSource
	}
	if _, err = answer.Renew(pool, q, claim.Capacity, claim.Policy, time.Now(), sourcev1.ManagedRepository); err != nil {
		return nil, err
	}
	decision, err := l.heartbeatDecision(ctx, pool, claim)
	if err != nil {
		return nil, err
	}
	return &HeartbeatProof{Pool: pool, Claim: claim, Challenge: q, Report: answer, Decision: decision}, nil
}

// Spread each configured workload over twelve seconds. The repository
// reserves the next attempt before any network I/O, across all API replicas.
// Backpressure cannot create an unlimited goroutine or credential queue.
func (l Ledger) RunHeartbeats(ctx context.Context, pools []domain.PoolWorkload) {
	if len(pools) == 0 || l.SalesClosed {
		return
	}
	queue := make(chan domain.PoolWorkload)
	var workers sync.WaitGroup
	for range min(16, len(pools)) {
		workers.Go(func() {
			for pool := range queue {
				attempt, cancel := context.WithTimeout(ctx, 9*time.Second)
				// Capacity and MR polling fail independently. The next cycle
				// gets fresh evidence instead of replaying an old schedule.
				_ = l.RenewCapacity(attempt, pool)
				cancel()
			}
		})
	}
	defer workers.Wait()
	defer close(queue)
	tick := time.NewTicker(12 * time.Second / time.Duration(len(pools)))
	defer tick.Stop()
	for i := 0; ; i = (i + 1) % len(pools) {
		select {
		case <-ctx.Done():
			return
		case queue <- pools[i]:
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
