package mainline

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// An installation can confirm its own existing approval. It cannot take a
// job, refresh a user token or acquire a new target on this channel.
type RouteReadinessGateway interface {
	Configured(string) bool
	AttestRoute(context.Context, domain.RouteChallenge) (domain.RouteAttestation, error)
}

type RouteReadinessStore interface {
	RouteStatus(context.Context, domain.DeliveryRoute) (RouteHeartbeatStatus, error)
	ConfigureReadiness(context.Context, domain.DeliveryRoute, iam.WorkloadRoleBinding, RouteHeartbeatStatus, string) error
	PendingReadiness(context.Context, HeartbeatProof) ([]RouteRenewal, error)
	BlockReadiness(context.Context, RouteRenewal) error
	CommitReadiness(context.Context, ReadinessProof) error
}

type RouteHeartbeatStatus struct {
	HeartbeatStatus
	WaitingPool bool
}

func (s RouteHeartbeatStatus) display(id iam.WorkloadRoleBindingID) (string, time.Time) {
	state, seen := s.Display(id)
	if s.WaitingPool && state != "INACTIVE" && state != "BLOCKED" && state != "PAUSED" {
		return "WAITING_POOL", time.Time{}
	}
	return state, seen
}

// Only non-secret references and the final signed statement are durable.
// Each cycle must be based on a new, committed, unpaused pool observation.
type RouteRenewal struct {
	HasBuild, HasPublication, HasHosting, HasEffect bool
	Route                                           domain.DeliveryRoute
	Binding                                         iam.WorkloadRoleBinding
	Generation, PoolGeneration                      int64
	PoolVersion                                     uint64
	Renewal                                         string
}

type ReadinessProof struct {
	Claim     RouteRenewal
	Challenge domain.RouteChallenge
	Report    domain.RouteAttestation
	Decision  iam.AuthorizationDecision
}

func (l Ledger) routeConfigured(pool domain.PoolWorkload) bool {
	id, err := pool.ID()
	return err == nil && l.heartbeatConfigured(pool) && l.Readiness != nil && l.Attestations != nil && l.Attestations.Configured(id)
}

func (l Ledger) registerReadiness(ctx context.Context, r domain.DeliveryRoute, b iam.WorkloadRoleBinding, s RouteHeartbeatStatus, op, key string) (RouteDelegationReceipt, error) {
	receipt := RouteDelegationReceipt{Binding: b.ID, Workload: b.Workload.ID, Status: b.Status}
	intent := domain.ContentDigest([]byte("matrix.devops.delivery-readiness.v1\x00" + string(b.ID) + "\x00" + op + "\x00" + key))
	// A lost acknowledgement cannot re-arm a later block, nor can a stale
	// revocation clear a replacement binding.
	if op != "REVOKE" {
		if s.LastIntent == intent || op == "BIND" && s.Binding == b.ID {
			return receipt, nil
		}
		if op == "RESUME" && s.Binding == b.ID && !s.Blocked {
			return RouteDelegationReceipt{}, ErrStale
		}
	}
	if err := l.Readiness.ConfigureReadiness(ctx, r, b, s, intent); err != nil {
		return RouteDelegationReceipt{}, err
	}
	return receipt, nil
}

func validReadinessGrant(c RouteRenewal) bool {
	role, _ := port.WorkloadRole(iam.ActionDevOpsRouteHeartbeat)
	b := c.Binding
	id, err := c.Route.ID()
	return err == nil && !c.Route.Assignment.Command.Paused && c.Generation > 0 && c.PoolGeneration > 0 && c.PoolVersion > 0 &&
		iam.ValidateWorkloadRoleBinding(b) == nil && b.Status == iam.WorkloadRoleBindingActive && role.Recognizes(b.Template) &&
		b.Workload == (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) && b.AccountID == iam.AccountID(c.Route.Pool.Tenant)
}

func (c RouteRenewal) accepts(d iam.AuthorizationDecision) bool {
	b := c.Binding
	return d.Allowed && iam.ValidateAuthorizationDecision(d) == nil && d.Subject != nil && d.Subject.Type == iam.SubjectRole &&
		d.Subject.RoleSession != nil && d.Subject.RoleSession.SourceServicePrincipalID == "service-devops" && d.Subject.ID == string(b.RoleID) &&
		d.Action == iam.ActionDevOpsRouteHeartbeat && d.ResourceMode == iam.AuthorizationResourceInstance && d.Resource == b.Workload && d.TenantID == b.AccountID
}

func (p ReadinessProof) Valid(now time.Time) bool {
	c, q := p.Claim, p.Challenge
	return validReadinessGrant(c) && c.accepts(p.Decision) && q.Consent == domain.ContentDigest([]byte(c.Binding.ID)) && q.Renewal == c.Renewal && p.Report.Verify(c.Route, q, now) == nil
}

func (l Ledger) readinessDecision(ctx context.Context, c RouteRenewal) (iam.AuthorizationDecision, error) {
	d, err := l.Delegations.AuthorizeWorkload(ctx, c.Binding, iam.ActionDevOpsRouteHeartbeat)
	if err != nil {
		if errors.Is(err, port.ErrPermissionDenied) || errors.Is(err, port.ErrUnauthenticated) {
			if e := l.Readiness.BlockReadiness(ctx, c); e != nil {
				return iam.AuthorizationDecision{}, e
			}
		}
		return iam.AuthorizationDecision{}, err
	}
	if !c.accepts(d) {
		return iam.AuthorizationDecision{}, domain.ErrPublicationDenied
	}
	return d, nil
}

func (l Ledger) renewRoute(ctx context.Context, c RouteRenewal) error {
	r := c.Route
	if l.SalesClosed || l.Delegations == nil || !l.routeConfigured(r.Pool) || !validReadinessGrant(c) {
		return domain.ErrPublicationDenied
	}
	pool, _ := r.Pool.ID()
	q := domain.RouteChallenge{PoolID: pool, Workload: c.Binding.Workload.ID, Assignment: r.Assignment, RevisionID: r.RevisionID, BindingID: r.BindingID, BindingDigest: r.BindingDigest,
		Consent: domain.ContentDigest([]byte(c.Binding.ID)), Renewal: c.Renewal, Nonce: domain.ContentDigest([]byte(rand.Text()))}
	if !q.Matches(r) {
		return ErrStale
	}
	if _, err := l.readinessDecision(ctx, c); err != nil {
		return err
	}
	report, err := l.Attestations.AttestRoute(ctx, q)
	if err != nil || ctx.Err() != nil {
		return ErrSource
	}
	if report.Verify(r, q, time.Now()) != nil {
		return domain.ErrPublicationDenied
	}
	d, err := l.readinessDecision(ctx, c)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	proof := ReadinessProof{Claim: c, Challenge: q, Report: report, Decision: d}
	if err := l.Readiness.CommitReadiness(ctx, proof); err != nil {
		return err
	}
	if c.HasEffect && l.effectConfigured(c.Route.Pool) {
		if err := l.advanceEffect(ctx, proof); !errors.Is(err, ErrNoEffect) {
			return err
		}
	}
	if c.HasPublication && l.taskConfigured(c.Route.Pool, iam.ActionDevOpsRoutePublicationRead) {
		err := l.advancePublication(ctx, proof)
		if !errors.Is(err, ErrNoPublication) {
			return err
		}
	}
	if c.HasHosting && l.HostingStore != nil && l.Hosting != nil {
		if e := l.observeHosting(ctx, proof); !errors.Is(e, ErrNoHostingProbe) {
			return e
		}
	}
	if c.HasBuild && l.buildConfigured(c.Route.Pool) {
		return l.advanceBuild(ctx, proof)
	}
	return nil
}

// Run only after committing capacity and scheduling MR slots. One broken
// route cannot consume the entire poll budget or prevent peers from renewing.
func (l Ledger) renewRoutes(ctx context.Context, proof HeartbeatProof) {
	if !l.routeConfigured(proof.Pool) || proof.Challenge.Resume {
		return
	}
	pending, err := l.Readiness.PendingReadiness(ctx, proof)
	if err != nil || len(pending) == 0 || len(pending) > domain.MaxPoolRoutes {
		return
	}
	queue := make(chan RouteRenewal, len(pending))
	renewal := domain.ContentDigest([]byte(proof.Report.Signature))
	for _, c := range pending {
		if c.Route.Pool == proof.Pool && c.PoolGeneration == proof.Claim.Generation+1 && c.PoolVersion == proof.Claim.Policy.Version && c.Renewal == renewal {
			queue <- c
		}
	}
	close(queue)
	var workers sync.WaitGroup
	for range min(4, len(pending)) {
		workers.Go(func() {
			for c := range queue {
				if ctx.Err() != nil {
					return
				}
				attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
				_ = l.renewRoute(attempt, c)
				cancel()
			}
		})
	}
	workers.Wait()
}
