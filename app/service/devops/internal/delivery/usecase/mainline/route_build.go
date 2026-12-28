package mainline

import (
	"context"
	"encoding/json"
	"time"

	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Build authority is independent of both MR verification and publication.
// A slow build is never executed on the heartbeat or inside a transaction.
type RouteBuilder interface {
	Configured(string) bool
	ExchangeBuild(context.Context, domain.BuildRequest) (domain.BuildReply, error)
}
type RouteBuildStore interface {
	ConfigureRouteTask(context.Context, domain.DeliveryRoute, iam.Action, iam.WorkloadRoleBinding) error
	PendingBuild(context.Context, ReadinessProof) (BuildOffer, error)
	CommitBuild(context.Context, BuildOffer, domain.SignedTransition, iam.AuthorizationDecision) error
}

func buildPurpose(a iam.Action) bool {
	return a == iam.ActionDevOpsRouteBuildClaim || a == iam.ActionDevOpsRouteBuildReceipt
}

func (l Ledger) buildConfigured(p domain.PoolWorkload) bool {
	id, err := p.ID()
	return err == nil && l.routeConfigured(p) && l.BuildRoutes != nil && l.Builder != nil && l.Builder.Configured(id)
}
func (l Ledger) recordTaskRole(ctx context.Context, r domain.DeliveryRoute, purpose iam.Action, b iam.WorkloadRoleBinding) (RouteDelegationReceipt, error) {
	if err := l.BuildRoutes.ConfigureRouteTask(ctx, r, purpose, b); err != nil {
		return RouteDelegationReceipt{}, err
	}
	return RouteDelegationReceipt{Binding: b.ID, Workload: b.Workload.ID, Status: b.Status}, nil
}

type BuildOffer struct {
	Readiness      ReadinessProof
	Claim, Receipt iam.WorkloadRoleBinding
	Request        domain.BuildRequest
}

func (o BuildOffer) Valid(now time.Time) bool {
	p, q := o.Readiness, o.Request
	r := p.Claim.Route
	if !p.Valid(now) || p.Challenge != q.Challenge || p.Report != q.Proof || q.PoolVersion != p.Claim.PoolVersion || !q.Valid(r, now) {
		return false
	}
	return validTaskRole(p, iam.ActionDevOpsRouteBuildClaim, o.Claim) && q.ClaimDigest == domain.ContentDigest([]byte(o.Claim.ID)) &&
		validTaskRole(p, iam.ActionDevOpsRouteBuildReceipt, o.Receipt) && q.ReceiptDigest == domain.ContentDigest([]byte(o.Receipt.ID))
}
func validTaskRole(p ReadinessProof, a iam.Action, b iam.WorkloadRoleBinding) bool {
	role, ok := port.WorkloadRole(a)
	return ok && iam.ValidateWorkloadRoleBinding(b) == nil && b.Status == iam.WorkloadRoleBindingActive &&
		b.Workload == p.Claim.Binding.Workload && b.AccountID == p.Claim.Binding.AccountID && role.Recognizes(b.Template)
}
func (o BuildOffer) decisionKey(a iam.Action, stage string) string {
	raw, _ := json.Marshal([]any{"matrix.devops.build.decision.v1", o.Request.Task(), o.Request.Challenge.Nonce, a, stage})
	return domain.ContentDigest(raw)
}
func (o BuildOffer) accepts(a iam.Action, stage string, d iam.AuthorizationDecision, now time.Time) bool {
	b := o.Claim
	if a == iam.ActionDevOpsRouteBuildReceipt {
		b = o.Receipt
	}
	return buildPurpose(a) && acceptsTaskDecision(b, a, o.decisionKey(a, stage), d, now)
}
func acceptsTaskDecision(b iam.WorkloadRoleBinding, a iam.Action, key string, d iam.AuthorizationDecision, now time.Time) bool {
	id := "slot-" + key[len("sha256:"):]
	return d.Allowed && iam.ValidateAuthorizationDecision(d) == nil && d.Subject != nil && d.Subject.Type == iam.SubjectRole &&
		d.Subject.RoleSession != nil && d.Subject.RoleSession.SourceServicePrincipalID == "service-devops" && d.Subject.ID == string(b.RoleID) &&
		d.Action == a && d.ResourceMode == iam.AuthorizationResourceInstance && d.Resource == b.Workload && d.TenantID == b.AccountID &&
		d.RequestID == id+"-decision" && d.CorrelationID == id && !d.DecidedAt.Before(now.Add(-5*time.Second)) && !d.DecidedAt.After(now.Add(5*time.Second))
}
func (o BuildOffer) Accepts(s domain.SignedTransition, d iam.AuthorizationDecision, now time.Time) bool {
	q := o.Request
	if !o.Valid(now) || s.Verify(q.Challenge.Assignment.Enrollment) != nil {
		return false
	}
	if q.Claim == nil {
		return s.Change == q.ClaimStatement() && o.accepts(iam.ActionDevOpsRouteBuildClaim, "commit", d, now)
	}
	return s.Change == q.Result(s.Change.Build) && (s.Change.Build == nil || s.Change.Build.Valid()) && o.accepts(iam.ActionDevOpsRouteBuildReceipt, "commit", d, now)
}

func (l Ledger) advanceBuild(ctx context.Context, p ReadinessProof) error {
	if l.SalesClosed || l.Delegations == nil || !l.buildConfigured(p.Claim.Route.Pool) {
		return domain.ErrPublicationDenied
	}
	o, err := l.BuildRoutes.PendingBuild(ctx, p)
	if err != nil {
		return err
	}
	if o.Readiness.Challenge != p.Challenge || !o.Valid(time.Now()) {
		return ErrStale
	}
	check := func(a iam.Action, stage string) (iam.AuthorizationDecision, error) {
		b := o.Claim
		if a == iam.ActionDevOpsRouteBuildReceipt {
			b = o.Receipt
		}
		d, err := l.Delegations.AuthorizeTask(ctx, b, a, o.decisionKey(a, stage))
		if err != nil {
			return d, err
		}
		if !o.accepts(a, stage, d, time.Now()) {
			return d, domain.ErrPublicationDenied
		}
		return d, nil
	}
	// A binding may have been revoked directly at IAM. Test BOTH live
	// permissions before handing even a previously claimed input to the gateway.
	if _, err = check(iam.ActionDevOpsRouteBuildReceipt, "dispatch"); err != nil {
		return err
	}
	if _, err = check(iam.ActionDevOpsRouteBuildClaim, "dispatch"); err != nil {
		return err
	}
	if !o.Valid(time.Now()) || ctx.Err() != nil {
		return ErrStale
	}
	reply, err := l.Builder.ExchangeBuild(ctx, o.Request)
	if err != nil || reply.Transition == nil {
		return err
	}
	action := iam.ActionDevOpsRouteBuildClaim
	if o.Request.Claim != nil {
		action = iam.ActionDevOpsRouteBuildReceipt
	}
	d, err := check(action, "commit")
	if err != nil {
		return err
	}
	if !o.Accepts(*reply.Transition, d, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return l.BuildRoutes.CommitBuild(ctx, o, *reply.Transition, d)
}
