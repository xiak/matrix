package mainline

import (
	"context"

	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// VerificationGrant is a snapshot, not a capability. Re-read it after IAM
// returns so changing the pool, revoking or handing over a worker invalidates it.
type VerificationGrant struct {
	Node                                        bool
	Cancelling                                  bool
	Pool                                        domain.PoolWorkload
	Binding                                     iam.WorkloadRoleBinding
	PoolVersion, AssignmentVersion, WorkerFence uint64
}
type VerificationStore interface {
	PendingVerifications(context.Context, HeartbeatProof) (int, error)
	RecordVerificationGrant(context.Context, domain.PoolWorkload, iam.WorkloadRoleBinding, iam.Action) error
	LiveVerification(context.Context, domain.VerificationAccess) (VerificationGrant, error)
	ApproveVerificationNode(context.Context, domain.VerificationAccess, VerificationGrant) error
}

// VerificationScheduler wakes up installed MR slots. The execution
// gateway still authorizes every operation against the live task lease.
type VerificationScheduler interface {
	Configured(string) bool
	ScheduleVerification(context.Context, domain.VerificationWindow) error
}

func (l Ledger) scheduleVerification(ctx context.Context, proof HeartbeatProof) error {
	if l.Windows == nil || !l.Windows.Configured(proof.Challenge.Workload) {
		return nil
	}
	if l.Verifications == nil || proof.Challenge.Resume || proof.Claim.Policy.Nodes == "" {
		return port.ErrAuthorizationUnavailable
	}
	pending, err := l.Verifications.PendingVerifications(ctx, proof)
	if err != nil {
		return err
	}
	v := domain.VerificationWindow{Workload: proof.Challenge.Workload, Policy: proof.Claim.Policy, Pending: pending,
		Renewal: domain.ContentDigest([]byte(proof.Report.Signature))}
	if !v.ValidFor(proof.Pool) {
		return port.ErrPermissionDenied
	}
	return l.Windows.ScheduleVerification(ctx, v)
}

// VerifySlot is reachable only from the dedicated gateway identity. The
// gateway checks the slot certificate, signature and local fence. We check
// the independent build lease, assignment, binding and per-effect decision.
func (l *Ledger) VerifySlot(ctx context.Context, v domain.VerificationAccess) error {
	if l == nil || l.Verifications == nil || l.Delegations == nil {
		return port.ErrAuthorizationUnavailable
	}
	if !v.Valid() {
		return port.ErrPermissionDenied
	}
	action := iam.ActionDevOpsExecutorPoolClaim
	if v.Effect == "RECEIPT" || v.Effect == "CANCELLED" {
		action = iam.ActionDevOpsExecutorPoolReceipt
	}
	g, err := l.Verifications.LiveVerification(ctx, v)
	if err != nil {
		return err
	}
	id, err := g.Pool.ID()
	role, _ := port.WorkloadRole(action)
	b := g.Binding
	if err != nil || g.Pool.Tenant != v.Tenant || g.WorkerFence == 0 || g.PoolVersion == 0 || g.AssignmentVersion == 0 ||
		iam.ValidateWorkloadRoleBinding(b) != nil || b.Status != iam.WorkloadRoleBindingActive ||
		!role.Recognizes(b.Template) || string(b.AccountID) != string(v.Tenant) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}) {
		return port.ErrPermissionDenied
	}
	digest := v.Digest()
	d, err := l.Delegations.AuthorizeTask(ctx, b, action, digest)
	if err != nil {
		return err
	}
	if !d.Allowed || d.Subject == nil || d.Subject.Type != iam.SubjectRole || d.Subject.ID != string(b.RoleID) ||
		d.Subject.RoleSession == nil || d.Subject.RoleSession.SourceServicePrincipalID != "service-devops" ||
		d.TenantID != b.AccountID || d.Action != action || d.Resource != b.Workload || d.ResourceMode != iam.AuthorizationResourceInstance ||
		d.CorrelationID != "slot-"+digest[len("sha256:"):] || iam.ValidateAuthorizationDecision(d) != nil {
		return port.ErrPermissionDenied
	}
	current, err := l.Verifications.LiveVerification(ctx, v)
	if err != nil {
		return err
	}
	// Worker reconciliation can change the DB fence after a cancellation.
	// The only effects crossing that transition are a stop notification
	// (never a lease extension) and a signed cancellation for this slot.
	if current.Cancelling && (v.Effect == "RENEW" || v.Effect == "CANCELLED") {
		g.Cancelling = true
		g.WorkerFence = current.WorkerFence
	}
	if ctx.Err() != nil || current != g {
		return port.ErrPermissionDenied
	}
	if current.Cancelling {
		if v.Effect == "RENEW" {
			return domain.ErrPipelineRunCancellationSet
		}
		if v.Effect != "CANCELLED" {
			return port.ErrPermissionDenied
		}
	}
	if v.Preview != nil {
		if !current.Node || !l.Previews.record(v, current) {
			return port.ErrPermissionDenied
		}
	}
	if current.Node && action == iam.ActionDevOpsExecutorPoolReceipt {
		return l.Verifications.ApproveVerificationNode(ctx, v, current)
	}
	return nil
}
