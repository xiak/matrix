package applicationlifecycle

import (
	"context"
	"encoding/json"
	"time"

	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/domain"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
)

// A delivery intent is scoped by its original target grant. Session IDs
// and probe nonces rotate on retry. Both remain on the actual audit trail.
type deliveryIntent struct {
	grant   DeliveryPermitRecord
	request paas.DeliveryEffect
	until   time.Time
}

func (i deliveryIntent) fingerprint() string {
	g := i.grant
	raw, _ := json.Marshal([]any{"matrix.paas.delivery-operation.v1", g.Installation, g.Tenant, g.Deployment, g.Purpose, g.BindingID, g.KeyDigest, i.request.Intent})
	return domain.DigestPayload(raw)
}

// The final check uses the database clock in the same transaction as the
// revision, deployment, operation and audit outbox. Never call IAM under lock.
type deliveryFence interface {
	ConfirmDelivery(context.Context, DeliveryPermitRecord, string, time.Time) error
}

func (i deliveryIntent) authorized(a port.Authorization) bool {
	return port.ValidateAuthorization(a) == nil && a.TenantID == i.grant.Tenant && a.Subject.Type == paas.SubjectRole && a.Subject.ID == i.grant.RoleID &&
		a.Subject.RoleSession != nil && a.Subject.RoleSession.SourceServicePrincipalID == "service-paas"
}

func (i deliveryIntent) command(write, create port.Authorization) (mutation, error) {
	q := i.request
	s := q.Scope
	if q.Mode == "APPLY" {
		if !i.authorized(write) || !time.Now().Before(i.until) {
			return mutation{}, port.ErrPermissionDenied
		}
		if q.Purpose == paas.DeliveryRelease && (!i.authorized(create) || !create.Subject.Equal(write.Subject) || create.DecisionID == write.DecisionID) {
			return mutation{}, port.ErrPermissionDenied
		}
	} else {
		// A lookup never constructs a writer identity or enters the mutation path.
		write = port.Authorization{TenantID: i.grant.Tenant}
	}
	c := mutation{delivery: &i, authorization: write, deploymentID: i.grant.Deployment, expectedResourceVersion: s.ResourceVersion, idempotencyKey: "delivery-" + q.Intent[7:]}
	if q.Purpose == paas.DeliveryRelease {
		c.kind = "RELEASE_ARTIFACT"
		c.release = &ReleaseArtifactCommand{Authorization: write, RevisionAuthorization: create, DeploymentID: c.deploymentID, ExpectedResourceVersion: s.ResourceVersion, IdempotencyKey: c.idempotencyKey, Request: *q.Release}
	} else {
		c.kind = "ROLLBACK_DEPLOYMENT"
		c.sourceGeneration = s.SourceGeneration
	}
	return c, nil
}

// A receipt lookup needs the independently live observer, but never tries
// to reacquire a revoked writer. The original permit must still match all
// the immutable scope fields, including the one approved revision.
func (u *Usecase) Deliver(ctx context.Context, roles port.DeliveryWriter, installation string, q paas.DeliveryEffect) (paas.DeliveryReceipt, error) {
	var receipt paas.DeliveryReceipt
	p := q.Probe
	if roles == nil || !q.Valid(time.Now()) || p.InstallationID != installation || u.config.SalesClosed && q.Mode == "APPLY" {
		return receipt, port.ErrPermissionDenied
	}
	reads, ok := u.repository.(DeliveryConsentStore)
	permits, has := u.repository.(DeliveryPermitStore)
	if !ok || !has {
		return receipt, port.ErrAuthorizationUnavailable
	}
	read, found, err := reads.DeliveryConsent(ctx, p.TenantID, p.BindingID)
	if err != nil {
		return receipt, err
	}
	if !found || !read.matches(p) {
		return receipt, port.ErrPermissionDenied
	}
	g, found, err := permits.Permit(ctx, p.TenantID, q.BindingID)
	if err != nil {
		return receipt, err
	}
	if !found || !g.Valid() || g.Scope != q.Scope || g.Installation != installation || g.Tenant != p.TenantID || g.Deployment != p.DeploymentID || g.Purpose != q.Purpose ||
		g.BindingID != q.BindingID || g.RoleID == read.RoleID {
		return receipt, port.ErrPermissionDenied
	}
	i := deliveryIntent{grant: g, request: q, until: p.Until}
	if read.ExpiresAt.Before(i.until) {
		i.until = read.ExpiresAt
	}
	if q.Mode == "APPLY" {
		expiry, _ := time.Parse(time.RFC3339, g.Scope.ExpiresAt)
		if expiry.Before(i.until) {
			i.until = expiry
		}
	}
	if !time.Now().Before(i.until) || time.Now().Before(read.ExpiresAt.Add(-24*time.Hour)) {
		return receipt, port.ErrPermissionDenied
	}
	ctx, cancel := context.WithDeadline(ctx, i.until)
	defer cancel()
	b := port.DeploymentRoleScope{ID: iam.WorkloadRoleBindingID(read.BindingID), AccountID: iam.AccountID(read.Tenant), RoleID: iam.RoleID(read.RoleID), Workload: iam.ResourceReference{Kind: iam.ResourceDeployment, ID: string(read.Deployment)}}
	var result Result
	var applied, absent bool
	err = roles.WithDeploymentObserver(ctx, b, p.Correlation, func(auth port.Authorization) error {
		if !read.allows(auth) || ctx.Err() != nil {
			return port.ErrPermissionDenied
		}
		perform := func(write, create port.Authorization) error {
			c, e := i.command(write, create)
			if e != nil {
				return e
			}
			result, e = u.execute(ctx, c)
			applied = e == nil && q.Mode == "APPLY"
			return e
		}
		if q.Mode == "LOOKUP" {
			err := perform(port.Authorization{}, port.Authorization{})
			if err == ErrDeliveryAbsent {
				// Absence is a read result. Finish the observer's second
				// authorization and session close before disclosing it.
				absent = true
				return nil
			}
			return err
		}
		writer := b
		writer.ID = iam.WorkloadRoleBindingID(g.BindingID)
		writer.RoleID = iam.RoleID(g.RoleID)
		return roles.WithDeploymentWriter(ctx, writer, g.Purpose, p.Correlation, perform)
	})
	// A failed read confirmation or either failed logout can follow a
	// committed operation. Do not tell the caller the write was denied.
	if applied && (err != nil || ctx.Err() != nil) {
		return receipt, ErrDeliveryUnconfirmed
	}
	if err != nil {
		return receipt, err
	}
	if absent && ctx.Err() == nil {
		return receipt, ErrDeliveryAbsent
	}
	op, gen := result.Operation, result.Generation
	if ctx.Err() != nil || !i.authorizedReceipt(op, gen) {
		return receipt, ErrDeliveryUnconfirmed
	}
	receipt = paas.DeliveryReceipt{RequestDigest: q.Digest(), OperationID: op.ID, State: op.State, Generation: gen.Generation, RevisionID: gen.Spec.ApplicationRevisionID}
	if !q.Accepts(receipt, time.Now()) {
		return paas.DeliveryReceipt{}, ErrDeliveryUnconfirmed
	}
	return receipt, nil
}

func (i deliveryIntent) authorizedReceipt(op paas.Operation, gen paas.DeploymentGeneration) bool {
	g := i.grant
	return op.Scope.TenantID == g.Tenant && op.Target.Kind == "Deployment" && op.Target.ID == g.Deployment &&
		op.IdempotencyFingerprint == i.fingerprint() && op.ID == operationIDFromFingerprint(op.IdempotencyFingerprint) &&
		op.RequestedBy.Type == paas.SubjectRole && op.RequestedBy.ID == g.RoleID && op.RequestedBy.RoleSession != nil && op.RequestedBy.RoleSession.SourceServicePrincipalID == "service-paas" &&
		gen.CreatedByOperationID == op.ID && gen.DeploymentID == g.Deployment && gen.Scope == op.Scope && gen.Generation == g.Scope.Generation+1 &&
		(g.Purpose == paas.DeliveryRelease && op.Action == paas.OperationUpdate || g.Purpose == paas.DeliveryRollback && op.Action == paas.OperationRollback)
}
