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

// DeliveryPermitRecord is the immutable, single-generation boundary on
// the target side. Neither an IAM binding nor this snapshot suffices alone.
type DeliveryPermitRecord struct {
	Tenant                                                     paas.TenantID
	Deployment                                                 paas.ResourceID
	BindingID, RoleID, TemplateDigest, Installation, KeyDigest string
	Purpose, Actor, Decision, RevisionDecision                 string
	Scope                                                      paas.DeliveryPermitScope
}
type DeliveryPermitStore interface {
	RegisterPermit(context.Context, DeliveryPermitRecord) error
	Permit(context.Context, paas.TenantID, string) (DeliveryPermitRecord, bool, error)
}

func (g DeliveryPermitRecord) Valid() bool {
	if !g.Scope.Valid(g.Purpose) || !(paas.DeliveryPermitCommand{Action: "REVOKE", BindingID: g.BindingID}).Valid() ||
		paas.ValidateID("tenant", string(g.Tenant)) != nil || paas.ValidateID("deployment", string(g.Deployment)) != nil ||
		paas.ValidateID("role", g.RoleID) != nil || paas.ValidateDigest("template", g.TemplateDigest) != nil ||
		paas.ValidateID("installation", g.Installation) != nil || paas.ValidateDigest("key", g.KeyDigest) != nil ||
		paas.ValidateID("actor", g.Actor) != nil || paas.ValidateID("decision", g.Decision) != nil {
		return false
	}
	if g.Purpose == paas.DeliveryRelease {
		return g.Decision != g.RevisionDecision && paas.ValidateID("revisionDecision", g.RevisionDecision) == nil
	}
	return g.RevisionDecision == ""
}
func (g DeliveryPermitRecord) applies(b iam.WorkloadRoleBinding, installation, purpose string) bool {
	role, ok := port.RoleForDelivery(purpose)
	expiry, _ := time.Parse(time.RFC3339, g.Scope.ExpiresAt)
	return ok && g.Valid() && g.Installation == installation && g.Purpose == purpose && iam.ValidateWorkloadRoleBinding(b) == nil && role.Recognizes(b.Template) &&
		b.Status == iam.WorkloadRoleBindingActive && g.BindingID == string(b.ID) && g.RoleID == string(b.RoleID) && g.TemplateDigest == b.Template.ContentDigest &&
		b.Workload.Kind == iam.ResourceDeployment && string(g.Deployment) == b.Workload.ID && string(g.Tenant) == string(b.AccountID) &&
		expiry.After(b.CreatedAt) && !expiry.After(b.CreatedAt.Add(24*time.Hour))
}

type DeliveryPermissionAccess struct {
	Reader, Writer, Creator                          port.Authorization
	Deployment                                       paas.ResourceID
	Purpose, Installation, Key, SourceIP, Credential string
	Change                                           *paas.DeliveryPermitCommand
}

func (a DeliveryPermissionAccess) key() string {
	raw, _ := json.Marshal([]any{"paas.delivery-permission.v1", a.Installation, a.Reader.TenantID, a.Reader.Subject.ID, a.Deployment, a.Purpose, a.Key, a.Change})
	return domain.DigestPayload(raw)
}
func (a DeliveryPermissionAccess) sameOperator(d port.Authorization) bool {
	return port.ValidateAuthorization(d) == nil && d.TenantID == a.Reader.TenantID && d.Subject.Equal(a.Reader.Subject) && d.DecisionID != a.Reader.DecisionID
}

func matchesTarget(s paas.DeliveryPermitScope, d paas.Deployment) bool {
	return d.Generation == s.Generation && d.Metadata.ResourceVersion == s.ResourceVersion && d.Spec.ApplicationRevisionID == s.RevisionID
}

// Reject an unrelated app or a guessed rollback source before asking IAM
// to create anything. Check the exact target again on persistence and use.
func (u *Usecase) checkDeliveryTarget(ctx context.Context, a DeliveryPermissionAccess, d paas.Deployment) error {
	s := *a.Change.Scope
	if !matchesTarget(s, d) || containsActivePhase(d.Status.Phase) {
		return ErrResourceVersionConflict
	}
	if a.Purpose == paas.DeliveryRelease && (d.Status.Phase != paas.DeploymentReady || d.Status.ObservedGeneration != s.Generation || d.Status.ObservedApplicationRevisionID != s.RevisionID || d.Spec.DesiredState != paas.DeploymentDesiredRunning) {
		return ErrResourceVersionConflict
	}
	return u.repository.WithinReadOnlyTransaction(ctx, a.Reader.TenantID, func(ctx context.Context, tx Transaction) error {
		rev, err := tx.LoadApplicationRevision(ctx, s.RevisionID)
		if err != nil {
			return err
		}
		if rev.Metadata.ID != s.RevisionID || rev.Metadata.Scope != d.Metadata.Scope || rev.Spec.ApplicationID != s.ApplicationID {
			return ErrResourceVersionConflict
		}
		var count int
		for _, c := range rev.Spec.Components {
			if c.Name != s.Component || c.Artifact.Kind != paas.ArtifactOCIImage {
				continue
			}
			count++
		}
		if count != 1 {
			return ErrResourceVersionConflict
		}
		if a.Purpose == paas.DeliveryRollback {
			prior, err := tx.LoadAcceptedGeneration(ctx, a.Deployment, s.SourceGeneration)
			if err != nil {
				return err
			}
			// Only resolve the authoritative previous revision. A caller-supplied
			// revision must never turn rollback validation into a lookup.
			if prior.Spec.ApplicationRevisionID != s.SourceRevisionID {
				return ErrResourceVersionConflict
			}
			prev, err := tx.LoadApplicationRevision(ctx, prior.Spec.ApplicationRevisionID)
			if err != nil {
				return err
			}
			op, ok, err := tx.LoadOperation(ctx, d.Status.CurrentOperationID)
			if err != nil {
				return err
			}
			if !ok || !domain.ReversesRelease(d, rev, prev, prior, op, s) {
				return ErrResourceVersionConflict
			}
		}
		return nil
	})
}

func (u *Usecase) DeliveryPermission(ctx context.Context, roles port.DeploymentRoleAuthority, a DeliveryPermissionAccess) (paas.DeliveryPermit, error) {
	var none paas.DeliveryPermit
	store, ok := u.repository.(DeliveryPermitStore)
	if !ok || roles == nil {
		return none, port.ErrAuthorizationUnavailable
	}
	if port.ValidateAuthorization(a.Reader) != nil || a.Reader.TenantID == "" || a.Reader.Subject.Type != paas.SubjectUser || a.Reader.Subject.AccessKeyID != "" || a.Credential == "" {
		return none, port.ErrPermissionDenied
	}
	cmd := a.Change
	role, ok := port.RoleForDelivery(a.Purpose)
	if !ok || a.Purpose == port.ObserveDelivery || paas.ValidateID("deployment", string(a.Deployment)) != nil || paas.ValidateID("installation", a.Installation) != nil ||
		cmd == nil && a.Key != "" || cmd != nil && (!cmd.Valid() || paas.ValidateID("key", a.Key) != nil) {
		return none, ErrInvalidArgument
	}
	bind := cmd != nil && cmd.Action == "BIND"
	if bind {
		if u.config.SalesClosed {
			return none, ErrSalesClosed
		}
		if !a.sameOperator(a.Writer) || a.Purpose == paas.DeliveryRelease && (!a.sameOperator(a.Creator) || a.Creator.DecisionID == a.Writer.DecisionID) {
			return none, port.ErrPermissionDenied
		}
		if cmd.Template.ID != string(role.Template) || !cmd.Scope.Valid(a.Purpose) {
			return none, ErrInvalidArgument
		}
	}
	d, err := u.GetDeployment(ctx, a.Reader, a.Deployment)
	if err != nil {
		return none, err
	}
	if paas.ValidateDeployment(d) != nil || d.Metadata.ID != a.Deployment || d.Metadata.Scope.TenantID != a.Reader.TenantID {
		return none, port.ErrPermissionDenied
	}
	r, err := roles.ResolveDeploymentRole(ctx, a.Credential, a.Deployment, a.Purpose)
	if err != nil {
		return none, err
	}
	if iam.ValidateWorkloadRoleBindingResolution(r) != nil || string(r.AccountID) != string(a.Reader.TenantID) || r.Workload.ID != string(a.Deployment) || r.Workload.Kind != iam.ResourceDeployment || !role.Recognizes(r.Template) {
		return none, port.ErrPermissionDenied
	}
	v := paas.DeliveryPermit{Purpose: a.Purpose, DeploymentID: a.Deployment, InstallationID: a.Installation, SourcePrincipalID: "service-devops",
		Generation: d.Generation, ResourceVersion: d.Metadata.ResourceVersion, RevisionID: d.Spec.ApplicationRevisionID,
		Status: r.Status, Template: paas.DeliveryPermitTemplate{ID: string(r.Template.ID), Version: r.Template.Version, ContentDigest: r.Template.ContentDigest}}
	if !bind && r.Binding == nil {
		if cmd != nil {
			return none, ErrResourceVersionConflict
		}
		return v, nil
	}
	request := port.DeploymentConsentRequest{Purpose: a.Purpose, Credential: a.Credential, SourceIP: a.SourceIP, Key: "permit-" + a.key()[7:]}
	if cmd != nil && !bind {
		if string(r.Binding.ID) != cmd.BindingID {
			return none, ErrResourceVersionConflict
		}
		if err := roles.RevokeDeploymentRole(ctx, request, *r.Binding); err != nil {
			return none, err
		}
		v.Status, v.BindingID = "REVOKED", cmd.BindingID
		return v, nil
	}
	if bind {
		until, _ := time.Parse(time.RFC3339, cmd.Scope.ExpiresAt)
		now := time.Now()
		if !now.Before(until) || until.After(now.Add(24*time.Hour)) {
			return none, ErrInvalidArgument
		}
		if *cmd.Template != v.Template {
			return none, ErrResourceVersionConflict
		}
		if r.Binding != nil {
			existing, found, e := store.Permit(ctx, a.Reader.TenantID, string(r.Binding.ID))
			if e != nil {
				return none, e
			}
			if !found || !existing.applies(*r.Binding, a.Installation, a.Purpose) || existing.KeyDigest != a.key() || existing.Scope != *cmd.Scope || existing.Actor != a.Reader.Subject.ID {
				return none, ErrResourceVersionConflict
			}
		}
		if err := u.checkDeliveryTarget(ctx, a, d); err != nil {
			return none, err
		}
		b, e := roles.BindDeploymentRole(ctx, request, r)
		if e != nil {
			return none, e
		}
		g := DeliveryPermitRecord{Tenant: a.Reader.TenantID, Deployment: a.Deployment, BindingID: string(b.ID), RoleID: string(b.RoleID), TemplateDigest: v.Template.ContentDigest, Installation: a.Installation, KeyDigest: a.key(),
			Purpose: a.Purpose, Actor: a.Reader.Subject.ID, Decision: a.Writer.DecisionID, RevisionDecision: a.Creator.DecisionID, Scope: *cmd.Scope}
		if !g.applies(b, a.Installation, a.Purpose) || r.Binding != nil && *r.Binding != b || r.Template != b.Template {
			return none, ErrResourceVersionConflict
		}
		if e := store.RegisterPermit(ctx, g); e != nil {
			return none, e
		}
		// Resolve the current grant, not the possibly replayed IAM reply.
		a.Change = nil
		a.Key = ""
		current, e := u.DeliveryPermission(ctx, roles, a)
		if e != nil {
			return none, e
		}
		if current.Status != "ACTIVE" || current.BindingID != g.BindingID || current.Scope == nil || *current.Scope != g.Scope {
			return none, ErrResourceVersionConflict
		}
		return current, nil
	}
	b := *r.Binding
	v.BindingID = string(b.ID)
	g, found, err := store.Permit(ctx, a.Reader.TenantID, v.BindingID)
	if err != nil {
		return none, err
	}
	if !found || !g.applies(b, a.Installation, a.Purpose) {
		v.Status = "INCOMPLETE"
		return v, nil
	}
	v.Scope = &g.Scope
	until, _ := time.Parse(time.RFC3339, g.Scope.ExpiresAt)
	now := time.Now()
	if !now.Before(until) || now.Before(b.CreatedAt) {
		v.Status = "EXPIRED"
	} else if !matchesTarget(g.Scope, d) {
		v.Status = "STALE"
	}
	return v, nil
}
