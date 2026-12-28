package applicationlifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
)

// IAM owns the live role binding. Hosting owns the immutable project and
// time limits of the customer's consent. Neither record suffices on its own.
type DeliveryConsent struct {
	Tenant                            paas.TenantID
	Deployment                        paas.ResourceID
	BindingID, RoleID, TemplateDigest string
	Installation, Source, Project     string
	ExpiresAt                         time.Time
	Generation, Version               uint64
	KeyDigest                         string
}

type DeliveryConsentStore interface {
	RegisterDeliveryConsent(context.Context, DeliveryConsent) error
	DeliveryConsent(context.Context, paas.TenantID, string) (DeliveryConsent, bool, error)
}

type ObserverAccess struct {
	SourceIP     string
	Reader       port.Authorization
	Credential   string
	Installation string
	Deployment   paas.ResourceID
	Key          string
	Change       *paas.DeliveryObserverCommand
}

func observerTemplateValid(t iam.ServiceRoleTemplateReference) bool {
	r, _ := port.RoleForDelivery(port.ObserveDelivery)
	return r.Recognizes(t)
}

func (g DeliveryConsent) permits(b iam.WorkloadRoleBinding, installation, source string) bool {
	return iam.ValidateWorkloadRoleBinding(b) == nil && b.Status == iam.WorkloadRoleBindingActive &&
		b.Workload.Kind == iam.ResourceDeployment &&
		observerTemplateValid(b.Template) &&
		string(g.Tenant) == string(b.AccountID) && string(g.Deployment) == b.Workload.ID && g.BindingID == string(b.ID) &&
		g.RoleID == string(b.RoleID) && g.TemplateDigest == b.Template.ContentDigest &&
		g.Installation == installation && g.Source == source && paas.ValidateID("projectId", g.Project) == nil &&
		g.Version > 0 && g.Generation > 0 &&
		!g.ExpiresAt.IsZero() && g.ExpiresAt.After(b.CreatedAt) && !g.ExpiresAt.After(b.CreatedAt.Add(24*time.Hour)) &&
		paas.ValidateDigest("keyDigest", g.KeyDigest) == nil
}

func (g DeliveryConsent) active(b iam.WorkloadRoleBinding, now time.Time) bool {
	return now.Before(g.ExpiresAt) && !now.Before(b.CreatedAt)
}

func observerKey(a ObserverAccess) string {
	raw, _ := json.Marshal([]any{"paas.delivery-observer.v1", a.Installation, a.Reader.TenantID, a.Reader.Subject.ID, a.Deployment, a.Key, a.Change})
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func (u *Usecase) observerTarget(ctx context.Context, roles port.DeploymentRoleAuthority, a ObserverAccess) (paas.DeliveryObserver, iam.WorkloadRoleBindingResolution, error) {
	var none paas.DeliveryObserver
	d, err := u.GetDeployment(ctx, a.Reader, a.Deployment)
	if err != nil {
		return none, iam.WorkloadRoleBindingResolution{}, err
	}
	if paas.ValidateDeployment(d) != nil || d.Metadata.ID != a.Deployment || d.Metadata.Scope.TenantID != a.Reader.TenantID {
		return none, iam.WorkloadRoleBindingResolution{}, port.ErrPermissionDenied
	}
	r, err := roles.ResolveDeploymentRole(ctx, a.Credential, a.Deployment, port.ObserveDelivery)
	if err != nil {
		return none, iam.WorkloadRoleBindingResolution{}, err
	}
	if iam.ValidateWorkloadRoleBindingResolution(r) != nil || string(r.AccountID) != string(a.Reader.TenantID) ||
		r.Workload.Kind != iam.ResourceDeployment || r.Workload.ID != string(a.Deployment) ||
		!observerTemplateValid(r.Template) {
		return none, iam.WorkloadRoleBindingResolution{}, port.ErrPermissionDenied
	}
	v := paas.DeliveryObserver{
		DeploymentID: a.Deployment, InstallationID: a.Installation, SourcePrincipalID: "service-devops",
		Generation: d.Generation, ResourceVersion: d.Metadata.ResourceVersion, Status: r.Status,
		Template: paas.DeliveryObserverTemplate{ID: string(r.Template.ID), Version: r.Template.Version, ContentDigest: r.Template.ContentDigest},
	}
	return v, r, nil
}

func (u *Usecase) DeliveryObserver(ctx context.Context, roles port.DeploymentRoleAuthority, a ObserverAccess) (paas.DeliveryObserver, error) {
	var none paas.DeliveryObserver
	store, ok := u.repository.(DeliveryConsentStore)
	if !ok || roles == nil {
		return none, port.ErrAuthorizationUnavailable
	}
	if port.ValidateAuthorization(a.Reader) != nil || a.Reader.TenantID == "" ||
		a.Reader.Subject.Type != paas.SubjectUser || a.Reader.Subject.AccessKeyID != "" || a.Credential == "" {
		return none, port.ErrPermissionDenied
	}
	cmd := a.Change
	if paas.ValidateID("deploymentId", string(a.Deployment)) != nil || paas.ValidateID("installationId", a.Installation) != nil ||
		cmd != nil && !cmd.Valid() {
		return none, ErrInvalidArgument
	}
	mutation := cmd != nil && cmd.Action != "CHECK"
	if mutation && paas.ValidateID("key", a.Key) != nil || !mutation && a.Key != "" {
		return none, ErrInvalidArgument
	}
	if cmd != nil && cmd.Action == "BIND" && u.config.SalesClosed {
		return none, ErrSalesClosed
	}
	v, r, err := u.observerTarget(ctx, roles, a)
	if err != nil {
		return none, err
	}
	if cmd != nil && cmd.Action == "BIND" {
		return u.bindDeliveryObserver(ctx, roles, store, a, v, r)
	}
	if r.Binding == nil {
		if cmd != nil {
			return none, ErrResourceVersionConflict
		}
		return v, nil
	}
	b := *r.Binding
	v.BindingID = string(b.ID)
	if cmd != nil && cmd.BindingID != v.BindingID {
		return none, ErrResourceVersionConflict
	}
	if cmd != nil && cmd.Action == "REVOKE" {
		if err = roles.RevokeDeploymentRole(ctx, port.DeploymentConsentRequest{Purpose: port.ObserveDelivery, Credential: a.Credential, Key: "obs-" + observerKey(a), SourceIP: a.SourceIP}, b); err != nil {
			return none, err
		}
		v.Status = "REVOKED"
		return v, nil
	}
	g, exists, err := store.DeliveryConsent(ctx, a.Reader.TenantID, v.BindingID)
	if err != nil {
		return none, err
	}
	if !exists || !g.permits(b, v.InstallationID, v.SourcePrincipalID) {
		if cmd != nil {
			return none, ErrResourceVersionConflict
		}
		v.Status = "INCOMPLETE"
		return v, nil
	}
	v.ProjectID = g.Project
	v.ExpiresAt = g.ExpiresAt.UTC().Format(time.RFC3339)
	if !g.active(b, time.Now()) {
		v.Status = "EXPIRED"
	}
	if cmd == nil {
		return v, nil
	}
	if cmd.ProjectID != g.Project || v.Status != "ACTIVE" {
		return none, ErrResourceVersionConflict
	}
	observation, err := u.observeDeployment(ctx, roles, g, a.Reader.RequestID, b.CreatedAt, g.ExpiresAt)
	if err != nil {
		return none, err
	}
	if observation.Generation != v.Generation || observation.ResourceVersion != v.ResourceVersion {
		return none, ErrResourceVersionConflict
	}
	v.Observation = &observation
	return v, nil
}

func (u *Usecase) bindDeliveryObserver(ctx context.Context, roles port.DeploymentRoleAuthority, store DeliveryConsentStore,
	a ObserverAccess, v paas.DeliveryObserver, r iam.WorkloadRoleBindingResolution) (paas.DeliveryObserver, error) {
	var none paas.DeliveryObserver
	cmd := a.Change
	if v.Generation != cmd.Generation || v.ResourceVersion != cmd.ResourceVersion || v.Template != *cmd.Template {
		return none, ErrResourceVersionConflict
	}
	expires, _ := time.Parse(time.RFC3339, cmd.ExpiresAt)
	now := time.Now()
	if !expires.After(now) || expires.After(now.Add(24*time.Hour)) {
		return none, ErrInvalidArgument
	}
	digest := observerKey(a)
	// A partially recorded or expired grant must be explicitly revoked.
	// A second project cannot adopt an existing role binding.
	if r.Binding != nil {
		g, found, err := store.DeliveryConsent(ctx, a.Reader.TenantID, string(r.Binding.ID))
		if err != nil {
			return none, err
		}
		if !found || !g.permits(*r.Binding, v.InstallationID, v.SourcePrincipalID) || !g.active(*r.Binding, now) ||
			g.KeyDigest != "sha256:"+digest || g.Project != cmd.ProjectID || !g.ExpiresAt.Equal(expires) ||
			g.Generation != cmd.Generation || g.Version != cmd.ResourceVersion {
			return none, ErrResourceVersionConflict
		}
	}
	b, err := roles.BindDeploymentRole(ctx, port.DeploymentConsentRequest{Purpose: port.ObserveDelivery, Credential: a.Credential, Key: "obs-" + digest, SourceIP: a.SourceIP}, r)
	if err != nil {
		return none, err
	}
	g := DeliveryConsent{
		Tenant: a.Reader.TenantID, Deployment: a.Deployment, BindingID: string(b.ID), RoleID: string(b.RoleID),
		TemplateDigest: v.Template.ContentDigest, Installation: v.InstallationID, Source: v.SourcePrincipalID,
		Project: cmd.ProjectID, ExpiresAt: expires, Generation: v.Generation, Version: v.ResourceVersion,
		KeyDigest: "sha256:" + digest,
	}
	if !g.permits(b, v.InstallationID, v.SourcePrincipalID) || !g.active(b, time.Now()) {
		return none, ErrResourceVersionConflict
	}
	if err = store.RegisterDeliveryConsent(ctx, g); err != nil {
		return none, err
	}
	// A successful IAM command can be a replay. Never return an old grant
	// after revocation, replacement, or a concurrent deployment change.
	result, current, err := u.observerTarget(ctx, roles, a)
	if err != nil {
		return none, err
	}
	if current.Binding == nil || *current.Binding != b || result.Generation != cmd.Generation ||
		result.ResourceVersion != cmd.ResourceVersion || !g.active(b, time.Now()) {
		return none, ErrResourceVersionConflict
	}
	result.BindingID = g.BindingID
	result.ProjectID = g.Project
	result.ExpiresAt = cmd.ExpiresAt
	return result, nil
}

func (g DeliveryConsent) matches(q paas.DeliveryProbe) bool {
	return g.Tenant == q.TenantID && g.Deployment == q.DeploymentID && g.BindingID == q.BindingID && g.Project == q.ProjectID &&
		g.Installation == q.InstallationID && g.Source == "service-devops" && g.Generation > 0 && g.Version > 0 &&
		paas.ValidateDigest("template", g.TemplateDigest) == nil && paas.ValidateDigest("consent", g.KeyDigest) == nil && paas.ValidateID("role", g.RoleID) == nil
}
func (g DeliveryConsent) allows(auth port.Authorization) bool {
	return port.ValidateAuthorization(auth) == nil && auth.TenantID == g.Tenant && auth.Subject.Type == paas.SubjectRole &&
		auth.Subject.ID == g.RoleID && auth.Subject.RoleSession != nil && auth.Subject.RoleSession.SourceServicePrincipalID == "service-paas"
}

// ProbeDelivery is reachable only from the dedicated, mutually authenticated
// DevOps service. Resolve the pinned grant in this installation and tenant.
// A new approval for the same deployment cannot satisfy a previous pairing.
func (u *Usecase) ProbeDelivery(ctx context.Context, roles port.DeploymentRoleAuthority, installation string, q paas.DeliveryProbe) (paas.DeliveryProof, error) {
	var none paas.DeliveryProof
	store, ok := u.repository.(DeliveryConsentStore)
	if !ok || roles == nil {
		return none, port.ErrAuthorizationUnavailable
	}
	if u.config.SalesClosed || !q.Valid(time.Now()) || q.InstallationID != installation {
		return none, port.ErrPermissionDenied
	}
	g, found, err := store.DeliveryConsent(ctx, q.TenantID, q.BindingID)
	if err != nil {
		return none, err
	}
	if !found || !g.matches(q) {
		return none, port.ErrPermissionDenied
	}
	observation, err := u.observeDeployment(ctx, roles, g, q.Correlation, g.ExpiresAt.Add(-24*time.Hour), q.Until)
	if err != nil {
		return none, err
	}
	proof := paas.DeliveryProof{RequestDigest: q.Digest(), Observation: observation, ExpiresAt: g.ExpiresAt}
	if !q.Accepts(proof, time.Now()) {
		return none, port.ErrPermissionDenied
	}
	return proof, nil
}

// An authorized console read cannot stand in for the independent role
// decision on the precise target.
func (u *Usecase) observeDeployment(ctx context.Context, roles port.DeploymentRoleAuthority, g DeliveryConsent, requestID string, start, until time.Time) (paas.DeliveryObservation, error) {
	var none paas.DeliveryObservation
	valid := func(now time.Time) bool {
		return ctx.Err() == nil && !now.Before(start) && now.Before(until) && now.Before(g.ExpiresAt)
	}
	b := port.DeploymentRoleScope{ID: iam.WorkloadRoleBindingID(g.BindingID), AccountID: iam.AccountID(g.Tenant), RoleID: iam.RoleID(g.RoleID), Workload: iam.ResourceReference{Kind: iam.ResourceDeployment, ID: string(g.Deployment)}}
	if !valid(time.Now()) {
		return none, port.ErrPermissionDenied
	}
	var observation paas.DeliveryObservation
	err := roles.WithDeploymentObserver(ctx, b, requestID, func(auth port.Authorization) error {
		if !g.allows(auth) || !valid(time.Now()) {
			return port.ErrPermissionDenied
		}
		d, err := u.GetDeployment(ctx, auth, g.Deployment)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if paas.ValidateDeployment(d) != nil || d.Metadata.Scope.TenantID != g.Tenant || d.Metadata.ID != g.Deployment ||
			!valid(now) {
			return port.ErrPermissionDenied
		}
		observation = paas.DeliveryObservation{
			Generation: d.Generation, ResourceVersion: d.Metadata.ResourceVersion, ObservedGeneration: d.Status.ObservedGeneration,
			Phase: d.Status.Phase, RevisionID: d.Spec.ApplicationRevisionID, ObservedRevisionID: d.Status.ObservedApplicationRevisionID,
			CheckedAt: now, DecisionID: auth.DecisionID,
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	if observation.DecisionID == "" || !valid(time.Now()) {
		return none, port.ErrPermissionDenied
	}
	return observation, nil
}
