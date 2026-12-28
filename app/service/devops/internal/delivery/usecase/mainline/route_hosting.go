package mainline

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

var ErrNoHostingProbe = errors.New("no new publication for hosting observation")

type HostingObserver interface {
	Probe(context.Context, paas.DeliveryProbe) (paas.DeliveryProof, error)
}

type HostingObservationStore interface {
	HostingPair(context.Context, domain.DeliveryRoute, iam.WorkloadRoleBinding) (string, error)
	PairHosting(context.Context, domain.DeliveryRoute, iam.WorkloadRoleBinding, string) error
	ClaimHosting(context.Context, ReadinessProof) (HostingOffer, error)
	RecordHosting(context.Context, HostingOffer, HostingEvidence) error
}

func HostingPermission(action iam.Action) bool {
	return action == iam.ActionDevOpsRouteHostingObserve || effectPurpose(action) != ""
}
func effectPurpose(action iam.Action) string {
	switch action {
	case iam.ActionDevOpsRouteHostingRelease:
		return paas.DeliveryRelease
	case iam.ActionDevOpsRouteHostingRollback:
		return paas.DeliveryRollback
	}
	return ""
}
func (l Ledger) pairedTarget(ctx context.Context, r domain.DeliveryRoute, b iam.WorkloadRoleBinding, a iam.Action) (string, *paas.DeliveryPermitScope, error) {
	if a == iam.ActionDevOpsRouteHostingObserve {
		target, err := l.HostingStore.HostingPair(ctx, r, b)
		return target, nil, err
	}
	v, err := l.Effects.EffectPair(ctx, r, a, b)
	return v.Target, v.Scope, err
}

// A pairing is a reference, not proof of authority. Only the deployment
// service can attest that the target still matches this exact authorization.
type HostingPermit struct {
	Binding iam.WorkloadRoleBinding   `json:"binding"`
	Target  string                    `json:"targetBindingId,omitempty"`
	Scope   *paas.DeliveryPermitScope `json:"targetScope,omitempty"`
}

func matchesPermit(r domain.DeliveryRoute, a iam.Action, s paas.DeliveryPermitScope, now time.Time) bool {
	e := r.Assignment.Enrollment
	d, t := e.Destination, e.Target
	if !r.Assignment.Command.Deploy || t == (domain.DeliveryTarget{}) || !s.Valid(effectPurpose(a)) ||
		s.ProjectID != string(d.ProjectID) || s.PipelineID != string(d.PipelineID) || string(s.ApplicationID) != string(t.Application) ||
		s.Component != t.Component || s.Repository != d.Repository || s.RegistryPin != d.RegistryPin ||
		s.Generation < t.Generation || s.ResourceVersion < t.Version || a == iam.ActionDevOpsRouteHostingRollback && s.SourceGeneration < t.Generation {
		return false
	}
	if now.IsZero() {
		return true
	}
	expires, _ := time.Parse(time.RFC3339, s.ExpiresAt)
	return now.Before(expires) && !expires.After(now.Add(24*time.Hour))
}
func (p HostingPermit) Valid(r domain.DeliveryRoute, a iam.Action, now time.Time) bool {
	b := p.Binding
	role, ok := port.WorkloadRole(a)
	id, err := r.ID()
	if !ok || effectPurpose(a) == "" || err != nil || iam.ValidateWorkloadRoleBinding(b) != nil || !role.Recognizes(b.Template) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) || b.AccountID != iam.AccountID(r.Pool.Tenant) ||
		!ValidHostingPair(b, p.Target) {
		return false
	}
	if b.Status == iam.WorkloadRoleBindingRevoked {
		return p.Scope == nil
	}
	return p.Scope != nil && matchesPermit(r, a, *p.Scope, now)
}

func (l Ledger) pairHosting(ctx context.Context, r domain.DeliveryRoute, b iam.WorkloadRoleBinding, target string, scope *paas.DeliveryPermitScope, purpose iam.Action) (RouteDelegationReceipt, error) {
	var err error
	if purpose == iam.ActionDevOpsRouteHostingObserve {
		err = l.HostingStore.PairHosting(ctx, r, b, target)
	} else {
		err = l.Effects.PairEffect(ctx, r, purpose, HostingPermit{b, target, scope})
	}
	if err != nil {
		return RouteDelegationReceipt{}, err
	}
	return RouteDelegationReceipt{Binding: b.ID, Workload: b.Workload.ID, Status: b.Status}, nil
}

// The immutable PUBLISHED receipt and the fresh, independent route
// attestation are separate inputs. Neither grants any mutation of PaaS.
type HostingOffer struct {
	Readiness     ReadinessProof
	Binding       iam.WorkloadRoleBinding
	TargetBinding string
	Publication   domain.SignedTransition
}

// Check the pair even on receipt replay. Only revocation can clear the
// target. A binding reference never gives the route a role in PaaS.
func ValidHostingPair(source iam.WorkloadRoleBinding, target string) bool {
	return poolReference(string(source.ID), "wrb-") &&
		((source.Status == iam.WorkloadRoleBindingRevoked && target == "") ||
			(source.Status == iam.WorkloadRoleBindingActive && poolReference(target, "wrb-") && target != string(source.ID)))
}

func (o HostingOffer) Valid(now time.Time) bool {
	p, s := o.Readiness, o.Publication
	a := p.Claim.Route.Assignment
	v := s.Change.Artifact
	if !p.Valid(now) || !validTaskRole(p, iam.ActionDevOpsRouteHostingObserve, o.Binding) ||
		!ValidHostingPair(o.Binding, o.TargetBinding) ||
		!a.Command.Deploy || s.Change.Phase != domain.Published || s.Change.Expected == 0 || s.Change.Expected >= devops.MaximumContractInteger ||
		devops.ValidateDigest("task", s.Change.Task) != nil || s.Change.Build != nil || s.Change.BuildScope != "" || s.Change.Handoff != (domain.Handoff{}) ||
		s.Change.Inventory == nil || s.Change.Inventory.Validate() != nil || v == nil || s.Verify(a.Enrollment) != nil {
		return false
	}
	id, err := v.CommandID()
	return err == nil && id == v.ID && v.RunID == s.Change.RunID && v.MergeCommit == s.Change.Commit && v.Destination == a.Enrollment.Destination &&
		v.BindingDigest == p.Claim.Route.BindingDigest && devops.ValidateDigest("manifest", v.ManifestDigest) == nil
}

func (o HostingOffer) decisionKey(installation, stage string) string {
	p := o.Readiness
	raw, _ := json.Marshal([]any{"matrix.devops.hosting-probe.v1", installation, o.Binding.ID, o.TargetBinding,
		p.Claim.Generation, p.Claim.PoolGeneration, p.Challenge.Workload, p.Challenge.Nonce, p.Report.Signature, o.Publication.Signature, stage})
	return domain.ContentDigest(raw)
}
func (o HostingOffer) probe(installation string) paas.DeliveryProbe {
	p := o.Readiness
	e := p.Claim.Route.Assignment.Enrollment
	return paas.DeliveryProbe{InstallationID: installation, TenantID: paas.TenantID(p.Claim.Route.Pool.Tenant), ProjectID: string(e.Destination.ProjectID),
		DeploymentID: paas.ResourceID(e.Target.Deployment), BindingID: o.TargetBinding, Correlation: "slot-" + o.decisionKey(installation, "dispatch")[7:],
		Until: p.Report.ObservedAt.Add(5 * time.Second)}
}

type HostingEvidence struct {
	Request          paas.DeliveryProbe
	Proof            paas.DeliveryProof
	Dispatch, Commit iam.AuthorizationDecision
}

func (o HostingOffer) Accepts(e HostingEvidence, now time.Time) bool {
	const action = iam.ActionDevOpsRouteHostingObserve
	id := e.Request.InstallationID
	return o.Valid(now) && e.Request == o.probe(id) && e.Request.Accepts(e.Proof, now) &&
		e.Dispatch.ID != e.Commit.ID && e.Dispatch.CorrelationID == e.Request.Correlation &&
		acceptsTaskDecision(o.Binding, action, o.decisionKey(id, "dispatch"), e.Dispatch, now) &&
		acceptsTaskDecision(o.Binding, action, o.decisionKey(id, "commit"), e.Commit, now) &&
		e.Dispatch.Subject.RoleSession.SessionID != e.Commit.Subject.RoleSession.SessionID
}

func (l Ledger) observeHosting(ctx context.Context, p ReadinessProof) error {
	const action = iam.ActionDevOpsRouteHostingObserve
	if l.SalesClosed || l.Delegations == nil || l.Hosting == nil || l.HostingStore == nil || !p.Valid(time.Now()) ||
		devops.ValidateID("installationId", l.Installation) != nil {
		return domain.ErrPublicationDenied
	}
	o, err := l.HostingStore.ClaimHosting(ctx, p)
	if err != nil {
		return err
	}
	if o.Readiness.Challenge != p.Challenge || o.Readiness.Report != p.Report || !o.Valid(time.Now()) {
		return ErrStale
	}
	e := HostingEvidence{Request: o.probe(l.Installation)}
	ctx, cancel := context.WithDeadline(ctx, e.Request.Until)
	defer cancel()
	key := o.decisionKey(l.Installation, "dispatch")
	e.Dispatch, err = l.Delegations.AuthorizeTask(ctx, o.Binding, action, key)
	if err != nil {
		return err
	}
	now := time.Now()
	if ctx.Err() != nil || !o.Valid(now) || !e.Request.Valid(now) || !acceptsTaskDecision(o.Binding, action, key, e.Dispatch, now) {
		return domain.ErrPublicationDenied
	}
	e.Proof, err = l.Hosting.Probe(ctx, e.Request)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || !e.Request.Accepts(e.Proof, time.Now()) {
		return ErrStale
	}
	e.Commit, err = l.Delegations.AuthorizeTask(ctx, o.Binding, action, o.decisionKey(l.Installation, "commit"))
	if err != nil {
		return err
	}
	if ctx.Err() != nil || !o.Accepts(e, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return l.HostingStore.RecordHosting(ctx, o, e)
}
