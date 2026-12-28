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
)

// Only the executor signs. Only the DevOps service holds the private
// transport identity. Neither party can choose a different destination.
type HostingSigner interface {
	Configured(string) bool
	SignHosting(context.Context, domain.HostingSignature) (domain.SignedTransition, error)
}
type HostingWriter interface {
	Deliver(context.Context, paas.DeliveryEffect) (paas.DeliveryReceipt, bool, error)
}
type HostingEffectStore interface {
	EffectPair(context.Context, domain.DeliveryRoute, iam.Action, iam.WorkloadRoleBinding) (HostingPermit, error)
	PairEffect(context.Context, domain.DeliveryRoute, iam.Action, HostingPermit) error
	PendingEffect(context.Context, ReadinessProof, string) (EffectOffer, error)
	ConfirmEffect(context.Context, EffectOffer, iam.AuthorizationDecision) error
	CommitEffect(context.Context, EffectOffer, EffectEvidence) error
}

var ErrNoEffect = errors.New("no eligible hosting handoff")

func (l Ledger) effectConfigured(p domain.PoolWorkload) bool {
	id, err := p.ID()
	return err == nil && l.routeConfigured(p) && l.Hosting != nil && l.Writer != nil && l.Signer != nil && l.Signer.Configured(id) && l.Effects != nil && devops.ValidateID("installationId", l.Installation) == nil
}

// Frozen before dispatch. Renewals, correlation IDs and short-lived read
// sessions may change. They must never change the operation identity.
type HostingOrder struct {
	Installation string        `json:"installation"`
	Route        string        `json:"route"`
	Assignment   uint64        `json:"assignmentVersion"`
	Action       iam.Action    `json:"action"`
	Permit       HostingPermit `json:"permit"`
	Gate         string        `json:"gate"`
	Publication  string        `json:"publication"`
	Prior        string        `json:"prior,omitempty"`
}

func (o HostingOrder) Digest() string {
	raw, _ := json.Marshal([]any{"matrix.devops.hosting-intent.v1", o})
	return domain.ContentDigest(raw)
}
func (o HostingOrder) Handoff() domain.Handoff {
	s := o.Permit.Scope
	h := domain.Handoff{Expected: s.ResourceVersion, Generation: s.Generation + 1, Previous: devops.ResourceID(s.RevisionID), SourceGeneration: s.Generation}
	if o.Action == iam.ActionDevOpsRouteHostingRollback {
		h.Previous = devops.ResourceID(s.SourceRevisionID)
		h.SourceGeneration = s.SourceGeneration
	}
	return h
}

// Reuse the project gate, including a freshly verified requirements plan.
// A route permit is not approval. An unmanaged line may only deploy a
// publication confirmed after its grant, never a historical backfill.
func DeploymentGate(ctx context.Context, t Transaction, r domain.DeliveryRoute, d domain.Delivery, p HostingPermit, confirmed, now time.Time) (string, error) {
	e := r.Assignment.Enrollment
	f, _, err := currentRelease(ctx, t, r.Pool.Tenant, e.Destination.ProjectID, "")
	if err != nil {
		return "", err
	}
	if p.Scope == nil || d.Phase != domain.Published || d.Artifact == nil {
		return "", ErrNoEffect
	}
	if !f.Controls(r.Assignment.Pipeline) {
		if confirmed.Before(p.Binding.CreatedAt) {
			return "", ErrNoEffect
		}
		return domain.ContentDigest([]byte("matrix.devops.continuous-release.v1")), nil
	}
	h := HostingOrder{Action: iam.ActionDevOpsRouteHostingRelease, Permit: p}.Handoff()
	if !f.AllowsDeployment(e, d, h, now) || f.Enforced && f.ReviewDecision == "" {
		return "", ErrNoEffect
	}
	raw, _ := json.Marshal([]any{"matrix.devops.release-gate.v1", f.Project, f.Version, f.Digest, f.ApprovedBy, f.ReviewDecision, f.Enforced, f.Expires})
	return domain.ContentDigest(raw), nil
}

type EffectOffer struct {
	Readiness  ReadinessProof
	Reader     iam.WorkloadRoleBinding
	ReadTarget string
	Order      HostingOrder
	Request    domain.HostingSignature
	CanApply   bool
}

func (o EffectOffer) statement() domain.Transition {
	q := o.Request
	phase := domain.Deploying
	v := q.Publication.Change.Expected + 1
	if o.Order.Action == iam.ActionDevOpsRouteHostingRollback {
		phase = domain.RollingBack
		v += 2
	}
	return domain.Transition{Phase: phase, RunID: q.Candidate.RunID, Commit: q.Candidate.Commit, Expected: v, Handoff: o.Order.Handoff(), HostingIntent: o.Order.Digest()}
}
func (o EffectOffer) Valid(now time.Time) bool {
	a, p, q := o.Order, o.Readiness, o.Request
	r := p.Claim.Route
	if !p.Valid(now) || !validTaskRole(p, iam.ActionDevOpsRouteHostingObserve, o.Reader) || !ValidHostingPair(o.Reader, o.ReadTarget) ||
		!a.Permit.Valid(r, a.Action, time.Time{}) || a.Permit.Scope == nil || a.Permit.Target == o.ReadTarget || a.Permit.Binding.ID == o.Reader.ID ||
		a.Route != p.Challenge.Workload || a.Assignment != r.Assignment.Version || devops.ValidateID("installation", a.Installation) != nil || devops.ValidateDigest("gate", a.Gate) != nil ||
		a.Publication != q.Publication.Signature || q.Challenge != p.Challenge || q.Proof != p.Report || q.PoolVersion != p.Claim.PoolVersion ||
		(a.Action == iam.ActionDevOpsRouteHostingRollback) != (q.Deployment != nil) {
		return false
	}
	if q.Deployment != nil {
		s, h := a.Permit.Scope, q.Deployment.Change.Handoff
		if a.Prior != q.Deployment.Signature || string(h.Revision) != string(s.RevisionID) || h.Generation != s.Generation || h.Observed != s.ResourceVersion ||
			string(h.Previous) != string(s.SourceRevisionID) || h.SourceGeneration != s.SourceGeneration {
			return false
		}
	} else if a.Prior != "" {
		return false
	}
	if q.Started != nil && (q.Started.Change != o.statement() || q.Started.Verify(r.Assignment.Enrollment) != nil) {
		return false
	}
	q.Started = nil
	q.Statement = o.statement()
	return q.Valid(r, now)
}
func (o EffectOffer) writable(now time.Time) bool {
	return o.CanApply && o.Valid(now) && o.Order.Permit.Valid(o.Readiness.Claim.Route, o.Order.Action, now)
}
func (o EffectOffer) key(stage string) string {
	raw, _ := json.Marshal([]any{"matrix.devops.hosting-step.v1", o.Order.Digest(), o.Reader.ID, o.ReadTarget, o.Readiness.Challenge.Nonce, o.Readiness.Report.Signature, stage})
	return domain.ContentDigest(raw)
}
func (o EffectOffer) access(stage string) (iam.WorkloadRoleBinding, iam.Action) {
	if stage == "start" || stage == "dispatch" {
		return o.Order.Permit.Binding, o.Order.Action
	}
	return o.Reader, iam.ActionDevOpsRouteHostingObserve
}
func (o EffectOffer) authorized(stage string, d iam.AuthorizationDecision, now time.Time) bool {
	b, a := o.access(stage)
	return acceptsTaskDecision(b, a, o.key(stage), d, now)
}
func (l Ledger) effectDecision(ctx context.Context, o EffectOffer, stage string) (iam.AuthorizationDecision, error) {
	b, a := o.access(stage)
	d, err := l.Delegations.AuthorizeTask(ctx, b, a, o.key(stage))
	if err != nil {
		return d, err
	}
	if ctx.Err() != nil || !o.authorized(stage, d, time.Now()) {
		return d, domain.ErrPublicationDenied
	}
	return d, nil
}
func (o EffectOffer) probe(stage string) paas.DeliveryProbe {
	r := o.Readiness.Claim.Route
	return paas.DeliveryProbe{InstallationID: o.Order.Installation, TenantID: paas.TenantID(r.Pool.Tenant), ProjectID: o.Order.Permit.Scope.ProjectID,
		DeploymentID: paas.ResourceID(r.Assignment.Enrollment.Target.Deployment), BindingID: o.ReadTarget, Correlation: "slot-" + o.key(stage)[7:], Until: o.Readiness.Report.ObservedAt.Add(5 * time.Second)}
}
func (o EffectOffer) EvidenceProbe() paas.DeliveryProbe { return o.probe("observe") }
func (o EffectOffer) LookupProbe() paas.DeliveryProbe   { return o.probe("lookup") }

func (o EffectOffer) command(mode string) paas.DeliveryEffect {
	p := o.Order.Permit
	stage := "lookup"
	if mode == "APPLY" {
		stage = "dispatch"
	}
	q := paas.DeliveryEffect{Probe: o.probe(stage), Mode: mode, Intent: o.Order.Digest(), Purpose: effectPurpose(o.Order.Action), BindingID: p.Target, Scope: *p.Scope}
	if q.Purpose == paas.DeliveryRelease {
		v := o.Request.Publication.Change.Artifact
		q.Release = &paas.ReleaseArtifactRequest{ApplicationID: p.Scope.ApplicationID, Component: p.Scope.Component, ExpectedGeneration: p.Scope.Generation, ArtifactID: paas.ResourceID(v.ID), Repository: v.Destination.Repository, ManifestDigest: v.ManifestDigest, RegistryPin: v.Destination.RegistryPin, MergeCommit: v.MergeCommit}
	}
	return q
}

type EffectEvidence struct {
	Probe                paas.DeliveryProof
	Lookup, Read, Commit iam.AuthorizationDecision
	Operation            paas.DeliveryReceipt
	Signed               domain.SignedTransition
}

func (o EffectOffer) signing(e EffectEvidence, now time.Time) (domain.HostingSignature, error) {
	q := o.Request
	if !o.Valid(now) || !o.authorized("observe", e.Read, now) || !o.probe("observe").Accepts(e.Probe, now) {
		return q, ErrStale
	}
	v := e.Probe.Observation
	q.Statement = o.statement()
	h := &q.Statement.Handoff
	if q.Started == nil {
		s := o.Order.Permit.Scope
		if !o.writable(now) || e.Operation != (paas.DeliveryReceipt{}) || v.Generation != s.Generation || v.RevisionID != s.RevisionID || v.ResourceVersion != s.ResourceVersion ||
			v.Phase != paas.DeploymentReady && (o.Order.Action != iam.ActionDevOpsRouteHostingRollback || v.Phase != paas.DeploymentFailed) {
			return q, ErrStale
		}
	} else {
		op := e.Operation
		if !o.authorized("lookup", e.Lookup, now) || e.Lookup.ID == e.Read.ID ||
			e.Lookup.Subject.RoleSession.SessionID == e.Read.Subject.RoleSession.SessionID || !o.command("LOOKUP").Accepts(op, now) || op.Generation != v.Generation || op.RevisionID != v.RevisionID || v.ResourceVersion <= h.Expected {
			return q, ErrStale
		}
		ok, fail := domain.Deployed, domain.DeployFailed
		if q.Deployment != nil {
			ok, fail = domain.RolledBack, domain.RollbackFailed
		}
		switch op.State {
		case paas.OperationSucceeded:
			if v.Phase != paas.DeploymentReady || v.ObservedGeneration != v.Generation || v.ObservedRevisionID != v.RevisionID {
				return q, ErrStale
			}
			q.Statement.Phase = ok
		case paas.OperationFailed, paas.OperationCancelled, paas.OperationManualIntervention:
			if v.Phase != paas.DeploymentFailed {
				return q, ErrStale
			}
			q.Statement.Phase = fail
		default:
			return q, ErrNoEffect
		}
		h.Operation, h.Revision, h.Observed = devops.ResourceID(op.OperationID), devops.ResourceID(op.RevisionID), v.ResourceVersion
		q.Statement.Expected++
	}
	if !q.Valid(o.Readiness.Claim.Route, now) {
		return q, ErrStale
	}
	return q, nil
}
func (o EffectOffer) Accepts(e EffectEvidence, now time.Time) bool {
	q, err := o.signing(e, now)
	stage := "complete"
	if q.Started == nil {
		stage = "start"
	}
	return err == nil && e.Signed.Change == q.Statement && e.Signed.Verify(q.Challenge.Assignment.Enrollment) == nil &&
		o.authorized(stage, e.Commit, now) && e.Read.ID != e.Commit.ID && e.Read.Subject.RoleSession.SessionID != e.Commit.Subject.RoleSession.SessionID &&
		(q.Started == nil || e.Lookup.ID != e.Commit.ID && e.Lookup.Subject.RoleSession.SessionID != e.Commit.Subject.RoleSession.SessionID)
}
func (o EffectOffer) AllowsDispatch(d iam.AuthorizationDecision, now time.Time) bool {
	return o.Request.Started != nil && o.writable(now) && o.authorized("dispatch", d, now)
}

// A fresh dispatch is always preceded by a signed, committed intent.
// Recovery can reconcile the original effect after both write grants
// have gone away. No network call holds a database transaction open.
func (l Ledger) advanceEffect(ctx context.Context, p ReadinessProof) error {
	if !p.Valid(time.Now()) || l.Delegations == nil || !l.effectConfigured(p.Claim.Route.Pool) {
		return domain.ErrPublicationDenied
	}
	o, err := l.Effects.PendingEffect(ctx, p, l.Installation)
	if err != nil {
		return err
	}
	if o.Readiness.Challenge != p.Challenge || o.Readiness.Report != p.Report || o.Order.Installation != l.Installation || !o.Valid(time.Now()) {
		return ErrStale
	}
	ctx, cancel := context.WithDeadline(ctx, o.probe("observe").Until)
	defer cancel()
	var e EffectEvidence
	if o.Request.Started != nil {
		if e.Lookup, err = l.effectDecision(ctx, o, "lookup"); err != nil {
			return err
		}
		lookup := o.command("LOOKUP")
		op, found, err := l.Writer.Deliver(ctx, lookup)
		if err != nil {
			return err
		}
		if !found {
			if op != (paas.DeliveryReceipt{RequestDigest: lookup.Digest()}) || !lookup.Valid(time.Now()) {
				return ErrStale
			}
			return l.applyEffect(ctx, o)
		}
		if !lookup.Accepts(op, time.Now()) {
			return ErrStale
		}
		if op.State != paas.OperationSucceeded && op.State != paas.OperationFailed && op.State != paas.OperationCancelled && op.State != paas.OperationManualIntervention {
			return nil
		}
		e.Operation = op
	} else if l.SalesClosed || !o.writable(time.Now()) {
		return ErrNoEffect
	}
	if e.Read, err = l.effectDecision(ctx, o, "observe"); err != nil {
		return err
	}
	if e.Probe, err = l.Hosting.Probe(ctx, o.probe("observe")); err != nil {
		return err
	}
	q, err := o.signing(e, time.Now())
	if err != nil {
		return err
	}
	if e.Signed, err = l.Signer.SignHosting(ctx, q); err != nil {
		return err
	}
	stage := "complete"
	if q.Started == nil {
		stage = "start"
	}
	if e.Commit, err = l.effectDecision(ctx, o, stage); err != nil {
		return err
	}
	if !o.Accepts(e, time.Now()) || ctx.Err() != nil {
		return ErrStale
	}
	if err = l.Effects.CommitEffect(ctx, o, e); err != nil || q.Started != nil {
		return err
	}
	o.Request.Started = &e.Signed
	return l.applyEffect(ctx, o)
}
func (l Ledger) applyEffect(ctx context.Context, o EffectOffer) error {
	if l.SalesClosed || !o.writable(time.Now()) {
		return domain.ErrPublicationDenied
	}
	if _, err := l.effectDecision(ctx, o, "read-before-write"); err != nil {
		return err
	}
	d, err := l.effectDecision(ctx, o, "dispatch")
	if err != nil {
		return err
	}
	if err = l.Effects.ConfirmEffect(ctx, o, d); err != nil {
		return err
	}
	q := o.command("APPLY")
	if !o.AllowsDispatch(d, time.Now()) || !q.Valid(time.Now()) || ctx.Err() != nil {
		return ErrStale
	}
	v, found, err := l.Writer.Deliver(ctx, q)
	if err != nil {
		return err
	}
	if !found || !q.Accepts(v, time.Now()) {
		return ErrStale
	}
	// Acceptance says nothing about convergence. A subsequent renewal
	// must independently retrieve the operation and inspect the target.
	return nil
}
