package mainline

import (
	"context"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// ApplicationHosting is the authority for generations, revisions and operations.
// The delivery use case never receives a Docker socket or registry read grant.
type ApplicationHosting interface {
	Deployment(context.Context, paas.ResourceID) (paas.Deployment, error)
	Revision(context.Context, paas.ResourceID) (paas.ApplicationRevision, error)
	Operation(context.Context, paas.OperationID) (paas.Operation, error)
	Release(context.Context, paas.ResourceID, paas.ReleaseArtifactRequest, uint64, string) (paas.Operation, error)
	Rollback(context.Context, paas.ResourceID, paas.RollbackDeploymentRequest, uint64, string) (paas.Operation, error)
}

// ReconcileHosting persists the intent before the first external effect and
// requires an observed PaaS generation before acknowledging delivery.
func ReconcileHosting(ctx context.Context, api ApplicationHosting, g domain.Enrollment, d domain.Delivery, state Timeline, rollback bool, save func(domain.DeliveryPhase, domain.Handoff) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	target := g.Target
	tenant := paas.TenantID(g.Destination.Scope.TenantID)
	v := d.Artifact
	if target == (domain.DeliveryTarget{}) || v == nil || v.Destination != g.Destination || v.RunID != d.Candidate.RunID ||
		v.MergeCommit != d.Candidate.Commit || v.InputDigest != d.Candidate.Input || v.BindingDigest != d.Candidate.Binding ||
		devops.ValidateDigest("manifestDigest", v.ManifestDigest) != nil {
		return ErrEvidence
	}
	id, err := v.CommandID()
	if err != nil || id != v.ID {
		return ErrEvidence
	}
	deploymentID := paas.ResourceID(target.Deployment)
	deployment := func() (paas.Deployment, error) {
		v, err := api.Deployment(ctx, deploymentID)
		if err != nil {
			return v, err
		}
		if paas.ValidateDeployment(v) != nil || v.Metadata.Scope.TenantID != tenant || string(v.Metadata.ID) != string(target.Deployment) {
			return v, ErrEvidence
		}
		return v, nil
	}
	h := d.Handoff
	switch d.Phase {
	case domain.Published:
		if rollback {
			return domain.ErrPublicationDenied
		}
		current, err := deployment()
		if err != nil {
			return err
		}
		expected, version := target.Generation, target.Version
		for _, other := range state.Deliveries {
			if other.Phase == domain.Deployed || other.Phase == domain.RolledBack {
				if other.Handoff.Generation > expected {
					expected, version = other.Handoff.Generation, other.Handoff.Observed
				}
			}
		}
		if current.Generation != expected || current.Metadata.ResourceVersion != version || current.Status.ObservedGeneration != expected ||
			current.Status.ObservedApplicationRevisionID != current.Spec.ApplicationRevisionID || current.Status.Phase != paas.DeploymentReady {
			return ErrStale
		}
		h = domain.Handoff{SourceGeneration: current.Generation, Expected: version, Generation: expected + 1, Previous: devops.ResourceID(current.Spec.ApplicationRevisionID)}
		if err := save(domain.Deploying, h); err != nil {
			return err
		}
	case domain.Deployed, domain.DeployFailed:
		if !rollback {
			return nil
		}
		h = domain.Handoff{SourceGeneration: h.SourceGeneration, Expected: h.Observed, Generation: h.Generation + 1, Previous: h.Previous}
		if err := save(domain.RollingBack, h); err != nil {
			return err
		}
	case domain.Deploying:
		if rollback {
			return domain.ErrPublicationDenied
		}
	case domain.RollingBack:
		rollback = true
	default:
		if rollback && d.Phase != domain.RolledBack {
			return domain.ErrPublicationDenied
		}
		return nil
	}
	// A lost response reuses the same precondition, command and key.
	key := func(action paas.OperationAction, command any) string {
		raw, _ := json.Marshal([]any{"matrix.delivery.v1", v.ID, target.Deployment, h, action, command})
		return domain.ContentDigest(raw)
	}
	action, success, failure := paas.OperationUpdate, domain.Deployed, domain.DeployFailed
	var op paas.Operation
	if rollback {
		action, success, failure = paas.OperationRollback, domain.RolledBack, domain.RollbackFailed
		command := paas.RollbackDeploymentRequest{SourceGeneration: h.SourceGeneration}
		op, err = api.Rollback(ctx, deploymentID, command, h.Expected, key(action, command))
	} else {
		command := paas.ReleaseArtifactRequest{ApplicationID: paas.ResourceID(target.Application), Component: target.Component, ExpectedGeneration: h.SourceGeneration,
			ArtifactID: paas.ResourceID(v.ID), Repository: v.Destination.Repository, ManifestDigest: v.ManifestDigest, RegistryPin: v.Destination.RegistryPin, MergeCommit: v.MergeCommit}
		op, err = api.Release(ctx, deploymentID, command, h.Expected, key(action, command))
	}
	if err != nil {
		return err
	}
	opID := op.ID
	for wait := time.Second; ; wait = min(wait*2, 8*time.Second) {
		if paas.ValidateOperation(op) != nil || op.Action != action || op.ID != opID || op.Scope.TenantID != tenant ||
			op.Target.Kind != "Deployment" || op.Target.ID != paas.ResourceID(target.Deployment) {
			return ErrEvidence
		}
		if op.State == paas.OperationSucceeded || op.State == paas.OperationFailed || op.State == paas.OperationCancelled || op.State == paas.OperationManualIntervention {
			break
		}
		select {
		case <-ctx.Done():
			return ErrStale
		case <-time.After(wait):
		}
		op, err = api.Operation(ctx, opID)
		if err != nil {
			return err
		}
	}
	actual, err := deployment()
	if err != nil {
		return err
	}
	if actual.Generation != h.Generation || actual.Status.CurrentOperationID != op.ID {
		return ErrStale
	}
	h.Revision = devops.ResourceID(actual.Spec.ApplicationRevisionID)
	h.Observed = actual.Metadata.ResourceVersion
	h.Operation = devops.ResourceID(opID)
	if op.State != paas.OperationSucceeded {
		return save(failure, h)
	}
	if actual.Status.ObservedGeneration != h.Generation || actual.Status.Phase != paas.DeploymentReady ||
		actual.Status.ObservedApplicationRevisionID != actual.Spec.ApplicationRevisionID {
		return ErrStale
	}
	if rollback {
		if h.Revision != h.Previous {
			return ErrEvidence
		}
	} else {
		revision, err := api.Revision(ctx, paas.ResourceID(h.Revision))
		if err != nil {
			return err
		}
		if paas.ValidateApplicationRevision(revision) != nil || revision.Metadata.Scope != actual.Metadata.Scope || revision.Metadata.ID != actual.Spec.ApplicationRevisionID ||
			revision.Spec.ApplicationID != paas.ResourceID(target.Application) {
			return ErrEvidence
		}
		matched := false
		for _, c := range revision.Spec.Components {
			if c.Name == target.Component && c.Artifact.Kind == paas.ArtifactOCIImage && c.Artifact.Digest == v.ManifestDigest {
				matched = true
			}
		}
		if !matched {
			return ErrEvidence
		}
	}
	return save(success, h)
}
