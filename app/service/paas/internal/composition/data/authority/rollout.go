package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"

	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
)

func (c *Current) exact(ctx context.Context, id string) (paas.Deployment, error) {
	var d paas.Deployment
	if !domain.ID(id) || !c.get(ctx, "deployments/"+id, &d) || string(d.Metadata.Scope.TenantID) != c.identity.TenantID || string(d.Metadata.ID) != id {
		return d, domain.Unavailable
	}
	return d, nil
}

// InspectTarget uses the operator's credential for the application and the
// authorized deployment projection. No lookup by a display name is valid.
func (c *Current) InspectTarget(ctx context.Context, n domain.Node) (domain.ImpactTarget, error) {
	var fail domain.ImpactTarget
	var app paas.Application
	var target paas.DeploymentReleaseImpact
	h := n.Hosting
	if h == nil || !domain.ID(h.Application) || !domain.ID(h.Deployment) ||
		!c.get(ctx, "applications/"+h.Application, &app) || string(app.Metadata.ID) != h.Application ||
		string(app.Metadata.Scope.TenantID) != c.identity.TenantID ||
		!c.get(ctx, "deployments/"+h.Deployment+"/release-impact", &target) ||
		target.TenantID != app.Metadata.Scope.TenantID || target.ApplicationID != app.Metadata.ID ||
		string(target.DeploymentID) != h.Deployment {
		return fail, domain.Unavailable
	}
	if target.Generation != h.Generation || string(target.RevisionID) != h.Revision ||
		target.Health == "HEALTHY" && (target.Phase != paas.DeploymentReady || target.ObservedGeneration != target.Generation ||
			target.ObservedRevisionID != target.RevisionID || target.DesiredState != paas.DeploymentDesiredRunning) {
		return fail, domain.Replan
	}
	for _, component := range target.Components {
		if component.ArtifactDigest == n.Artifact {
			return domain.ImpactTarget{Unit: n.Key, Application: h.Application, Deployment: h.Deployment, Revision: h.Revision, Generation: h.Generation,
				ResourceVersion: target.ResourceVersion, Phase: string(target.Phase), Health: target.Health, ObservedAt: target.ObservedAt, Digest: target.Digest}, nil
		}
	}
	return fail, domain.Replan
}

// Verify the immutable candidate belongs to the same application. A rollout
// cannot smuggle in a different component, binding, resource limit or endpoint.
func (c *Current) Candidate(ctx context.Context, n domain.Node, s domain.Step) error {
	if !c.CanBindDeployment(ctx, s.Deployment) {
		return domain.Unavailable
	}
	revision := func(id string) (paas.ApplicationRevisionSpec, bool) {
		var v paas.ApplicationRevision
		ok := c.get(ctx, "application-revisions/"+id, &v) && string(v.Metadata.ID) == id && string(v.Metadata.Scope.TenantID) == c.identity.TenantID && string(v.Spec.ApplicationID) == n.Hosting.Application
		return v.Spec, ok
	}
	before, ok := revision(s.PreviousRevision)
	if !ok {
		return domain.Unavailable
	}
	after, ok := revision(s.Revision)
	if !ok {
		return domain.Unavailable
	}
	changed := 0
	if len(before.Components) != len(after.Components) {
		return domain.Replan
	}
	for i, v := range before.Components {
		next := after.Components[i]
		if v.Artifact != next.Artifact {
			if v.Artifact.Digest != s.PreviousArtifact || next.Artifact.Digest != s.Artifact || next.Artifact.Kind != paas.ArtifactOCIImage {
				return domain.Replan
			}
			changed++
			v.Artifact = next.Artifact
		}
		if !reflect.DeepEqual(v, next) {
			return domain.Replan
		}
	}
	if changed != 1 {
		return domain.Replan
	}
	_, err := c.Fence(ctx, n, s, false)
	return err
}

func (c *Current) Fence(ctx context.Context, n domain.Node, s domain.Step, undo bool) (uint64, error) {
	d, err := c.exact(ctx, s.Deployment)
	if err != nil {
		return 0, err
	}
	generation, revision := s.Generation, s.PreviousRevision
	if undo {
		generation++
		revision = s.Revision
		if !c.ownsGeneration(ctx, s.Deployment, generation, s.Apply.Operation, revision) {
			return 0, domain.Conflict
		}
	} else {
		live, err := c.deployment(ctx, n)
		if err != nil {
			return 0, err
		}
		if live.Health != "HEALTHY" || live.Generation != generation || live.Revision != revision {
			return 0, domain.Replan
		}
	}
	if d.Generation != generation || string(d.Spec.ApplicationRevisionID) != revision || d.Spec.DesiredState != paas.DeploymentDesiredRunning || d.Metadata.ResourceVersion == 0 {
		return 0, domain.Replan
	}
	return d.Metadata.ResourceVersion, nil
}
func (c *Current) generation(ctx context.Context, id string, g uint64) (paas.DeploymentGeneration, bool) {
	var v paas.DeploymentGeneration
	returnValue := c.get(ctx, fmt.Sprintf("deployments/%s/generations/%d", id, g), &v) && string(v.Scope.TenantID) == c.identity.TenantID && string(v.DeploymentID) == id && v.Generation == g
	return v, returnValue
}
func (c *Current) ownsGeneration(ctx context.Context, id string, g uint64, op, revision string) bool {
	v, ok := c.generation(ctx, id, g)
	return ok && string(v.CreatedByOperationID) == op && string(v.Spec.ApplicationRevisionID) == revision
}
func (c *Current) matches(o paas.Operation, s domain.Step, undo bool) bool {
	action := paas.OperationUpdate
	if undo {
		action = paas.OperationRollback
	}
	return domain.ID(string(o.ID)) && string(o.Scope.TenantID) == c.identity.TenantID && o.RequestedBy.Equal(c.identity.Subject) && o.Target.Kind == "Deployment" && string(o.Target.ID) == s.Deployment && o.Action == action
}
func (c *Current) Submit(ctx context.Context, s domain.Step, undo bool, key string) (string, error) {
	method, path := http.MethodPut, "deployments/"+s.Deployment
	version := s.Apply.Version
	var body any
	if undo {
		version = s.Restore.Version
		method = http.MethodPost
		path += "/rollback"
		body = paas.RollbackDeploymentRequest{SourceGeneration: s.Generation}
	} else {
		current, ok := c.generation(ctx, s.Deployment, s.Generation)
		if !ok || string(current.Spec.ApplicationRevisionID) != s.PreviousRevision {
			return "", domain.Unavailable
		}
		current.Spec.ApplicationRevisionID = paas.ResourceID(s.Revision)
		body = current.Spec
	}
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var o paas.Operation
	status := c.exchange(ctx, method, path, version, key, bytes.NewReader(b), &o)
	if status == 412 || status == 400 || status == 422 {
		return "", domain.Replan
	}
	if (status != 200 && status != 202) || !c.matches(o, s, undo) {
		return "", domain.Unavailable
	}
	return string(o.ID), nil
}

func (c *Current) Observe(ctx context.Context, n domain.Node, s domain.Step, undo bool) (string, error) {
	id, revision, g := s.Apply.Operation, s.Revision, s.Generation+1
	if undo {
		id, revision, g = s.Restore.Operation, s.PreviousRevision, g+1
	}
	var op paas.Operation
	if !domain.ID(id) || !c.get(ctx, "operations/"+id, &op) || string(op.ID) != id || !c.matches(op, s, undo) {
		return "", domain.Unavailable
	}
	if op.State != paas.OperationSucceeded && op.State != paas.OperationFailed && op.State != paas.OperationCancelled {
		return "", nil
	}
	if !c.ownsGeneration(ctx, s.Deployment, g, id, revision) {
		return "", domain.Conflict
	}
	d, err := c.exact(ctx, s.Deployment)
	if err != nil {
		return "", err
	}
	if d.Generation != g || string(d.Spec.ApplicationRevisionID) != revision {
		return "", domain.Conflict
	}
	if op.State != paas.OperationSucceeded || d.Status.Phase == paas.DeploymentFailed || d.Status.Phase == paas.DeploymentDegraded {
		return "FAILED", nil
	}
	live, err := c.deployment(ctx, n)
	if err != nil {
		return "", err
	}
	if live.Generation != g || live.Revision != revision {
		return "", domain.Conflict
	}
	if live.Health == "UNKNOWN" {
		return "", nil
	}
	if live.Health != "HEALTHY" {
		return "FAILED", nil
	}
	return "HEALTHY", nil
}
