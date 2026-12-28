package authority

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
	"github.com/xiak/matrix/app/service/paas/internal/composition/usecase"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/port"
)

func hostedRevision(scope paas.ResourceScope) (paas.Deployment, paas.DeploymentRuntimeSnapshot) {
	at := time.Now().UTC().Truncate(time.Microsecond)
	d := paas.Deployment{
		Metadata: paas.ResourceMetadata{ID: "prod", Name: "orders", Scope: scope, ResourceVersion: 12}, Generation: 2,
		Spec: paas.DeploymentSpec{ApplicationRevisionID: "r1", DesiredState: paas.DeploymentDesiredRunning,
			Components: []paas.DeploymentComponent{{Name: "web", Replicas: 1}}},
		Status: paas.DeploymentStatus{Phase: paas.DeploymentReady, ObservedGeneration: 2, ObservedApplicationRevisionID: "r1"},
	}
	rt := paas.DeploymentRuntimeSnapshot{Scope: scope, State: paas.MeasurementAvailable, Value: &paas.DeploymentRuntimeValue{
		ValidUntil: at.Add(time.Minute), Observation: paas.DeploymentRuntimeObservation{
			DeploymentID: "prod", Generation: 2, ApplicationRevisionID: "r1", ExecutionTargetID: "worker", ObservedAt: at,
			Instances: []paas.DeploymentRuntimeInstance{{ID: "instance-0123456789abcdef0123456789abcdef", ComponentName: "web",
				State: paas.DeploymentInstanceRunning, Health: paas.DeploymentInstanceHealthHealthy}}}}}
	return d, rt
}

func TestExactObservationDoesNotJoinByPageOrName(t *testing.T) {
	scope := paas.ResourceScope{Kind: paas.AuthorityTenant, TenantID: "tenant"}
	meta := func(id paas.ResourceID) paas.ResourceMetadata {
		return paas.ResourceMetadata{ID: id, Name: "orders", Scope: scope}
	}
	n := domain.Node{Key: "orders", Artifact: domain.Digest("binary"), Hosting: &domain.Hosting{Application: "app", Revision: "r1", Deployment: "prod", Generation: 2}}
	app := paas.Application{Metadata: meta("app")}
	rev := paas.ApplicationRevision{Metadata: meta("r1"), Spec: paas.ApplicationRevisionSpec{ApplicationID: "app", Components: []paas.ApplicationRevisionComponent{{Artifact: paas.ArtifactRef{Digest: n.Artifact}}}}}
	dep, live := hostedRevision(scope)
	canWrite := false
	c := Current{credential: "Bearer test", identity: port.Authorization{TenantID: "tenant", Subject: paas.SubjectRef{Type: paas.SubjectUser, ID: "user"}}}
	c.Hosting = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != c.credential || r.Method != "GET" {
			t.Fatal("unchecked request")
		}
		send := func(o any) {
			if err := json.NewEncoder(w).Encode(o); err != nil {
				t.Fatal(err)
			}
		}
		switch r.URL.Path {
		case "/v1/applications/app":
			send(app)
		case "/v1/application-revisions/r1":
			send(rev)
		case "/v1/deployments/prod":
			send(dep)
		case "/v1/deployments/prod/runtime":
			send(live)
		case "/v1/deployments/prod/binding-access":
			if !canWrite {
				w.WriteHeader(403)
				return
			}
			send(map[string]string{"account": "tenant", "subject": "user", "type": "USER"})
		default:
			t.Fatalf("directory lookup %s could misread a partial page", r.URL.Path)
		}
	})
	ctx := context.Background()
	if c.CanBindDeployment(ctx, "prod") {
		t.Fatal("reader gained write")
	}
	canWrite = true
	if !c.CanBindDeployment(ctx, "prod") {
		t.Fatal("writer rejected")
	}
	if v, err := c.deployment(ctx, n); err != nil || v.Health != "HEALTHY" {
		t.Fatal("deployment not matched", v, err)
	}
	live.Value.Observation.Generation = 1
	if v, err := c.deployment(ctx, n); err != nil || v.Health != "UNKNOWN" {
		t.Fatal("stale generation")
	}
	live.Value.Observation.Generation = 2
	live.Value.ValidUntil = time.Now().Add(-time.Second)
	if v, err := c.deployment(ctx, n); err != nil || v.Health != "UNKNOWN" {
		t.Fatal("expired evidence")
	}
	app.Metadata.Scope.TenantID = "other"
	if _, err := c.deployment(ctx, n); err == nil {
		t.Fatal("foreign application")
	}
	app.Metadata.Scope = scope
	dep.Metadata.ID = "test"
	if _, err := c.deployment(ctx, n); err == nil {
		t.Fatal("same name in another environment")
	}
}

// Embedding only supplies the write methods, which must never be called.
type impactStore struct {
	usecase.Store
	env usecase.Environment
}

func (s *impactStore) Load(_ context.Context, a usecase.Scope, project, system string) ([]usecase.Environment, error) {
	if a.Account != "tenant" || a.Principal != "user" || s.env.Design.Project != project || s.env.Design.System != system {
		return nil, domain.Unavailable
	}
	return []usecase.Environment{s.env}, nil
}

func TestRolloutImpactReauthorizesAndFencesConcurrentChanges(t *testing.T) {
	ctx := t.Context()
	scope := paas.ResourceScope{Kind: paas.AuthorityTenant, TenantID: "tenant"}
	meta := func(id paas.ResourceID) paas.ResourceMetadata {
		return paas.ResourceMetadata{ID: id, Name: "checkout", Scope: scope, ResourceVersion: 12}
	}
	n := domain.Node{Key: "checkout", Owner: "stores", Domain: "sales", Purpose: "orders", Version: "v1", Verify: "ready", Source: "CUSTOMER", Artifact: domain.Digest("before"),
		Hosting: &domain.Hosting{Application: "app", Deployment: "prod", Revision: "r1", Generation: 2}}
	d := domain.Design{Project: "sales", System: "shop", Environment: "live", Region: "local-primary", Revision: 7, Nodes: []domain.Node{n}}
	store := &impactStore{env: usecase.Environment{Record: usecase.Record{Design: d}}}
	change := domain.Change{Unit: n.Key, Revision: "r2", Version: "v2", Artifact: domain.Digest("after")}
	p := domain.Proposal{Project: d.Project, System: d.System, Environment: d.Environment, Revision: d.Revision, Changes: []domain.Change{change}}
	current := Current{credential: "Bearer test", identity: port.Authorization{TenantID: "tenant", Subject: paas.SubjectRef{Type: paas.SubjectUser, ID: "user"}}}
	center := usecase.Center{Store: store, Authority: &current, Scope: usecase.Scope{Account: "tenant", Principal: "user"}}
	impact := paas.DeploymentReleaseImpact{TenantID: "tenant", ApplicationID: "app", DeploymentID: "prod", Generation: 2, ResourceVersion: 12, RevisionID: "r1",
		ObservedGeneration: 2, ObservedRevisionID: "r1", Phase: paas.DeploymentReady, Health: "HEALTHY", DesiredState: paas.DeploymentDesiredRunning,
		Digest: domain.Digest("proof"), ObservedAt: time.Now().UTC(), Components: []paas.ReleaseImpactComponent{{Name: "web", ArtifactDigest: n.Artifact}}}
	deny, edit := false, false
	dep, live := hostedRevision(scope)
	current.Hosting = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != current.credential {
			t.Error("unexpected mutation or identity")
			w.WriteHeader(403)
			return
		}
		send := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		switch r.URL.Path {
		case "/v1/applications/app":
			send(paas.Application{Metadata: meta("app")})
		case "/v1/application-revisions/r1", "/v1/application-revisions/r2":
			id, digest := paas.ResourceID("r1"), n.Artifact
			if r.URL.Path == "/v1/application-revisions/r2" {
				id, digest = "r2", change.Artifact
			}
			send(paas.ApplicationRevision{Metadata: meta(id), Spec: paas.ApplicationRevisionSpec{ApplicationID: "app", Components: []paas.ApplicationRevisionComponent{{Name: "web", Artifact: paas.ArtifactRef{Kind: paas.ArtifactOCIImage, Digest: digest}}}}})
		case "/v1/deployments/prod":
			send(dep)
		case "/v1/deployments/prod/binding-access":
			send(map[string]string{"account": "tenant", "subject": "user", "type": "USER"})
		case "/v1/deployments/prod/runtime":
			send(live)
		case "/v1/deployments/prod/release-impact":
			if deny {
				w.WriteHeader(403)
				return
			}
			if edit {
				store.env.Design.Revision++
			}
			send(impact)
		default:
			t.Error("unrelated resource", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	preview, err := center.Preview(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	request := usecase.Approval{Proposal: p, Digest: preview.Digest}
	out, err := center.InspectImpact(ctx, request)
	if err != nil || len(out.Targets) != 1 || len(out.Unknown) != 0 || out.Targets[0].Digest != impact.Digest || out.PreviewDigest != preview.Digest || out.Account != "tenant" {
		t.Fatal(out, err)
	}
	blocked := func(want error) {
		t.Helper()
		result, err := center.InspectImpact(ctx, request)
		if err != want || result.Account != "" || len(result.Targets) > 0 || result.Digest != "" {
			t.Fatal(result, err)
		}
	}
	// A new decision must not reuse the complete preflight after a replica disappears.
	dep.Spec.Components[0].Replicas = 2
	if _, err := center.Preview(ctx, p); err != domain.Replan {
		t.Fatal("incomplete runtime proof admitted at preview", err)
	}
	blocked(domain.Replan)
	if _, err := current.Fence(ctx, n, preview.Steps[0], false); err != domain.Replan {
		t.Fatal("incomplete runtime proof admitted at rollout", err)
	}
	dep.Spec.Components[0].Replicas = 1
	request.Digest = out.Digest
	blocked(domain.Replan)
	request.Digest = preview.Digest
	center.Scope.Account = "other"
	blocked(domain.Unavailable)
	center.Scope.Account = "tenant"
	deny = true
	blocked(domain.Unavailable)
	deny = false
	impact.TenantID = "other"
	blocked(domain.Unavailable)
	impact.TenantID = "tenant"
	impact.DeploymentID = "other"
	blocked(domain.Unavailable)
	impact.DeploymentID = "prod"
	impact.Generation = 3
	blocked(domain.Replan)
	impact.Generation = 2
	edit = true
	blocked(domain.Replan)
}
