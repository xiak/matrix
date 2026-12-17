package authority

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/port"
)

func TestExactObservationDoesNotJoinByPageOrName(t *testing.T) {
	scope := paas.ResourceScope{Kind: paas.AuthorityTenant, TenantID: "tenant"}
	meta := func(id paas.ResourceID) paas.ResourceMetadata {
		return paas.ResourceMetadata{ID: id, Name: "orders", Scope: scope}
	}
	n := domain.Node{Key: "orders", Artifact: domain.Digest("binary"), Hosting: &domain.Hosting{Application: "app", Revision: "r1", Deployment: "prod", Generation: 2}}
	app := paas.Application{Metadata: meta("app")}
	rev := paas.ApplicationRevision{Metadata: meta("r1"), Spec: paas.ApplicationRevisionSpec{ApplicationID: "app", Components: []paas.ApplicationRevisionComponent{{Artifact: paas.ArtifactRef{Digest: n.Artifact}}}}}
	dep := paas.Deployment{Metadata: meta("prod"), Generation: 2, Spec: paas.DeploymentSpec{ApplicationRevisionID: "r1"}, Status: paas.DeploymentStatus{Phase: paas.DeploymentReady, ObservedGeneration: 2}}
	live := paas.DeploymentRuntimeSnapshot{Scope: scope, State: paas.MeasurementAvailable, Value: &paas.DeploymentRuntimeValue{
		ValidUntil: time.Now().Add(time.Minute), Observation: paas.DeploymentRuntimeObservation{DeploymentID: "prod", Generation: 2, ApplicationRevisionID: "r1",
			ObservedAt: time.Now().Add(-time.Second), Instances: []paas.DeploymentRuntimeInstance{{Health: paas.DeploymentInstanceHealthHealthy}}}}}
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
