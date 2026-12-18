// Package saashosting verifies disposable SaaS workloads through the real
// application hosting executor and a loopback-only client on its network.
package saashosting

import (
	"context"
	"fmt"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type acceptedArtifact string

func (a acceptedArtifact) ResolveVerifiedImage(_ context.Context, ref paasv1.ArtifactRef) (compose.VerifiedImage, error) {
	if ref.Digest != string(a) {
		return compose.VerifiedImage{}, fmt.Errorf("artifact changed")
	}
	return compose.VerifiedImage{ArtifactDigest: ref.Digest, LocalReference: string(a)}, nil
}

func Docker(t *testing.T, args ...string) string {
	t.Helper()
	env, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(env, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v", args[0], err)
	}
	return strings.TrimSpace(string(out))
}

func Exercise(t *testing.T, ctx context.Context, team, image string, config map[string]string, files map[string][]byte, probe func(base, secrets string)) {
	t.Helper()
	if !strings.HasPrefix(image, "sha256:") || len(image) != 71 || Docker(t, "image", "inspect", "--format", "{{.Id}}", image) != image {
		t.Fatal("unverified image")
	}
	names := slices.Sorted(maps.Keys(files))
	secrets := t.TempDir()
	if err := os.Chmod(secrets, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		contents := files[name]
		path := filepath.Join(secrets, "secret-"+name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "version-0001"), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := compose.NewFileSecretResolver(secrets)
	if err != nil {
		t.Fatal(err)
	}
	request := hostedRequest(t, team, image, config, names, false)
	app, err := compose.New(compose.Config{BindingRef: request.Command.BindingRef, BindingRoot: t.TempDir(), Artifacts: acceptedArtifact(image), Secrets: resolver, Runtime: compose.NewLocalRuntime()})
	if err != nil {
		t.Fatal(err)
	}
	result, err := app.ApplyDeployment(ctx, request)
	if err != nil || result.State != paasv1.AdapterResultSucceeded {
		t.Fatalf("apply state %v: %v", result.State, err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		result, err := app.StopDeployment(ctx, hostedRequest(t, team, image, config, names, true))
		if err != nil || result.State != paasv1.AdapterResultSucceeded {
			t.Errorf("stop state %v: %v", result.State, err)
			return
		}
		stopped = true
	}
	defer stop()
	t.Log("trusted image deployed on the application project network")
	container := Docker(t, "ps", "--filter", "label=com.xiak.matrix.tenant-id="+team, "--filter", "label=com.xiak.matrix.component=web", "-q")
	if container == "" || strings.Contains(container, "\n") {
		t.Fatal("expected one application instance")
	}
	if Docker(t, "port", container) != "" {
		t.Fatal("workload must not publish a host port")
	}
	network := Docker(t, "inspect", "--format", "{{range $net, $c := .NetworkSettings.Networks}}{{$net}}{{end}}", container)
	// The test-only endpoint is an external client on the workload network.
	// It is unable to choose an arbitrary target from a request.
	ingress := Docker(t, "run", "--rm", "-d", "--network", network, "--publish", "127.0.0.1::13306", "--cap-drop", "ALL", "--read-only", "--user", "65532:65532", "--entrypoint", "/matrix-product-endpoint", image, "web:8443")
	defer func() {
		if ingress != "" {
			Docker(t, "stop", "-t", "1", ingress)
		}
	}()
	base := "https://" + Docker(t, "port", ingress, "13306/tcp")

	probe(base, secrets)
}
func immutableMetadata(id paasv1.ResourceID, name string, scope paasv1.ResourceScope, at time.Time) paasv1.ResourceMetadata {
	return paasv1.ResourceMetadata{ID: id, Name: name, Scope: scope, ResourceVersion: 1, CreatedAt: at, UpdatedAt: at}
}

func hostedRequest(t *testing.T, team, imageID string, config map[string]string, names []string, stop bool) paasv1.DeploymentExecutionRequest {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	scope := paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: paasv1.TenantID(team)}
	configuration := paasv1.ConfigurationRevision{
		APIVersion: paasv1.APIVersion, Kind: "ConfigurationRevision",
		Metadata: immutableMetadata("configuration-revision-one", "configuration-one", scope, now),
		Spec: paasv1.ConfigurationRevisionSpec{
			ConfigurationID: "configuration-real-compose",
			Values:          config,
		},
	}
	configuration.Spec.ContentDigest = paasv1.ConfigurationValuesDigest(configuration.Spec.Values)
	revision := paasv1.ApplicationRevision{
		APIVersion: paasv1.APIVersion, Kind: "ApplicationRevision",
		Metadata: immutableMetadata("revision-real-compose", "revision-real-compose", scope, now),
		Spec: paasv1.ApplicationRevisionSpec{
			ApplicationID: "application-real-compose", Revision: "revision-0001",
			ContentDigest: imageID,
			Components: []paasv1.ApplicationRevisionComponent{{
				Name: "web",
				Artifact: paasv1.ArtifactRef{
					Kind: paasv1.ArtifactOCIImage, Locator: "private.invalid/saas/runtime",
					Digest: imageID,
				},
				Resources: paasv1.ResourceRequirements{CPUMillis: 500, MemoryBytes: 96 * 1024 * 1024},
				Endpoints: []paasv1.ApplicationEndpoint{{
					Name: "ready", Port: 8443, Protocol: paasv1.EndpointTCP,
					Visibility: paasv1.EndpointPrivate,
				}},
				Inputs: []paasv1.ComponentInput{
					{Name: "settings", Kind: paasv1.InputConfiguration, Injection: paasv1.InjectionEnvironment, Required: true},
				},
			}},
		},
	}
	generation := paasv1.DeploymentGeneration{
		APIVersion: paasv1.APIVersion, Kind: "DeploymentGeneration", Scope: scope,
		DeploymentID: "deployment-real-compose", Generation: 1,
		Spec: paasv1.DeploymentSpec{
			ApplicationRevisionID: revision.Metadata.ID,
			PlacementPolicyID:     "placement-policy-real-compose",
			DesiredState:          paasv1.DeploymentDesiredRunning,
			Components: []paasv1.DeploymentComponent{{
				Name: "web", Replicas: 1,
				Bindings: []paasv1.ComponentBinding{
					{Name: "settings", ConfigurationRevisionID: configuration.Metadata.ID},
				},
			}},
		},
		CreatedByOperationID: "operation-real-compose-1", CreatedAt: now,
	}
	for _, name := range names {
		rev := paasv1.SecretVersionReference{SecretID: paasv1.ResourceID("secret-" + name), Version: "version-0001"}
		unit := &revision.Spec.Components[0]
		unit.Inputs = append(unit.Inputs, paasv1.ComponentInput{Name: name, Kind: paasv1.InputSecret, Injection: paasv1.InjectionFile, Required: true})
		deployed := &generation.Spec.Components[0]
		deployed.Bindings = append(deployed.Bindings, paasv1.ComponentBinding{Name: name, SecretVersion: &rev})
	}
	if stop {
		generation.Generation = 2
		generation.Spec.DesiredState = paasv1.DeploymentDesiredStopped
		generation.CreatedByOperationID = "operation-hosted-stop"
	}
	generation.ContentDigest = paasv1.DeploymentSpecContentDigest(generation.Spec)
	placement := paasv1.PlacementDecision{
		APIVersion: paasv1.APIVersion, Kind: "PlacementDecision",
		Metadata:     immutableMetadata("decision-real-compose-1", "decision-real-compose-1", scope, now),
		DeploymentID: generation.DeploymentID, DeploymentGeneration: generation.Generation,
		DeploymentResourceVersion: 1, ApplicationRevisionID: revision.Metadata.ID,
		PlacementPolicyID: generation.Spec.PlacementPolicyID, PolicyResourceVersion: 1,
		RequestedIsolationGuarantee: paasv1.IsolationWorkload,
		Outcome:                     paasv1.PlacementScheduled, ExecutionTargetID: "target-real-compose",
		ExecutionTargetResourceVersion: 1, GrantedIsolationGuarantee: paasv1.IsolationWorkload,
		CandidateSetDigest: imageID, DecidedAt: now,
	}
	request := paasv1.DeploymentExecutionRequest{
		Command: paasv1.AdapterCommandEnvelope{
			OperationID: generation.CreatedByOperationID, CommandID: "command-real-compose-1",
			Attempt: 1, Action: paasv1.AdapterApplyDeployment, Scope: scope,
			ApplicationID: revision.Spec.ApplicationID, ApplicationRevisionID: revision.Metadata.ID,
			DeploymentID: generation.DeploymentID, ExecutionTargetID: placement.ExecutionTargetID,
			BindingRef: "compose-real", Deadline: now.Add(2 * time.Minute),
		},
		Generation: generation, ApplicationRevision: revision,
		ConfigurationRevisions: []paasv1.ConfigurationRevision{configuration}, Placement: placement,
	}
	if stop {
		request.Command.Action = paasv1.AdapterStopDeployment
		request.Command.CommandID = "command-hosted-stop"
	}
	request.Command.RequestDigest = paasv1.DeploymentExecutionRequestDigest(request)
	if err := paasv1.ValidateDeploymentExecutionRequest(request); err != nil {
		t.Fatalf("real Compose request is invalid: %v", err)
	}
	return request
}
