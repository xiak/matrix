package localmachine

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	apphostingv1 "github.com/xiak/matrix/api/adapter/apphosting/v1"
	installationv1 "github.com/xiak/matrix/api/adapter/installation/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/internal/productdiscovery"
	"github.com/xiak/matrix/app/service/installation/internal/releasetest"
	"github.com/xiak/matrix/app/service/installation/nodeconfig"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

func fixedManagedServiceInventory(string) (string, error) {
	return "sha256:" + strings.Repeat("a", 64), nil
}

func TestNodeControllerReplacementIsAtomicResumableAndAPIScoped(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("protected platform topology targets Linux")
	}
	installation, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(installation, expectation)
	runtimeBoundary.started = true
	effects := &Effects{runtime: runtimeBoundary, validateController: func(nodeconfig.ControllerConfiguration) error { return nil }}
	installed := installedPlanFrom(installation)
	_, expected, err := effects.InstallationStatus(context.Background(), installed)
	if err != nil {
		t.Fatal(err)
	}
	configuration := nodeconfig.EmptyController(installation.InstallationID)
	configuration.Nodes = []nodeconfig.Connection{{BindingRef: "binding-a", TargetID: "target-a", Endpoint: "https://192.168.50.10:16443", IdentityFingerprint: "sha256:" + strings.Repeat("a", 64)}}
	configuration.Certificate, configuration.PrivateKey, configuration.Trust = []byte("cert"), []byte("private-controller-key"), []byte("trust")
	input, err := nodeconfig.EncodeController(configuration)
	if err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	if os.Chmod(private, 0o700) != nil {
		t.Fatal("protect fixture input")
	}
	path := filepath.Join(private, "connections.json")
	if os.WriteFile(path, input, 0o600) != nil {
		t.Fatal("write fixture input")
	}
	credentials := snapshotManagedCredentials(t, installation.Root)
	before := readTestFile(t, installation.Root, layout.NodeControllerConfiguration)
	plan, err := effects.PrepareNodeConnections(context.Background(), installed, path, expected, nil)
	if err != nil {
		t.Fatal("prepare controller", err)
	}
	defer plan.Clear()
	plan.CommandID = "cmd-" + strings.Repeat("a", 32)
	if _, err := effects.PrepareNodeConnections(context.Background(), installed, path, "sha256:"+strings.Repeat("f", 64), nil); !errors.Is(err, platformcommand.ErrEffectConflict) {
		t.Fatal("wrong expected configuration admitted")
	}
	if runtimeBoundary.composeCalls != 0 || !bytes.Equal(before, readTestFile(t, installation.Root, layout.NodeControllerConfiguration)) {
		t.Fatal("preparation changed runtime or configuration")
	}
	if err := effects.ApplyNodeConnectionsPhase(context.Background(), plan, lifecycle.PhaseStaging); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, readTestFile(t, installation.Root, layout.NodeControllerConfiguration)) {
		t.Fatal("staging published live credentials")
	}
	pending := &lifecycle.Execution{Command: lifecycle.Command{ID: plan.CommandID, Action: lifecycle.ActionConfigureNodes, InputDigest: plan.InputDigest, ExpectedConfigurationDigest: expected}, Phase: lifecycle.PhaseConfiguring}
	if os.Remove(path) != nil {
		t.Fatal("remove original input")
	}
	resumed, err := effects.PrepareNodeConnections(context.Background(), installed, "", "", pending)
	if err != nil || !bytes.Equal(resumed.After, plan.After) {
		t.Fatal("no-input resume changed the private intent")
	}
	defer resumed.Clear()
	for _, phase := range []lifecycle.Phase{lifecycle.PhaseConfiguring, lifecycle.PhaseConfiguring, lifecycle.PhaseStarting, lifecycle.PhaseVerifying, lifecycle.PhaseCommitting, lifecycle.PhaseCommitting} {
		if err := effects.ApplyNodeConnectionsPhase(context.Background(), resumed, phase); err != nil {
			t.Fatalf("controller phase %s failed: %v", phase, err)
		}
	}
	args := runtimeBoundary.composeArguments
	if runtimeBoundary.composeCalls != 1 || args[len(args)-1] != "paas-api" || !slices.Contains(args, "--no-deps") || !slices.Contains(args, "--force-recreate") || !hasArgumentPair(args, "--pull", "never") || len(runtimeBoundary.migrationRuns) != 0 {
		t.Fatal("connection replacement changed more than the API")
	}
	if !bytes.Equal(input, readTestFile(t, installation.Root, layout.NodeControllerConfiguration)) || !equalSnapshots(credentials, snapshotManagedCredentials(t, installation.Root)) {
		t.Fatal("connection replacement changed other credentials or lost input")
	}
	if exists, err := managedFileExists(installation.Root, filepath.FromSlash(layout.NodeControllerPending)); err != nil || exists {
		t.Fatal("committed replacement retained previous private keys")
	}
	pending.Phase = lifecycle.PhaseCommitting
	resumedAfterCleanup, err := effects.PrepareNodeConnections(context.Background(), installed, "", "", pending)
	defer resumedAfterCleanup.Clear()
	if err != nil || resumedAfterCleanup.InputDigest != plan.InputDigest || effects.ApplyNodeConnectionsPhase(context.Background(), resumedAfterCleanup, lifecycle.PhaseCommitting) != nil {
		t.Fatal("cleanup-before-journal crash cannot resume")
	}
	if runtimeBoundary.composeCalls != 1 {
		t.Fatal("cleanup replay restarted the API")
	}
}

func TestNodeControllerRejectsRebindingUntrustedCredentialsAndForeignRuntime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("protected platform topology targets Linux")
	}
	for _, mode := range []string{"wrong installation", "bad credential", "runtime drift", "remove binding", "rebind endpoint", "wrong pending intent", "foreign file"} {
		t.Run(mode, func(t *testing.T) {
			installation, expectation := configuredPlatformStartFixture(t)
			runtimeBoundary := newPlatformStartRuntime(installation, expectation)
			runtimeBoundary.started = true
			effects := &Effects{runtime: runtimeBoundary, validateController: func(nodeconfig.ControllerConfiguration) error { return nil }}
			installed := installedPlanFrom(installation)
			configuration := nodeconfig.EmptyController(installation.InstallationID)
			configuration.Nodes = []nodeconfig.Connection{{BindingRef: "binding-a", TargetID: "target-a", Endpoint: "https://192.168.50.10:16443", IdentityFingerprint: "sha256:" + strings.Repeat("a", 64)}}
			configuration.Certificate, configuration.PrivateKey, configuration.Trust = []byte("cert"), []byte("private-key"), []byte("trust")
			encoded, _ := nodeconfig.EncodeController(configuration)
			if err := replaceManagedExpected(installation.Root, filepath.FromSlash(layout.NodeControllerConfiguration), readTestFile(t, installation.Root, layout.NodeControllerConfiguration), encoded); err != nil {
				t.Fatal(err)
			}
			_, expected, err := effects.InstallationStatus(context.Background(), installed)
			if err != nil {
				t.Fatal(err)
			}
			configuration.PrivateKey = []byte("new-private-key")
			switch mode {
			case "wrong installation":
				configuration.InstallationID = "other"
			case "bad credential":
				effects.validateController = func(nodeconfig.ControllerConfiguration) error { return errors.New("secret not for output") }
			case "runtime drift":
				runtimeBoundary.resourceDriftService = "paas-worker"
			case "remove binding":
				configuration.Nodes = []nodeconfig.Connection{}
				configuration.Certificate = nil
				configuration.PrivateKey = nil
				configuration.Trust = nil
			case "rebind endpoint":
				configuration.Nodes[0].Endpoint = "https://192.168.50.11:16443"
			}
			input, _ := nodeconfig.EncodeController(configuration)
			private := t.TempDir()
			_ = os.Chmod(private, 0o700)
			path := filepath.Join(private, "input.json")
			if os.WriteFile(path, input, 0o600) != nil {
				t.Fatal("write private input")
			}
			before := readTestFile(t, installation.Root, layout.NodeControllerConfiguration)
			plan, err := effects.PrepareNodeConnections(context.Background(), installed, path, expected, nil)
			defer plan.Clear()
			if mode == "wrong pending intent" || mode == "foreign file" {
				if err != nil {
					t.Fatal(err)
				}
				plan.CommandID = "cmd-" + strings.Repeat("b", 32)
				if err := effects.ApplyNodeConnectionsPhase(context.Background(), plan, lifecycle.PhaseStaging); err != nil {
					t.Fatal(err)
				}
				if mode == "wrong pending intent" {
					plan.CommandID = "cmd-" + strings.Repeat("c", 32)
				} else {
					if os.WriteFile(filepath.Join(installation.Root, filepath.FromSlash(layout.NodeControllerConfiguration)), []byte("foreign"), 0o600) != nil {
						t.Fatal("write foreign configuration")
					}
					before = []byte("foreign")
				}
				err = effects.ApplyNodeConnectionsPhase(context.Background(), plan, lifecycle.PhaseConfiguring)
			}
			if err == nil || strings.Contains(err.Error(), "secret") || runtimeBoundary.composeCalls != 0 || !bytes.Equal(before, readTestFile(t, installation.Root, layout.NodeControllerConfiguration)) {
				t.Fatal("rejected controller input changed state, started a provider or exposed details")
			}
		})
	}
}

func TestEnrollmentIssuerCannotAdoptSubstitutedMaterial(t *testing.T) {
	for _, mode := range []string{"certificate", "private key", "installation identity"} {
		t.Run(mode, func(t *testing.T) {
			plan := newInstallPlan(t)
			if err := stageInstallation(plan, rand.Reader); err != nil {
				t.Fatalf("stage installation: %v", err)
			}
			installationID := plan.InstallationID
			switch mode {
			case "certificate", "private key":
				relativePath := layout.EnrollmentIssuerCertificate
				if mode == "private key" {
					relativePath = layout.EnrollmentIssuerPrivateKey
				}
				content := readTestFile(t, plan.Root, relativePath)
				content[len(content)-1] ^= 0x01
				if err := os.WriteFile(
					filepath.Join(plan.Root, filepath.FromSlash(relativePath)), content, 0o600,
				); err != nil {
					t.Fatalf("substitute enrollment issuer %s: %v", mode, err)
				}
			case "installation identity":
				installationID = "mxi-22222222222222222222222222222222"
			}
			before := snapshotManagedCredentials(t, plan.Root)
			if err := ensureEnrollmentIssuer(plan.Root, installationID, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
				t.Fatalf("substituted enrollment issuer %s error = %v", mode, err)
			}
			if !equalSnapshots(before, snapshotManagedCredentials(t, plan.Root)) {
				t.Fatal("rejected enrollment issuer changed installation credentials")
			}
		})
	}
}

func TestEnrollmentIngressCannotAdoptSubstitutedMaterial(t *testing.T) {
	for _, mode := range []string{"certificate", "private key", "installation identity"} {
		t.Run(mode, func(t *testing.T) {
			plan := newInstallPlan(t)
			if err := stageInstallation(plan, rand.Reader); err != nil {
				t.Fatalf("stage installation: %v", err)
			}
			installationID := plan.InstallationID
			switch mode {
			case "certificate", "private key":
				relativePath := layout.EnrollmentIngressCertificate
				if mode == "private key" {
					relativePath = layout.EnrollmentIngressPrivateKey
				}
				content := readTestFile(t, plan.Root, relativePath)
				content[len(content)-2] ^= 0x01
				if err := os.WriteFile(
					filepath.Join(plan.Root, filepath.FromSlash(relativePath)), content, 0o600,
				); err != nil {
					t.Fatalf("substitute enrollment ingress %s: %v", mode, err)
				}
				clear(content)
			case "installation identity":
				installationID = "mxi-22222222222222222222222222222222"
			}
			before := snapshotManagedCredentials(t, plan.Root)
			if err := ensureEnrollmentIngress(plan.Root, installationID, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
				t.Fatalf("substituted enrollment ingress %s error = %v", mode, err)
			}
			if !equalSnapshots(before, snapshotManagedCredentials(t, plan.Root)) {
				t.Fatal("rejected enrollment ingress changed installation credentials")
			}
		})
	}
}

func TestEnrollmentControllerCannotAdoptSubstitutedMaterial(t *testing.T) {
	for _, mode := range []string{"certificate", "private key", "trust", "installation identity"} {
		t.Run(mode, func(t *testing.T) {
			plan := newInstallPlan(t)
			if err := stageInstallation(plan, rand.Reader); err != nil {
				t.Fatalf("stage installation: %v", err)
			}
			installationID := plan.InstallationID
			switch mode {
			case "certificate", "private key", "trust":
				relativePath := layout.EnrollmentControllerCertificate
				if mode == "private key" {
					relativePath = layout.EnrollmentControllerPrivateKey
				} else if mode == "trust" {
					relativePath = layout.EnrollmentControllerTrust
				}
				content := readTestFile(t, plan.Root, relativePath)
				content[len(content)-2] ^= 0x01
				if err := os.WriteFile(
					filepath.Join(plan.Root, filepath.FromSlash(relativePath)), content, 0o600,
				); err != nil {
					t.Fatalf("substitute enrollment controller %s: %v", mode, err)
				}
				clear(content)
			case "installation identity":
				installationID = "mxi-22222222222222222222222222222222"
			}
			before := snapshotManagedCredentials(t, plan.Root)
			if err := ensureEnrollmentController(plan.Root, installationID, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
				t.Fatalf("substituted enrollment controller %s error = %v", mode, err)
			}
			if !equalSnapshots(before, snapshotManagedCredentials(t, plan.Root)) {
				t.Fatal("rejected enrollment controller changed installation credentials")
			}
		})
	}
}

func TestProjectProductsPreservesOnlyCommittedServicesDuringChange(t *testing.T) {
	plan := platformcommand.InstallPlan{Root: t.TempDir(), InstallationID: "installation-product-test"}
	if err := os.Chmod(plan.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte("k"), 64)
	if err := writeManagedOnce(plan.Root, filepath.FromSlash(layout.PlatformIAMCredential), key); err != nil {
		t.Fatal(err)
	}
	publish := func(inventory lifecycle.ProductInventory) productdiscovery.Directory {
		t.Helper()
		if err := (&Effects{}).ProjectProducts(plan, inventory); err != nil {
			t.Fatal(err)
		}
		raw, err := readManagedFile(plan.Root, filepath.FromSlash(layout.ServiceDirectoryFile), 65536)
		if err != nil {
			t.Fatal(err)
		}
		view, err := productdiscovery.OpenDirectory(raw, plan.InstallationID, key)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	current := lifecycle.ProductPackage{Release: release.ReleaseIdentity{Version: "v1.3.0"}}
	inventory := lifecycle.ProductInventory{Pending: &lifecycle.ProductChange{
		Action: lifecycle.InstallProduct, ProductID: "keycloak", Candidate: &current,
	}}
	if view := publish(inventory); !view.Fenced || view.PausedServices == nil || len(view.PausedServices)+len(view.Services) != 0 {
		t.Fatal("first installation must not expose the candidate", view)
	}
	inventory.Generation = 3
	inventory.Bindings = []lifecycle.ProductBinding{
		{ID: string(release.ProductDevOps), Current: current},
		{ID: "keycloak", Current: current},
		{ID: "redis", Current: current, SalesClosed: true},
	}
	next := lifecycle.ProductPackage{Release: release.ReleaseIdentity{Version: "v1.3.1"}}
	inventory.Pending = &lifecycle.ProductChange{
		Action: lifecycle.UpgradeProduct, ProductID: "keycloak", Candidate: &next, ExpectedGeneration: inventory.Generation,
	}
	view := publish(inventory)
	if view.Fenced || len(view.Services) != 1 || view.Services[0].ID != "devops" ||
		len(view.PausedServices) != 2 || view.PausedServices[0].ID != "keycloak" || view.PausedServices[0].Version != current.Release.Version ||
		view.PausedServices[1].ID != "redis" || !view.PausedServices[1].SalesClosed {
		t.Fatal("upgrade must preserve the committed versions and sales policy of the entire affected runtime", view)
	}
	inventory.Pending = nil
	restored := publish(inventory)
	if restored.Fenced || restored.PausedServices != nil || len(restored.Services) != 3 ||
		!slices.Equal(restored.Services[1:], view.PausedServices) {
		t.Fatal("compensation did not restore the prior admissions", restored)
	}
}

func TestProductStagingAndIsolatedExecutionAuthority(t *testing.T) {
	f, err := releasetest.WriteProductAdmission(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	plan := fixtureInstallPlan(t, f[0])
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatal(err)
	}
	operator := &Effects{entropy: rand.Reader}
	stage := func(supplier releasetest.Fixture, id release.ProductID) release.VerifiedBundle {
		key, err := os.ReadFile(supplier.TrustPath)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := release.VerifyServiceDirectory(supplier.Root, key, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := operator.StageProduct(plan, bundle, key); err != nil {
			t.Fatal(err)
		}
		verified, err := loadProductPackage(plan, id, bundle.ManifestSHA256)
		if err != nil {
			t.Fatal(err)
		}
		return verified
	}
	adapter := stage(f[1], release.ProductApplicationPaaS)
	redis := stage(f[2], "redis")
	devops := stage(f[5], release.ProductDevOps)
	if _, err := loadProductPackage(plan, "mysql", redis.ManifestSHA256); err == nil {
		t.Fatal("substituted product identity")
	}
	options := topology.Options{InstallationID: plan.InstallationID, Root: "/srv/matrix", Listener: plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin}
	compiled, err := topology.CompileManaged(plan.Bundle.Manifest, options, adapter, []topology.ManagedService{{Package: redis, SalesClosed: true}})
	if err != nil {
		t.Fatal(err)
	}
	var doc platformComposeExpectation
	if err := json.Unmarshal(compiled.ComposeJSON, &doc); err != nil || len(doc.Services) != 4 {
		t.Fatal("unexpected execution topology", err)
	}
	if labels := doc.Networks["control"].Labels; labels[topology.ProductInstallationLabel] != plan.InstallationID || labels["com.xiak.matrix.installation"] != "" {
		t.Fatal("product network entered the control-plane inventory")
	}
	for name, service := range doc.Services {
		if service.Labels[topology.ProductInstallationLabel] != plan.InstallationID || service.Labels["com.xiak.matrix.installation"] != "" {
			t.Fatal("product can be selected by control-plane migration cleanup", name)
		}
		for _, volume := range service.Volumes {
			if volume.Source == "/var/run/docker.sock" && name == "managed-worker" {
				continue
			}
			if !strings.HasPrefix(volume.Source, "/srv/matrix/products/runtime/") {
				t.Fatal("platform state exposed to product", name, volume.Source)
			}
		}
		if name == "product-db" && slices.Contains(service.Networks, "platform") {
			t.Fatal("product database bridged onto control network")
		}
	}
	if err := operator.prepareProductStorage(plan.Root, false); err != nil {
		t.Fatal(err)
	}
	if err := operator.prepareProductStorage(plan.Root, true); err == nil {
		t.Fatal("treated empty product authority as an existing installation")
	}
	database := filepath.Join(plan.Root, layout.ProductRoot, layout.PostgresData)
	if err := os.WriteFile(filepath.Join(database, "retained"), []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := operator.prepareProductStorage(plan.Root, true); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{layout.PaaSAPI, layout.PaaSWorker, layout.PostgresMigration} {
		if !bytes.Contains(readTestFile(t, plan.Root, layout.ProductRoot+"/"+key), []byte("@product-db:5432/")) {
			t.Fatal("incorrect database target")
		}
	}
	for _, id := range []release.ProductID{release.ProductApplicationPaaS, release.ProductDevOps} {
		bundle := adapter
		if id == release.ProductDevOps {
			bundle = devops
		}
		p, err := topology.Application(plan.InstallationID, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := operator.prepareApplication(plan, p, bundle, false); err != nil {
			t.Fatal(id, err)
		}
		if err := operator.prepareApplication(plan, p, bundle, true); err == nil {
			t.Fatal("empty application database admitted", id)
		}
		data := filepath.Join(plan.Root, p.Root, layout.PostgresData)
		if err := os.WriteFile(filepath.Join(data, "retained"), []byte("history"), 0600); err != nil {
			t.Fatal(err)
		}
		before := readTestFile(t, plan.Root, p.Root+"/"+layout.PostgresMigration)
		if !bytes.Contains(before, []byte("@"+p.Database()+":5432/")) {
			t.Fatal("incorrect target", id)
		}
		if err := operator.prepareApplication(plan, p, bundle, true); err != nil {
			t.Fatal(id, err)
		}
		if !bytes.Equal(before, readTestFile(t, plan.Root, p.Root+"/"+layout.PostgresMigration)) {
			t.Fatal("lost database authority")
		}
		if err := os.Remove(filepath.Join(plan.Root, p.Root, layout.PostgresPassword)); err != nil {
			t.Fatal(err)
		}
		if err := operator.prepareApplication(plan, p, bundle, true); err == nil {
			t.Fatal("recreated missing credentials", id)
		}
	}
	if err := os.WriteFile(filepath.Join(redis.Root, redis.Manifest.Files[0].Path), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProductPackage(plan, "redis", redis.ManifestSHA256); err == nil {
		t.Fatal("tampered product executed")
	}
}

func TestStageControlPlaneExcludesTenantAuthorityAndWorkloads(t *testing.T) {
	plan := newControlPlaneInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatal(err)
	}
	encoded := readTestFile(t, plan.Root, layout.IAMBootstrap)
	bootstrap, err := iamv1.DecodeBootstrapDocument(bytes.NewReader(encoded))
	if err != nil || bootstrap.Kind != iamv1.ControlPlaneBootstrapKind {
		t.Fatal("wrong IAM bootstrap profile", err)
	}
	if _, err := ensureIAMBootstrap(plan.Root, plan.InstallationID, iamv1.CombinedBootstrapKind, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatal("bootstrap replay accepted a different distribution", err)
	}
	if err := stageInstallation(plan, failingEntropy{}); err != nil || !bytes.Equal(encoded, readTestFile(t, plan.Root, layout.IAMBootstrap)) {
		t.Fatal("same-release replay rotated the installed bootstrap", err)
	}
	for _, path := range []string{layout.PaaSAPI, layout.PaaSWorker, layout.PaaSIAMCredential, layout.PaaSAuditCredential,
		layout.InstallationVerifierCredential, layout.PaaSCursorKey, layout.PaaSEdgeAssertion, layout.NodeControllerDirectory,
		layout.EnrollmentIssuerPrivateKey, layout.EnrollmentIngressPrivateKey, layout.DevOpsAPI, layout.DevOpsIAMCredential,
		layout.DevOpsExecutorPKIRoot, layout.ExecutorRoot, layout.WorkloadSecretRoot} {
		if _, err := os.Lstat(filepath.Join(plan.Root, filepath.FromSlash(path))); !os.IsNotExist(err) {
			t.Fatalf("unrequested service authority or workload %s: %v", path, err)
		}
	}
	var components []string
	for _, migration := range platformMigrationsFor(plan.Bundle.Manifest) {
		components = append(components, migration.component)
		for _, mount := range migration.mounts {
			if len(readTestFile(t, plan.Root, mount.relative)) == 0 {
				t.Fatal("missing migration input", mount.relative)
			}
		}
	}
	if !slices.Equal(components, []string{"iam", "audit"}) {
		t.Fatal("wrong control plane migration authorities", components)
	}
}

func TestControlPlanePublishesOnlyOwnedConfiguration(t *testing.T) {
	plan := newControlPlaneInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatal(err)
	}
	root := plan.Root
	if runtime.GOOS == "windows" {
		root = "/matrix-installation-root"
	}
	m := plan.Bundle.Manifest
	compiled, err := topology.Compile(m, topology.Options{
		InstallationID: plan.InstallationID, Root: root,
		Listener: plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := publishInstallationConfiguration(plan, m, compiled); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(plan.Root, layout.ArtifactCatalog)); !os.IsNotExist(err) {
		t.Fatal("uninstalled executor acquired an artifact catalog")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := verifiedInstallationConfiguration(plan); err != nil {
		t.Fatal(err)
	}
	if err := replaceReleaseConfiguration(plan, m, m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan.Root, layout.APISIXRoutes), []byte("untrusted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifiedInstallationConfiguration(plan); err == nil {
		t.Fatal("tampered gateway admitted during reauthentication")
	}
}

func TestStageAndConfigurePreserveCredentialsAndExposeOnlyWorkload(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	if runtime.GOOS != "windows" {
		postgresRoot, err := managedPath(plan.Root, layout.PostgresData)
		info, statErr := os.Lstat(postgresRoot)
		if err != nil || statErr != nil || info.Mode().Perm() != 0o711 {
			t.Fatalf("PostgreSQL bind root is not private and traversable: %v / %v", err, statErr)
		}
	}

	bootstrapBytes := readTestFile(t, plan.Root, layout.IAMBootstrap)
	bootstrap, err := iamv1.DecodeBootstrapDocument(bytes.NewReader(bootstrapBytes))
	if err != nil {
		t.Fatalf("decode staged IAM bootstrap: %v", err)
	}
	if bootstrap.InstallationID != plan.InstallationID ||
		len(bootstrap.Services) != len(iamv1.BootstrapServicePurposes()) {
		t.Fatalf("staged IAM bootstrap identity = %#v", bootstrap)
	}
	bootstrapDigest, err := iamv1.BootstrapDigest(bootstrap)
	if err != nil {
		t.Fatalf("digest staged IAM bootstrap: %v", err)
	}
	accessKeyKeyringBytes := readTestFile(t, plan.Root, layout.IAMAccessKeyWrappingKeyring)
	accessKeyKeyring, err := iamv1.DecodeAccessKeyWrappingKeyring(bytes.NewReader(accessKeyKeyringBytes))
	clear(accessKeyKeyringBytes)
	if err != nil || accessKeyKeyring.Scope.InstallationID != plan.InstallationID ||
		accessKeyKeyring.Scope.BootstrapDigest != bootstrapDigest {
		t.Fatalf("staged access-key wrapping scope = %#v / %v", accessKeyKeyring.Scope, err)
	}
	totpKeyringBytes := readTestFile(t, plan.Root, layout.IAMTOTPKeyring)
	totpKeyring, err := iamv1.DecodeTOTPKeyring(bytes.NewReader(totpKeyringBytes))
	clear(totpKeyringBytes)
	if err != nil || totpKeyring.Scope.InstallationID != plan.InstallationID ||
		totpKeyring.Scope.BootstrapDigest != bootstrapDigest {
		t.Fatalf("staged TOTP wrapping scope = %#v / %v", totpKeyring.Scope, err)
	}
	emailKeyringBytes := readTestFile(t, plan.Root, layout.IAMEmailVerificationKeyring)
	emailKeyring, err := iamv1.DecodeEmailVerificationKeyring(bytes.NewReader(emailKeyringBytes))
	clear(emailKeyringBytes)
	if err != nil || emailKeyring.Scope.InstallationID != plan.InstallationID ||
		emailKeyring.Scope.BootstrapDigest != bootstrapDigest ||
		emailKeyring.Purpose != iamv1.EmailVerificationWrappingPurpose {
		t.Fatalf("staged email-verification wrapping scope = %#v / %v", emailKeyring.Scope, err)
	}
	channelBytes := readTestFile(t, plan.Root, layout.IAMSecurityMailSMTPChannel)
	channel, err := iamv1.DecodeSecurityMailSMTPChannel(bytes.NewReader(channelBytes))
	clear(channelBytes)
	if err != nil || channel.Scope != emailKeyring.Scope ||
		channel.Purpose != iamv1.SecurityMailSubmissionPurpose ||
		channel.Host != plan.SecurityMail.Configuration.Host ||
		channel.From != plan.SecurityMail.Configuration.From {
		t.Fatalf("staged security-mail channel = %#v / %v", channel, err)
	}
	for _, relative := range []string{
		layout.IAMEmailVerificationKeyring,
		layout.IAMSecurityMailSMTPChannel,
		layout.IAMNotificationWorker,
	} {
		content, err := readManagedFile(plan.Root, filepath.FromSlash(relative), 1024*1024)
		clear(content)
		if err != nil {
			t.Fatalf("security-mail material %s is not protected: %v", relative, err)
		}
	}
	authorityKeys := map[string][]byte{}
	for _, relative := range []string{
		layout.IAMCursorKey, layout.AuditCursorKey, layout.PaaSCursorKey,
		layout.AuditEdgeAssertion, layout.PaaSEdgeAssertion,
	} {
		content := readTestFile(t, plan.Root, relative)
		decoded, decodeErr := hex.DecodeString(string(content))
		if decodeErr != nil || len(content) != 64 || len(decoded) != 32 || string(content) != strings.ToLower(string(content)) {
			clear(content)
			clear(decoded)
			t.Fatalf("staged authority key %s is invalid", relative)
		}
		for other, key := range authorityKeys {
			if bytes.Equal(key, decoded) {
				clear(content)
				clear(decoded)
				t.Fatalf("authority key %s reused %s material", relative, other)
			}
		}
		authorityKeys[relative] = decoded
		clear(content)
	}
	defer func() {
		for path, key := range authorityKeys {
			clear(key)
			delete(authorityKeys, path)
		}
	}()

	serviceCredentials := make(map[iamv1.ServicePurpose][]byte, len(bootstrap.Services))
	for _, service := range bootstrap.Services {
		serviceCredentials[service.Purpose] = service.Credential.CopyBytes()
	}
	defer func() {
		for purpose, credential := range serviceCredentials {
			clear(credential)
			delete(serviceCredentials, purpose)
		}
	}()
	serviceFiles := map[iamv1.ServicePurpose][]string{
		iamv1.ServiceIAM:                  {layout.IAMAuditCredential},
		iamv1.ServicePlatform:             {layout.PlatformIAMCredential},
		iamv1.ServicePaaS:                 {layout.PaaSIAMCredential, layout.PaaSAuditCredential},
		iamv1.ServiceAudit:                {layout.AuditIAMCredential},
		iamv1.ServiceInstallationVerifier: {layout.InstallationVerifierCredential},
	}
	for purpose, paths := range serviceFiles {
		for _, path := range paths {
			if actual := readTestFile(t, plan.Root, path); !bytes.Equal(actual, serviceCredentials[purpose]) {
				t.Fatalf("service credential file %s differs from IAM bootstrap", path)
			}
		}
	}
	administrator := bootstrap.Administrator.Password.CopyBytes()
	defer clear(administrator)
	if actual := readTestFile(t, plan.Root, layout.InitialAdministratorPassword); !bytes.Equal(actual, administrator) {
		t.Fatal("initial administrator password file differs from IAM bootstrap")
	}

	for _, database := range []struct {
		path string
		role string
	}{
		{layout.PostgresMigration, "matrix"},
		{layout.IAMAPI, "matrix_iam_api_login"},
		{layout.IAMWorker, "matrix_iam_worker_login"},
		{layout.IAMCredentialRecovery, "matrix_iam_credential_recovery_login"},
		{layout.IAMAuthenticationRecovery, "matrix_iam_authentication_recovery_login"},
		{layout.IAMBackupCustody, "matrix_iam_backup_custody_login"},
		{layout.IAMNotificationWorker, "matrix_iam_notification_worker_login"},
		{layout.AuditRuntime, "matrix_audit_runtime_login"},
		{layout.PaaSAPI, "matrix_paas_api_login"},
		{layout.PaaSWorker, "matrix_paas_worker_login"},
	} {
		content := readTestFile(t, plan.Root, database.path)
		if err := controlDatabase.validateDatabaseDSN(string(content), database.role); err != nil {
			t.Fatalf("validate staged database credential %s: %v", database.path, err)
		}
		clear(content)
	}

	before := snapshotManagedCredentials(t, plan.Root)
	if err := stageInstallation(plan, failingEntropy{}); err != nil {
		t.Fatalf("replay staged installation without new entropy: %v", err)
	}
	after := snapshotManagedCredentials(t, plan.Root)
	if !equalSnapshots(before, after) {
		t.Fatal("staging replay changed installation credentials")
	}

	compiled, err := topology.Compile(plan.Bundle.Manifest, topology.Options{
		InstallationID:   plan.InstallationID,
		Root:             "/matrix-installation-root",
		Listener:         plan.Listener,
		Port:             plan.Port,
		NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatalf("compile fixture topology: %v", err)
	}
	if err := publishInstallationConfiguration(plan, plan.Bundle.Manifest, compiled); err != nil {
		t.Fatalf("publish installation configuration: %v", err)
	}
	catalogBytes := readTestFile(t, plan.Root, layout.ArtifactCatalog)
	catalog, err := apphostingv1.DecodeArtifactCatalog(catalogBytes)
	if err != nil {
		t.Fatalf("decode artifact catalog: %v", err)
	}
	var expected []apphostingv1.ArtifactCatalogEntry
	for _, image := range plan.Bundle.Manifest.Images {
		if image.Purpose == release.ImageWorkload {
			imageIDs := image.RuntimeImageIDs()
			slices.Sort(imageIDs)
			expected = append(expected, apphostingv1.ArtifactCatalogEntry{
				ArtifactDigest: image.SourceDigest,
				LocalReference: image.RuntimeReference(),
				ImageIDs:       imageIDs,
			})
		}
	}
	slices.SortFunc(expected, func(left, right apphostingv1.ArtifactCatalogEntry) int {
		return strings.Compare(left.ArtifactDigest, right.ArtifactDigest)
	})
	if !slices.EqualFunc(
		catalog.Entries, expected,
		func(left, right apphostingv1.ArtifactCatalogEntry) bool {
			return left.ArtifactDigest == right.ArtifactDigest &&
				left.LocalReference == right.LocalReference &&
				slices.Equal(left.ImageIDs, right.ImageIDs)
		},
	) {
		t.Fatalf("workload catalog = %#v, want %#v", catalog.Entries, expected)
	}
	apisix := readTestFile(t, plan.Root, layout.APISIXRoutes)
	for _, required := range []string{
		"uri: /api/audit/v1/installation:verify",
		"uri: /api/platform/*",
		"uri: /api/paas/v1/installation:verify",
		"uri: /api/managed-services/*",
		`- "/managed-services/$1"`,
		"priority: 100",
		"uri: /v1/installation:verify",
	} {
		if !bytes.Contains(apisix, []byte(required)) {
			t.Fatalf("APISIX configuration lacks fixed verifier route %q", required)
		}
	}
	for required, count := range map[string]int{
		"X-Matrix-External-Origin: \"" + plan.NorthboundOrigin + "\"": 2,
		"X-Matrix-External-Request-Target: \"$request_uri\"":          2,
		"X-Matrix-External-Source-IP: \"$remote_addr\"":               2,
		"- Forwarded":                                              7,
		"- X-Forwarded-For":                                        7,
		"- X-Real-IP":                                              7,
		"- X-Matrix-External-Origin":                               5,
		"- X-Matrix-External-Request-Target":                       5,
		"- X-Matrix-External-Source-IP":                            5,
		"- X-Matrix-Edge-Assertion":                                8,
		"serverless-post-function:":                                2,
		`io.open("/run/matrix/audit-edge-assertion", "rb")`:        1,
		`io.open("/run/matrix/paas-edge-assertion", "rb")`:         1,
		"local value = file:read(65)":                              2,
		`ngx.req.set_header("X-Matrix-Edge-Assertion", assertion)`: 2,
	} {
		if actual := bytes.Count(apisix, []byte(required)); actual != count {
			t.Fatalf("APISIX trusted-edge directive %q count=%d want=%d", required, actual, count)
		}
	}
	for _, route := range []struct {
		start string
		end   string
	}{
		{"id: matrix-audit\n", "id: matrix-platform\n"},
		{"id: matrix-paas\n", "id: matrix-managed-services\n"},
	} {
		start := bytes.Index(apisix, []byte(route.start))
		end := bytes.Index(apisix, []byte(route.end))
		if start < 0 || end <= start {
			t.Fatalf("APISIX trusted-edge route %q is absent", route.start)
		}
		configured := apisix[start:end]
		for _, header := range []string{
			"X-Matrix-External-Origin",
			"X-Matrix-External-Request-Target",
			"X-Matrix-External-Source-IP",
		} {
			if !bytes.Contains(configured, []byte("            "+header+":")) ||
				bytes.Contains(configured, []byte("            - "+header)) {
				t.Fatalf("APISIX trusted-edge route %q does not overwrite %s exactly once", route.start, header)
			}
		}
	}
	if bytes.Contains(apisix, []byte("matrix-service-auth")) ||
		bytes.Contains(apisix, []byte("apisix-iam-credential")) ||
		bytes.Contains(apisix, []byte("matrix-devops")) ||
		bytes.Contains(apisix, []byte("devops-api:8080")) {
		t.Fatal("PaaS-only APISIX routes leak authority or expose unselected DevOps")
	}
	readyStart := bytes.Index(apisix, []byte("id: matrix-ready"))
	readyEnd := bytes.Index(apisix, []byte("id: matrix-iam"))
	if readyStart < 0 || readyEnd <= readyStart {
		t.Fatal("APISIX readiness route is absent")
	}
	readyRoute := apisix[readyStart:readyEnd]
	if !bytes.Contains(readyRoute, []byte("serverless-pre-function")) ||
		!bytes.Contains(readyRoute, []byte("priority: 1000")) ||
		bytes.Contains(readyRoute, []byte("upstream:")) {
		t.Fatal("APISIX readiness route depends on a platform upstream")
	}
	mainConfig := readTestFile(t, plan.Root, layout.APISIXConfig)
	for _, required := range []string{
		"config_provider: yaml", "stream_plugins: []", "user: root",
		"serverless-post-function",
		"client_body_temp_path /tmp/",
	} {
		if !bytes.Contains(mainConfig, []byte(required)) {
			t.Fatalf("APISIX main configuration lacks runtime boundary %q", required)
		}
	}
	if actual := string(readTestFile(t, plan.Root, layout.APISIXUID)); actual != compiled.ProjectName {
		t.Fatalf("APISIX instance identity = %q, want %q", actual, compiled.ProjectName)
	}
	nginxPath, err := managedPath(plan.Root, filepath.FromSlash(layout.APISIXNginx))
	if err != nil {
		t.Fatalf("resolve APISIX runtime file: %v", err)
	}
	providerContent := []byte("# generated by APISIX\n")
	if err := os.WriteFile(nginxPath, providerContent, 0o600); err != nil {
		t.Fatalf("simulate APISIX runtime write: %v", err)
	}
	if err := publishInstallationConfiguration(plan, plan.Bundle.Manifest, compiled); err != nil {
		t.Fatalf("replay configuration with provider-owned runtime file: %v", err)
	}
	if actual := readTestFile(t, plan.Root, layout.APISIXNginx); !bytes.Equal(actual, providerContent) {
		t.Fatal("configuration replay replaced provider-owned APISIX runtime content")
	}

	publicConfiguration := bytes.Join([][]byte{
		readTestFile(t, plan.Root, layout.Compose),
		catalogBytes,
		apisix,
		mainConfig,
	}, nil)
	secrets := [][]byte{
		administrator,
		readTestFile(t, plan.Root, layout.PostgresPassword),
		readTestFile(t, plan.Root, layout.BackupSealKey),
		readTestFile(t, plan.Root, layout.IAMCursorKey),
		readTestFile(t, plan.Root, layout.AuditCursorKey),
		readTestFile(t, plan.Root, layout.PaaSCursorKey),
		readTestFile(t, plan.Root, layout.AuditEdgeAssertion),
		readTestFile(t, plan.Root, layout.PaaSEdgeAssertion),
	}
	for _, credential := range serviceCredentials {
		secrets = append(secrets, credential)
	}
	for _, secret := range secrets {
		if len(secret) == 0 || bytes.Contains(publicConfiguration, secret) {
			t.Fatal("generated configuration contains credential material")
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(nginxPath, 0o644); err != nil {
			t.Fatalf("drift APISIX runtime permissions: %v", err)
		}
		if err := publishInstallationConfiguration(
			plan, plan.Bundle.Manifest, compiled,
		); !errors.Is(err, platformcommand.ErrEffectConflict) {
			t.Fatalf("unsafe APISIX runtime replay error=%v", err)
		}
	}
}

func TestStageRejectsReusedProductEdgeAssertion(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage edge assertion fixture: %v", err)
	}
	paasAssertion := readTestFile(t, plan.Root, layout.PaaSEdgeAssertion)
	defer clear(paasAssertion)
	auditPath, err := managedPath(plan.Root, filepath.FromSlash(layout.AuditEdgeAssertion))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditPath, paasAssertion, 0o600); err != nil {
		t.Fatalf("reuse product edge assertion: %v", err)
	}
	if err := stageInstallation(plan, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("reused product edge assertion error = %v", err)
	}
}

func TestStageSecurityMailRejectsConfigurationScopeAndStoredChannelSubstitution(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage security-mail fixture: %v", err)
	}
	before := snapshotManagedCredentials(t, plan.Root)

	replacement := testSecurityMailInput(t)
	replacement.Configuration.Host = "smtp-replacement.matrix.test"
	digest, err := installationv1.SecurityMailConfigurationDigest(replacement.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Digest = digest
	replaced := plan
	replaced.SecurityMail = replacement
	if err := stageInstallation(replaced, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("security-mail replacement error = %v", err)
	}
	if after := snapshotManagedCredentials(t, plan.Root); !equalSnapshots(before, after) {
		t.Fatal("rejected security-mail replacement changed installation credentials")
	}

	wrongScope := plan
	wrongScope.InstallationID = "mxi-22222222222222222222222222222222"
	if err := stageInstallation(wrongScope, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("cross-installation security-mail replay error = %v", err)
	}
	if after := snapshotManagedCredentials(t, plan.Root); !equalSnapshots(before, after) {
		t.Fatal("rejected installation scope changed installation credentials")
	}

	channelPath, err := managedPath(plan.Root, filepath.FromSlash(layout.IAMSecurityMailSMTPChannel))
	if err != nil {
		t.Fatal(err)
	}
	channelBytes := readTestFile(t, plan.Root, layout.IAMSecurityMailSMTPChannel)
	channel, err := iamv1.DecodeSecurityMailSMTPChannel(bytes.NewReader(channelBytes))
	clear(channelBytes)
	if err != nil {
		t.Fatal(err)
	}
	channel.Host = "smtp-drift.matrix.test"
	replacementBytes, err := iamv1.EncodeSecurityMailSMTPChannel(channel)
	channel = iamv1.SecurityMailSMTPChannel{}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(channelPath, replacementBytes, 0o600); err != nil {
		clear(replacementBytes)
		t.Fatal(err)
	}
	clear(replacementBytes)
	if _, err := authenticateInstalledPlan(installedPlanFrom(plan)); err == nil {
		t.Fatal("stored SMTP channel drift authenticated against the sealed journal")
	}
}

func TestStageSecurityMailRejectsOrphanedChannel(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage security-mail fixture: %v", err)
	}

	keyPath, err := managedPath(plan.Root, filepath.FromSlash(layout.IAMEmailVerificationKeyring))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticateInstalledPlan(installedPlanFrom(plan)); err == nil {
		t.Fatal("installed plan authenticated without its email-verification keyring")
	}
	if err := stageInstallation(plan, failingEntropy{}); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("orphaned SMTP channel error = %v", err)
	}
	if actual := readTestFile(t, plan.Root, layout.IAMSecurityMailSMTPChannel); actual == nil {
		t.Fatal("orphaned SMTP channel was not retained for explicit repair")
	}
}

func TestFederationRegistrationSurvivesDirectoryHostRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("platform filesystem permissions require Linux")
	}
	plan := newControlPlaneInstallPlan(t)
	plan.Listener = "127.0.0.1"
	plan.NorthboundOrigin = "https://matrix.example.test:443"
	current := plan.Bundle.Manifest
	previous := current
	// Accepted standalone host produced by ad5b35e2d before IAM federation.
	previous.TopologyDigest = "sha256:270fe8f90936c68983abfe2d70bc8bc68a42fd38e1d808219cf39dcf68c1a337"
	opt := topology.Options{Root: plan.Root, InstallationID: plan.InstallationID, Listener: plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin}
	old, err := topology.CompileInstalled(previous, opt)
	if err != nil || topology.SupportsCandidateContract(previous) || !topology.SupportsApplicationGateway(previous) {
		t.Fatalf("cannot preserve directory predecessor: %v", err)
	}
	if err := publishInstallationConfiguration(plan, previous, old); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(plan.Root, layout.IAMFederationDirectory, "providers.json")
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("registration added before upgrade")
	}
	if err := replaceReleaseConfiguration(plan, previous, current); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(file); err != nil || string(bytes.TrimSpace(b)) != "[]" {
		t.Fatal("missing empty private registration", err)
	}
	// This is an opaque, operator-owned document. It must never be regenerated
	// or copied into the public control-plane configuration.
	data := []byte("private-operator-configuration")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceReleaseConfiguration(plan, current, previous); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{layout.APISIXRoutes, layout.Compose} {
		actual, err := os.ReadFile(filepath.Join(plan.Root, f))
		if err != nil || bytes.Contains(actual, data) {
			t.Fatal("public configuration leaked a private registration", err)
		}
	}
	if err := replaceReleaseConfiguration(plan, previous, current); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, data) {
		t.Fatal("lost private registration on rollback", err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureFederationRegistry(plan.Root, current); err == nil {
		t.Fatal("broadly readable registration accepted")
	}
}

func TestUpgradeConfigurationReplacesOnlyReleaseDerivedFilesAndReplaysBothWays(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine upgrade configuration targets Linux")
	}
	plan := newUpgradePlan(t)
	source, err := authenticateInstalledPlan(plan.Source)
	if err != nil {
		t.Fatalf("authenticate upgrade source: %v", err)
	}
	defer clear(source.TrustBytes)
	credentials := snapshotManagedCredentials(t, source.Root)
	runtimeBoundary := newImageRuntime(plan.Target.Bundle.Manifest, true)

	if err := configureUpgrade(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("configure upgrade: %v", err)
	}
	assertReleaseConfiguration(t, plan.Target)
	if after := snapshotManagedCredentials(t, source.Root); !equalSnapshots(credentials, after) {
		t.Fatal("upgrade configuration changed installation credentials")
	}
	if err := configureUpgrade(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("replay upgrade configuration: %v", err)
	}

	if err := restoreUpgradeConfiguration(plan); err != nil {
		t.Fatalf("restore source configuration: %v", err)
	}
	assertReleaseConfiguration(t, source)
	if err := restoreUpgradeConfiguration(plan); err != nil {
		t.Fatalf("replay source configuration restore: %v", err)
	}

	composePath := filepath.Join(source.Root, filepath.FromSlash(layout.Compose))
	if err := os.WriteFile(composePath, []byte(`{"unowned":true}`), 0o600); err != nil {
		t.Fatalf("drift upgrade configuration: %v", err)
	}
	if err := configureUpgrade(
		context.Background(), runtimeBoundary, plan,
	); !errors.Is(err, platformcommand.ErrEffectConflict) {
		t.Fatalf("unrelated configuration drift error = %v", err)
	}
}

func TestProductFoundationUpgradeRestoresExactProductlessConfiguration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine product-foundation configuration targets Linux")
	}
	plan := newProductFoundationUpgradePlan(t)
	orphanedChannel := filepath.Join(
		plan.Source.Root, filepath.FromSlash(layout.IAMSecurityMailSMTPChannel),
	)
	if err := os.WriteFile(orphanedChannel, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write partial predecessor custody: %v", err)
	}
	if authenticated, err := authenticateInstalledPlan(plan.Source); err == nil {
		clear(authenticated.TrustBytes)
		t.Fatal("productless predecessor authenticated with partial security-mail custody")
	}
	if err := os.Remove(orphanedChannel); err != nil {
		t.Fatalf("remove partial predecessor custody: %v", err)
	}
	source, err := authenticateInstalledPlan(plan.Source)
	if err != nil {
		t.Fatalf("authenticate productless predecessor: %v", err)
	}
	defer clear(source.TrustBytes)
	beforeCompose := readTestFile(t, source.Root, layout.Compose)
	beforeRoutes := readTestFile(t, source.Root, layout.APISIXRoutes)
	legacyBootstrap := readTestFile(t, source.Root, layout.IAMBootstrap)
	if !release.IsLegacyProductlessManifest(source.Bundle.Manifest) ||
		bytes.Contains(beforeRoutes, []byte("matrix-platform")) ||
		!bytes.Contains(beforeRoutes, []byte(`"paas-ui:8080": 1`)) {
		t.Fatal("installed predecessor does not expose the fixed productless configuration")
	}

	if err := stageUpgradeInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage product-foundation target: %v", err)
	}
	if actual := readTestFile(t, source.Root, layout.IAMBootstrap); !bytes.Equal(actual, legacyBootstrap) {
		t.Fatal("target staging rewrote the rollback-owned productless bootstrap")
	}
	if credential := readTestFile(t, source.Root, layout.PlatformIAMCredential); !validGeneratedCredential(
		credential, "mx1.", false,
	) {
		t.Fatal("target staging did not enroll a bounded Platform credential")
	}
	runtimeBoundary := newImageRuntime(plan.Target.Bundle.Manifest, true)
	if err := configureUpgrade(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("configure product-foundation upgrade: %v", err)
	}
	currentRoutes := readTestFile(t, source.Root, layout.APISIXRoutes)
	if !bytes.Contains(currentRoutes, []byte("matrix-platform")) ||
		!bytes.Contains(currentRoutes, []byte(`"matrix-ui:8080": 1`)) ||
		bytes.Contains(currentRoutes, []byte(`"paas-ui:8080": 1`)) {
		t.Fatal("target configuration did not publish the unified product shell")
	}
	if err := restoreUpgradeConfiguration(plan); err != nil {
		t.Fatalf("restore productless predecessor configuration: %v", err)
	}
	if actual := readTestFile(t, source.Root, layout.Compose); !bytes.Equal(actual, beforeCompose) {
		t.Fatal("rollback did not restore byte-exact productless Compose input")
	}
	if actual := readTestFile(t, source.Root, layout.APISIXRoutes); !bytes.Equal(actual, beforeRoutes) {
		t.Fatal("rollback did not restore byte-exact productless APISIX input")
	}
	if err := restoreUpgradeConfiguration(plan); err != nil {
		t.Fatalf("replay productless predecessor restoration: %v", err)
	}
}

func TestPrepareReleaseRollbackRemovesOnlyCurrentAndRestoresPreviousConfiguration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine release rollback targets Linux")
	}
	upgrade := newUpgradePlan(t)
	previous, err := authenticateInstalledPlan(upgrade.Source)
	if err != nil {
		t.Fatalf("authenticate rollback predecessor: %v", err)
	}
	defer clear(previous.TrustBytes)
	if err := configureUpgrade(
		context.Background(), newImageRuntime(upgrade.Target.Bundle.Manifest, true), upgrade,
	); err != nil {
		t.Fatalf("configure rollback current release: %v", err)
	}
	expectation, err := compileUpgradeExpectation(upgrade.Target)
	if err != nil {
		t.Fatalf("compile rollback current expectation: %v", err)
	}
	runtimeBoundary := newPlatformCleanupRuntime(t, upgrade.Target, expectation)
	rollback := platformcommand.RollbackPlan{
		Current: upgrade.Target, Previous: upgrade.Source,
	}

	if err := prepareReleaseRollback(
		context.Background(), runtimeBoundary, rollback,
	); err != nil {
		t.Fatalf("prepare explicit release rollback: %v", err)
	}
	assertReleaseConfiguration(t, previous)
	wantContainers := len(expectation.Services) + 1
	wantNetworks := len(expectation.Networks)
	if len(runtimeBoundary.containers) != 0 || len(runtimeBoundary.networks) != 0 ||
		runtimeBoundary.containerRemovals != wantContainers ||
		runtimeBoundary.networkRemovals != wantNetworks ||
		runtimeBoundary.unexpectedRemovals != 0 {
		t.Fatalf(
			"release rollback inventory=%d/%d removals=%d/%d unexpected=%d",
			len(runtimeBoundary.containers), len(runtimeBoundary.networks),
			runtimeBoundary.containerRemovals, runtimeBoundary.networkRemovals,
			runtimeBoundary.unexpectedRemovals,
		)
	}
	if err := prepareReleaseRollback(
		context.Background(), runtimeBoundary, rollback,
	); err != nil {
		t.Fatalf("replay explicit release rollback: %v", err)
	}
	if runtimeBoundary.containerRemovals != wantContainers ||
		runtimeBoundary.networkRemovals != wantNetworks {
		t.Fatal("release rollback replay removed additional provider objects")
	}
}

func TestAutomaticUpgradeRollbackAuthenticatesEachReleaseOnceAndReauthenticatesReplay(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine automatic rollback targets Linux")
	}
	upgrade := newUpgradePlan(t)
	if err := configureUpgrade(
		context.Background(), newImageRuntime(upgrade.Target.Bundle.Manifest, true), upgrade,
	); err != nil {
		t.Fatalf("configure rollback current release: %v", err)
	}
	previous, err := authenticateInstalledPlan(upgrade.Source)
	if err != nil {
		t.Fatalf("authenticate rollback predecessor fixture: %v", err)
	}
	defer clear(previous.TrustBytes)
	currentExpectation, err := compileUpgradeExpectation(upgrade.Target)
	if err != nil {
		t.Fatalf("compile rollback current expectation: %v", err)
	}
	previousExpectation, err := compileUpgradeExpectation(previous)
	if err != nil {
		t.Fatalf("compile rollback predecessor expectation: %v", err)
	}
	runtimeBoundary := newAutomaticRollbackRuntime(
		t, upgrade.Target, currentExpectation, previous, previousExpectation,
	)
	verifier := &recordingInstallationVerifier{}
	verificationCalls := 0
	verifyDirectory := func(root string, trustBytes []byte) (release.VerifiedBundle, error) {
		verificationCalls++
		bundle, verifyErr := release.VerifyDirectory(root, trustBytes)
		if verifyErr == nil && verificationCalls == 2 {
			unusedPayload := filepath.Join(
				previous.Bundle.Root,
				filepath.FromSlash(previous.Bundle.Manifest.Files[0].Path),
			)
			if removeErr := os.Remove(unusedPayload); removeErr != nil {
				t.Fatalf("remove authenticated unused payload: %v", removeErr)
			}
		}
		return bundle, verifyErr
	}

	if err := rollbackUpgradeWithVerifier(
		context.Background(), runtimeBoundary, verifier, upgrade, verifyDirectory,
	); err != nil {
		t.Fatalf("automatic rollback with one authenticated view: %v", err)
	}
	if verificationCalls != 2 {
		t.Fatalf("automatic rollback directory verifications = %d, want 2", verificationCalls)
	}
	if runtimeBoundary.source.composeCalls != 1 || verifier.calls != 1 {
		t.Fatalf(
			"automatic rollback start/verify calls = %d/%d, want 1/1",
			runtimeBoundary.source.composeCalls, verifier.calls,
		)
	}
	assertReleaseConfiguration(t, previous)

	providerCalls := runtimeBoundary.calls
	if err := rollbackUpgrade(
		context.Background(), runtimeBoundary, verifier, upgrade,
	); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("automatic rollback replay after release drift = %v", err)
	}
	if runtimeBoundary.calls != providerCalls {
		t.Fatal("automatic rollback replay reached provider effects before reauthentication")
	}
}

func TestLoadInstallImagesUsesAuthenticatedStdinAndExactIdentities(t *testing.T) {
	for _, store := range []struct {
		name            string
		useSourceDigest bool
	}{
		{name: "classic-docker"},
		{name: "containerd-image-store", useSourceDigest: true},
	} {
		t.Run(store.name, func(t *testing.T) {
			plan := newInstallPlan(t)
			if err := stageInstallation(plan, rand.Reader); err != nil {
				t.Fatalf("stage installation: %v", err)
			}
			runtimeBoundary := newImageRuntimeForStore(
				plan.Bundle.Manifest, false, store.useSourceDigest,
			)
			if err := loadInstallImages(context.Background(), runtimeBoundary, plan); err != nil {
				t.Fatalf("load installation images: %v", err)
			}
			if len(runtimeBoundary.loads) != len(plan.Bundle.Manifest.Images) ||
				len(runtimeBoundary.tags) != len(plan.Bundle.Manifest.Images) {
				t.Fatalf(
					"image load/tag counts = %d/%d, want %d/%d",
					len(runtimeBoundary.loads), len(runtimeBoundary.tags),
					len(plan.Bundle.Manifest.Images), len(plan.Bundle.Manifest.Images),
				)
			}
			for _, image := range plan.Bundle.Manifest.Images {
				actualID := image.ImageID
				if store.useSourceDigest {
					actualID = image.SourceDigest
				}
				if !runtimeBoundary.present[actualID] ||
					runtimeBoundary.references[image.LocalReference] != actualID {
					t.Fatalf("image %s was not published by exact loaded identity", image.Component)
				}
			}
			for _, arguments := range runtimeBoundary.commands {
				joined := strings.Join(arguments, " ")
				if strings.Contains(joined, " pull") || strings.Contains(joined, " build") ||
					strings.Contains(joined, " push") || strings.Contains(joined, " registry") {
					t.Fatalf("offline image loader used forbidden provider command %q", joined)
				}
			}
			loads, tags := len(runtimeBoundary.loads), len(runtimeBoundary.tags)
			if err := loadInstallImages(context.Background(), runtimeBoundary, plan); err != nil {
				t.Fatalf("replay image loading: %v", err)
			}
			if len(runtimeBoundary.loads) != loads || len(runtimeBoundary.tags) != tags {
				t.Fatal("image-loading replay changed already verified images")
			}
		})
	}
}

func TestLoadInstallImagesRejectsDriftedPublishedReference(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	runtimeBoundary := newImageRuntime(plan.Bundle.Manifest, false)
	image := plan.Bundle.Manifest.Images[0]
	driftedID := "sha256:" + strings.Repeat("0", 64)
	runtimeBoundary.present[driftedID] = true
	runtimeBoundary.references[image.LocalReference] = driftedID
	err := loadInstallImages(context.Background(), runtimeBoundary, plan)
	if !errors.Is(err, platformcommand.ErrEffectVerification) ||
		len(runtimeBoundary.loads) != 0 || len(runtimeBoundary.tags) != 0 {
		t.Fatalf("drifted image reference result = %v, loads/tags = %d/%d", err, len(runtimeBoundary.loads), len(runtimeBoundary.tags))
	}
}

func TestInstalledIAMImageRejectsUnprovedReleaseIdentity(t *testing.T) {
	for _, scenario := range []string{"missing-declaration", "duplicate-declaration", "absent", "drifted"} {
		t.Run(scenario, func(t *testing.T) {
			plan := newInstallPlan(t)
			manifest := plan.Bundle.Manifest
			runtimeBoundary := newImageRuntimeForStore(manifest, true, true)
			var iamImage release.Image
			for _, image := range manifest.Images {
				if image.Component == "iam" {
					iamImage = image
				}
			}
			switch scenario {
			case "missing-declaration":
				manifest.Images = slices.DeleteFunc(slices.Clone(manifest.Images), func(image release.Image) bool { return image.Component == "iam" })
			case "duplicate-declaration":
				manifest.Images = append(slices.Clone(manifest.Images), iamImage)
			case "absent":
				delete(runtimeBoundary.references, iamImage.RuntimeReference())
			case "drifted":
				runtimeBoundary.references[iamImage.RuntimeReference()] = "sha256:" + strings.Repeat("0", 64)
			}
			if imageID, err := inspectInstalledIAMImage(context.Background(), runtimeBoundary, manifest); imageID != "" || !errors.Is(err, platformcommand.ErrEffectVerification) {
				t.Fatalf("unproved IAM identity accepted: %q / %v", imageID, err)
			}
			for _, command := range runtimeBoundary.commands {
				if len(command) < 2 || command[0] != "image" || command[1] != "inspect" {
					t.Fatal("IAM image selection performed a provider mutation")
				}
			}
		})
	}
}

func TestCredentialRecoveryUsesInstalledImmutableIAMImage(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine recovery effects target Linux")
	}
	for _, store := range []string{"classic", "containerd"} {
		t.Run(store, func(t *testing.T) {
			plan, expectation := configuredPlatformStartFixture(t, release.CurrentDatabaseProfile())
			runtimeBoundary := newPlatformStartRuntimeForStore(plan, expectation, store == "containerd")
			runtimeBoundary.started = true
			effects := &Effects{runtime: runtimeBoundary}
			request := platformcommand.CredentialRecoveryPlan{
				InstalledPlan: installedPlanFrom(plan), CommandID: plan.CorrelationID,
				InputCommitment: "sha256:" + strings.Repeat("a", 64),
			}
			for _, mode := range []string{"inspect", "apply"} {
				arguments, expected, err := effects.credentialRecoveryContainer(context.Background(), request, mode, true)
				if err != nil || !slices.Contains(arguments, runtimeBoundary.iamImageID) ||
					expected.service.Image != runtimeBoundary.iamImageID ||
					!slices.Equal(expected.service.ImageIDs, []string{runtimeBoundary.iamImageID}) ||
					!hasArgumentPair(arguments, "--pull", "never") {
					t.Fatalf("%s recovery did not bind the installed immutable IAM image: %v", mode, err)
				}
			}
		})
	}
}

func TestLoadInstallImagesKeepsStartedFailureOutcomeUnknown(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	runtimeBoundary := newImageRuntime(plan.Bundle.Manifest, false)
	runtimeBoundary.failLoad = true
	err := loadInstallImages(context.Background(), runtimeBoundary, plan)
	if !errors.Is(err, platformcommand.ErrEffectOutcomeUnknown) {
		t.Fatalf("started image load failure = %v", err)
	}
}

func TestLoadInstallImagesKeepsStartedTagFailureOutcomeUnknown(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	runtimeBoundary := newImageRuntime(plan.Bundle.Manifest, false)
	runtimeBoundary.failTag = true
	err := loadInstallImages(context.Background(), runtimeBoundary, plan)
	if !errors.Is(err, platformcommand.ErrEffectOutcomeUnknown) {
		t.Fatalf("started image tag failure = %v", err)
	}
}

func TestIAMMigrationArgumentsBindInstallationWithoutCredentialValue(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage IAM migration fixture: %v", err)
	}
	var imageReference string
	for _, image := range plan.Bundle.Manifest.Images {
		if image.Component == "iam" {
			imageReference = image.RuntimeReference()
			break
		}
	}
	if imageReference == "" {
		t.Fatal("IAM image identity is absent from fixture")
	}
	arguments, err := migrationArguments(
		plan,
		plan.Bundle,
		"matrix-test",
		"network-test",
		imageReference,
		platformMigrations[0],
		"verify",
	)
	if err != nil {
		t.Fatalf("compile IAM migration arguments: %v", err)
	}
	if !hasArgumentPair(
		arguments,
		"--env",
		migrationInstallationIDEnvironment+"="+plan.InstallationID,
	) || !hasArgumentPair(
		arguments,
		"--env",
		"MATRIX_MIGRATION_PLATFORM_IAM_CREDENTIAL_FILE=/run/matrix/platform-iam-credential",
	) {
		t.Fatalf("IAM migration arguments lack fixed installation bindings: %q", strings.Join(arguments, " "))
	}
	credential := readTestFile(t, plan.Root, layout.PlatformIAMCredential)
	if bytes.Contains([]byte(strings.Join(arguments, " ")), credential) {
		t.Fatal("IAM migration arguments contain platform credential material")
	}
}

func TestProductlessMigrationProfileDoesNotRequireFuturePlatformCredential(t *testing.T) {
	hasMount := func(mounts []migrationMount, relative string) bool {
		return slices.ContainsFunc(mounts, func(mount migrationMount) bool {
			return mount.relative == relative
		})
	}
	legacy := releasetest.ProductlessManifest()
	migrations := platformMigrationsFor(legacy)
	if len(migrations) != 3 || migrations[0].name != "iam" ||
		migrations[0].bindInstallationID || len(migrations[0].mounts) != 3 {
		t.Fatalf("productless migration profile = %#v", migrations)
	}
	for _, mount := range migrations[0].mounts {
		if mount.relative == layout.PlatformIAMCredential ||
			mount.environment == "MATRIX_MIGRATION_PLATFORM_IAM_CREDENTIAL_FILE" {
			t.Fatal("productless migration profile requires a future Platform credential")
		}
	}
	current := platformMigrationsFor(releasetest.Manifest())
	if len(current) != len(platformMigrations) || !current[0].bindInstallationID ||
		!hasMount(current[0].mounts, layout.PlatformIAMCredential) {
		t.Fatalf("current migration profile lost its Platform authority binding: %#v", current)
	}
	devops := platformMigrationsFor(releasetest.DevOpsManifest())
	if len(devops) != len(platformMigrations)+1 ||
		!hasMount(devops[0].mounts, layout.PlatformIAMCredential) ||
		!hasMount(devops[0].mounts, layout.DevOpsIAMCredential) ||
		devops[3].component != "devops" ||
		devops[3].entrypoint != "/matrix/bin/matrix-devops-migrate" ||
		len(devops[3].mounts) != 6 ||
		devops[3].mounts[2].relative != layout.DevOpsCheckReporter ||
		devops[3].mounts[3].relative != layout.DevOpsSourceFetcher ||
		devops[3].mounts[4].relative != layout.DevOpsSourceObserver ||
		devops[3].mounts[5].relative != layout.DevOpsWorker {
		t.Fatalf("DevOps migration profile is incomplete: %#v", devops)
	}
}

func TestProductlessAPISIXContractRemainsByteExact(t *testing.T) {
	digest := sha256.Sum256(legacyProductlessAPISIXStandaloneConfig())
	if actual := "sha256:" + hex.EncodeToString(digest[:]); actual != "sha256:54ab64082c49cf1ca7e3665c72dc0a89b28831ebf94997c6016f3e70f7a1b1a3" {
		t.Fatalf("productless APISIX contract drifted: %s", actual)
	}
}

func TestMigrateInstallationUsesFixedGoBinariesWithoutCredentialArguments(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine migration effects target Linux")
	}
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	images := newImageRuntime(plan.Bundle.Manifest, true)
	if err := configureInstallation(context.Background(), images, plan); err != nil {
		t.Fatalf("configure installation: %v", err)
	}
	compiled, err := topology.Compile(plan.Bundle.Manifest, topology.Options{
		InstallationID: plan.InstallationID, Root: plan.Root,
		Listener: plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatalf("compile migration topology: %v", err)
	}
	runtimeBoundary := newMigrationRuntime(plan, compiled.ProjectName)
	if err := migrateInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("migrate installation: %v", err)
	}
	if runtimeBoundary.composeCalls != 1 || len(runtimeBoundary.runs) != 6 {
		t.Fatalf("migration provider calls compose=%d run=%d", runtimeBoundary.composeCalls, len(runtimeBoundary.runs))
	}
	wantModes := []string{"apply", "apply", "apply", "verify", "verify", "verify"}
	wantEntrypoints := []string{
		"/matrix/bin/matrix-iam-migrate",
		"/matrix/bin/matrix-audit-migrate",
		"/matrix/bin/matrix-paas-migrate",
		"/matrix/bin/matrix-iam-migrate",
		"/matrix/bin/matrix-audit-migrate",
		"/matrix/bin/matrix-paas-migrate",
	}
	secretValues := [][]byte{
		readTestFile(t, plan.Root, layout.PostgresMigration),
		readTestFile(t, plan.Root, layout.IAMAPI),
		readTestFile(t, plan.Root, layout.IAMWorker),
		readTestFile(t, plan.Root, layout.IAMCredentialRecovery),
		readTestFile(t, plan.Root, layout.IAMAuthenticationRecovery),
		readTestFile(t, plan.Root, layout.IAMBackupCustody),
		readTestFile(t, plan.Root, layout.IAMNotificationWorker),
		readTestFile(t, plan.Root, layout.AuditRuntime),
		readTestFile(t, plan.Root, layout.PaaSAPI),
		readTestFile(t, plan.Root, layout.PaaSWorker),
	}
	for index, arguments := range runtimeBoundary.runs {
		joined := strings.Join(arguments, " ")
		if arguments[len(arguments)-1] != wantModes[index] ||
			!hasArgumentPair(arguments, "--entrypoint", wantEntrypoints[index]) ||
			!hasArgumentPair(arguments, "--pull", "never") ||
			!slices.Contains(arguments, "--read-only") ||
			strings.Contains(joined, "docker.sock") ||
			strings.Contains(joined, "--privileged") ||
			strings.Contains(joined, "--network host") {
			t.Fatalf("migration command %d violates fixed isolation: %q", index, joined)
		}
		for _, secret := range secretValues {
			if bytes.Contains([]byte(joined), secret) {
				t.Fatalf("migration command %d contains database credential material", index)
			}
		}
		isIAM := wantEntrypoints[index] == "/matrix/bin/matrix-iam-migrate"
		hasProfileCatalog := strings.Contains(joined, "dst=/run/matrix/iam-product-authorization.json,readonly") &&
			hasArgumentPair(arguments, "--env", installationv1.IAMProductAuthorizationMigrationFileEnvironment+"=/run/matrix/iam-product-authorization.json")
		if hasProfileCatalog != isIAM {
			t.Fatalf("migration command %d release Profile mount=%v, IAM=%v: %q", index, hasProfileCatalog, isIAM, joined)
		}
	}
	installation, err := verifiedInstallationConfiguration(plan)
	if err != nil {
		t.Fatalf("authenticate migration verification fixture: %v", err)
	}
	runtimeBoundary.composeCalls = 0
	runtimeBoundary.runs = nil
	if err := verifyInstallationMigrations(
		context.Background(), runtimeBoundary, plan, installation,
	); err != nil {
		t.Fatalf("verify installation migrations: %v", err)
	}
	if runtimeBoundary.composeCalls != 0 || len(runtimeBoundary.runs) != len(platformMigrations) {
		t.Fatalf(
			"verify-only migration provider calls compose=%d run=%d",
			runtimeBoundary.composeCalls, len(runtimeBoundary.runs),
		)
	}
	for _, arguments := range runtimeBoundary.runs {
		if arguments[len(arguments)-1] != "verify" {
			t.Fatalf("migration verification applied state: %q", strings.Join(arguments, " "))
		}
	}
}

func TestMigrateInstallationRejectsTamperedReleaseProfileCatalogBeforeProviderEffect(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine migration effects target Linux")
	}
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	images := newImageRuntime(plan.Bundle.Manifest, true)
	if err := configureInstallation(context.Background(), images, plan); err != nil {
		t.Fatalf("configure installation: %v", err)
	}
	compiled, err := topology.Compile(plan.Bundle.Manifest, topology.Options{
		InstallationID: plan.InstallationID, Root: plan.Root,
		Listener: plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	runtimeBoundary := newMigrationRuntime(plan, compiled.ProjectName)
	relative := filepath.Join(layout.ReleaseDirectory(plan.Bundle.Manifest.Release.ID), filepath.FromSlash(release.IAMProductAuthorizationPath))
	target, err := managedPath(plan.Root, relative)
	if err != nil || os.WriteFile(target, []byte(`{"tampered":true}`), 0o600) != nil {
		t.Fatal("tamper staged release catalog", err)
	}
	if err := migrateInstallation(context.Background(), runtimeBoundary, plan); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("tampered release catalog migration = %v", err)
	}
	if runtimeBoundary.composeCalls != 0 || len(runtimeBoundary.runs) != 0 {
		t.Fatal("tampered release catalog reached a provider effect")
	}
}

func TestMigrateUpgradeUsesTargetBinariesOnTheOwnedSourceNetwork(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine migration effects target Linux")
	}
	plan := newUpgradePlan(t)
	source, err := authenticateInstalledPlan(plan.Source)
	if err != nil {
		t.Fatalf("authenticate migration upgrade source: %v", err)
	}
	defer clear(source.TrustBytes)
	compiled, err := topology.Compile(plan.Target.Bundle.Manifest, topology.Options{
		InstallationID: plan.Target.InstallationID, Root: plan.Target.Root,
		Listener: plan.Target.Listener, Port: plan.Target.Port, NorthboundOrigin: plan.Target.NorthboundOrigin,
	})
	if err != nil {
		t.Fatalf("compile migration upgrade target: %v", err)
	}
	runtimeBoundary := newMigrationRuntime(plan.Target, compiled.ProjectName)
	runtimeBoundary.release = source.Bundle.Manifest.Release.ID
	if err := configureUpgrade(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("configure migration upgrade: %v", err)
	}
	if err := migrateUpgrade(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("migrate upgrade: %v", err)
	}
	if runtimeBoundary.composeCalls != 0 {
		t.Fatal("upgrade migration recreated PostgreSQL from target Compose configuration")
	}
	want := make(map[string]struct{}, len(platformMigrations)*2)
	for _, migration := range platformMigrations {
		for _, mode := range []string{"apply", "verify"} {
			want[migration.name+"/"+mode] = struct{}{}
		}
	}
	for _, arguments := range runtimeBoundary.runs {
		mode := arguments[len(arguments)-1]
		name := ""
		for _, migration := range platformMigrations {
			if hasArgumentPair(arguments, "--entrypoint", migration.entrypoint) {
				name = migration.name
				break
			}
		}
		if _, found := want[name+"/"+mode]; !found ||
			!hasArgumentPair(arguments, "--network", runtimeBoundary.controlNetwork) ||
			!hasArgumentPair(
				arguments, "--label",
				"com.xiak.matrix.release="+plan.Target.Bundle.Manifest.Release.ID,
			) {
			t.Fatalf("upgrade migration escaped its target/source binding: %q", strings.Join(arguments, " "))
		}
		delete(want, name+"/"+mode)
	}
	if len(want) != 0 {
		t.Fatalf("upgrade migration modes are incomplete: %#v", want)
	}
}

func TestStartInstallationObservesThenConvergesFixedOfflineTopology(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform start effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	if err := startInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("start installation: %v", err)
	}
	if runtimeBoundary.composeCalls != 1 || runtimeBoundary.observationsBeforeStart == 0 {
		t.Fatalf(
			"platform convergence compose=%d observations-before-start=%d",
			runtimeBoundary.composeCalls,
			runtimeBoundary.observationsBeforeStart,
		)
	}
	joined := strings.Join(runtimeBoundary.composeArguments, " ")
	if !hasArgumentPair(runtimeBoundary.composeArguments, "--pull", "never") ||
		!slices.Contains(runtimeBoundary.composeArguments, "--no-build") ||
		strings.Contains(joined, "registry") || strings.Contains(joined, "--privileged") {
		t.Fatalf("platform start command is not fixed offline input: %q", joined)
	}
	if err := startInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("replay platform start: %v", err)
	}
	if runtimeBoundary.composeCalls != 1 {
		t.Fatal("healthy platform start replay invoked Compose again")
	}
}

func TestStartInstallationRejectsObservedRuntimeDriftWithoutRecreating(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform start effects target Linux")
	}
	tests := []struct {
		name   string
		mutate func(*platformStartRuntime)
	}{
		{"resource limit", func(value *platformStartRuntime) { value.resourceDriftService = "paas-worker" }},
		{"runtime user", func(value *platformStartRuntime) { value.userDriftService = "apisix" }},
		{"inactive published port", func(value *platformStartRuntime) { value.portDriftService = "apisix" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan, expectation := configuredPlatformStartFixture(t)
			runtimeBoundary := newPlatformStartRuntime(plan, expectation)
			runtimeBoundary.started = true
			test.mutate(runtimeBoundary)
			err := startInstallation(context.Background(), runtimeBoundary, plan)
			if !errors.Is(err, platformcommand.ErrEffectVerification) ||
				runtimeBoundary.composeCalls != 0 {
				t.Fatalf("observed platform drift err=%v compose=%d", err, runtimeBoundary.composeCalls)
			}
		})
	}
}

func TestStartInstallationConvergesRecoverableComposeConfigurationDrift(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform start effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	runtimeBoundary.configHashDriftService = "paas-api"
	if err := startInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("converge recoverable platform configuration drift: %v", err)
	}
	if runtimeBoundary.composeCalls != 1 {
		t.Fatalf("recoverable platform drift Compose calls = %d", runtimeBoundary.composeCalls)
	}
}

func TestStartInstallationMarksUnobservedSuccessfulEffectUnknown(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform start effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.failObservationAfterStart = true
	err := startInstallation(context.Background(), runtimeBoundary, plan)
	if !errors.Is(err, platformcommand.ErrEffectOutcomeUnknown) ||
		errors.Is(err, platformcommand.ErrEffectVerification) ||
		runtimeBoundary.composeCalls != 1 {
		t.Fatalf("unobserved successful start err=%v compose=%d", err, runtimeBoundary.composeCalls)
	}
}

func TestOperationalEffectsObserveAndVerifyWithoutComposeConvergence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	verifier := &recordingInstallationVerifier{}
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
	}
	installed := installedPlanFrom(plan)

	ready, digest, err := effects.InstallationStatus(context.Background(), installed)
	if err != nil || !ready || digest == "" || runtimeBoundary.composeCalls != 0 ||
		len(runtimeBoundary.migrationRuns) != 0 || verifier.calls != 0 {
		t.Fatalf(
			"read-only observation ready=%t err=%v compose=%d migrations=%d verifier=%d",
			ready, err, runtimeBoundary.composeCalls,
			len(runtimeBoundary.migrationRuns), verifier.calls,
		)
	}
	if err := effects.VerifyInstallation(context.Background(), installed); err != nil {
		t.Fatalf("verify installed platform: %v", err)
	}
	if runtimeBoundary.composeCalls != 0 ||
		len(runtimeBoundary.migrationRuns) != len(platformMigrations) || verifier.calls != 1 {
		t.Fatalf(
			"verification provider calls compose=%d migrations=%d verifier=%d",
			runtimeBoundary.composeCalls, len(runtimeBoundary.migrationRuns), verifier.calls,
		)
	}
	for _, arguments := range runtimeBoundary.migrationRuns {
		if arguments[len(arguments)-1] != "verify" {
			t.Fatalf("operational verification applied migration state: %q", strings.Join(arguments, " "))
		}
	}

	// A successful observation must never authorize the next command.
	archive := filepath.Join(installed.Root, filepath.FromSlash(layout.ReleaseDirectory(installed.ReleaseID)),
		filepath.FromSlash(plan.Bundle.Manifest.Images[0].ArchivePath))
	payload, err := os.ReadFile(archive)
	if err != nil || len(payload) == 0 {
		t.Fatal("read staged image", err)
	}
	payload[0] ^= 1
	if err := os.WriteFile(archive, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	ready, digest, err = effects.InstallationStatus(context.Background(), installed)
	if !errors.Is(err, platformcommand.ErrEffectVerification) || ready || digest != "" {
		t.Fatalf("status accepted changed signed payload: ready=%v digest=%q err=%v", ready, digest, err)
	}
	if err := effects.VerifyInstallation(context.Background(), installed); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("verify accepted changed signed payload: %v", err)
	}
}

func TestVerifyInstallationWaitsForTransientHealthWithoutConvergence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	runtimeBoundary.unhealthyService = "paas-worker"
	verifier := &recordingInstallationVerifier{}
	waits := 0
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
		readinessWait: func(ctx context.Context, duration time.Duration) error {
			waits++
			if ctx == nil || duration != platformVerificationReadinessPollInterval {
				t.Fatal("verification readiness wait changed")
			}
			runtimeBoundary.unhealthyService = ""
			return nil
		},
	}
	if err := effects.VerifyInstallation(context.Background(), installedPlanFrom(plan)); err != nil {
		t.Fatalf("verify transiently unhealthy platform: %v", err)
	}
	if waits != 1 || verifier.calls != 1 || runtimeBoundary.composeCalls != 0 {
		t.Fatalf(
			"transient verification waits=%d verifier=%d compose=%d",
			waits, verifier.calls, runtimeBoundary.composeCalls,
		)
	}
}

func TestVerifyInstallationRejectsPersistentHealthAfterBound(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	runtimeBoundary.unhealthyService = "paas-worker"
	verifier := &recordingInstallationVerifier{}
	waits := 0
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
		readinessTimeout: 5 * time.Millisecond,
		readinessPoll:    time.Millisecond,
		readinessWait: func(ctx context.Context, duration time.Duration) error {
			waits++
			return waitForPlatformReadiness(ctx, duration)
		},
	}
	err := effects.VerifyInstallation(context.Background(), installedPlanFrom(plan))
	if !errors.Is(err, platformcommand.ErrEffectVerification) ||
		waits == 0 || verifier.calls != 0 ||
		runtimeBoundary.composeCalls != 0 {
		t.Fatalf(
			"persistent verification err=%v waits=%d verifier=%d compose=%d",
			err, waits, verifier.calls, runtimeBoundary.composeCalls,
		)
	}
}

func TestVerifyInstallationRejectsContainerRestartDuringHealthWait(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	runtimeBoundary.unhealthyService = "paas-worker"
	verifier := &recordingInstallationVerifier{}
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
		readinessWait: func(context.Context, time.Duration) error {
			runtimeBoundary.unhealthyService = ""
			runtimeBoundary.restartCounts = map[string]uint64{"paas-worker": 1}
			runtimeBoundary.startedAt = map[string]string{
				"paas-worker": "2026-08-26T03:05:05Z",
			}
			return nil
		},
	}
	err := effects.VerifyInstallation(context.Background(), installedPlanFrom(plan))
	if !errors.Is(err, platformcommand.ErrEffectVerification) || verifier.calls != 0 ||
		runtimeBoundary.composeCalls != 0 {
		t.Fatalf(
			"restart verification err=%v verifier=%d compose=%d",
			err, verifier.calls, runtimeBoundary.composeCalls,
		)
	}
}

func TestVerifyInstallationRejectsDriftDuringHealthWait(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	for _, test := range []struct {
		name    string
		mutate  func(*platformStartRuntime)
		wantErr error
	}{
		{"configuration", func(value *platformStartRuntime) {
			value.configHashDriftService = "paas-api"
		}, platformcommand.ErrEffectVerification},
		{"image", func(value *platformStartRuntime) {
			value.imageDriftService = "paas-api"
		}, platformcommand.ErrEffectConflict},
		{"isolation", func(value *platformStartRuntime) {
			value.resourceDriftService = "paas-worker"
		}, platformcommand.ErrEffectVerification},
		{"missing service", func(value *platformStartRuntime) {
			value.removedContainers = map[string]bool{"paas-worker": true}
		}, platformcommand.ErrEffectVerification},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, expectation := configuredPlatformStartFixture(t)
			runtimeBoundary := newPlatformStartRuntime(plan, expectation)
			runtimeBoundary.started = true
			runtimeBoundary.unhealthyService = "paas-worker"
			verifier := &recordingInstallationVerifier{}
			waits := 0
			effects := &Effects{
				runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
				readinessWait: func(context.Context, time.Duration) error {
					waits++
					runtimeBoundary.unhealthyService = ""
					test.mutate(runtimeBoundary)
					return nil
				},
			}
			err := effects.VerifyInstallation(context.Background(), installedPlanFrom(plan))
			if !errors.Is(err, test.wantErr) || waits != 1 || verifier.calls != 0 ||
				runtimeBoundary.composeCalls != 0 {
				t.Fatalf(
					"drift verification err=%v waits=%d verifier=%d compose=%d",
					err, waits, verifier.calls, runtimeBoundary.composeCalls,
				)
			}
		})
	}
}

func TestSamePlatformRuntimeIdentityRejectsReplacement(t *testing.T) {
	startedAt := "2026-08-26T03:04:05Z"
	baseline := platformProjectObservation{
		Containers: map[string]platformContainerInspection{
			"paas-worker": {
				ID: "container-a", RestartCount: 0,
				State: platformContainerState{StartedAt: startedAt},
			},
		},
		Networks: map[string]platformNetworkInspection{
			"control": {ID: "network-a"},
		},
	}
	if !samePlatformRuntimeIdentity(baseline, baseline) {
		t.Fatal("unchanged runtime identity was rejected")
	}
	for _, test := range []struct {
		name    string
		current platformProjectObservation
	}{
		{"container replacement", platformProjectObservation{
			Containers: map[string]platformContainerInspection{
				"paas-worker": {
					ID: "container-b", RestartCount: 0,
					State: platformContainerState{StartedAt: startedAt},
				},
			},
			Networks: baseline.Networks,
		}},
		{"network replacement", platformProjectObservation{
			Containers: baseline.Containers,
			Networks: map[string]platformNetworkInspection{
				"control": {ID: "network-b"},
			},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if samePlatformRuntimeIdentity(baseline, test.current) {
				t.Fatal("replacement runtime identity was accepted")
			}
		})
	}
}

func TestVerifyInstallationRejectsNonWaitableRuntimeFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	for _, test := range []struct {
		name   string
		mutate func(*platformStartRuntime)
	}{
		{"oom", func(value *platformStartRuntime) { value.oomService = "paas-worker" }},
		{"runtime error", func(value *platformStartRuntime) { value.stateErrorService = "paas-worker" }},
		{"unknown health", func(value *platformStartRuntime) { value.unknownHealthService = "paas-worker" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, expectation := configuredPlatformStartFixture(t)
			runtimeBoundary := newPlatformStartRuntime(plan, expectation)
			runtimeBoundary.started = true
			test.mutate(runtimeBoundary)
			verifier := &recordingInstallationVerifier{}
			waits := 0
			effects := &Effects{
				runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
				readinessWait: func(context.Context, time.Duration) error {
					waits++
					return nil
				},
			}
			err := effects.VerifyInstallation(context.Background(), installedPlanFrom(plan))
			if !errors.Is(err, platformcommand.ErrEffectVerification) || waits != 0 ||
				verifier.calls != 0 || runtimeBoundary.composeCalls != 0 {
				t.Fatalf(
					"runtime failure err=%v waits=%d verifier=%d compose=%d",
					err, waits, verifier.calls, runtimeBoundary.composeCalls,
				)
			}
		})
	}
}

func TestVerifyInstallationRejectsTopologyDriftWithoutWaiting(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	for _, test := range []struct {
		name    string
		mutate  func(*platformStartRuntime)
		wantErr error
	}{
		{"configuration", func(value *platformStartRuntime) { value.configHashDriftService = "paas-api" }, platformcommand.ErrEffectVerification},
		{"image", func(value *platformStartRuntime) { value.imageDriftService = "paas-api" }, platformcommand.ErrEffectConflict},
		{"isolation", func(value *platformStartRuntime) { value.resourceDriftService = "paas-worker" }, platformcommand.ErrEffectVerification},
		{"missing service", func(value *platformStartRuntime) {
			value.removedContainers = map[string]bool{"paas-worker": true}
		}, platformcommand.ErrEffectVerification},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, expectation := configuredPlatformStartFixture(t)
			runtimeBoundary := newPlatformStartRuntime(plan, expectation)
			runtimeBoundary.started = true
			test.mutate(runtimeBoundary)
			verifier := &recordingInstallationVerifier{}
			waits := 0
			effects := &Effects{
				runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
				readinessWait: func(context.Context, time.Duration) error {
					waits++
					return nil
				},
			}
			err := effects.VerifyInstallation(context.Background(), installedPlanFrom(plan))
			if !errors.Is(err, test.wantErr) || waits != 0 ||
				verifier.calls != 0 || runtimeBoundary.composeCalls != 0 {
				t.Fatalf(
					"drift verification err=%v waits=%d verifier=%d compose=%d",
					err, waits, verifier.calls, runtimeBoundary.composeCalls,
				)
			}
		})
	}
}

func TestVerifyInstallationCancellationStopsHealthWait(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine operational effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	runtimeBoundary.unhealthyService = "paas-worker"
	verifier := &recordingInstallationVerifier{}
	ctx, cancel := context.WithCancel(context.Background())
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
		readinessWait: func(context.Context, time.Duration) error {
			cancel()
			return ctx.Err()
		},
	}
	err := effects.VerifyInstallation(ctx, installedPlanFrom(plan))
	if !errors.Is(err, context.Canceled) || verifier.calls != 0 ||
		runtimeBoundary.composeCalls != 0 {
		t.Fatalf(
			"cancelled verification err=%v verifier=%d compose=%d",
			err, verifier.calls, runtimeBoundary.composeCalls,
		)
	}
}

func TestAuthenticateInstalledPlanPinsSealedTrustAndRelease(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage authentication fixture: %v", err)
	}
	installed := installedPlanFrom(plan)
	authenticated, err := authenticateInstalledPlan(installed)
	if err != nil {
		t.Fatalf("authenticate sealed current release: %v", err)
	}
	clear(authenticated.TrustBytes)

	for _, test := range []struct {
		name   string
		mutate func(*platformcommand.InstalledPlan)
	}{
		{
			name: "trust fingerprint",
			mutate: func(value *platformcommand.InstalledPlan) {
				value.TrustFingerprint = "sha256:" + strings.Repeat("e", 64)
			},
		},
		{
			name: "release digest",
			mutate: func(value *platformcommand.InstalledPlan) {
				value.ReleaseDigest = "sha256:" + strings.Repeat("d", 64)
			},
		},
		{
			name: "northbound origin",
			mutate: func(value *platformcommand.InstalledPlan) {
				value.NorthboundOrigin = "https://matrix.example.test:8080"
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			drifted := installed
			test.mutate(&drifted)
			if authenticated, err := authenticateInstalledPlan(drifted); err == nil {
				clear(authenticated.TrustBytes)
				t.Fatal("sealed installation drift was accepted")
			}
		})
	}
}

func TestCreateBackupSealsDatabaseAndWorkloadSecretsAndReplays(t *testing.T) {
	for _, store := range []string{"classic", "containerd"} {
		t.Run(store, func(t *testing.T) {
			testCreateBackupSealsDatabaseAndWorkloadSecretsAndReplays(t, store == "containerd")
		})
	}
}

func testCreateBackupSealsDatabaseAndWorkloadSecretsAndReplays(t *testing.T, useSourceDigest bool) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine backup effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	secret := []byte("backup-secret-value-that-must-not-enter-metadata")
	secretRelative := filepath.Join(
		filepath.FromSlash(layout.WorkloadSecretRoot),
		"secret-backup", "version-one",
	)
	if err := writeManagedOnce(plan.Root, secretRelative, secret); err != nil {
		t.Fatalf("provision workload secret fixture: %v", err)
	}
	runtimeBoundary := newPlatformStartRuntimeForStore(plan, expectation, useSourceDigest)
	runtimeBoundary.started = true
	managedInventory := "sha256:" + strings.Repeat("a", 64)
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader,
		verifier:         &recordingInstallationVerifier{},
		managedInventory: func(string) (string, error) { return managedInventory, nil },
	}
	request := platformcommand.BackupPlan{
		InstalledPlan: installedPlanFrom(plan),
		BackupID:      "backup-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CreatedAt:     time.Date(2026, 8, 26, 5, 0, 0, 0, time.UTC),
	}
	if err := effects.CreateBackup(context.Background(), request); err != nil {
		t.Fatalf("create protected backup: %v", err)
	}
	if runtimeBoundary.backupCustodyRuns != 1 {
		t.Fatalf("TOTP backup custody runs = %d, want 1", runtimeBoundary.backupCustodyRuns)
	}
	backupRoot := filepath.Join(
		plan.Root, filepath.FromSlash(layout.BackupDirectory), request.BackupID,
	)
	manifestContent, err := os.ReadFile(filepath.Join(backupRoot, backupManifestFilename))
	if err != nil {
		t.Fatalf("read backup manifest: %v", err)
	}
	sealKey := readTestFile(t, plan.Root, layout.BackupSealKey)
	for _, forbidden := range [][]byte{secret, sealKey, []byte(plan.Root)} {
		if bytes.Contains(manifestContent, forbidden) {
			t.Fatal("backup manifest contains secret or absolute-path material")
		}
	}
	var manifest backupManifest
	if json.Unmarshal(manifestContent, &manifest) != nil ||
		manifest.BackupID != request.BackupID ||
		manifest.InstallationID != plan.InstallationID ||
		manifest.ReleaseDigest != plan.Bundle.ManifestSHA256 ||
		manifest.ManagedServiceInventory != managedInventory ||
		len(manifest.Artifacts) != 2 || manifest.Seal == nil || manifest.Seal.Value == "" {
		t.Fatalf("sealed backup manifest = %#v", manifest)
	}
	source, err := effects.InspectBackup(
		context.Background(), request.InstalledPlan, request.BackupID,
	)
	if err != nil || source.InstallationID != plan.InstallationID ||
		source.BackupID != request.BackupID || !validSHA256(source.BackupDigest) ||
		source.ReleaseID != plan.Bundle.Manifest.Release.ID ||
		source.ReleaseDigest != plan.Bundle.ManifestSHA256 ||
		source.Database != plan.Bundle.Manifest.Database {
		t.Fatalf("authenticated recovery source = %#v / %v", source, err)
	}
	foreign := request.InstalledPlan
	foreign.InstallationID = "mxi-22222222222222222222222222222222"
	if _, err := effects.InspectBackup(
		context.Background(), foreign, request.BackupID,
	); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("cross-installation backup inspection error = %v", err)
	}
	archiveFile, err := os.Open(filepath.Join(backupRoot, workloadSecretsFilename))
	if err != nil {
		t.Fatalf("open workload secret archive: %v", err)
	}
	archive := tar.NewReader(archiveFile)
	header, err := archive.Next()
	if err != nil || header.Name != "secret-backup/version-one" {
		_ = archiveFile.Close()
		t.Fatalf("workload secret archive header=%#v err=%v", header, err)
	}
	archivedSecret, err := io.ReadAll(archive)
	if closeErr := archiveFile.Close(); err != nil || closeErr != nil ||
		!bytes.Equal(archivedSecret, secret) {
		t.Fatalf("workload secret snapshot differs: read=%v close=%v", err, closeErr)
	}
	streams := runtimeBoundary.backupStreams
	custodyRuns := runtimeBoundary.backupCustodyRuns
	if streams == 0 || runtimeBoundary.restoreChecks == 0 ||
		len(runtimeBoundary.migrationRuns) != len(platformMigrations) {
		t.Fatal("backup did not verify the schema and PostgreSQL custom dump")
	}
	if err := effects.CreateBackup(context.Background(), request); err != nil {
		t.Fatalf("replay protected backup: %v", err)
	}
	if runtimeBoundary.backupStreams != streams {
		t.Fatal("backup replay streamed a second database snapshot")
	}
	if runtimeBoundary.backupCustodyRuns != custodyRuns {
		t.Fatal("backup replay acquired a second TOTP custody snapshot")
	}
	managedInventory = "sha256:" + strings.Repeat("b", 64)
	if _, err := effects.InspectBackup(
		context.Background(), request.InstalledPlan, request.BackupID,
	); !errors.Is(err, platformcommand.ErrEffectPrecondition) ||
		runtimeBoundary.providerRemovals != 0 || runtimeBoundary.recoveryRestores != 0 {
		t.Fatalf("changed managed inventory was not rejected before effects: %v", err)
	}
	if err := effects.CreateBackup(context.Background(), request); err != nil {
		t.Fatalf("replay of an authenticated old snapshot failed: %v", err)
	}
	if replayed, err := os.ReadFile(filepath.Join(backupRoot, backupManifestFilename)); err != nil ||
		!bytes.Equal(replayed, manifestContent) {
		t.Fatal("backup replay replaced its original inventory witness")
	}
	managedInventory = manifest.ManagedServiceInventory
	for _, scalar := range []string{"0", "null"} {
		ambiguous := append([]byte(`{"schemaVersion":`+scalar+`,`), manifestContent[1:]...)
		if err := os.WriteFile(filepath.Join(backupRoot, backupManifestFilename), ambiguous, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := effects.InspectBackup(context.Background(), request.InstalledPlan, request.BackupID); !errors.Is(err, platformcommand.ErrEffectVerification) {
			t.Fatal("v2 backup accepted an empty legacy schema selector without changing its seal")
		}
	}
	if err := os.WriteFile(filepath.Join(backupRoot, backupManifestFilename), manifestContent, 0o600); err != nil {
		t.Fatal(err)
	}

	dumpPath := filepath.Join(backupRoot, databaseDumpFilename)
	if err := os.WriteFile(dumpPath, []byte("tampered-dump"), 0o600); err != nil {
		t.Fatalf("tamper backup dump: %v", err)
	}
	if err := effects.CreateBackup(
		context.Background(), request,
	); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("tampered backup replay error = %v", err)
	}
}

func TestBackupRejectsManagedInventoryChangeDuringSnapshot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine backup effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader,
		verifier: &recordingInstallationVerifier{},
		managedInventory: func(string) (string, error) {
			if runtimeBoundary.backupStreams == 0 {
				return "sha256:" + strings.Repeat("a", 64), nil
			}
			return "sha256:" + strings.Repeat("b", 64), nil
		},
	}
	request := platformcommand.BackupPlan{
		InstalledPlan: installedPlanFrom(plan),
		BackupID:      "backup-cccccccccccccccccccccccccccccccc",
		CreatedAt:     time.Date(2026, 8, 26, 5, 0, 0, 0, time.UTC),
	}
	if err := effects.CreateBackup(context.Background(), request); !errors.Is(err, platformcommand.ErrEffectPrecondition) {
		t.Fatalf("backup admitted changing managed inventory: %v", err)
	}
	for _, name := range []string{request.BackupID, "." + request.BackupID + ".partial"} {
		if _, err := os.Lstat(filepath.Join(plan.Root, filepath.FromSlash(layout.BackupDirectory), name)); !os.IsNotExist(err) {
			t.Fatal("incoherent snapshot was published or retained")
		}
	}
	if !runtimeBoundary.started || runtimeBoundary.providerRemovals != 0 || runtimeBoundary.recoveryRestores != 0 {
		t.Fatal("rejected backup changed the running platform")
	}
}

func recoveryPlanForSnapshot(plan platformcommand.InstallPlan, source platformcommand.RecoverySource) platformcommand.RecoveryPlan {
	return platformcommand.RecoveryPlan{
		Current:      plan,
		Target:       plan,
		BackupID:     source.BackupID,
		BackupDigest: source.BackupDigest,
		AuthenticationIntent: installationv1.AuthenticationRecoveryIntent{
			APIVersion:     installationv1.AuthenticationRecoveryAPIVersion,
			Kind:           installationv1.AuthenticationRecoveryIntentKind,
			Purpose:        installationv1.AuthenticationRecoveryPurpose,
			InstallationID: plan.InstallationID, Epoch: 1, CommandID: plan.CorrelationID,
			BackupID: source.BackupID, BackupDigest: source.BackupDigest,
			SourceReleaseID: plan.Bundle.Manifest.Release.ID, SourceReleaseDigest: plan.Bundle.ManifestSHA256,
			TargetReleaseID: plan.Bundle.Manifest.Release.ID, TargetReleaseDigest: plan.Bundle.ManifestSHA256,
			TOTPCustodyDigest:         source.TOTPCustodyDigest,
			AuthenticationStateDigest: source.AuthenticationStateDigest,
		},
	}
}

func TestControlPlaneBackupAndRecoveryWithoutTenantProviders(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine recovery effects target Linux")
	}
	plan, expectation := configureStartFixture(t, newControlPlaneInstallPlan(t))
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	// Neither a project inspector nor a tenant inventory adapter is installed.
	effects := &Effects{runtime: runtimeBoundary, entropy: rand.Reader, verifier: &recordingInstallationVerifier{}}
	installed := installedPlanFrom(plan)
	if ready, digest, err := effects.InstallationStatus(context.Background(), installed); err != nil || !ready || digest != "" {
		t.Fatalf("status required an uninstalled node controller: ready=%v digest=%q err=%v", ready, digest, err)
	}
	if _, err := effects.PrepareNodeConnections(context.Background(), installed, "", "", nil); !errors.Is(err, platformcommand.ErrEffectPrecondition) {
		t.Fatal("unexpected node connection action", err)
	}
	backup := platformcommand.BackupPlan{
		InstalledPlan: installedPlanFrom(plan),
		BackupID:      "backup-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedAt:     time.Date(2026, 8, 26, 5, 5, 0, 0, time.UTC),
	}
	for range 2 {
		if err := effects.CreateBackup(context.Background(), backup); err != nil {
			t.Fatal("backup without a workload executor", err)
		}
	}
	source, err := effects.InspectBackup(context.Background(), backup.InstalledPlan, backup.BackupID)
	if err != nil || source.Database != release.ControlPlaneDatabaseProfile() || !validSHA256(source.AuthenticationStateDigest) ||
		!validSHA256(source.TOTPCustodyDigest) || runtimeBoundary.backupCustodyRuns != 1 {
		t.Fatal("missing authentication custody or changed backup on replay", err)
	}
	relative := filepath.Join(layout.BackupDirectory, backup.BackupID)
	content := readTestFile(t, plan.Root, filepath.Join(relative, backupManifestFilename))
	var manifest backupManifest
	if json.Unmarshal(content, &manifest) != nil || manifest.Kind != controlPlaneBackupKind ||
		manifest.ManagedServiceInventory != "" || len(manifest.Artifacts) != 1 || manifest.Artifacts[0].Path != databaseDumpFilename {
		t.Fatal("unexpected control plane backup scope")
	}
	recovery := recoveryPlanForSnapshot(plan, source)
	for _, phase := range []lifecycle.Phase{lifecycle.PhaseRecovering, lifecycle.PhaseStarting, lifecycle.PhaseVerifying} {
		if err := effects.ApplyRecoveryPhase(context.Background(), recovery, phase); err != nil {
			t.Fatalf("control plane recovery phase %s: %v", phase, err)
		}
	}
	if runtimeBoundary.recoveryRestores != 1 {
		t.Fatalf("restored %d database snapshots", runtimeBoundary.recoveryRestores)
	}
	if err := writeManagedOnce(plan.Root, filepath.Join(relative, workloadSecretsFilename), []byte("unrelated")); err != nil {
		t.Fatal(err)
	}
	if _, err := effects.InspectBackup(context.Background(), backup.InstalledPlan, backup.BackupID); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatal("extra workload payload admitted", err)
	}
}

func TestRecoverBackupRestoresSelectedSnapshotAndConvergesTarget(t *testing.T) {
	for _, store := range []string{"classic", "containerd"} {
		t.Run(store, func(t *testing.T) {
			testRecoverBackupRestoresSelectedSnapshotAndConvergesTarget(t, store == "containerd")
		})
	}
}

func testRecoverBackupRestoresSelectedSnapshotAndConvergesTarget(t *testing.T, useSourceDigest bool) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine recovery effects target Linux")
	}
	plan, expectation := configuredDevOpsPlatformStartFixture(t)
	_, sourceTrustRelative, err := sourceTrustPaths(
		devopsv1.ResourceScope{TenantID: "tenant-recovery"},
		"https://git.recovery.internal",
	)
	if err != nil {
		t.Fatalf("derive recovery source trust fixture: %v", err)
	}
	sourceTrustBundle := readTestFile(t, plan.Root, layout.DevOpsExecutorServerCA)
	if err := writeManagedOnce(plan.Root, sourceTrustRelative, sourceTrustBundle); err != nil {
		clear(sourceTrustBundle)
		t.Fatalf("write recovery source trust fixture: %v", err)
	}
	clear(sourceTrustBundle)
	secret := []byte("selected-backup-secret")
	secretRelative := filepath.Join(
		filepath.FromSlash(layout.WorkloadSecretRoot),
		"secret-recovery", "version-one",
	)
	if err := writeManagedOnce(plan.Root, secretRelative, secret); err != nil {
		t.Fatalf("provision recovery secret fixture: %v", err)
	}
	runtimeBoundary := newPlatformStartRuntimeForStore(plan, expectation, useSourceDigest)
	runtimeBoundary.started = true
	projectInspector := newRecoveryProbeInspector(t, plan)
	verifier := &recordingInstallationVerifier{}
	verifier.after = func(verifiedPlan platformcommand.InstallPlan) (paasv1.InstallationVerification, error) {
		state := projectInspector.provision(t, 2)
		runtimeBoundary.probe = newRecoveryProbeRuntime(t, verifiedPlan, state)
		return paasv1.InstallationVerification{
			DeploymentID: state.DeploymentID, Generation: state.Generation,
		}, nil
	}
	managedInventory := "sha256:" + strings.Repeat("a", 64)
	changeInventoryAfterStop := false
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
		projectInspector: projectInspector,
		managedInventory: func(string) (string, error) {
			if changeInventoryAfterStop && !runtimeBoundary.started {
				return "sha256:" + strings.Repeat("b", 64), nil
			}
			return managedInventory, nil
		},
	}
	backup := platformcommand.BackupPlan{
		InstalledPlan: installedPlanFrom(plan),
		BackupID:      "backup-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedAt:     time.Date(2026, 8, 26, 5, 5, 0, 0, time.UTC),
	}
	if err := effects.CreateBackup(context.Background(), backup); err != nil {
		t.Fatalf("create recovery backup: %v", err)
	}
	source, err := effects.InspectBackup(
		context.Background(), backup.InstalledPlan, backup.BackupID,
	)
	if err != nil {
		t.Fatalf("inspect recovery backup: %v", err)
	}
	secretPath, err := managedPath(plan.Root, secretRelative)
	if err != nil {
		t.Fatalf("resolve recovery secret: %v", err)
	}
	if err := os.WriteFile(secretPath, []byte("conflicting-live-secret"), 0o600); err != nil {
		t.Fatalf("write conflicting live secret: %v", err)
	}
	removals := runtimeBoundary.providerRemovals
	if _, err := effects.InspectBackup(
		context.Background(), backup.InstalledPlan, backup.BackupID,
	); !errors.Is(err, platformcommand.ErrEffectConflict) ||
		runtimeBoundary.providerRemovals != removals {
		t.Fatalf("conflicting secret recovery preflight = %v / removals=%d", err, runtimeBoundary.providerRemovals)
	}
	if err := os.Remove(secretPath); err != nil {
		t.Fatalf("remove live secret before recovery: %v", err)
	}

	recovery := recoveryPlanForSnapshot(plan, source)
	managedInventory = "sha256:" + strings.Repeat("b", 64)
	if err := effects.ApplyRecoveryPhase(
		context.Background(), recovery, lifecycle.PhaseRecovering,
	); !errors.Is(err, platformcommand.ErrEffectPrecondition) ||
		runtimeBoundary.providerRemovals != removals || runtimeBoundary.recoveryRestores != 0 {
		t.Fatalf("inventory change after inspection was not rejected before shutdown: %v", err)
	}
	managedInventory = "sha256:" + strings.Repeat("a", 64)
	changeInventoryAfterStop = true
	if err := effects.ApplyRecoveryPhase(
		context.Background(), recovery, lifecycle.PhaseRecovering,
	); !errors.Is(err, platformcommand.ErrEffectPrecondition) || runtimeBoundary.recoveryRestores != 0 {
		t.Fatalf(
			"inventory race was not rejected before database restore: %v (started=%t network=%t removals=%d authentication=%t)",
			err, runtimeBoundary.started, runtimeBoundary.networkCreated,
			runtimeBoundary.providerRemovals, runtimeBoundary.authenticationPresent,
		)
	}
	changeInventoryAfterStop = false
	for _, phase := range []lifecycle.Phase{
		lifecycle.PhaseRecovering, lifecycle.PhaseStarting, lifecycle.PhaseVerifying,
	} {
		if err := effects.ApplyRecoveryPhase(
			context.Background(), recovery, phase,
		); err != nil {
			t.Fatalf("apply recovery phase %s: %v", phase, err)
		}
	}
	restored, err := readManagedFile(plan.Root, secretRelative, 1024*1024)
	if err != nil || !bytes.Equal(restored, secret) {
		clear(restored)
		t.Fatalf("restored secret differs: %v", err)
	}
	clear(restored)
	trustEntries, err := os.ReadDir(filepath.Join(
		plan.Root, filepath.FromSlash(layout.DevOpsSourceTrustRoot),
	))
	if err != nil || len(trustEntries) != 0 {
		entryNames := make([]string, 0, len(trustEntries))
		for _, entry := range trustEntries {
			entryNames = append(entryNames, entry.Name())
		}
		t.Fatalf("recovery retained host source trust: entries=%v err=%v", entryNames, err)
	}
	if runtimeBoundary.recoveryRestores != 1 || runtimeBoundary.postgresOnly ||
		!runtimeBoundary.started || runtimeBoundary.providerRemovals == removals ||
		verifier.calls != 1 ||
		verifier.plan.Bundle.Manifest.Release.ID != plan.Bundle.Manifest.Release.ID {
		t.Fatalf(
			"recovery effects = restores:%d postgresOnly:%t started:%t removals:%d verifier:%d",
			runtimeBoundary.recoveryRestores, runtimeBoundary.postgresOnly,
			runtimeBoundary.started, runtimeBoundary.providerRemovals, verifier.calls,
		)
	}
}

func TestRecoveryRejectsDifferentProfilesBeforeProviderEffects(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine recovery effects target Linux")
	}
	for _, difference := range []string{"revision", "PaaS schema"} {
		t.Run(difference, func(t *testing.T) {
			targetProfile := release.CurrentDatabaseProfile()
			currentProfile := targetProfile
			if difference == "revision" {
				currentProfile.ContractRevision++
			} else {
				currentProfile.Authorities.PaaS++
			}
			upgrade := newUpgradePlan(t, targetProfile, currentProfile)
			target, err := authenticateInstalledPlan(upgrade.Source)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(target.TrustBytes)
			installation, err := verifiedInstallationConfiguration(target)
			if err != nil {
				t.Fatal(err)
			}
			expectation, err := decodePlatformExpectation(
				installation.topology.ComposeJSON, installation.bundle.Manifest,
			)
			if err != nil {
				t.Fatal(err)
			}
			runtimeBoundary := newPlatformStartRuntime(target, expectation)
			runtimeBoundary.started = true
			verifier := &recordingInstallationVerifier{}
			effects := &Effects{runtime: runtimeBoundary, entropy: rand.Reader, verifier: verifier,
				projectInspector: newRecoveryProbeInspector(t, target), managedInventory: fixedManagedServiceInventory}
			backup := platformcommand.BackupPlan{
				InstalledPlan: upgrade.Source, BackupID: upgrade.BackupID, CreatedAt: upgrade.CreatedAt,
			}
			if err := effects.CreateBackup(context.Background(), backup); err != nil {
				t.Fatal(err)
			}
			source, err := effects.InspectBackup(context.Background(), upgrade.Source, backup.BackupID)
			if err != nil || source.Database != targetProfile {
				t.Fatalf("authenticate selected backup profile: %v", err)
			}
			recovery := platformcommand.RecoveryPlan{Current: upgrade.Target, Target: target,
				BackupID: source.BackupID, BackupDigest: source.BackupDigest}
			current, selected, _, err := authenticateRecoveryPlan(recovery)
			clear(current.TrustBytes)
			clear(selected.TrustBytes)
			if !errors.Is(err, platformcommand.ErrEffectVerification) {
				t.Fatalf("different current profile admitted to authenticated recovery: %v", err)
			}
			credentials := snapshotManagedCredentials(t, target.Root)
			for _, phase := range []lifecycle.Phase{lifecycle.PhaseRecovering, lifecycle.PhaseStarting, lifecycle.PhaseVerifying} {
				if err := effects.ApplyRecoveryPhase(context.Background(), recovery, phase); !errors.Is(err, platformcommand.ErrEffectVerification) {
					t.Fatalf("different recovery profile reached %s: %v", phase, err)
				}
			}
			if runtimeBoundary.providerRemovals != 0 || runtimeBoundary.composeCalls != 0 ||
				runtimeBoundary.recoveryRestores != 0 || verifier.calls != 0 || !runtimeBoundary.started ||
				!reflect.DeepEqual(snapshotManagedCredentials(t, target.Root), credentials) {
				t.Fatal("rejected recovery changed service, data, credentials or provider state")
			}
			assertReleaseConfiguration(t, target)
			retained, err := effects.InspectBackup(context.Background(), upgrade.Source, backup.BackupID)
			if err != nil || retained != source {
				t.Fatalf("rejected recovery changed the authenticated backup: %v", err)
			}
		})
	}
}

func TestPublishedBackupSealRemainsReadableAndProfileCannotBeSubstituted(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine backup effects target Linux")
	}
	legacy := release.DatabaseProfile{SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one"}
	// Produce the backup through the current private snapshot protocol, then
	// rewrite only its published v1 manifest bytes below. Supporting a sealed
	// legacy manifest does not make the legacy runtime profile executable by
	// the current backup-custody helper.
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	effects := &Effects{runtime: runtimeBoundary, entropy: rand.Reader, verifier: &recordingInstallationVerifier{}, managedInventory: fixedManagedServiceInventory}
	request := platformcommand.BackupPlan{
		InstalledPlan: installedPlanFrom(plan), BackupID: "backup-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedAt: time.Date(2026, 8, 26, 5, 0, 0, 0, time.UTC),
	}
	if err := effects.CreateBackup(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(plan.Root, filepath.FromSlash(layout.BackupDirectory), request.BackupID, backupManifestFilename)
	content, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest backupManifest
	if err := json.Unmarshal(content, &manifest); err != nil {
		t.Fatal(err)
	}
	key, err := loadBackupSealKey(plan.Root, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)

	// Freeze the published v3 field set and ordering independently of the
	// current Go struct. Wire v4 adds the managed-service inventory witness;
	// it must not reinterpret or rewrite an already signed v3 document.
	authenticationManifest := manifest
	authenticationManifest.APIVersion = authenticationBackupAPIVersion
	authenticationManifest.ManagedServiceInventory = ""
	authenticationManifest.Seal = nil
	artifacts, err := json.Marshal(authenticationManifest.Artifacts)
	if err != nil {
		t.Fatal(err)
	}
	database, err := json.Marshal(authenticationManifest.Database)
	if err != nil {
		t.Fatal(err)
	}
	accessKeyWrapping, err := json.Marshal(authenticationManifest.AccessKeyWrapping)
	if err != nil {
		t.Fatal(err)
	}
	totpCustody, err := json.Marshal(authenticationManifest.TOTPBackupCustody)
	if err != nil {
		t.Fatal(err)
	}
	canonicalV3 := []byte(fmt.Sprintf(
		`{"apiVersion":"installation.matrix.xiak.com/v3","kind":"PlatformBackup","backupId":%q,"installationId":%q,"releaseId":%q,"releaseDigest":%q,"createdAt":%q,"artifacts":%s,"database":%s,"accessKeyWrapping":%s,"totpBackupCustody":%s,"authenticationStateDigest":%q}`,
		authenticationManifest.BackupID, authenticationManifest.InstallationID,
		authenticationManifest.ReleaseID, authenticationManifest.ReleaseDigest,
		authenticationManifest.CreatedAt.Format(time.RFC3339Nano), artifacts, database,
		accessKeyWrapping, totpCustody, authenticationManifest.AuthenticationStateDigest,
	))
	macV3 := hmac.New(sha256.New, key)
	_, _ = macV3.Write([]byte("matrix-platform-backup-v1\x00"))
	_, _ = macV3.Write(canonicalV3)
	sealedV3Want := []byte(fmt.Sprintf(
		`{"apiVersion":"installation.matrix.xiak.com/v3","kind":"PlatformBackup","backupId":%q,"installationId":%q,"releaseId":%q,"releaseDigest":%q,"createdAt":%q,"artifacts":%s,"seal":{"algorithm":"HMAC-SHA256","keyId":"installation-backup-v1","value":"sha256:%s"},"database":%s,"accessKeyWrapping":%s,"totpBackupCustody":%s,"authenticationStateDigest":%q}`+"\n",
		authenticationManifest.BackupID, authenticationManifest.InstallationID,
		authenticationManifest.ReleaseID, authenticationManifest.ReleaseDigest,
		authenticationManifest.CreatedAt.Format(time.RFC3339Nano), artifacts,
		hex.EncodeToString(macV3.Sum(nil)), database, accessKeyWrapping, totpCustody,
		authenticationManifest.AuthenticationStateDigest,
	))
	sealedV3, err := sealBackupManifest(authenticationManifest, key)
	if err != nil || !bytes.Equal(sealedV3, sealedV3Want) {
		t.Fatalf("published v3 backup seal changed: %v", err)
	}
	if err := os.WriteFile(backupPath, sealedV3, 0o600); err != nil {
		t.Fatal(err)
	}
	readV3, _, err := readVerifiedBackupDirectory(
		plan.Root, plan.InstallationID, request.BackupID,
		filepath.Join(filepath.FromSlash(layout.BackupDirectory), request.BackupID), key,
	)
	if profile, profileErr := readV3.databaseProfile(); err != nil || profileErr != nil ||
		profile != authenticationManifest.Database {
		t.Fatalf("read published v3 backup: %#v / %v / %v", profile, err, profileErr)
	}
	if _, err := effects.InspectBackup(
		context.Background(), request.InstalledPlan, request.BackupID,
	); !errors.Is(err, platformcommand.ErrEffectPrecondition) {
		t.Fatalf("historical v3 backup entered current recovery: %v", err)
	}
	injectedV3 := authenticationManifest
	injectedV3.ManagedServiceInventory = manifest.ManagedServiceInventory
	if _, err := injectedV3.databaseProfile(); err == nil {
		t.Fatal("published v3 accepted a v4 managed-service inventory field")
	}
	if _, err := sealBackupManifest(injectedV3, key); err == nil {
		t.Fatal("published v3 sealed a v4 managed-service inventory field")
	}

	manifest.APIVersion, manifest.SchemaVersion, manifest.Database = legacyBackupAPIVersion, 1, release.DatabaseProfile{}
	manifest.AccessKeyWrapping = nil
	manifest.TOTPBackupCustody = nil
	manifest.AuthenticationStateDigest = ""
	manifest.ManagedServiceInventory = ""
	artifacts, err = json.Marshal(manifest.Artifacts)
	if err != nil {
		t.Fatal(err)
	}
	// Freeze the published v1 HMAC input independently of the new Go struct.
	canonical := []byte(fmt.Sprintf(`{"apiVersion":"installation.matrix.xiak.com/v1","kind":"PlatformBackup","backupId":%q,"installationId":%q,"releaseId":%q,"releaseDigest":%q,"schemaVersion":1,"createdAt":"2026-08-26T05:00:00Z","artifacts":%s}`,
		manifest.BackupID, manifest.InstallationID, manifest.ReleaseID, manifest.ReleaseDigest, artifacts))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("matrix-platform-backup-v1\x00"))
	_, _ = mac.Write(canonical)
	sealed := append(append([]byte(nil), canonical[:len(canonical)-1]...),
		[]byte(fmt.Sprintf(`,"seal":{"algorithm":"HMAC-SHA256","keyId":"installation-backup-v1","value":"sha256:%s"}}`+"\n", hex.EncodeToString(mac.Sum(nil))))...)
	roundTrip, err := sealBackupManifest(manifest, key)
	if err != nil || !bytes.Equal(roundTrip, sealed) {
		t.Fatalf("published backup seal changed: %v", err)
	}
	if err := os.WriteFile(backupPath, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyManifest, _, err := readVerifiedBackupDirectory(
		plan.Root, plan.InstallationID, request.BackupID,
		filepath.Join(filepath.FromSlash(layout.BackupDirectory), request.BackupID), key,
	)
	profile, profileErr := legacyManifest.databaseProfile()
	if err != nil || profileErr != nil || profile != legacy {
		t.Fatalf("read published backup: %#v / %v / %v", profile, err, profileErr)
	}
	if err := effects.CreateBackup(context.Background(), request); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("legacy backup replay was not rejected by the current runtime: %v", err)
	}
	retained, err := os.ReadFile(backupPath)
	if err != nil || !bytes.Equal(retained, sealed) {
		t.Fatal("legacy backup replay rewrote its sealed bytes")
	}

	manifest.APIVersion, manifest.SchemaVersion, manifest.Database = legacyBackupAPIVersion, 2, release.DatabaseProfile{}
	substituted, err := sealBackupManifest(manifest, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, substituted, 0o600); err != nil {
		t.Fatal(err)
	}
	if different, _, err := readVerifiedBackupDirectory(
		plan.Root, plan.InstallationID, request.BackupID,
		filepath.Join(filepath.FromSlash(layout.BackupDirectory), request.BackupID), key,
	); err != nil || different.SchemaVersion != 2 {
		t.Fatalf("read validly sealed alternate legacy profile: %v", err)
	}
	if err := effects.CreateBackup(context.Background(), request); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("validly sealed different profile masked the installed release: %v", err)
	}
}

func TestBackupProfileRejectsMissingAndAmbiguousVersions(t *testing.T) {
	for _, manifest := range []backupManifest{
		{APIVersion: backupAPIVersion},
		{APIVersion: legacyBackupAPIVersion},
		{APIVersion: legacyBackupAPIVersion, SchemaVersion: 1, Database: release.CurrentDatabaseProfile()},
		{APIVersion: backupAPIVersion, SchemaVersion: 1, Database: release.CurrentDatabaseProfile()},
		{APIVersion: "installation.matrix.xiak.com/v3", Database: release.CurrentDatabaseProfile()},
	} {
		if _, err := manifest.databaseProfile(); err == nil {
			t.Fatal("ambiguous backup profile accepted")
		}
		if _, err := sealBackupManifest(manifest, bytes.Repeat([]byte{1}, sha256.Size)); err == nil {
			t.Fatal("ambiguous backup profile was sealed")
		}
	}
}

func TestSupportEvidenceIsBoundedSanitizedAndUsefulWhenDegraded(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine support effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	secret := []byte("support-secret-value-that-must-never-be-emitted")
	if err := writeManagedOnce(
		plan.Root,
		filepath.Join(
			filepath.FromSlash(layout.WorkloadSecretRoot),
			"secret-support", "version-one",
		),
		secret,
	); err != nil {
		t.Fatalf("provision support secret fixture: %v", err)
	}
	runtimeBoundary := newPlatformStartRuntime(plan, expectation)
	runtimeBoundary.started = true
	effects := &Effects{
		runtime: runtimeBoundary, entropy: rand.Reader,
		verifier: &recordingInstallationVerifier{},
	}
	request := platformcommand.SupportPlan{
		InstalledPlan: installedPlanFrom(plan),
		Output: filepath.Join(
			plan.Root, filepath.FromSlash(layout.SupportDirectory), "healthy.json",
		),
		CorrelationID: "cmd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		GeneratedAt:   time.Date(2026, 8, 26, 5, 10, 0, 0, time.UTC),
	}
	if err := effects.WriteSupportEvidence(context.Background(), request); err != nil {
		t.Fatalf("write healthy support evidence: %v", err)
	}
	content, err := os.ReadFile(request.Output)
	if err != nil {
		t.Fatalf("read support evidence: %v", err)
	}
	for _, forbidden := range [][]byte{
		secret,
		readTestFile(t, plan.Root, layout.BackupSealKey),
		readTestFile(t, plan.Root, layout.PaaSAPI),
		[]byte(plan.Root),
		[]byte(request.Output),
	} {
		if bytes.Contains(content, forbidden) {
			t.Fatal("support evidence contains secret, native configuration, or absolute path")
		}
	}
	var healthy supportEvidence
	if json.Unmarshal(content, &healthy) != nil || healthy.State != supportStateReady ||
		healthy.ReleaseDigest != plan.Bundle.ManifestSHA256 ||
		healthy.Database != plan.Bundle.Manifest.Database ||
		len(healthy.Components) != len(expectation.Services) ||
		len(healthy.Images) != len(plan.Bundle.Manifest.Images) {
		t.Fatalf("healthy support evidence = %#v", healthy)
	}
	contradictory := healthy
	contradictory.State = supportStateNotReady
	contradictoryContent, err := json.Marshal(contradictory)
	if err != nil || verifySupportEvidence(
		contradictoryContent, request, plan, expectation,
	) == nil {
		t.Fatal("support evidence accepted a state that contradicted its components")
	}
	if runtimeBoundary.composeCalls != 0 || len(runtimeBoundary.migrationRuns) != 0 ||
		runtimeBoundary.backupStreams != 0 {
		t.Fatal("support evidence invoked a mutating platform effect")
	}
	if err := effects.WriteSupportEvidence(context.Background(), request); err != nil {
		t.Fatalf("replay healthy support evidence: %v", err)
	}

	runtimeBoundary.unhealthyService = "paas-worker"
	degraded := request
	degraded.Output = filepath.Join(
		plan.Root, filepath.FromSlash(layout.SupportDirectory), "degraded.json",
	)
	degraded.CorrelationID = "cmd-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	degraded.GeneratedAt = degraded.GeneratedAt.Add(time.Minute)
	if err := effects.WriteSupportEvidence(context.Background(), degraded); err != nil {
		t.Fatalf("write degraded support evidence: %v", err)
	}
	content, err = os.ReadFile(degraded.Output)
	if err != nil {
		t.Fatalf("read degraded support evidence: %v", err)
	}
	var observed supportEvidence
	if json.Unmarshal(content, &observed) != nil || observed.State != supportStateNotReady {
		t.Fatalf("degraded support evidence = %#v", observed)
	}
	workerFound := false
	for _, component := range observed.Components {
		if component.Name == "paas-worker" {
			workerFound = true
			if component.State != supportStateNotReady {
				t.Fatalf("degraded worker evidence = %#v", component)
			}
		}
	}
	if !workerFound {
		t.Fatal("degraded support evidence omitted the affected component")
	}
}

func TestRollbackInstallationRemovesUnhealthyOnlyProvedOwnedObjectsAndReplays(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform cleanup effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformCleanupRuntime(t, plan, expectation)
	apisix := runtimeBoundary.containers["container-apisix"]
	apisix.State.Status = "restarting"
	apisix.State.Running = false
	runtimeBoundary.containers["container-apisix"] = apisix
	wantContainers := len(expectation.Services) + 1
	wantNetworks := len(expectation.Networks)

	if err := rollbackInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("rollback installation: %v", err)
	}
	if len(runtimeBoundary.containers) != 0 || len(runtimeBoundary.networks) != 0 ||
		runtimeBoundary.containerRemovals != wantContainers ||
		runtimeBoundary.networkRemovals != wantNetworks ||
		runtimeBoundary.unexpectedRemovals != 0 {
		t.Fatalf(
			"cleanup inventory containers=%d networks=%d removals=%d/%d unexpected=%d",
			len(runtimeBoundary.containers), len(runtimeBoundary.networks),
			runtimeBoundary.containerRemovals, runtimeBoundary.networkRemovals,
			runtimeBoundary.unexpectedRemovals,
		)
	}

	if err := rollbackInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("replay rollback installation: %v", err)
	}
	if runtimeBoundary.containerRemovals != wantContainers ||
		runtimeBoundary.networkRemovals != wantNetworks {
		t.Fatal("cleanup replay removed additional provider objects")
	}
}

func TestUpgradeCleanupAcceptsInstalledDirectMySQLTopology(t *testing.T) {
	plan := newInstallPlan(t)
	plan.Root = "/srv/matrix"
	plan.Bundle.Manifest.Database = release.DatabaseProfile{
		Compatibility: "identical-authority-profile", Authorities: release.AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 8}, ContractRevision: 40,
	}
	plan.Bundle.Manifest.TopologyDigest = "sha256:7cb0360dd17ee421b4d4dfbf58e006e236f3f86e9d1495bebeb90f521ebfa73d"
	for index := range plan.Bundle.Manifest.Products {
		if plan.Bundle.Manifest.Products[index].ID == release.ProductApplicationPaaS {
			plan.Bundle.Manifest.Products[index].RequiredComponents = []string{"elasticsearch", "mysql", "paas", "rabbitmq"}
		}
	}
	plan.Bundle.Manifest.Images = slices.DeleteFunc(plan.Bundle.Manifest.Images, func(image release.Image) bool {
		return image.Component == "logstash" || image.Component == "kibana" || image.Component == "redis"
	})
	plan.Bundle.Manifest.Files = slices.DeleteFunc(plan.Bundle.Manifest.Files, func(file release.File) bool {
		return file.Path == "images/logstash.tar" || file.Path == "images/kibana.tar" || file.Path == "images/redis.tar"
	})
	compiled, err := topology.CompileInstalled(plan.Bundle.Manifest, topology.Options{
		InstallationID: plan.InstallationID, Root: plan.Root, Listener: plan.Listener,
		Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	expectation, err := decodePlatformExpectation(compiled.ComposeJSON, plan.Bundle.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	runtimeBoundary := newPlatformCleanupRuntime(t, plan, expectation)
	if err := rollbackInstallation(t.Context(), runtimeBoundary, plan); err != nil {
		t.Fatal(err)
	}
	if len(runtimeBoundary.containers) != 0 || len(runtimeBoundary.networks) != 0 || runtimeBoundary.unexpectedRemovals != 0 {
		t.Fatal("installed predecessor cleanup did not preserve its ownership boundary")
	}
}

func TestRollbackInstallationRejectsUnprovedOwnershipBeforeRemoval(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform cleanup effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformCleanupRuntime(t, plan, expectation)
	migration := runtimeBoundary.containers[runtimeBoundary.migrationID]
	migration.Config.Labels["com.xiak.matrix.release"] = "sha256:" + strings.Repeat("f", 64)
	runtimeBoundary.containers[runtimeBoundary.migrationID] = migration

	err := rollbackInstallation(context.Background(), runtimeBoundary, plan)
	if !errors.Is(err, platformcommand.ErrEffectConflict) ||
		runtimeBoundary.containerRemovals != 0 || runtimeBoundary.networkRemovals != 0 {
		t.Fatalf(
			"unproved cleanup err=%v removals=%d/%d",
			err, runtimeBoundary.containerRemovals, runtimeBoundary.networkRemovals,
		)
	}
}

func TestRollbackInstallationReplaysAStartedRemovalWithUnknownOutcome(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform cleanup effects target Linux")
	}
	plan, expectation := configuredPlatformStartFixture(t)
	runtimeBoundary := newPlatformCleanupRuntime(t, plan, expectation)
	runtimeBoundary.failStartedRemovalOnce = true

	err := rollbackInstallation(context.Background(), runtimeBoundary, plan)
	if !errors.Is(err, platformcommand.ErrEffectOutcomeUnknown) ||
		runtimeBoundary.containerRemovals != 1 {
		t.Fatalf("started cleanup err=%v removals=%d", err, runtimeBoundary.containerRemovals)
	}
	if err := rollbackInstallation(context.Background(), runtimeBoundary, plan); err != nil {
		t.Fatalf("replay uncertain rollback: %v", err)
	}
	if len(runtimeBoundary.containers) != 0 || len(runtimeBoundary.networks) != 0 ||
		runtimeBoundary.containerRemovals != len(expectation.Services)+1 ||
		runtimeBoundary.networkRemovals != len(expectation.Networks) {
		t.Fatalf(
			"replayed cleanup inventory=%d/%d removals=%d/%d",
			len(runtimeBoundary.containers), len(runtimeBoundary.networks),
			runtimeBoundary.containerRemovals, runtimeBoundary.networkRemovals,
		)
	}
}

func TestUpgradeProjectClassificationRejectsMixedReleaseOwnership(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local-machine platform ownership effects target Linux")
	}
	plan := newUpgradePlan(t)
	source, err := authenticateInstalledPlan(plan.Source)
	if err != nil {
		t.Fatalf("authenticate classification source: %v", err)
	}
	defer clear(source.TrustBytes)
	expectation, err := compileUpgradeExpectation(source)
	if err != nil {
		t.Fatalf("compile classification source: %v", err)
	}
	runtimeBoundary := newPlatformCleanupRuntime(t, source, expectation)
	state, err := inspectUpgradeProject(
		context.Background(), runtimeBoundary, source, plan.Target,
	)
	if err != nil || state.releaseID != source.Bundle.Manifest.Release.ID {
		t.Fatalf("source project classification = %#v / %v", state, err)
	}

	services := make([]string, 0, len(expectation.Services))
	for service := range expectation.Services {
		services = append(services, service)
	}
	slices.Sort(services)
	identity := "container-" + services[0]
	inspection := runtimeBoundary.containers[identity]
	inspection.Config.Labels["com.xiak.matrix.release"] = plan.Target.Bundle.Manifest.Release.ID
	runtimeBoundary.containers[identity] = inspection
	_, err = inspectUpgradeProject(
		context.Background(), runtimeBoundary, source, plan.Target,
	)
	if !errors.Is(err, platformcommand.ErrEffectConflict) ||
		runtimeBoundary.containerRemovals != 0 || runtimeBoundary.networkRemovals != 0 {
		t.Fatalf(
			"mixed release classification err=%v removals=%d/%d",
			err, runtimeBoundary.containerRemovals, runtimeBoundary.networkRemovals,
		)
	}
}

func configuredPlatformStartFixture(
	t *testing.T,
	profiles ...release.DatabaseProfile,
) (platformcommand.InstallPlan, platformComposeExpectation) {
	t.Helper()
	return configureStartFixture(t, newInstallPlan(t, profiles...))
}

func configureStartFixture(t *testing.T, plan platformcommand.InstallPlan) (platformcommand.InstallPlan, platformComposeExpectation) {
	t.Helper()
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage installation: %v", err)
	}
	images := newImageRuntime(plan.Bundle.Manifest, true)
	if err := configureInstallation(context.Background(), images, plan); err != nil {
		t.Fatalf("configure installation: %v", err)
	}
	installation, err := verifiedInstallationConfiguration(plan)
	if err != nil {
		t.Fatalf("verify installation configuration: %v", err)
	}
	expectation, err := decodePlatformExpectation(
		installation.topology.ComposeJSON, installation.bundle.Manifest,
	)
	if err != nil {
		t.Fatalf("decode platform expectation: %v", err)
	}
	return plan, expectation
}

func configuredDevOpsPlatformStartFixture(
	t *testing.T,
) (platformcommand.InstallPlan, platformComposeExpectation) {
	t.Helper()
	return configureStartFixture(t, newDevOpsInstallPlan(t))
}

func TestDecodePlatformExpectationBindsEveryServiceToSignedImageIdentity(t *testing.T) {
	plan := newInstallPlan(t)
	compiled, err := topology.Compile(plan.Bundle.Manifest, topology.Options{
		InstallationID:   plan.InstallationID,
		Root:             "/matrix-installation-root",
		Listener:         plan.Listener,
		Port:             plan.Port,
		NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatalf("compile platform expectation fixture: %v", err)
	}
	expectation, err := decodePlatformExpectation(compiled.ComposeJSON, plan.Bundle.Manifest)
	if err != nil {
		t.Fatalf("decode platform expectation: %v", err)
	}
	postgres, found := expectation.Services["postgres"]
	if !found || len(postgres.ImageIDs) == 0 ||
		postgres.Labels[release.BuiltImageLabelComponent] != "" {
		t.Fatalf("upstream PostgreSQL image binding = %#v", postgres)
	}
	for name, service := range expectation.Services {
		if service.Image == "" || len(service.ImageIDs) == 0 {
			t.Fatalf("service %q has no signed runtime image binding", name)
		}
	}

	var document map[string]any
	if err := json.Unmarshal(compiled.ComposeJSON, &document); err != nil {
		t.Fatalf("decode Compose fixture: %v", err)
	}
	services := document["services"].(map[string]any)
	services["iam"].(map[string]any)["image"] = postgres.Image
	drifted, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("encode drifted Compose fixture: %v", err)
	}
	if _, err := decodePlatformExpectation(drifted, plan.Bundle.Manifest); err == nil {
		t.Fatal("service-to-signed-image component drift was accepted")
	}
}

func TestRejectProjectCollisionRequiresExactInstallationOwnership(t *testing.T) {
	foreign := &scriptedRuntime{run: func(arguments []string) ([]byte, bool, error) {
		switch {
		case len(arguments) >= 2 && arguments[1] == "ls" && arguments[0] == "container":
			return []byte("foreign-container\n"), true, nil
		case len(arguments) >= 2 && arguments[1] == "inspect":
			return []byte(`{"com.docker.compose.project":"matrix-mxi"}`), true, nil
		default:
			return nil, true, nil
		}
	}}
	err := rejectProjectCollision(
		context.Background(), foreign, "matrix-mxi", "mxi-11111111111111111111111111111111",
	)
	if !errors.Is(err, platformcommand.ErrEffectConflict) {
		t.Fatalf("foreign project collision = %v", err)
	}

	owned := &scriptedRuntime{run: func(arguments []string) ([]byte, bool, error) {
		switch {
		case len(arguments) >= 2 && arguments[1] == "ls" && arguments[0] == "network":
			return []byte("owned-network\n"), true, nil
		case len(arguments) >= 2 && arguments[1] == "inspect":
			return []byte(`{"com.xiak.matrix.managed":"true","com.xiak.matrix.installation":"mxi-11111111111111111111111111111111"}`), true, nil
		default:
			return nil, true, nil
		}
	}}
	if err := rejectProjectCollision(
		context.Background(), owned, "matrix-mxi", "mxi-11111111111111111111111111111111",
	); err != nil {
		t.Fatalf("installation-owned project collision: %v", err)
	}
}

func TestCompareProviderVersionUsesSemanticComponents(t *testing.T) {
	tests := []struct {
		actual  string
		minimum string
		want    int
	}{
		{actual: "29.0.1", minimum: "29.0.0", want: 1},
		{actual: "v29.0.0", minimum: "29.0.0", want: 0},
		{actual: "28.10.0", minimum: "29.0.0", want: -1},
		{actual: "2.40.0-desktop.1", minimum: "2.40.0", want: 0},
		{actual: "latest", minimum: "2.40.0", want: -1},
	}
	for _, test := range tests {
		if got := compareProviderVersion(test.actual, test.minimum); got != test.want {
			t.Errorf("compareProviderVersion(%q, %q) = %d, want %d", test.actual, test.minimum, got, test.want)
		}
	}
}

func TestLocalDockerEnvironmentPinsThePhaseOneEngineAndComposeInput(t *testing.T) {
	environment := localDockerEnvironment([]string{
		"PATH=/usr/bin",
		"DOCKER_HOST=tcp://remote.example:2376",
		"docker_context=remote",
		"DOCKER_API_VERSION=1.20",
		"COMPOSE_FILE=/tmp/untrusted.yaml",
		"COMPOSE_PROJECT_NAME=untrusted",
		"COMPOSE_ENV_FILES=/tmp/untrusted.env",
		"COMPOSE_DISABLE_ENV_FILE=0",
		"COMPOSE_REMOVE_ORPHANS=1",
	})
	values := make(map[string][]string)
	for _, entry := range environment {
		key, value, found := strings.Cut(entry, "=")
		if !found {
			t.Fatalf("Docker environment entry is malformed: %q", entry)
		}
		values[strings.ToUpper(key)] = append(values[strings.ToUpper(key)], value)
	}
	if !slices.Equal(values["PATH"], []string{"/usr/bin"}) ||
		!slices.Equal(values["DOCKER_HOST"], []string{"unix:///var/run/docker.sock"}) ||
		len(values["DOCKER_CONTEXT"]) != 0 || len(values["DOCKER_API_VERSION"]) != 0 ||
		len(values["COMPOSE_FILE"]) != 0 || len(values["COMPOSE_PROJECT_NAME"]) != 0 ||
		len(values["COMPOSE_ENV_FILES"]) != 0 ||
		!slices.Equal(values["COMPOSE_DISABLE_ENV_FILE"], []string{"1"}) ||
		!slices.Equal(values["COMPOSE_REMOVE_ORPHANS"], []string{"false"}) {
		t.Fatalf("fixed Docker command environment = %#v", values)
	}
}

func TestGeneratedCredentialKindsCannotBeSubstituted(t *testing.T) {
	random := strings.Repeat("A", 43)
	service := []byte("mx1." + random)
	database := []byte("mxp1." + random)
	administrator := []byte("mxp1." + random + "-Aa1!")
	if !validGeneratedCredential(service, "mx1.", false) ||
		!validGeneratedCredential(database, "mxp1.", false) ||
		!validGeneratedCredential(administrator, "mxp1.", true) {
		t.Fatal("canonical generated credential was rejected")
	}
	if validGeneratedCredential(service, "mxp1.", false) ||
		validGeneratedCredential(database, "mx1.", false) ||
		validGeneratedCredential(administrator, "mxp1.", false) ||
		validGeneratedCredential(database, "mxp1.", true) {
		t.Fatal("generated credential was accepted for a different authority kind")
	}
}

func newInstallPlan(t *testing.T, profiles ...release.DatabaseProfile) platformcommand.InstallPlan {
	t.Helper()
	fixtures, err := releasetest.WriteSequence(t.TempDir(), 1, profiles...)
	if err != nil {
		t.Fatalf("write release fixture: %v", err)
	}
	return fixtureInstallPlan(t, fixtures[0])
}

func newControlPlaneInstallPlan(t *testing.T) platformcommand.InstallPlan {
	t.Helper()
	fixture, err := releasetest.WriteControlPlane(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return fixtureInstallPlan(t, fixture)
}

func fixtureInstallPlan(t *testing.T, fixture releasetest.Fixture) platformcommand.InstallPlan {
	t.Helper()
	trustBytes, err := os.ReadFile(fixture.TrustPath)
	if err != nil {
		t.Fatalf("read release trust: %v", err)
	}
	bundle, err := release.VerifyDirectory(fixture.Root, trustBytes)
	if err != nil {
		t.Fatalf("verify release fixture: %v", err)
	}
	root := filepath.Clean(t.TempDir())
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("protect installation fixture root: %v", err)
	}
	return platformcommand.InstallPlan{
		Root: root, InstallationID: "mxi-11111111111111111111111111111111",
		CorrelationID:    "cmd-11111111111111111111111111111111",
		CommandStartedAt: time.Date(2026, 8, 26, 1, 2, 3, 0, time.UTC),
		Listener:         "0.0.0.0", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080", Bundle: bundle,
		Trust: fixture.Trust, TrustBytes: trustBytes,
		SecurityMail: testSecurityMailInput(t),
	}
}

func newDevOpsInstallPlan(t *testing.T) platformcommand.InstallPlan {
	t.Helper()
	fixture, err := releasetest.WriteDevOps(t.TempDir())
	if err != nil {
		t.Fatalf("write DevOps release fixture: %v", err)
	}
	trustBytes, err := os.ReadFile(fixture.TrustPath)
	if err != nil {
		t.Fatalf("read DevOps release trust: %v", err)
	}
	bundle, err := release.VerifyDirectory(fixture.Root, trustBytes)
	if err != nil {
		t.Fatalf("verify DevOps release fixture: %v", err)
	}
	root := filepath.Clean(t.TempDir())
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("protect DevOps installation fixture root: %v", err)
	}
	return platformcommand.InstallPlan{
		Root: root, InstallationID: "mxi-11111111111111111111111111111111",
		CorrelationID:    "cmd-11111111111111111111111111111111",
		CommandStartedAt: time.Date(2026, 9, 9, 4, 0, 0, 0, time.UTC),
		Listener:         "0.0.0.0", Port: 8080,
		NorthboundOrigin: "http://matrix.example.test:8080",
		Bundle:           bundle, Trust: fixture.Trust, TrustBytes: trustBytes,
		SecurityMail: testSecurityMailInput(t),
	}
}

func testSecurityMailInput(t *testing.T) platformcommand.SecurityMailInput {
	t.Helper()
	password, err := iamv1.NewSecret("smtp-private-password")
	if err != nil {
		t.Fatal(err)
	}
	configuration := installationv1.SecurityMailConfiguration{
		APIVersion: installationv1.SecurityMailConfigurationAPIVersion,
		Kind:       installationv1.SecurityMailConfigurationKind,
		Host:       "smtp.matrix.test", Port: 587, TLSMode: iamv1.SecurityMailSTARTTLS,
		Username: "matrix-sender", Password: password, From: "security@matrix.test",
	}
	digest, err := installationv1.SecurityMailConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	return platformcommand.SecurityMailInput{Digest: digest, Configuration: configuration}
}

func newUpgradePlan(t *testing.T, profiles ...release.DatabaseProfile) platformcommand.UpgradePlan {
	t.Helper()
	fixtures, err := releasetest.WriteSequence(t.TempDir(), 2, profiles...)
	if err != nil {
		t.Fatalf("write upgrade release fixtures: %v", err)
	}
	trustBytes, err := os.ReadFile(fixtures[0].TrustPath)
	if err != nil {
		t.Fatalf("read upgrade release trust: %v", err)
	}
	bundles := make([]release.VerifiedBundle, len(fixtures))
	for index, fixture := range fixtures {
		bundles[index], err = release.VerifyDirectory(fixture.Root, trustBytes)
		if err != nil {
			t.Fatalf("verify upgrade release %d: %v", index, err)
		}
	}
	root := filepath.Clean(t.TempDir())
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("protect upgrade fixture root: %v", err)
	}
	source := platformcommand.InstallPlan{
		Root: root, InstallationID: "mxi-11111111111111111111111111111111",
		CorrelationID: "cmd-11111111111111111111111111111111",
		Listener:      "0.0.0.0", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080", Bundle: bundles[0],
		Trust: fixtures[0].Trust, TrustBytes: trustBytes,
		SecurityMail: testSecurityMailInput(t),
	}
	if err := stageInstallation(source, rand.Reader); err != nil {
		t.Fatalf("stage upgrade source: %v", err)
	}
	if err := configureInstallation(
		context.Background(), newImageRuntime(source.Bundle.Manifest, true), source,
	); err != nil {
		t.Fatalf("configure upgrade source: %v", err)
	}
	target := source
	target.Bundle = bundles[1]
	if err := stageInstallation(target, rand.Reader); err != nil {
		t.Fatalf("stage upgrade target: %v", err)
	}
	return platformcommand.UpgradePlan{
		Source: installedPlanFrom(source), Target: target,
		BackupID:  "backup-11111111111111111111111111111111",
		CreatedAt: time.Date(2026, 8, 26, 6, 0, 0, 0, time.UTC),
	}
}

func newProductFoundationUpgradePlan(t *testing.T) platformcommand.UpgradePlan {
	t.Helper()
	fixtures, err := releasetest.WriteProductFoundationUpgrade(t.TempDir())
	if err != nil {
		t.Fatalf("write product-foundation release fixtures: %v", err)
	}
	trustBytes, err := os.ReadFile(fixtures[0].TrustPath)
	if err != nil {
		t.Fatalf("read product-foundation release trust: %v", err)
	}
	legacy, err := release.VerifyInstalledDirectory(fixtures[0].Root, trustBytes)
	if err != nil {
		t.Fatalf("verify productless predecessor fixture: %v", err)
	}
	targetBundle, err := release.VerifyDirectory(fixtures[1].Root, trustBytes)
	if err != nil {
		t.Fatalf("verify product-foundation target fixture: %v", err)
	}
	root := filepath.Clean(t.TempDir())
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("protect product-foundation installation root: %v", err)
	}
	target := platformcommand.InstallPlan{
		Root: root, InstallationID: "mxi-11111111111111111111111111111111",
		CorrelationID:    "cmd-11111111111111111111111111111111",
		CommandStartedAt: time.Date(2026, 9, 7, 6, 0, 0, 0, time.UTC),
		Listener:         "0.0.0.0", Port: 8080,
		NorthboundOrigin: "http://matrix.example.test:8080", Bundle: targetBundle,
		Trust: fixtures[0].Trust, TrustBytes: trustBytes,
		SecurityMail: testSecurityMailInput(t),
	}
	// Build the current configuration before replacing its release-owned files
	// with the fixed predecessor. The predecessor-only fixture below removes
	// this later node-controller state before exercising the upgrade bridge.
	if err := ensureNodeController(root, target.InstallationID, true); err != nil {
		t.Fatalf("prepare product-foundation node controller: %v", err)
	}
	if err := stageInstallation(target, rand.Reader); err != nil {
		t.Fatalf("prepare product-foundation target staging: %v", err)
	}
	if err := configureInstallation(
		context.Background(), newImageRuntime(target.Bundle.Manifest, true), target,
	); err != nil {
		t.Fatalf("prepare current configuration fixture: %v", err)
	}
	legacyDestination := filepath.Join(
		root, filepath.FromSlash(layout.ReleaseDirectory(legacy.Manifest.Release.ID)),
	)
	if err := os.CopyFS(legacyDestination, os.DirFS(fixtures[0].Root)); err != nil {
		t.Fatalf("materialize productless predecessor fixture: %v", err)
	}

	currentBootstrapBytes := readTestFile(t, root, layout.IAMBootstrap)
	currentBootstrap, err := iamv1.DecodeBootstrapDocument(bytes.NewReader(currentBootstrapBytes))
	if err != nil {
		t.Fatalf("decode current bootstrap fixture: %v", err)
	}
	legacyBootstrap := currentBootstrap
	legacyBootstrap.Services = make(
		[]iamv1.BootstrapServiceCredential, 0, len(currentBootstrap.Services)-1,
	)
	for _, service := range currentBootstrap.Services {
		if service.Purpose != iamv1.ServicePlatform {
			legacyBootstrap.Services = append(legacyBootstrap.Services, service)
		}
	}
	legacyBootstrapBytes, err := iamv1.EncodeBootstrapReplayDocument(legacyBootstrap)
	if err != nil {
		t.Fatalf("encode productless bootstrap fixture: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(root, filepath.FromSlash(layout.IAMBootstrap)),
		legacyBootstrapBytes, 0o600,
	); err != nil {
		t.Fatalf("write productless bootstrap fixture: %v", err)
	}
	authorityRoot := filepath.Join(root, "secrets", "authority")
	authorityEntries, err := os.ReadDir(authorityRoot)
	if err != nil {
		t.Fatalf("read productless authority fixture: %v", err)
	}
	for _, entry := range authorityEntries {
		if entry.Name() == filepath.Base(filepath.FromSlash(layout.IAMBootstrap)) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(authorityRoot, entry.Name())); err != nil {
			t.Fatalf("remove future authority fixture %q: %v", entry.Name(), err)
		}
	}
	for _, futurePath := range []string{
		layout.IAMLocalRecoveryAuthority,
		layout.NodeControllerDirectory,
	} {
		if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(futurePath))); err != nil {
			t.Fatalf("remove future productless fixture %q: %v", futurePath, err)
		}
	}
	if err := replaceReleaseConfiguration(
		target, target.Bundle.Manifest, legacy.Manifest,
	); err != nil {
		t.Fatalf("publish productless predecessor configuration: %v", err)
	}
	source := installedPlanFrom(target)
	source.ReleaseID = legacy.Manifest.Release.ID
	source.ReleaseDigest = legacy.ManifestSHA256
	return platformcommand.UpgradePlan{
		Source: source, Target: target,
		BackupID:  "backup-11111111111111111111111111111111",
		CreatedAt: time.Date(2026, 9, 7, 6, 0, 0, 0, time.UTC),
	}
}

func assertReleaseConfiguration(t *testing.T, plan platformcommand.InstallPlan) {
	t.Helper()
	compiled, err := topology.Compile(plan.Bundle.Manifest, topology.Options{
		InstallationID: plan.InstallationID, Root: plan.Root,
		Listener: plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin,
	})
	if err != nil {
		t.Fatalf("compile expected release configuration: %v", err)
	}
	if actual := readTestFile(t, plan.Root, layout.Compose); !bytes.Equal(actual, compiled.ComposeJSON) {
		t.Fatal("installed Compose configuration differs from authenticated release")
	}
	catalog, err := artifactCatalogConfig(plan.Bundle.Manifest)
	if err != nil {
		t.Fatalf("compile expected artifact catalog: %v", err)
	}
	if actual := readTestFile(t, plan.Root, layout.ArtifactCatalog); !bytes.Equal(actual, catalog) {
		t.Fatal("installed artifact catalog differs from authenticated release")
	}
}

func installedPlanFrom(plan platformcommand.InstallPlan) platformcommand.InstalledPlan {
	return platformcommand.InstalledPlan{
		Root: plan.Root, InstallationID: plan.InstallationID,
		CorrelationID: plan.CorrelationID,
		Listener:      plan.Listener, Port: plan.Port, NorthboundOrigin: plan.NorthboundOrigin,
		ReleaseID:          plan.Bundle.Manifest.Release.ID,
		ReleaseDigest:      plan.Bundle.ManifestSHA256,
		SecurityMailDigest: plan.SecurityMail.Digest,
		TrustKeyID:         plan.Trust.KeyID,
		TrustFingerprint:   plan.Trust.PublicKeyFingerprint,
	}
}

func readTestFile(t *testing.T, root, relative string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
	if err != nil {
		t.Fatalf("read %s: %v", relative, err)
	}
	return content
}

func snapshotManagedCredentials(t *testing.T, root string) map[string]string {
	t.Helper()
	paths := []string{
		layout.ReleaseTrust, layout.IAMBootstrap, layout.AuditIAMCredential,
		layout.IAMAuditCredential, layout.PlatformIAMCredential,
		layout.PaaSIAMCredential, layout.PaaSAuditCredential,
		layout.InstallationVerifierCredential, layout.AuditCursorKey,
		layout.PaaSCursorKey, layout.AuditEdgeAssertion, layout.PaaSEdgeAssertion,
		layout.IAMAccessKeyWrappingKeyring, layout.IAMTOTPKeyring,
		layout.IAMEmailVerificationKeyring, layout.IAMSecurityMailSMTPChannel,
		layout.IAMCursorKey,
		layout.BackupSealKey,
		layout.InitialAdministratorPassword,
		layout.PostgresPassword, layout.PostgresMigration, layout.IAMAPI,
		layout.IAMWorker, layout.IAMCredentialRecovery, layout.IAMAuthenticationRecovery,
		layout.IAMBackupCustody, layout.IAMNotificationWorker, layout.IAMAccessAnalysisWorker,
		layout.AuditRuntime, layout.PaaSAPI, layout.PaaSWorker,
	}
	result := make(map[string]string, len(paths))
	for _, path := range paths {
		result[path] = string(readTestFile(t, root, path))
	}
	return result
}

func equalSnapshots(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for path, content := range left {
		if right[path] != content {
			return false
		}
	}
	return true
}

type failingEntropy struct{}

func (failingEntropy) Read([]byte) (int, error) {
	return 0, errors.New("unexpected entropy read")
}

type imageRuntime struct {
	present          map[string]bool
	references       map[string]string
	payloadToImageID map[string]string
	commands         [][]string
	loads            []string
	tags             [][2]string
	failLoad         bool
	failTag          bool
}

func newImageRuntime(manifest release.Manifest, present bool) *imageRuntime {
	return newImageRuntimeForStore(manifest, present, false)
}

func newImageRuntimeForStore(
	manifest release.Manifest,
	present bool,
	useSourceDigest bool,
) *imageRuntime {
	result := &imageRuntime{
		present:          make(map[string]bool, len(manifest.Images)),
		references:       make(map[string]string, len(manifest.Images)),
		payloadToImageID: make(map[string]string, len(manifest.Images)),
	}
	for _, image := range manifest.Images {
		actualID := image.ImageID
		if useSourceDigest && image.LocalReference != "" {
			actualID = image.SourceDigest
		}
		result.present[actualID] = present
		if present {
			result.references[image.RuntimeReference()] = actualID
		}
		result.payloadToImageID["matrix-release-payload:"+image.ArchivePath] = actualID
	}
	return result
}

func (runtimeBoundary *imageRuntime) Run(
	_ context.Context,
	input io.Reader,
	arguments ...string,
) ([]byte, bool, error) {
	runtimeBoundary.commands = append(runtimeBoundary.commands, slices.Clone(arguments))
	switch {
	case slices.Equal(arguments[:min(len(arguments), 2)], []string{"image", "inspect"}):
		if len(arguments) != 5 || input != nil {
			return nil, false, errors.New("invalid image inspect command")
		}
		reference := arguments[4]
		imageID := reference
		if resolved, found := runtimeBoundary.references[reference]; found {
			imageID = resolved
		}
		if !runtimeBoundary.present[imageID] {
			return nil, true, errors.New("image absent")
		}
		return []byte(imageID + "|linux|amd64\n"), true, nil
	case slices.Equal(arguments, []string{"image", "load", "--quiet"}):
		if input == nil {
			return nil, false, errors.New("image archive stdin is absent")
		}
		content, err := io.ReadAll(input)
		if err != nil {
			return nil, true, err
		}
		imageID, found := runtimeBoundary.payloadToImageID[string(content)]
		if !found {
			return nil, true, errors.New("image archive stdin is unauthenticated")
		}
		runtimeBoundary.loads = append(runtimeBoundary.loads, imageID)
		if runtimeBoundary.failLoad {
			return nil, true, errors.New("image load interrupted")
		}
		runtimeBoundary.present[imageID] = true
		return nil, true, nil
	case len(arguments) == 4 && arguments[0] == "image" && arguments[1] == "tag":
		if input != nil || !runtimeBoundary.present[arguments[2]] {
			return nil, false, errors.New("image tag source is absent")
		}
		runtimeBoundary.tags = append(
			runtimeBoundary.tags, [2]string{arguments[2], arguments[3]},
		)
		if runtimeBoundary.failTag {
			return nil, true, errors.New("image tag interrupted")
		}
		runtimeBoundary.references[arguments[3]] = arguments[2]
		return nil, true, nil
	default:
		return nil, false, fmt.Errorf("unexpected Docker command: %q", strings.Join(arguments, " "))
	}
}

type scriptedRuntime struct {
	run func([]string) ([]byte, bool, error)
}

type migrationRuntime struct {
	images         map[string]string
	project        string
	installation   string
	release        string
	composeCalls   int
	runs           [][]string
	controlNetwork string
}

type platformStartRuntime struct {
	expectation               platformComposeExpectation
	images                    map[string]string
	root                      string
	installationID            string
	correlationID             string
	releaseID                 string
	iamImageID                string
	authenticationRecovery    platformContainerInspection
	authenticationPresent     bool
	started                   bool
	resourceDriftService      string
	userDriftService          string
	portDriftService          string
	configHashDriftService    string
	unhealthyService          string
	imageDriftService         string
	oomService                string
	stateErrorService         string
	unknownHealthService      string
	restartCounts             map[string]uint64
	startedAt                 map[string]string
	failObservationAfterStart bool
	composeCalls              int
	observationsBeforeStart   int
	composeArguments          []string
	migrationRuns             [][]string
	databaseDump              []byte
	backupStreams             int
	backupCustodyRuns         int
	restoreChecks             int
	recoveryRestores          int
	postgresOnly              bool
	networkCreated            bool
	removedContainers         map[string]bool
	removedNetworks           map[string]bool
	providerRemovals          int
	probe                     *recoveryProbeRuntime
}

type platformCleanupRuntime struct {
	expectation            platformComposeExpectation
	installation           string
	containers             map[string]platformContainerInspection
	networks               map[string]platformNetworkInspection
	migrationID            string
	containerRemovals      int
	networkRemovals        int
	unexpectedRemovals     int
	failStartedRemovalOnce bool
	failedStartedRemoval   bool
}

type automaticRollbackRuntime struct {
	cleanup *platformCleanupRuntime
	source  *platformStartRuntime
	calls   int
}

const platformTestConfigHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func newPlatformStartRuntime(
	plan platformcommand.InstallPlan,
	expectation platformComposeExpectation,
) *platformStartRuntime {
	return newPlatformStartRuntimeForStore(plan, expectation, false)
}

func newPlatformStartRuntimeForStore(
	plan platformcommand.InstallPlan,
	expectation platformComposeExpectation,
	useSourceDigest bool,
) *platformStartRuntime {
	images := make(map[string]string, len(plan.Bundle.Manifest.Images))
	iamImageID := ""
	iamImages := 0
	for _, image := range plan.Bundle.Manifest.Images {
		actualID := image.ImageID
		if useSourceDigest && image.LocalReference != "" {
			actualID = image.SourceDigest
		}
		images[image.RuntimeReference()] = actualID
		images[actualID] = actualID
		if image.Component == "iam" {
			iamImages++
			iamImageID = actualID
		}
	}
	if iamImages != 1 {
		iamImageID = ""
	}
	return &platformStartRuntime{
		expectation: expectation, images: images, root: plan.Root,
		installationID: plan.InstallationID,
		correlationID:  plan.CorrelationID,
		releaseID:      plan.Bundle.Manifest.Release.ID,
		iamImageID:     iamImageID,
		databaseDump:   []byte("matrix-postgresql-custom-backup-fixture"),
	}
}

func newPlatformCleanupRuntime(
	t *testing.T,
	plan platformcommand.InstallPlan,
	expectation platformComposeExpectation,
) *platformCleanupRuntime {
	t.Helper()
	runtimeBoundary := &platformCleanupRuntime{
		expectation:  expectation,
		installation: plan.InstallationID,
		containers:   make(map[string]platformContainerInspection, len(expectation.Services)+1),
		networks:     make(map[string]platformNetworkInspection, len(expectation.Networks)),
		migrationID:  "migration-test-container",
	}
	for serviceName, expected := range expectation.Services {
		identity := "container-" + serviceName
		labels := cloneTestLabels(expected.Labels)
		labels["com.docker.compose.project"] = expectation.Name
		labels["com.docker.compose.service"] = serviceName
		labels["com.docker.compose.oneoff"] = "False"
		runtimeBoundary.containers[identity] = platformContainerInspection{
			ID: identity, Name: "/" + expectation.Name + "-" + serviceName + "-1",
			Image:  expected.ImageIDs[0],
			Config: platformContainerConfig{Labels: labels, Image: expected.Image},
		}
	}
	for logicalName, expected := range expectation.Networks {
		identity := "network-" + logicalName
		labels := cloneTestLabels(expected.Labels)
		labels["com.docker.compose.project"] = expectation.Name
		labels["com.docker.compose.network"] = logicalName
		runtimeBoundary.networks[identity] = platformNetworkInspection{
			ID: identity, Internal: expected.Internal, Labels: labels,
		}
	}
	migrations, err := expectedMigrationCleanupIdentities(plan, expectation.Name)
	if err != nil {
		t.Fatalf("derive cleanup migration identities: %v", err)
	}
	names := make([]string, 0, len(migrations))
	for name := range migrations {
		names = append(names, name)
	}
	slices.Sort(names)
	selected := migrations[names[0]]
	runtimeBoundary.containers[runtimeBoundary.migrationID] = platformContainerInspection{
		ID: runtimeBoundary.migrationID, Name: "/" + names[0], Image: selected.imageIDs[0],
		Config: platformContainerConfig{
			Labels: cloneTestLabels(selected.labels), Image: selected.imageReference,
		},
	}
	return runtimeBoundary
}

func newAutomaticRollbackRuntime(
	t *testing.T,
	current platformcommand.InstallPlan,
	currentExpectation platformComposeExpectation,
	previous platformcommand.InstallPlan,
	previousExpectation platformComposeExpectation,
) *automaticRollbackRuntime {
	t.Helper()
	return &automaticRollbackRuntime{
		cleanup: newPlatformCleanupRuntime(t, current, currentExpectation),
		source:  newPlatformStartRuntime(previous, previousExpectation),
	}
}

func (runtimeBoundary *automaticRollbackRuntime) Run(
	ctx context.Context,
	input io.Reader,
	arguments ...string,
) ([]byte, bool, error) {
	runtimeBoundary.calls++
	if len(runtimeBoundary.cleanup.containers) != 0 ||
		len(runtimeBoundary.cleanup.networks) != 0 {
		return runtimeBoundary.cleanup.Run(ctx, input, arguments...)
	}
	return runtimeBoundary.source.Run(ctx, input, arguments...)
}

func (runtimeBoundary *platformCleanupRuntime) Run(
	_ context.Context,
	input io.Reader,
	arguments ...string,
) ([]byte, bool, error) {
	if input != nil || len(arguments) < 2 {
		return nil, false, errors.New("platform cleanup Docker invocation is invalid")
	}
	if arguments[1] == "ls" {
		switch arguments[0] {
		case "container":
			if hasArgumentPair(
				arguments, "--filter",
				"label=com.xiak.matrix.installation="+runtimeBoundary.installation,
			) {
				return cleanupContainerInventory(runtimeBoundary.containers, "", ""), true, nil
			}
			return cleanupContainerInventory(
				runtimeBoundary.containers,
				"com.docker.compose.project", runtimeBoundary.expectation.Name,
			), true, nil
		case "network":
			return cleanupNetworkInventory(
				runtimeBoundary.networks,
				"com.docker.compose.project", runtimeBoundary.expectation.Name,
			), true, nil
		case "volume":
			return nil, true, nil
		}
	}
	identity := arguments[len(arguments)-1]
	if arguments[1] == "inspect" {
		switch arguments[0] {
		case "container":
			inspection, found := runtimeBoundary.containers[identity]
			if !found {
				return nil, true, errors.New("cleanup test container is absent")
			}
			content, err := json.Marshal(inspection)
			return content, true, err
		case "network":
			inspection, found := runtimeBoundary.networks[identity]
			if !found {
				return nil, true, errors.New("cleanup test network is absent")
			}
			content, err := json.Marshal(inspection)
			return content, true, err
		}
	}
	if arguments[1] == "rm" {
		removed := false
		switch arguments[0] {
		case "container":
			if !slices.Contains(arguments, "--force") ||
				!slices.Contains(arguments, "--volumes") {
				runtimeBoundary.unexpectedRemovals++
				return nil, false, errors.New("cleanup test container removal is incomplete")
			}
			if _, found := runtimeBoundary.containers[identity]; found {
				delete(runtimeBoundary.containers, identity)
				runtimeBoundary.containerRemovals++
				removed = true
			}
		case "network":
			if _, found := runtimeBoundary.networks[identity]; found {
				delete(runtimeBoundary.networks, identity)
				runtimeBoundary.networkRemovals++
				removed = true
			}
		default:
			runtimeBoundary.unexpectedRemovals++
		}
		if !removed {
			return nil, true, errors.New("cleanup test object is absent or unsupported")
		}
		if runtimeBoundary.failStartedRemovalOnce && !runtimeBoundary.failedStartedRemoval {
			runtimeBoundary.failedStartedRemoval = true
			return nil, true, errors.New("cleanup test removal outcome is unknown")
		}
		return nil, true, nil
	}
	runtimeBoundary.unexpectedRemovals++
	return nil, false, fmt.Errorf("unexpected cleanup Docker command: %q", strings.Join(arguments, " "))
}

func cleanupContainerInventory(
	containers map[string]platformContainerInspection,
	label, value string,
) []byte {
	identities := make([]string, 0, len(containers))
	for identity, inspection := range containers {
		if label == "" || inspection.Config.Labels[label] == value {
			identities = append(identities, identity)
		}
	}
	slices.Sort(identities)
	if len(identities) == 0 {
		return nil
	}
	return []byte(strings.Join(identities, "\n") + "\n")
}

func cleanupNetworkInventory(
	networks map[string]platformNetworkInspection,
	label, value string,
) []byte {
	identities := make([]string, 0, len(networks))
	for identity, inspection := range networks {
		if inspection.Labels[label] == value {
			identities = append(identities, identity)
		}
	}
	slices.Sort(identities)
	if len(identities) == 0 {
		return nil
	}
	return []byte(strings.Join(identities, "\n") + "\n")
}

func (runtimeBoundary *platformStartRuntime) Run(
	_ context.Context,
	input io.Reader,
	arguments ...string,
) ([]byte, bool, error) {
	if runtimeBoundary.probe != nil && runtimeBoundary.probe.handles(arguments) {
		return runtimeBoundary.probe.Run(context.Background(), input, arguments...)
	}
	if len(arguments) >= 2 && arguments[1] == "ls" {
		for _, argument := range arguments {
			const prefix = "label=com.docker.compose.project="
			if strings.HasPrefix(argument, prefix) &&
				strings.TrimPrefix(argument, prefix) != runtimeBoundary.expectation.Name {
				return nil, true, nil
			}
		}
	}
	if len(arguments) == 0 {
		return nil, false, errors.New("platform start Docker invocation is invalid")
	}
	if input != nil {
		return nil, false, errors.New("platform start Docker invocation has unexpected stdin")
	}
	if output, started, handled, err := runtimeBoundary.runAuthenticationRecovery(arguments); handled {
		return output, started, err
	}
	if arguments[0] == "exec" && slices.Contains(arguments, "psql") {
		if !slices.Contains(arguments, "--no-password") {
			return nil, false, errors.New("platform database observation may prompt for a password")
		}
		return []byte("1048576\n"), true, nil
	}
	if len(arguments) == 5 && arguments[0] == "image" && arguments[1] == "inspect" {
		imageID, found := runtimeBoundary.images[arguments[4]]
		if !found {
			return nil, true, errors.New("platform image is absent")
		}
		if arguments[3] == "{{json .Config.Env}}" {
			return []byte(`["PATH=/usr/bin"]`), true, nil
		}
		return []byte(imageID + "|linux|amd64\n"), true, nil
	}
	if arguments[0] == "compose" && slices.Contains(arguments, "config") {
		services := make([]string, 0, len(runtimeBoundary.expectation.Services))
		for service := range runtimeBoundary.expectation.Services {
			services = append(services, service+" "+platformTestConfigHash)
		}
		slices.Sort(services)
		return []byte(strings.Join(services, "\n") + "\n"), true, nil
	}
	if arguments[0] == "compose" {
		if !hasArgumentPair(arguments, "--pull", "never") ||
			!slices.Contains(arguments, "--no-build") ||
			!slices.Contains(arguments, "up") {
			return nil, true, errors.New("platform Compose invocation is not fixed offline input")
		}
		runtimeBoundary.composeCalls++
		runtimeBoundary.composeArguments = slices.Clone(arguments)
		runtimeBoundary.started = true
		runtimeBoundary.postgresOnly = arguments[len(arguments)-1] == "postgres"
		runtimeBoundary.networkCreated = true
		runtimeBoundary.removedContainers = make(map[string]bool)
		runtimeBoundary.removedNetworks = make(map[string]bool)
		return nil, true, nil
	}
	if arguments[0] == "run" {
		runtimeBoundary.migrationRuns = append(
			runtimeBoundary.migrationRuns, slices.Clone(arguments),
		)
		return nil, true, nil
	}
	if len(arguments) >= 2 && arguments[1] == "ls" {
		if !runtimeBoundary.started && !runtimeBoundary.networkCreated {
			runtimeBoundary.observationsBeforeStart++
			return nil, true, nil
		}
		if runtimeBoundary.failObservationAfterStart {
			return nil, true, errors.New("platform observation is temporarily unavailable")
		}
		switch arguments[0] {
		case "container":
			if !runtimeBoundary.started {
				return nil, true, nil
			}
			services := make([]string, 0, len(runtimeBoundary.expectation.Services))
			for service := range runtimeBoundary.expectation.Services {
				if (runtimeBoundary.postgresOnly && service != "postgres") ||
					runtimeBoundary.removedContainers[service] {
					continue
				}
				services = append(services, "container-"+service)
			}
			slices.Sort(services)
			return []byte(strings.Join(services, "\n") + "\n"), true, nil
		case "network":
			if hasArgumentPair(
				arguments, "--filter", "label=com.docker.compose.network=control",
			) {
				if runtimeBoundary.removedNetworks["control"] {
					return nil, true, nil
				}
				return []byte("network-control\n"), true, nil
			}
			networks := make([]string, 0, len(runtimeBoundary.expectation.Networks))
			for network := range runtimeBoundary.expectation.Networks {
				if runtimeBoundary.removedNetworks[network] {
					continue
				}
				networks = append(networks, "network-"+network)
			}
			slices.Sort(networks)
			return []byte(strings.Join(networks, "\n") + "\n"), true, nil
		case "volume":
			return nil, true, nil
		}
	}
	if len(arguments) >= 2 && arguments[1] == "rm" {
		identity := arguments[len(arguments)-1]
		switch arguments[0] {
		case "container":
			service := strings.TrimPrefix(identity, "container-")
			_, expected := runtimeBoundary.expectation.Services[service]
			active := expected && runtimeBoundary.started &&
				(!runtimeBoundary.postgresOnly || service == "postgres") &&
				!runtimeBoundary.removedContainers[service]
			if !active || !slices.Contains(arguments, "--force") ||
				!slices.Contains(arguments, "--volumes") {
				return nil, true, errors.New("platform test container removal is invalid")
			}
			if !runtimeBoundary.networkCreated {
				runtimeBoundary.networkCreated = true
			}
			if runtimeBoundary.removedContainers == nil {
				runtimeBoundary.removedContainers = make(map[string]bool)
			}
			runtimeBoundary.removedContainers[service] = true
			activeCount := len(runtimeBoundary.expectation.Services)
			if runtimeBoundary.postgresOnly {
				activeCount = 1
			}
			if len(runtimeBoundary.removedContainers) == activeCount {
				runtimeBoundary.started = false
				runtimeBoundary.postgresOnly = false
			}
		case "network":
			network := strings.TrimPrefix(identity, "network-")
			_, expected := runtimeBoundary.expectation.Networks[network]
			if !expected || (!runtimeBoundary.networkCreated && !runtimeBoundary.started) ||
				runtimeBoundary.removedNetworks[network] {
				return nil, true, errors.New("platform test network removal is invalid")
			}
			if runtimeBoundary.removedNetworks == nil {
				runtimeBoundary.removedNetworks = make(map[string]bool)
			}
			runtimeBoundary.removedNetworks[network] = true
			if len(runtimeBoundary.removedNetworks) == len(runtimeBoundary.expectation.Networks) {
				runtimeBoundary.networkCreated = false
			}
		default:
			return nil, false, errors.New("platform test provider removal is unsupported")
		}
		runtimeBoundary.providerRemovals++
		return nil, true, nil
	}
	if len(arguments) >= 2 && arguments[1] == "inspect" {
		switch arguments[0] {
		case "network":
			if hasArgumentPair(arguments, "--format", "{{json .Labels}}") {
				return runtimeBoundary.inspectNetworkLabels(arguments[len(arguments)-1])
			}
			return runtimeBoundary.inspectNetwork(arguments[len(arguments)-1])
		case "container":
			return runtimeBoundary.inspectContainer(arguments[len(arguments)-1])
		}
	}
	return nil, false, fmt.Errorf("unexpected platform Docker command: %q", strings.Join(arguments, " "))
}

func (runtimeBoundary *platformStartRuntime) RunTo(
	ctx context.Context,
	input io.Reader,
	output io.Writer,
	arguments ...string,
) (bool, error) {
	if output == nil {
		return false, errors.New("platform backup streaming invocation is invalid")
	}
	if hasArgumentPair(arguments, "--entrypoint", totpBackupCustodyEntrypoint) {
		return runtimeBoundary.runTOTPBackupCustody(ctx, input, output, arguments)
	}
	if slices.Contains(arguments, "pg_restore") {
		if input == nil {
			return false, errors.New("backup verification stdin is absent")
		}
		content, err := io.ReadAll(input)
		if err != nil || !bytes.Equal(content, runtimeBoundary.databaseDump) {
			return true, errors.New("backup verification content is invalid")
		}
		if slices.Contains(arguments, "--list") {
			if slices.Contains(arguments, "--clean") {
				return true, errors.New("backup verification unexpectedly mutates the database")
			}
			runtimeBoundary.restoreChecks++
			_, err = output.Write([]byte("; Archive created for test\n"))
			return true, err
		}
		for _, required := range []string{
			"--interactive", "--clean", "--if-exists", "--exit-on-error",
			"--single-transaction", "--no-privileges", "--no-password",
		} {
			if !slices.Contains(arguments, required) {
				return true, fmt.Errorf("recovery restore lacks %s", required)
			}
		}
		if slices.Contains(arguments, "--no-owner") {
			return true, errors.New("recovery restore suppresses database ownership")
		}
		if !hasArgumentPair(arguments, "--user", "postgres") ||
			!hasArgumentPair(arguments, "--username", "matrix") ||
			!hasArgumentPair(arguments, "--dbname", "matrix") {
			return true, errors.New("recovery restore database identity is invalid")
		}
		runtimeBoundary.recoveryRestores++
		return true, nil
	}
	if input != nil || !slices.Contains(arguments, "pg_dump") ||
		slices.Contains(arguments, "--no-owner") ||
		!slices.Contains(arguments, "--no-privileges") ||
		!slices.Contains(arguments, "--no-password") {
		return false, errors.New("platform backup streaming invocation is invalid")
	}
	runtimeBoundary.backupStreams++
	_, err := output.Write(runtimeBoundary.databaseDump)
	return true, err
}

func (runtimeBoundary *platformStartRuntime) runAuthenticationRecovery(
	arguments []string,
) ([]byte, bool, bool, error) {
	if len(arguments) < 2 || arguments[0] != "container" {
		return nil, false, false, nil
	}
	const identity = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	switch arguments[1] {
	case "ls":
		filter := ""
		for index := 0; index+1 < len(arguments); index++ {
			if arguments[index] == "--filter" && strings.HasPrefix(arguments[index+1], "name=^/") &&
				strings.Contains(arguments[index+1], "-iam-authentication-recovery-") {
				filter = arguments[index+1]
			}
		}
		if filter == "" {
			return nil, false, false, nil
		}
		want := "name=^/" + strings.TrimPrefix(runtimeBoundary.authenticationRecovery.Name, "/") + "$"
		if !runtimeBoundary.authenticationPresent || filter != want {
			return nil, true, true, nil
		}
		return []byte(identity + "\n"), true, true, nil
	case "create":
		if !hasArgumentPair(arguments, "--entrypoint", authenticationRecoveryEntrypoint) {
			return nil, false, false, nil
		}
		container, err := runtimeBoundary.authenticationRecoveryContainer(arguments, identity)
		if err != nil {
			return nil, true, true, err
		}
		runtimeBoundary.authenticationRecovery = container
		runtimeBoundary.authenticationPresent = true
		return []byte(identity + "\n"), true, true, nil
	case "inspect":
		if !runtimeBoundary.authenticationPresent || arguments[len(arguments)-1] != identity {
			return nil, false, false, nil
		}
		encoded, err := json.Marshal(runtimeBoundary.authenticationRecovery)
		return encoded, true, true, err
	case "start":
		if !runtimeBoundary.authenticationPresent || arguments[len(arguments)-1] != identity ||
			!slices.Contains(arguments, "--attach") {
			return nil, false, false, nil
		}
		output, err := runtimeBoundary.authenticationRecoveryResult()
		runtimeBoundary.authenticationRecovery.State = platformContainerState{Status: "exited"}
		return output, true, true, err
	case "rm":
		if !runtimeBoundary.authenticationPresent || arguments[len(arguments)-1] != identity ||
			runtimeBoundary.authenticationRecovery.State.Running {
			return nil, false, false, nil
		}
		runtimeBoundary.authenticationPresent = false
		runtimeBoundary.authenticationRecovery = platformContainerInspection{}
		return nil, true, true, nil
	default:
		return nil, false, false, nil
	}
}

func (runtimeBoundary *platformStartRuntime) authenticationRecoveryContainer(
	arguments []string,
	identity string,
) (platformContainerInspection, error) {
	if runtimeBoundary.root == "" || runtimeBoundary.installationID == "" ||
		runtimeBoundary.correlationID == "" || runtimeBoundary.releaseID == "" ||
		runtimeBoundary.iamImageID == "" || len(arguments) < 4 ||
		arguments[len(arguments)-2] != runtimeBoundary.iamImageID {
		return platformContainerInspection{}, errors.New("authentication recovery fixture is incomplete")
	}
	mode := arguments[len(arguments)-1]
	if mode != installationv1.AuthenticationRecoveryCloseCommand &&
		mode != installationv1.AuthenticationRecoveryReconcileCommand &&
		mode != installationv1.AuthenticationRecoveryReopenCommand {
		return platformContainerInspection{}, errors.New("authentication recovery mode is invalid")
	}
	values := func(name string) []string {
		found := make([]string, 0, 2)
		for index := 0; index+1 < len(arguments); index++ {
			if arguments[index] == name {
				found = append(found, arguments[index+1])
			}
		}
		return found
	}
	one := func(name string) (string, bool) {
		found := values(name)
		return strings.Join(found, ""), len(found) == 1
	}
	name, nameOK := one("--name")
	networkID, networkOK := one("--network")
	user, userOK := one("--user")
	entrypoint, entrypointOK := one("--entrypoint")
	wantName := runtimeBoundary.expectation.Name + "-iam-authentication-recovery-" + mode
	if !nameOK || name != wantName || !networkOK || networkID != "network-control" ||
		!userOK || user != "0:0" || !entrypointOK || entrypoint != authenticationRecoveryEntrypoint ||
		!hasArgumentPair(arguments, "--pull", "never") || !slices.Contains(arguments, "--read-only") ||
		!hasArgumentPair(arguments, "--cpus", "1") || !hasArgumentPair(arguments, "--memory", "256m") ||
		!hasArgumentPair(arguments, "--memory-swap", "256m") || !hasArgumentPair(arguments, "--pids-limit", "64") ||
		!hasArgumentPair(arguments, "--ipc", "private") || !hasArgumentPair(arguments, "--cgroupns", "private") ||
		!hasArgumentPair(arguments, "--restart", "no") || !hasArgumentPair(arguments, "--log-driver", "none") {
		return platformContainerInspection{}, errors.New("authentication recovery isolation is invalid")
	}
	labels := make(map[string]string)
	for _, value := range values("--label") {
		key, labelValue, found := strings.Cut(value, "=")
		if !found || key == "" || labels[key] != "" {
			return platformContainerInspection{}, errors.New("authentication recovery labels are invalid")
		}
		labels[key] = labelValue
	}
	if labels["com.xiak.matrix.managed"] != "true" ||
		labels["com.xiak.matrix.installation"] != runtimeBoundary.installationID ||
		labels["com.xiak.matrix.release"] != runtimeBoundary.releaseID ||
		labels["com.xiak.matrix.role"] != "iam-authentication-recovery-"+mode ||
		labels["com.xiak.matrix.command"] != runtimeBoundary.correlationID ||
		!validSHA256(labels["com.xiak.matrix.input"]) {
		return platformContainerInspection{}, errors.New("authentication recovery labels differ")
	}
	mounts := make([]platformProviderMount, 0, 3)
	for _, value := range values("--mount") {
		fields := strings.Split(value, ",")
		if len(fields) != 4 || fields[0] != "type=bind" || fields[3] != "readonly" ||
			!strings.HasPrefix(fields[1], "src=") || !strings.HasPrefix(fields[2], "dst=") {
			return platformContainerInspection{}, errors.New("authentication recovery mount is invalid")
		}
		source, destination := strings.TrimPrefix(fields[1], "src="), strings.TrimPrefix(fields[2], "dst=")
		if !strings.HasPrefix(filepath.Clean(source)+string(os.PathSeparator), filepath.Clean(runtimeBoundary.root)+string(os.PathSeparator)) {
			return platformContainerInspection{}, errors.New("authentication recovery mount escaped the installation")
		}
		mounts = append(mounts, platformProviderMount{Type: "bind", Source: source, Destination: destination})
	}
	environment := append([]string{"PATH=/usr/bin"}, values("--env")...)
	limit := int64(64)
	container := platformContainerInspection{
		ID: identity, Name: "/" + name, Image: runtimeBoundary.iamImageID,
		Config: platformContainerConfig{
			Image: runtimeBoundary.iamImageID, Labels: labels, User: user, Env: environment,
			Entrypoint: []string{entrypoint}, Cmd: []string{mode},
		},
		State:  platformContainerState{Status: "created"},
		Mounts: mounts,
		HostConfig: platformHostConfig{
			ReadonlyRootfs: true, NetworkMode: networkID, Memory: 256 * 1024 * 1024,
			MemorySwap: 256 * 1024 * 1024, PidsLimit: &limit, NanoCPUs: 1_000_000_000,
			CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges:true"},
			Tmpfs:   map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
			IpcMode: "private", CgroupnsMode: "private",
		},
	}
	container.HostConfig.RestartPolicy.Name = "no"
	container.HostConfig.LogConfig.Type = "none"
	container.NetworkSettings.Networks = map[string]struct {
		NetworkID string `json:"NetworkID"`
	}{"control": {}}
	return container, nil
}

func (runtimeBoundary *platformStartRuntime) authenticationRecoveryResult() ([]byte, error) {
	container := runtimeBoundary.authenticationRecovery
	if len(container.Config.Cmd) != 1 {
		return nil, errors.New("authentication recovery command is absent")
	}
	mounted := func(destination string) ([]byte, error) {
		for _, mount := range container.Mounts {
			if mount.Destination == destination {
				return os.ReadFile(mount.Source)
			}
		}
		return nil, errors.New("authentication recovery protected input is absent")
	}
	switch container.Config.Cmd[0] {
	case installationv1.AuthenticationRecoveryCloseCommand:
		encoded, err := mounted("/run/matrix/authentication-recovery-input.json")
		if err != nil {
			return nil, err
		}
		intent, err := installationv1.DecodeAuthenticationRecoveryIntent(bytes.NewReader(encoded))
		clear(encoded)
		if err != nil {
			return nil, err
		}
		intentDigest, err := installationv1.AuthenticationRecoveryIntentDigest(intent)
		if err != nil {
			return nil, err
		}
		_, bootstrapDigest, err := sealedIAMBootstrapScope(runtimeBoundary.root, runtimeBoundary.installationID)
		if err != nil {
			return nil, err
		}
		closedAt := time.Date(2026, 10, 3, 8, 9, 10, 11_000, time.UTC)
		snapshot := installationv1.AuthenticationRecoverySecuritySnapshot{
			APIVersion:     installationv1.AuthenticationRecoveryAPIVersion,
			Kind:           installationv1.AuthenticationRecoverySecuritySnapshotKind,
			Purpose:        installationv1.AuthenticationRecoveryPurpose,
			InstallationID: intent.InstallationID, BootstrapDigest: bootstrapDigest,
			Epoch: intent.Epoch, CommandID: intent.CommandID, RecoveryIntentDigest: intentDigest,
			ClosedAt: closedAt, AuthenticationStateDigest: intent.AuthenticationStateDigest,
			Accounts: []installationv1.AuthenticationRecoveryAccountReplay{{
				AccountID: "account", Users: []installationv1.AuthenticationRecoveryUserReplay{{
					UserID: "root", LastConsumedStep: -1,
				}},
			}},
		}
		snapshotDigest, err := installationv1.AuthenticationRecoverySecuritySnapshotDigest(snapshot)
		if err != nil {
			return nil, err
		}
		closure := installationv1.AuthenticationRecoveryClosure{
			APIVersion:     installationv1.AuthenticationRecoveryAPIVersion,
			Kind:           installationv1.AuthenticationRecoveryClosureKind,
			Purpose:        installationv1.AuthenticationRecoveryPurpose,
			InstallationID: intent.InstallationID, Epoch: intent.Epoch,
			State: installationv1.AuthenticationRecoveryStateClosed, CommandID: intent.CommandID,
			BackupID: intent.BackupID, BackupDigest: intent.BackupDigest,
			RecoveryIntentDigest: intentDigest, TOTPCustodyDigest: intent.TOTPCustodyDigest,
			ClosedAt: closedAt, SecuritySnapshotDigest: snapshotDigest,
		}
		return installationv1.EncodeAuthenticationRecoveryClosureEnvelope(
			installationv1.AuthenticationRecoveryClosureEnvelope{
				APIVersion: installationv1.AuthenticationRecoveryAPIVersion,
				Kind:       installationv1.AuthenticationRecoveryClosureEnvelopeKind,
				Purpose:    installationv1.AuthenticationRecoveryPurpose,
				Closure:    closure, SecuritySnapshot: snapshot,
			},
		)
	case installationv1.AuthenticationRecoveryReconcileCommand, installationv1.AuthenticationRecoveryReopenCommand:
		closureBytes, err := mounted("/run/matrix/authentication-recovery-input.json")
		if err != nil {
			return nil, err
		}
		closure, err := installationv1.DecodeAuthenticationRecoveryClosure(bytes.NewReader(closureBytes))
		clear(closureBytes)
		if err != nil {
			return nil, err
		}
		snapshotBytes, err := mounted("/run/matrix/authentication-recovery-security-snapshot.json")
		if err != nil {
			return nil, err
		}
		snapshot, err := installationv1.DecodeAuthenticationRecoverySecuritySnapshot(bytes.NewReader(snapshotBytes))
		clear(snapshotBytes)
		if err != nil || installationv1.ValidateAuthenticationRecoverySecuritySnapshotForClosure(snapshot, closure) != nil {
			return nil, errors.New("authentication recovery snapshot differs")
		}
		if container.Config.Cmd[0] == installationv1.AuthenticationRecoveryReconcileCommand {
			return installationv1.EncodeAuthenticationRecoveryClosure(closure)
		}
		closureDigest, err := installationv1.AuthenticationRecoveryClosureDigest(closure)
		if err != nil {
			return nil, err
		}
		return installationv1.EncodeAuthenticationRecoveryCompletion(
			installationv1.AuthenticationRecoveryCompletion{
				APIVersion:     installationv1.AuthenticationRecoveryAPIVersion,
				Kind:           installationv1.AuthenticationRecoveryCompletionKind,
				Purpose:        installationv1.AuthenticationRecoveryPurpose,
				InstallationID: closure.InstallationID, Epoch: closure.Epoch,
				State: installationv1.AuthenticationRecoveryStateReopened, CommandID: closure.CommandID,
				ClosureDigest: closureDigest, CompletedAt: closure.ClosedAt.Add(time.Microsecond),
				SecuritySnapshotDigest: closure.SecuritySnapshotDigest,
			},
		)
	default:
		return nil, errors.New("authentication recovery mode is unsupported")
	}
}

func (runtimeBoundary *platformStartRuntime) runTOTPBackupCustody(
	ctx context.Context,
	input io.Reader,
	output io.Writer,
	arguments []string,
) (bool, error) {
	if ctx == nil || input == nil || runtimeBoundary.root == "" ||
		runtimeBoundary.installationID == "" || runtimeBoundary.releaseID == "" ||
		runtimeBoundary.iamImageID == "" {
		return false, errors.New("TOTP backup custody fixture is incomplete")
	}
	backupID := ""
	for index := 0; index+1 < len(arguments); index++ {
		if arguments[index] != "--label" ||
			!strings.HasPrefix(arguments[index+1], "com.xiak.matrix.backup=") {
			continue
		}
		if backupID != "" {
			return true, errors.New("TOTP backup custody has ambiguous backup identity")
		}
		backupID = strings.TrimPrefix(arguments[index+1], "com.xiak.matrix.backup=")
	}
	if !backupIDPattern.MatchString(backupID) {
		return true, errors.New("TOTP backup custody backup identity is invalid")
	}
	dsnSource, err := managedPath(
		runtimeBoundary.root, filepath.FromSlash(layout.IAMBackupCustody),
	)
	if err != nil {
		return true, err
	}
	want := []string{
		"run", "--rm", "--pull", "never", "--interactive",
		"--name", runtimeBoundary.expectation.Name + "-iam-backup-custody-" + strings.TrimPrefix(backupID, "backup-"),
		"--network", "network-control",
		"--user", "0:0", "--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--cpus", "1", "--memory", "256m", "--memory-swap", "256m",
		"--pids-limit", "64", "--ipc", "private", "--cgroupns", "private",
		"--log-driver", "none",
		"--label", "com.xiak.matrix.managed=true",
		"--label", "com.xiak.matrix.installation=" + runtimeBoundary.installationID,
		"--label", "com.xiak.matrix.release=" + runtimeBoundary.releaseID,
		"--label", "com.xiak.matrix.role=iam-backup-custody",
		"--label", "com.xiak.matrix.backup=" + backupID,
		"--mount", "type=bind,src=" + dsnSource + ",dst=" + totpBackupCustodyDSNTarget + ",readonly",
		"--env", installationv1.TOTPBackupCustodyDatabaseDSNFileEnvironment + "=" + totpBackupCustodyDSNTarget,
		"--entrypoint", totpBackupCustodyEntrypoint,
		runtimeBoundary.iamImageID, installationv1.TOTPBackupCustodySnapshotCommand,
	}
	if !slices.Equal(arguments, want) {
		return true, fmt.Errorf("TOTP backup custody invocation is invalid: %q", strings.Join(arguments, " "))
	}
	keyring, err := readTOTPKeyring(runtimeBoundary.root, runtimeBoundary.installationID)
	if err != nil {
		return true, err
	}
	defer func() { keyring = iamv1.TOTPKeyring{} }()
	required := make([]installationv1.TOTPBackupRequiredKey, 0, len(keyring.Keys))
	for _, key := range keyring.Keys {
		commitment, commitmentErr := iamv1.TOTPKeyMaterialCommitment(keyring, key.KeyID)
		if commitmentErr != nil {
			return true, commitmentErr
		}
		required = append(required, installationv1.TOTPBackupRequiredKey{
			KeyID: key.KeyID, FormatVersion: key.FormatVersion, Commitment: commitment,
		})
	}
	custody := installationv1.TOTPBackupCustody{
		APIVersion:     installationv1.TOTPBackupCustodyAPIVersion,
		Kind:           installationv1.TOTPBackupCustodyKind,
		Purpose:        installationv1.TOTPBackupCustodyPurpose,
		InstallationID: keyring.Scope.InstallationID, BootstrapDigest: keyring.Scope.BootstrapDigest,
		KeysetRevision: keyring.KeysetRevision, RequiredKeys: required,
	}
	custodyDigest, err := installationv1.TOTPBackupCustodyDigest(custody)
	if err != nil {
		return true, err
	}
	authenticationState := sha256.Sum256([]byte(
		"matrix.localmachine.test.authentication-state.v1\x00" + runtimeBoundary.installationID,
	))
	lease := installationv1.TOTPBackupSnapshotLease{
		APIVersion: installationv1.TOTPBackupCustodyAPIVersion,
		Kind:       installationv1.TOTPBackupSnapshotLeaseKind,
		Purpose:    installationv1.TOTPBackupCustodyPurpose,
		SnapshotID: "00000003-0000001B-1", Custody: custody, CustodyDigest: custodyDigest,
		AuthenticationStateDigest: "sha256:" + hex.EncodeToString(authenticationState[:]),
	}
	encoded, err := installationv1.EncodeTOTPBackupSnapshotLease(lease)
	if err != nil {
		return true, err
	}
	encoded = append(encoded, '\n')
	if _, err := output.Write(encoded); err != nil {
		return true, err
	}
	releaseFrame, err := io.ReadAll(io.LimitReader(
		input, int64(len(installationv1.TOTPBackupCustodyReleaseFrame)+1),
	))
	if err != nil {
		return true, err
	}
	select {
	case <-ctx.Done():
		return true, ctx.Err()
	default:
	}
	if string(releaseFrame) != installationv1.TOTPBackupCustodyReleaseFrame {
		return true, errors.New("TOTP backup custody release frame is invalid")
	}
	runtimeBoundary.backupCustodyRuns++
	return true, nil
}

func (runtimeBoundary *platformStartRuntime) inspectNetworkLabels(
	identity string,
) ([]byte, bool, error) {
	logicalName := strings.TrimPrefix(identity, "network-")
	expected, found := runtimeBoundary.expectation.Networks[logicalName]
	if !found {
		return nil, true, errors.New("platform test network is unknown")
	}
	labels := cloneTestLabels(expected.Labels)
	labels["com.docker.compose.project"] = runtimeBoundary.expectation.Name
	labels["com.docker.compose.network"] = logicalName
	content, err := json.Marshal(labels)
	return content, true, err
}

func (runtimeBoundary *platformStartRuntime) inspectNetwork(
	identity string,
) ([]byte, bool, error) {
	logicalName := strings.TrimPrefix(identity, "network-")
	expected, found := runtimeBoundary.expectation.Networks[logicalName]
	if !found {
		return nil, true, errors.New("platform test network is unknown")
	}
	labels := cloneTestLabels(expected.Labels)
	labels["com.docker.compose.project"] = runtimeBoundary.expectation.Name
	labels["com.docker.compose.network"] = logicalName
	content, err := json.Marshal(map[string]any{
		"Id": identity, "Name": logicalName, "Internal": expected.Internal, "Labels": labels,
	})
	return content, true, err
}

func (runtimeBoundary *platformStartRuntime) inspectContainer(
	identity string,
) ([]byte, bool, error) {
	serviceName := strings.TrimPrefix(identity, "container-")
	expected, found := runtimeBoundary.expectation.Services[serviceName]
	if !found {
		return nil, true, errors.New("platform test service is unknown")
	}
	labels := cloneTestLabels(expected.Labels)
	labels["com.docker.compose.project"] = runtimeBoundary.expectation.Name
	labels["com.docker.compose.service"] = serviceName
	labels["com.docker.compose.oneoff"] = "False"
	labels["com.docker.compose.config-hash"] = platformTestConfigHash
	if runtimeBoundary.configHashDriftService == serviceName &&
		runtimeBoundary.composeCalls == 0 {
		labels["com.docker.compose.config-hash"] = strings.Repeat("b", 64)
	}
	imageID := expected.ImageIDs[0]
	if runtimeBoundary.imageDriftService == serviceName {
		imageID = "sha256:" + strings.Repeat("f", 64)
	}
	mounts := make([]map[string]any, 0, len(expected.Volumes))
	for _, mount := range expected.Volumes {
		mounts = append(mounts, map[string]any{
			"Type": mount.Type, "Source": mount.Source,
			"Destination": mount.Target, "RW": !mount.ReadOnly,
		})
	}
	networks := make(map[string]any, len(expected.Networks))
	for _, network := range expected.Networks {
		networks[runtimeBoundary.expectation.Name+"_"+network] = map[string]any{
			"NetworkID": "network-" + network,
		}
	}
	ports, err := testPortBindings(expected.Ports)
	if err != nil {
		return nil, true, err
	}
	publishedPorts := ports
	if runtimeBoundary.portDriftService == serviceName {
		publishedPorts = map[string][]map[string]string{}
	}
	initEnabled := expected.Init
	nanoCPUs, memory, err := expectedResourceLimits(expected.Deploy)
	if err != nil {
		return nil, true, err
	}
	if runtimeBoundary.resourceDriftService == serviceName {
		memory++
	}
	tmpfs, err := expectedTmpfsInventory(expected.Tmpfs)
	if err != nil {
		return nil, true, err
	}
	user := expected.User
	if runtimeBoundary.userDriftService == serviceName {
		user = "636:636"
	}
	health := "healthy"
	if runtimeBoundary.unhealthyService == serviceName {
		health = "unhealthy"
	}
	if runtimeBoundary.unknownHealthService == serviceName {
		health = "unknown"
	}
	startedAt := "2026-08-26T03:04:05Z"
	if replacement := runtimeBoundary.startedAt[serviceName]; replacement != "" {
		startedAt = replacement
	}
	restartCount := runtimeBoundary.restartCounts[serviceName]
	stateError := ""
	if runtimeBoundary.stateErrorService == serviceName {
		stateError = "runtime failure"
	}
	content, err := json.Marshal(map[string]any{
		"Id": identity, "Image": imageID, "RestartCount": restartCount,
		"Config": map[string]any{"Image": expected.Image, "Labels": labels, "User": user},
		"State": map[string]any{
			"Status": "running", "Running": true,
			"StartedAt": startedAt, "OOMKilled": runtimeBoundary.oomService == serviceName,
			"Error":  stateError,
			"Health": map[string]any{"Status": health},
		},
		"HostConfig": map[string]any{
			"Privileged": false, "ReadonlyRootfs": expected.ReadOnly,
			"Init": &initEnabled, "Memory": memory, "NanoCpus": nanoCPUs,
			"CapAdd": expected.CapAdd, "CapDrop": []string{"ALL"}, "Tmpfs": tmpfs,
			"SecurityOpt":   []string{"no-new-privileges:true"},
			"PortBindings":  ports,
			"RestartPolicy": map[string]any{"Name": expected.Restart},
		},
		"Mounts":          mounts,
		"NetworkSettings": map[string]any{"Networks": networks, "Ports": publishedPorts},
	})
	return content, true, err
}

func testPortBindings(values []string) (map[string][]map[string]string, error) {
	result := make(map[string][]map[string]string, len(values))
	for _, value := range values {
		separator := strings.LastIndexByte(value, ':')
		if separator < 1 || separator == len(value)-1 {
			return nil, errors.New("platform test port binding is invalid")
		}
		hostIP, hostPort, err := net.SplitHostPort(value[:separator])
		if err != nil {
			return nil, err
		}
		containerPort := value[separator+1:]
		result[containerPort] = append(result[containerPort], map[string]string{
			"HostIp": hostIP, "HostPort": hostPort,
		})
	}
	return result, nil
}

func cloneTestLabels(source map[string]string) map[string]string {
	result := make(map[string]string, len(source)+3)
	for key, value := range source {
		result[key] = value
	}
	return result
}

func newMigrationRuntime(plan platformcommand.InstallPlan, project string) *migrationRuntime {
	images := make(map[string]string, len(plan.Bundle.Manifest.Images))
	for _, image := range plan.Bundle.Manifest.Images {
		images[image.RuntimeReference()] = image.RuntimeImageIDs()[0]
	}
	return &migrationRuntime{
		images: images, project: project, installation: plan.InstallationID,
		release:        plan.Bundle.Manifest.Release.ID,
		controlNetwork: strings.Repeat("a", 64),
	}
}

func (runtimeBoundary *migrationRuntime) Run(
	_ context.Context,
	input io.Reader,
	arguments ...string,
) ([]byte, bool, error) {
	if input != nil || len(arguments) == 0 {
		return nil, false, errors.New("migration Docker invocation is invalid")
	}
	switch arguments[0] {
	case "compose":
		if !hasArgumentPair(arguments, "--pull", "never") ||
			!slices.Contains(arguments, "--no-build") ||
			(arguments[len(arguments)-1] != "postgres" && arguments[len(arguments)-1] != "iam") {
			return nil, true, errors.New("migration Compose start is not offline")
		}
		runtimeBoundary.composeCalls++
		return nil, true, nil
	case "network":
		if len(arguments) >= 2 && arguments[1] == "ls" {
			return []byte(runtimeBoundary.controlNetwork + "\n"), true, nil
		}
		if len(arguments) >= 2 && arguments[1] == "inspect" {
			return []byte(fmt.Sprintf(
				`{"com.xiak.matrix.managed":"true","com.xiak.matrix.installation":%q,"com.xiak.matrix.release":%q,"com.xiak.matrix.role":"network-control","com.docker.compose.project":%q,"com.docker.compose.network":"control"}`,
				runtimeBoundary.installation, runtimeBoundary.release, runtimeBoundary.project,
			)), true, nil
		}
	case "image":
		if len(arguments) == 5 && arguments[1] == "inspect" {
			if imageID, found := runtimeBoundary.images[arguments[4]]; found {
				return []byte(imageID + "|linux|amd64\n"), true, nil
			}
		}
	case "run":
		runtimeBoundary.runs = append(runtimeBoundary.runs, slices.Clone(arguments))
		return nil, true, nil
	}
	return nil, false, fmt.Errorf("unexpected migration Docker command: %q", strings.Join(arguments, " "))
}

func hasArgumentPair(arguments []string, name, value string) bool {
	for index := 0; index+1 < len(arguments); index++ {
		if arguments[index] == name && arguments[index+1] == value {
			return true
		}
	}
	return false
}

func (runtimeBoundary *scriptedRuntime) Run(
	_ context.Context,
	input io.Reader,
	arguments ...string,
) ([]byte, bool, error) {
	if input != nil {
		return nil, false, errors.New("unexpected Docker stdin")
	}
	return runtimeBoundary.run(arguments)
}
