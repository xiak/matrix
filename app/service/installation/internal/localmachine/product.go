package localmachine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	managed "github.com/xiak/matrix/api/adapter/managedservice/v1"
	installationv1 "github.com/xiak/matrix/api/installation/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/internal/productdiscovery"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

var _ platformcommand.ProductEffects = (*Effects)(nil)

func (*Effects) ProductHost(installed platformcommand.InstalledPlan) (platformcommand.InstallPlan, error) {
	return authenticateInstalledPlan(installed)
}

func productPackagePath(digest string) string {
	return filepath.Join(filepath.FromSlash(layout.ProductPackages), strings.TrimPrefix(digest, "sha256:"))
}

func (*Effects) StageProduct(plan platformcommand.InstallPlan, bundle release.VerifiedBundle, trust []byte) error {
	if release.ValidateServiceManifest(bundle.Manifest) != nil {
		return platformcommand.ErrEffectVerification
	}
	relative := productPackagePath(bundle.ManifestSHA256)
	root, err := ensureManagedDirectory(plan.Root, relative)
	if err != nil {
		return err
	}
	if err := writeManagedOnce(plan.Root, filepath.Join(relative, "trust.json"), trust); err != nil {
		return err
	}
	_, err = release.StageServiceDirectory(bundle, trust, filepath.Join(root, "package"), bundle.Manifest.Products[0].ID)
	return err
}

// Re-open the sealed content address, never the operator's staging source.
func loadProductPackage(plan platformcommand.InstallPlan, id release.ProductID, digest string) (release.VerifiedBundle, error) {
	relative := productPackagePath(digest)
	key, err := readManagedFile(plan.Root, filepath.Join(relative, "trust.json"), 16384)
	if err != nil || (lifecycle.OwnsRuntime(string(id)) && !bytes.Equal(key, plan.TrustBytes)) {
		return release.VerifiedBundle{}, platformcommand.ErrEffectVerification
	}
	root, err := managedPath(plan.Root, filepath.Join(relative, "package"))
	if err != nil {
		return release.VerifiedBundle{}, err
	}
	bundle, err := release.VerifyServiceDirectory(root, key, id)
	if err != nil || bundle.ManifestSHA256 != digest {
		return release.VerifiedBundle{}, platformcommand.ErrEffectVerification
	}
	return bundle, nil
}

func directoryEntries(bindings []lifecycle.ProductBinding) []installationv1.InstalledService {
	if bindings == nil {
		return nil
	}
	entries := make([]installationv1.InstalledService, 0, len(bindings))
	for _, b := range bindings {
		id := strings.ToLower(strings.ReplaceAll(b.ID, "_", "-"))
		entries = append(entries, installationv1.InstalledService{ID: id, Version: b.Current.Release.Version, SalesClosed: b.SalesClosed})
	}
	slices.SortFunc(entries, func(a, b installationv1.InstalledService) int { return strings.Compare(a.ID, b.ID) })
	return entries
}

func (*Effects) ProjectProducts(plan platformcommand.InstallPlan, inventory lifecycle.ProductInventory) error {
	key, err := readManagedFile(plan.Root, filepath.FromSlash(layout.PlatformIAMCredential), maximumCredentialFile)
	if err != nil {
		return err
	}
	defer clear(key)
	active, paused := inventory.PublishedBindings()
	snapshot := productdiscovery.Directory{
		Generation: inventory.Generation, Fenced: inventory.Pending != nil && len(active) == 0,
		Services: directoryEntries(active), PausedServices: directoryEntries(paused),
	}
	raw, err := snapshot.Seal(plan.InstallationID, key)
	if err != nil {
		return err
	}
	file := filepath.FromSlash(layout.ServiceDirectoryFile)
	exists, err := managedFileExists(plan.Root, file)
	if err != nil {
		return err
	}
	if !exists {
		return writeManagedOnce(plan.Root, file, raw)
	}
	previous, err := readManagedFile(plan.Root, file, 65536)
	if err != nil {
		return err
	}
	prior, err := productdiscovery.OpenDirectory(previous, plan.InstallationID, key)
	if err != nil || prior.Generation > snapshot.Generation {
		return platformcommand.ErrEffectConflict
	}
	return replaceManagedExpected(plan.Root, file, previous, raw)
}

func (e *Effects) ReconcileProducts(ctx context.Context, plan platformcommand.InstallPlan, target platformcommand.ProductDeployment) error {
	if target.Application != "" {
		return e.reconcileApplication(ctx, plan, target)
	}
	bindings, adapterDigest, retiring := target.Bindings, target.RuntimeDigest, target.Retiring
	adapter, err := loadProductPackage(plan, release.ProductApplicationPaaS, adapterDigest)
	if err != nil {
		return err
	}
	services := make([]topology.ManagedService, 0, len(bindings))
	for _, binding := range bindings {
		bundle, err := loadProductPackage(plan, release.ProductID(binding.ID), binding.Current.Digest)
		if err != nil || binding.Current.RuntimeDigest != adapterDigest || bundle.Manifest.Release != binding.Current.Release {
			return platformcommand.ErrEffectVerification
		}
		services = append(services, topology.ManagedService{Package: bundle, SalesClosed: binding.SalesClosed})
	}
	options := topology.Options{Root: plan.Root, InstallationID: plan.InstallationID, NorthboundOrigin: plan.NorthboundOrigin, Listener: plan.Listener, Port: plan.Port}
	document, err := topology.CompileManaged(plan.Bundle.Manifest, options, adapter, services)
	if err != nil {
		return err
	}
	run := func(args ...string) error {
		argv := append([]string{"compose", "--project-name", document.ProjectName, "--file", "-"}, args...)
		_, _, err := e.runtime.Run(ctx, bytes.NewReader(document.ComposeJSON), argv...)
		return err
	}
	hostProject := "matrix-" + strings.TrimPrefix(plan.InstallationID, "mxi-")
	if err := e.verifyProductOwnership(ctx, plan, document.ProjectName, adapter.Manifest); err != nil {
		return err
	}
	if target.SuspendAccess {
		// Only these two stateless clients join the replaceable host network.
		// Compose acts on the verified project even on replay after removal.
		if err := run("stop", "--timeout", "30", "matrix-managed-api", "managed-audit"); err != nil {
			return err
		}
		return run("rm", "--force", "matrix-managed-api", "managed-audit")
	}
	authority, err := controlNetworkID(ctx, e.runtime, hostProject, plan.InstallationID, plan.Bundle.Manifest.Release.ID)
	if err != nil {
		return err
	}
	if len(services) == 0 && retiring == "" {
		return run("down", "--timeout", "30")
	}
	if err := e.prepareProductStorage(plan.Root, target.ExistingAuthority); err != nil {
		return err
	}
	if err := loadVerifiedImages(ctx, e.runtime, adapter); err != nil {
		return err
	}
	for _, service := range services {
		if err := loadVerifiedImages(ctx, e.runtime, service.Package); err != nil {
			return err
		}
	}
	if err := e.enrollProductIdentity(ctx, plan, authority, document.ProjectName); err != nil {
		return err
	}
	if err := run("up", "--detach", "--wait", "--wait-timeout", "90", "--no-build", "--pull", "never", "product-db"); err != nil {
		return err
	}
	network, err := controlNetworkID(ctx, e.runtime, document.ProjectName, plan.InstallationID, adapter.Manifest.Release.ID)
	if err != nil {
		return err
	}
	if retiring != "" {
		if _, ok := managed.Provider(retiring); !ok {
			return platformcommand.ErrEffectVerification
		}
		// Fence admission first. Drain writers and allow audit delivery to settle
		// before reading cross-tenant retirement evidence from the product owner.
		if err := run("stop", "--timeout", "30", "matrix-managed-api", "managed-worker"); err != nil {
			return err
		}
		if err := e.productMigration(ctx, plan, adapter, network, document.ProjectName, "verify-retirement", retiring); err != nil {
			return err
		}
	}
	if len(services) == 0 {
		return run("down", "--timeout", "30")
	}
	modes := []string{"verify"}
	if !target.ExistingAuthority {
		modes = []string{"apply", "verify"}
	}
	for _, mode := range modes {
		if err := e.productMigration(ctx, plan, adapter, network, document.ProjectName, mode, ""); err != nil {
			return err
		}
	}
	if err := run("up", "--detach", "--wait", "--wait-timeout", "120", "--no-build", "--pull", "never"); err != nil {
		return err
	}
	return e.verifyProductOwnership(ctx, plan, document.ProjectName, adapter.Manifest)
}

func (e *Effects) verifyProductOwnership(ctx context.Context, plan platformcommand.InstallPlan, project string, adapter release.Manifest) error {
	var images []string
	for _, image := range adapter.Images {
		if image.Component == "paas" {
			images = image.RuntimeImageIDs()
		}
	}
	ids, err := listProjectObjects(ctx, e.runtime, "container", project)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, id := range ids {
		item, err := inspectPlatformContainer(ctx, e.runtime, id)
		if err != nil {
			return err
		}
		labels := item.Config.Labels
		role := labels["com.docker.compose.service"]
		if seen[role] || labels["com.xiak.matrix.release"] != adapter.Release.ID ||
			labels["com.xiak.matrix.managed"] != "true" || labels[topology.ProductInstallationLabel] != plan.InstallationID ||
			labels["com.xiak.matrix.installation"] != "" || labels["com.xiak.matrix.role"] != role ||
			labels["com.docker.compose.project"] != project {
			return platformcommand.ErrEffectConflict
		}
		switch role {
		case "product-db":
			seen[role] = true
		case "matrix-managed-api", "managed-worker", "managed-audit":
			if !slices.Contains(images, item.Image) {
				return platformcommand.ErrEffectConflict
			}
			seen[role] = true
		default:
			return platformcommand.ErrEffectConflict
		}
	}
	networks, err := listProjectObjects(ctx, e.runtime, "network", project)
	if err != nil {
		return err
	}
	if len(networks) > 0 {
		if len(networks) != 1 {
			return platformcommand.ErrEffectConflict
		}
		_, err = controlNetworkID(ctx, e.runtime, project, plan.InstallationID, adapter.Release.ID)
	}
	return err
}

func (e *Effects) prepareProductStorage(root string, requireExisting bool) error {
	sub, err := ensureManagedDirectory(root, filepath.FromSlash(layout.ProductRoot))
	if err != nil {
		return err
	}
	if requireExisting {
		data, err := managedPath(sub, filepath.FromSlash(layout.PostgresData))
		if err != nil || verifyPostgresDataRoot(data) != nil {
			return platformcommand.ErrEffectVerification
		}
		entries, err := os.ReadDir(data)
		if err != nil || len(entries) == 0 {
			return platformcommand.ErrEffectVerification
		}
		for _, file := range []string{layout.PaaSIAMCredential, layout.PostgresPassword, layout.PostgresMigration, layout.PaaSAPI, layout.PaaSWorker} {
			ok, err := managedFileExists(sub, filepath.FromSlash(file))
			if err != nil || !ok {
				return platformcommand.ErrEffectVerification
			}
		}
	}
	if _, err := ensurePostgresDataRoot(sub); err != nil {
		return err
	}
	if _, err := ensureManagedDirectory(sub, filepath.FromSlash(layout.ExecutorRoot)); err != nil {
		return err
	}
	credential, err := ensureGeneratedCredential(sub, layout.PaaSIAMCredential, e.entropy, "mx1.", false)
	clear(credential)
	if err != nil {
		return err
	}
	password, err := ensureGeneratedCredential(sub, layout.PostgresPassword, e.entropy, "mxp1.", false)
	if err != nil {
		return err
	}
	defer clear(password)
	if err := managedDatabase.ensureExactDSN(sub, layout.PostgresMigration, "matrix", password); err != nil {
		return err
	}
	if err := managedDatabase.ensureRuntimeDSN(sub, layout.PaaSAPI, "matrix_paas_api_login", e.entropy); err != nil {
		return err
	}
	return managedDatabase.ensureRuntimeDSN(sub, layout.PaaSWorker, "matrix_paas_worker_login", e.entropy)
}
