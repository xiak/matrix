package localmachine

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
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
	if err != nil || (id == release.ProductApplicationPaaS && !bytes.Equal(key, plan.TrustBytes)) {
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

func (*Effects) ProjectProducts(plan platformcommand.InstallPlan, inventory lifecycle.ProductInventory) error {
	key, err := readManagedFile(plan.Root, filepath.FromSlash(layout.PlatformIAMCredential), maximumCredentialFile)
	if err != nil {
		return err
	}
	defer clear(key)
	snapshot := productdiscovery.Directory{Generation: inventory.Generation, Fenced: inventory.Pending != nil, Services: make([]installationv1.InstalledService, 0, len(inventory.Bindings))}
	for _, b := range inventory.Bindings {
		snapshot.Services = append(snapshot.Services, installationv1.InstalledService{ID: b.ID, Version: b.Current.Release.Version, SalesClosed: b.SalesClosed})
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

func (e *Effects) ReconcileProducts(ctx context.Context, plan platformcommand.InstallPlan, bindings []lifecycle.ProductBinding, adapterDigest, retiring string) error {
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
	authority, err := controlNetworkID(ctx, e.runtime, hostProject, plan.InstallationID, plan.Bundle.Manifest.Release.ID)
	if err != nil {
		return err
	}
	if err := e.verifyProductOwnership(ctx, plan, document.ProjectName); err != nil {
		return err
	}
	if len(services) == 0 && retiring == "" {
		return run("down", "--timeout", "30")
	}
	if err := e.prepareProductStorage(plan.Root, retiring != ""); err != nil {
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
	network, err := controlNetworkID(ctx, e.runtime, document.ProjectName, plan.InstallationID, plan.Bundle.Manifest.Release.ID)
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
	for _, mode := range []string{"apply", "verify"} {
		if err := e.productMigration(ctx, plan, adapter, network, document.ProjectName, mode, ""); err != nil {
			return err
		}
	}
	if err := run("up", "--detach", "--wait", "--wait-timeout", "120", "--no-build", "--pull", "never"); err != nil {
		return err
	}
	return e.verifyProductOwnership(ctx, plan, document.ProjectName)
}

func (e *Effects) verifyProductOwnership(ctx context.Context, plan platformcommand.InstallPlan, project string) error {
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
		if seen[role] || labels["com.xiak.matrix.managed"] != "true" || labels["com.xiak.matrix.installation"] != plan.InstallationID || labels["com.xiak.matrix.role"] != role || labels["com.docker.compose.project"] != project {
			return platformcommand.ErrEffectConflict
		}
		switch role {
		case "product-db", "matrix-managed-api", "managed-worker", "managed-audit":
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
		_, err = controlNetworkID(ctx, e.runtime, project, plan.InstallationID, plan.Bundle.Manifest.Release.ID)
	}
	return err
}

func (e *Effects) prepareProductStorage(root string, requireExisting bool) error {
	sub, err := ensureManagedDirectory(root, filepath.FromSlash(layout.ProductRoot))
	if err != nil {
		return err
	}
	if requireExisting {
		ok, err := managedFileExists(sub, filepath.FromSlash(layout.PostgresMigration))
		if err != nil || !ok {
			return errors.New("missing managed authority")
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
	for _, item := range []struct{ path, role string }{{layout.PostgresMigration, "matrix"}, {layout.PaaSAPI, "matrix_paas_api_login"}, {layout.PaaSWorker, "matrix_paas_worker_login"}} {
		var password []byte
		if item.role == "matrix" {
			password, err = ensureGeneratedCredential(sub, layout.PostgresPassword, e.entropy, "mxp1.", false)
		} else {
			content, genErr := randomCredential(e.entropy, "mxp1.", false)
			password, err = []byte(content), genErr
		}
		if err != nil {
			return err
		}
		relative := filepath.FromSlash(item.path)
		dsn := strings.Replace(formatDatabaseDSN(item.role, password), "@postgres:5432/", "@product-db:5432/", 1)
		clear(password)
		exists, err := managedFileExists(sub, relative)
		if err != nil {
			return err
		}
		if exists && item.role != "matrix" {
			raw, err := readManagedFile(sub, relative, maximumCredentialFile)
			if err != nil {
				return err
			}
			original := string(raw)
			clear(raw)
			normalized := strings.Replace(original, "@product-db:5432/", "@postgres:5432/", 1)
			if normalized == original || validateDatabaseDSN(normalized, item.role) != nil {
				return platformcommand.ErrEffectVerification
			}
			continue
		}
		if err := writeManagedOnce(sub, relative, []byte(dsn)); err != nil {
			return err
		}
	}
	return nil
}
