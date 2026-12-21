package localmachine

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

func (e *Effects) reconcileApplication(ctx context.Context, plan platformcommand.InstallPlan, target platformcommand.ProductDeployment) error {
	id := release.ProductID(target.Application)
	p, err := topology.Application(plan.InstallationID, id)
	if err != nil || len(target.Bindings) > 1 || target.RuntimeDigest != "" {
		return platformcommand.ErrEffectVerification
	}
	current := target.Predecessor
	closed := true
	if len(target.Bindings) > 0 {
		b := target.Bindings[0]
		if b.ID != target.Application || target.Retiring != "" {
			return platformcommand.ErrEffectVerification
		}
		current, closed = &b.Current, b.SalesClosed
	}
	open := func(pkg *lifecycle.ProductPackage) (release.VerifiedBundle, error) {
		if pkg == nil || pkg.RuntimeDigest != "" {
			return release.VerifiedBundle{}, platformcommand.ErrEffectVerification
		}
		b, err := loadProductPackage(plan, id, pkg.Digest)
		if err != nil || b.Manifest.Release != pkg.Release {
			return release.VerifiedBundle{}, platformcommand.ErrEffectVerification
		}
		return b, nil
	}
	bundle, err := open(current)
	if err != nil {
		return err
	}
	allowed := []release.VerifiedBundle{bundle}
	if target.Predecessor != nil && target.Predecessor.Digest != current.Digest {
		old, err := open(target.Predecessor)
		if err != nil {
			return err
		}
		allowed = append(allowed, old)
	}
	options := topology.Options{Root: plan.Root, InstallationID: plan.InstallationID, NorthboundOrigin: plan.NorthboundOrigin, Listener: plan.Listener, Port: plan.Port}
	doc, err := topology.CompileApplication(plan.Bundle.Manifest, options, bundle, closed)
	if err != nil {
		return err
	}
	run := func(args ...string) error {
		argv := append([]string{"compose", "--project-name", p.ProjectName, "--file", "-"}, args...)
		_, _, err := e.runtime.Run(ctx, bytes.NewReader(doc.ComposeJSON), argv...)
		return err
	}
	var spec struct {
		Services map[string]json.RawMessage
		Networks map[string]json.RawMessage
	}
	if json.Unmarshal(doc.ComposeJSON, &spec) != nil {
		return platformcommand.ErrEffectVerification
	}
	if err := e.checkApplication(ctx, plan, p, spec.Services, spec.Networks, allowed, false); err != nil {
		return err
	}
	if target.SuspendAccess {
		if err := run(append([]string{"stop", "--timeout", "30"}, p.Clients()...)...); err != nil {
			return err
		}
		return run(append([]string{"rm", "--force"}, p.Clients()...)...)
	}
	if len(target.Bindings) == 0 && target.Retiring == "" {
		return run("down", "--timeout", "30")
	}
	host := "matrix-" + strings.TrimPrefix(plan.InstallationID, "mxi-")
	authority, err := controlNetworkID(ctx, e.runtime, host, plan.InstallationID, plan.Bundle.Manifest.Release.ID)
	if err != nil {
		return err
	}
	if err := e.prepareApplication(plan, p, bundle, target.ExistingAuthority); err != nil {
		return err
	}
	if err := loadVerifiedImages(ctx, e.runtime, bundle); err != nil {
		return err
	}
	if err := e.enrollProductIdentity(ctx, plan, authority, p.ProjectName); err != nil {
		return err
	}
	if err := run("up", "--detach", "--wait", "--wait-timeout", "90", "--no-build", "--pull", "never", p.Database()); err != nil {
		return err
	}
	network, err := controlNetworkID(ctx, e.runtime, p.ProjectName, plan.InstallationID, p.ProjectName)
	if err != nil {
		return err
	}
	var migration migrationDefinition
	for _, m := range platformMigrationsFor(bundle.Manifest) {
		if m.component == p.Component {
			migration = m
			break
		}
	}
	if migration.component == "" {
		return platformcommand.ErrEffectVerification
	}
	private := plan
	private.Root = filepath.Join(plan.Root, filepath.FromSlash(p.Root))
	migrate := func(mode string) error {
		return e.runProductMigration(ctx, private, bundle, network, p.ProjectName, migration, mode, "")
	}
	if target.Retiring != "" {
		if target.Retiring != target.Application {
			return platformcommand.ErrEffectVerification
		}
		// Stop every producer, including source observers and workers. Only
		// the dispatcher may still drain durable audit records.
		stop := []string{"stop", "--timeout", "30"}
		for role := range spec.Services {
			if role != p.Database() && role != p.Component+"-audit-dispatcher" {
				stop = append(stop, role)
			}
		}
		if err := run(stop...); err != nil {
			return err
		}
		if err := migrate("verify-retirement"); err != nil {
			return err
		}
		return run("down", "--timeout", "30")
	}
	// A DevOps package change can replace its SQL worker checks. Replay the
	// signed, idempotent migration under the existing migration identity.
	// Sales changes and same-package recovery remain verification-only.
	changeDevOps := id == release.ProductDevOps && target.Predecessor != nil &&
		current.Digest != target.Predecessor.Digest
	if !target.ExistingAuthority || changeDevOps {
		if err := migrate("apply"); err != nil {
			return err
		}
	}
	if err := migrate("verify"); err != nil {
		return err
	}
	if err := run("up", "--detach", "--wait", "--wait-timeout", "120", "--no-build", "--pull", "never"); err != nil {
		return err
	}
	return e.checkApplication(ctx, plan, p, spec.Services, spec.Networks, allowed[:1], true)
}

func (e *Effects) checkApplication(ctx context.Context, plan platformcommand.InstallPlan, p topology.ApplicationProject, roles, networks map[string]json.RawMessage, allowed []release.VerifiedBundle, ready bool) error {
	owned := func(labels map[string]string, role string) bool {
		return labels["com.docker.compose.project"] == p.ProjectName && labels["com.xiak.matrix.managed"] == "true" && labels[topology.ProductInstallationLabel] == plan.InstallationID && labels["com.xiak.matrix.installation"] == "" && labels["com.xiak.matrix.role"] == role
	}
	ids, err := listProjectObjects(ctx, e.runtime, "container", p.ProjectName)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, id := range ids {
		item, err := inspectPlatformContainer(ctx, e.runtime, id)
		if err != nil {
			return err
		}
		l := item.Config.Labels
		role := l["com.docker.compose.service"]
		if !owned(l, role) || roles[role] == nil || seen[role] {
			return platformcommand.ErrEffectConflict
		}
		if ready && (!item.State.Running || item.State.Health == nil || item.State.Health.Status != "healthy") {
			return platformcommand.ErrEffectUnavailable
		}
		seen[role] = true
		matches := func(m release.Manifest, component string) bool {
			for _, img := range m.Images {
				if img.Component == component && slices.Contains(img.RuntimeImageIDs(), item.Image) {
					return true
				}
			}
			return false
		}
		if role == p.Database() {
			if l["com.xiak.matrix.release"] != p.ProjectName || !matches(plan.Bundle.Manifest, "postgres") {
				return platformcommand.ErrEffectConflict
			}
		} else if !slices.ContainsFunc(allowed, func(b release.VerifiedBundle) bool {
			return l["com.xiak.matrix.release"] == b.Manifest.Release.ID && l["com.xiak.matrix.package"] == b.ManifestSHA256 && matches(b.Manifest, p.Component)
		}) {
			return platformcommand.ErrEffectConflict
		}
	}
	if ready && len(seen) != len(roles) {
		return platformcommand.ErrEffectVerification
	}
	ids, err = listProjectObjects(ctx, e.runtime, "network", p.ProjectName)
	if err != nil {
		return err
	}
	for _, id := range ids {
		net, err := inspectPlatformNetwork(ctx, e.runtime, id)
		if err != nil {
			return err
		}
		name := net.Labels["com.docker.compose.network"]
		if networks[name] == nil || name == "platform" || net.Name != p.ProjectName+"_"+name || net.Internal != (name == "control") || !owned(net.Labels, "network-"+name) || net.Labels["com.xiak.matrix.release"] != p.ProjectName {
			return platformcommand.ErrEffectConflict
		}
	}
	if ready && len(ids) != len(networks)-1 {
		return platformcommand.ErrEffectVerification
	}
	return nil
}

func (e *Effects) prepareApplication(plan platformcommand.InstallPlan, p topology.ApplicationProject, bundle release.VerifiedBundle, existing bool) error {
	root, err := ensureManagedDirectory(plan.Root, filepath.FromSlash(p.Root))
	if err != nil {
		return err
	}
	if existing {
		data, err := managedPath(root, filepath.FromSlash(layout.PostgresData))
		if err != nil || verifyPostgresDataRoot(data) != nil {
			return platformcommand.ErrEffectVerification
		}
		entries, err := os.ReadDir(data)
		if err != nil || len(entries) == 0 {
			return platformcommand.ErrEffectVerification
		}
		required := []string{layout.PostgresPassword, layout.PostgresMigration}
		if p.Component == "paas" {
			required = append(required, layout.PaaSAPI, layout.PaaSWorker, layout.PaaSIAMCredential, layout.PaaSAuditCredential, layout.PaaSCursorKey, layout.PaaSEdgeAssertion, layout.NodeControllerConfiguration)
		} else {
			required = append(required, layout.DevOpsIAMCredential, layout.DevOpsAuditCredential, layout.DevOpsExecutorPKIBundle, layout.DevOpsAPI, layout.DevOpsWorker, layout.DevOpsCheckReporter, layout.DevOpsSourceFetcher, layout.DevOpsSourceObserver)
		}
		for _, file := range required {
			if ok, err := managedFileExists(root, filepath.FromSlash(file)); err != nil || !ok {
				return platformcommand.ErrEffectVerification
			}
		}
	}
	if _, err := ensurePostgresDataRoot(root); err != nil {
		return err
	}
	password, err := ensureGeneratedCredential(root, layout.PostgresPassword, e.entropy, "mxp1.", false)
	if err != nil {
		return err
	}
	defer clear(password)
	db := databaseEndpoint(p.Database() + ":5432")
	if err := db.ensureExactDSN(root, layout.PostgresMigration, "matrix", password); err != nil {
		return err
	}
	if p.Component == "devops" {
		plan.Root = root
		if err := ensureDevOpsStorage(plan, e.entropy); err != nil {
			return err
		}
		return db.devOpsLogins(root, e.entropy)
	}
	// IAM issues one fixed PaaS identity for both trusted profiles. No
	// application can borrow the platform credential or another database.
	shared, err := ensureManagedDirectory(plan.Root, filepath.FromSlash(layout.ProductRoot))
	if err != nil {
		return err
	}
	identity, err := ensureGeneratedCredential(shared, layout.PaaSIAMCredential, e.entropy, "mx1.", false)
	if err != nil {
		return err
	}
	defer clear(identity)
	for _, file := range []string{layout.PaaSIAMCredential, layout.PaaSAuditCredential} {
		if err := writeManagedOnce(root, filepath.FromSlash(file), identity); err != nil {
			return err
		}
	}
	for _, dir := range []string{layout.ExecutorRoot, layout.WorkloadSecretRoot} {
		if _, err := ensureManagedDirectory(root, filepath.FromSlash(dir)); err != nil {
			return err
		}
	}
	for _, file := range []string{layout.PaaSCursorKey, layout.PaaSEdgeAssertion} {
		key, err := ensureRandomHex(root, file, e.entropy)
		clear(key)
		if err != nil {
			return err
		}
	}
	if err := ensureNodeController(root, plan.InstallationID, !existing); err != nil {
		return err
	}
	if err := ensureEnrollmentIngress(root, plan.InstallationID, e.entropy); err != nil {
		return err
	}
	if err := ensureEnrollmentController(root, plan.InstallationID, e.entropy); err != nil {
		return err
	}
	if err := db.ensureRuntimeDSN(root, layout.PaaSAPI, "matrix_paas_api_login", e.entropy); err != nil {
		return err
	}
	if err := db.ensureRuntimeDSN(root, layout.PaaSWorker, "matrix_paas_worker_login", e.entropy); err != nil {
		return err
	}
	catalog, err := artifactCatalogConfig(bundle.Manifest)
	if err != nil {
		return err
	}
	return writeManagedOnce(root, filepath.Join("config", bundle.Manifest.Release.ID, "artifact-catalog.json"), catalog)
}
