package localmachine

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	installationv1 "github.com/xiak/matrix/api/adapter/installation/v1"
	managed "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

const migrationWaitSeconds = "120"

const migrationInstallationIDEnvironment = "MATRIX_MIGRATION_INSTALLATION_ID"

type migrationMount struct {
	relative    string
	destination string
	environment string
}

type migrationDefinition struct {
	managedOnly        bool
	component          string
	name               string
	entrypoint         string
	bindInstallationID bool
	mounts             []migrationMount
	releaseMounts      []releaseMigrationMount
}

type releaseMigrationMount struct {
	relative    string
	destination string
	environment string
	mediaType   string
}

var platformMigrations = []migrationDefinition{
	{
		component: "iam", name: "iam", entrypoint: "/matrix/bin/matrix-iam-migrate",
		bindInstallationID: true,
		mounts: []migrationMount{
			{layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
			{layout.IAMAPI, "/run/matrix/iam-api-dsn", "MATRIX_MIGRATION_IAM_API_DSN_FILE"},
			{layout.IAMWorker, "/run/matrix/iam-worker-dsn", "MATRIX_MIGRATION_IAM_WORKER_DSN_FILE"},
			{layout.PlatformIAMCredential, "/run/matrix/platform-iam-credential", "MATRIX_MIGRATION_PLATFORM_IAM_CREDENTIAL_FILE"},
			{layout.IAMCredentialRecovery, "/run/matrix/iam-recovery-dsn", "MATRIX_MIGRATION_IAM_RECOVERY_DSN_FILE"},
			{layout.IAMAuthenticationRecovery, "/run/matrix/iam-authentication-recovery-dsn", installationv1.AuthenticationRecoveryMigrationDSNFileEnvironment},
			{layout.IAMBackupCustody, "/run/matrix/iam-backup-custody-dsn", installationv1.TOTPBackupCustodyMigrationDSNFileEnvironment},
			{layout.IAMNotificationWorker, "/run/matrix/iam-notification-worker-dsn", "MATRIX_MIGRATION_IAM_NOTIFICATION_DSN_FILE"},
			{layout.IAMAccessAnalysisWorker, "/run/matrix/iam-access-analysis-worker-dsn", "MATRIX_MIGRATION_IAM_ACCESS_ANALYSIS_DSN_FILE"},
		},
		releaseMounts: []releaseMigrationMount{{
			relative: release.IAMProductAuthorizationPath, destination: "/run/matrix/iam-product-authorization.json",
			environment: installationv1.IAMProductAuthorizationMigrationFileEnvironment,
			mediaType:   release.IAMProductAuthorizationMediaType,
		}},
	},
	{
		component: "audit", name: "audit", entrypoint: "/matrix/bin/matrix-audit-migrate",
		mounts: []migrationMount{
			{layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
			{layout.AuditRuntime, "/run/matrix/audit-runtime-dsn", "MATRIX_MIGRATION_AUDIT_RUNTIME_DSN_FILE"},
		},
	},
	{
		component: "paas", name: "paas", entrypoint: "/matrix/bin/matrix-paas-migrate",
		mounts: []migrationMount{
			{layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
			{layout.PaaSAPI, "/run/matrix/paas-api-dsn", "MATRIX_MIGRATION_PAAS_API_DSN_FILE"},
			{layout.PaaSWorker, "/run/matrix/paas-worker-dsn", "MATRIX_MIGRATION_PAAS_WORKER_DSN_FILE"},
		},
	},
}

func platformMigrationsFor(manifest release.Manifest) []migrationDefinition {
	if !release.IsLegacyProductlessManifest(manifest) {
		result := make([]migrationDefinition, 0, len(platformMigrations))
		for _, migration := range platformMigrations {
			if migration.component == "paas" && !manifest.IncludesProduct(release.ProductApplicationPaaS) {
				continue
			}
			result = append(result, migration)
		}
		result[0].mounts = append([]migrationMount(nil), platformMigrations[0].mounts...)
		if manifest.IncludesProduct(release.ProductDevOps) {
			result[0].mounts = append(result[0].mounts, migrationMount{
				layout.DevOpsIAMCredential,
				"/run/matrix/devops-iam-credential",
				"MATRIX_MIGRATION_DEVOPS_IAM_CREDENTIAL_FILE",
			})
			result = append(result, migrationDefinition{
				component: "devops", name: "devops",
				entrypoint: "/matrix/bin/matrix-devops-migrate",
				mounts: []migrationMount{
					{layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
					{layout.DevOpsAPI, "/run/matrix/devops-api-dsn", "MATRIX_MIGRATION_DEVOPS_API_DSN_FILE"},
					{layout.DevOpsCheckReporter, "/run/matrix/devops-check-reporter-dsn", "MATRIX_MIGRATION_DEVOPS_CHECK_REPORTER_DSN_FILE"},
					{layout.DevOpsSourceFetcher, "/run/matrix/devops-source-fetcher-dsn", "MATRIX_MIGRATION_DEVOPS_SOURCE_FETCHER_DSN_FILE"},
					{layout.DevOpsSourceObserver, "/run/matrix/devops-source-observer-dsn", "MATRIX_MIGRATION_DEVOPS_SOURCE_OBSERVER_DSN_FILE"},
					{layout.DevOpsWorker, "/run/matrix/devops-worker-dsn", "MATRIX_MIGRATION_DEVOPS_WORKER_DSN_FILE"},
				},
			})
		}
		return result
	}
	return []migrationDefinition{
		{
			component: "iam", name: "iam", entrypoint: "/matrix/bin/matrix-iam-migrate",
			mounts: []migrationMount{
				{layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
				{layout.IAMAPI, "/run/matrix/iam-api-dsn", "MATRIX_MIGRATION_IAM_API_DSN_FILE"},
				{layout.IAMWorker, "/run/matrix/iam-worker-dsn", "MATRIX_MIGRATION_IAM_WORKER_DSN_FILE"},
			},
		},
		platformMigrations[1],
		platformMigrations[2],
	}
}

func migrateInstallation(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.InstallPlan,
) error {
	installation, err := verifiedInstallationConfiguration(plan)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	_, started, err := runtimeBoundary.Run(
		ctx, nil,
		"compose", "--file", installation.composePath,
		"--project-name", installation.topology.ProjectName,
		"up", "--detach", "--wait", "--wait-timeout", migrationWaitSeconds,
		"--no-build", "--pull", "never", "postgres",
	)
	if err != nil {
		if started {
			return errors.Join(platformcommand.ErrEffectOutcomeUnknown, err)
		}
		return errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	if err := runMigrationModes(
		ctx, runtimeBoundary, plan, installation, "apply", "verify",
	); err != nil {
		return err
	}
	if !installation.bundle.Manifest.IncludesProduct(release.ProductDevOps) {
		return nil
	}
	return enrollReleaseServicesAfterBootstrap(ctx, runtimeBoundary, plan, installation)
}

func enrollReleaseServicesAfterBootstrap(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.InstallPlan,
	installation verifiedInstallation,
) error {
	_, started, err := runtimeBoundary.Run(
		ctx, nil,
		"compose", "--file", installation.composePath,
		"--project-name", installation.topology.ProjectName,
		"up", "--detach", "--wait", "--wait-timeout", migrationWaitSeconds,
		"--no-build", "--pull", "never", "iam",
	)
	if err != nil {
		if !started {
			return errors.Join(platformcommand.ErrEffectUnavailable, err)
		}
		if ctx.Err() != nil {
			return errors.Join(platformcommand.ErrEffectOutcomeUnknown, err)
		}
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	networkID, err := controlNetworkID(
		ctx, runtimeBoundary, installation.topology.ProjectName,
		plan.InstallationID, installation.bundle.Manifest.Release.ID,
	)
	if err != nil {
		return err
	}
	migrations := platformMigrationsFor(installation.bundle.Manifest)
	if len(migrations) == 0 || migrations[0].name != "iam" {
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("IAM release service migration is unavailable"),
		)
	}
	return runMigrationDefinitionsOnNetwork(
		ctx, runtimeBoundary, plan, installation, networkID,
		migrations[:1], "apply", "verify",
	)
}

func verifyInstallationMigrations(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.InstallPlan,
	installation verifiedInstallation,
) error {
	return runMigrationModes(ctx, runtimeBoundary, plan, installation, "verify")
}

func migrateUpgrade(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.UpgradePlan,
) error {
	source, err := authenticateInstalledPlan(plan.Source)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(source.TrustBytes)
	if err := validateUpgradeIdentity(source, plan.Target); err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	target, err := verifiedInstallationConfiguration(plan.Target)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	networkID, err := controlNetworkID(
		ctx, runtimeBoundary, target.topology.ProjectName,
		source.InstallationID, source.Bundle.Manifest.Release.ID,
	)
	if err != nil {
		return err
	}
	return runMigrationModesOnNetwork(
		ctx, runtimeBoundary, plan.Target, target, networkID, "apply", "verify",
	)
}

func runMigrationModes(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.InstallPlan,
	installation verifiedInstallation,
	modes ...string,
) error {
	networkID, err := controlNetworkID(
		ctx, runtimeBoundary, installation.topology.ProjectName, plan.InstallationID,
		installation.bundle.Manifest.Release.ID,
	)
	if err != nil {
		return err
	}
	return runMigrationModesOnNetwork(
		ctx, runtimeBoundary, plan, installation, networkID, modes...,
	)
}

func runMigrationModesOnNetwork(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.InstallPlan,
	installation verifiedInstallation,
	networkID string,
	modes ...string,
) error {
	return runMigrationDefinitionsOnNetwork(
		ctx, runtimeBoundary, plan, installation, networkID,
		platformMigrationsFor(installation.bundle.Manifest), modes...,
	)
}

func runMigrationDefinitionsOnNetwork(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	plan platformcommand.InstallPlan,
	installation verifiedInstallation,
	networkID string,
	migrations []migrationDefinition,
	modes ...string,
) error {
	if !providerIdentity.MatchString(networkID) {
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("migration network identity is invalid"),
		)
	}
	images := make(map[string]release.Image, len(installation.bundle.Manifest.Images))
	for _, image := range installation.bundle.Manifest.Images {
		images[image.Component] = image
	}
	for _, mode := range modes {
		if mode != "apply" && mode != "verify" {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("migration action is unsupported"),
			)
		}
		for _, migration := range migrations {
			image, found := images[migration.component]
			if !found {
				return errors.Join(
					platformcommand.ErrEffectVerification,
					errors.New("migration image is absent from authenticated release"),
				)
			}
			_, present, err := inspectInstalledReleaseImage(ctx, runtimeBoundary, image)
			if err != nil {
				return err
			}
			if !present {
				return errors.Join(
					platformcommand.ErrEffectVerification,
					errors.New("migration image identity is absent"),
				)
			}
			arguments, err := migrationArguments(
				plan, installation.bundle, installation.topology.ProjectName, networkID,
				image.RuntimeReference(), migration, mode,
			)
			if err != nil {
				return errors.Join(platformcommand.ErrEffectVerification, err)
			}
			_, started, err := runtimeBoundary.Run(ctx, nil, arguments...)
			if err != nil {
				if !started {
					return errors.Join(platformcommand.ErrEffectUnavailable, err)
				}
				if ctx.Err() != nil {
					return errors.Join(platformcommand.ErrEffectOutcomeUnknown, err)
				}
				return errors.Join(platformcommand.ErrEffectVerification, err)
			}
		}
	}
	return nil
}

func installationOwnerLabel(project, installationID string) string {
	for _, id := range []release.ProductID{release.ProductApplicationPaaS, release.ProductDevOps} {
		if app, err := topology.Application(installationID, id); err == nil && project == app.ProjectName {
			return topology.ProductInstallationLabel
		}
	}
	if project == topology.ManagedProject(installationID) {
		return topology.ProductInstallationLabel
	}
	return "com.xiak.matrix.installation"
}

func controlNetworkID(
	ctx context.Context,
	runtimeBoundary dockerRuntime,
	project string,
	installationID string,
	releaseID string,
) (string, error) {
	output, _, err := runtimeBoundary.Run(
		ctx, nil,
		"network", "ls", "--quiet", "--no-trunc",
		"--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.network=control",
	)
	if err != nil {
		return "", errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	identities := strings.Fields(string(output))
	if len(identities) != 1 || !providerIdentity.MatchString(identities[0]) {
		return "", errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("platform control network identity is invalid"),
		)
	}
	identity := identities[0]
	output, _, err = runtimeBoundary.Run(
		ctx, nil, "network", "inspect", "--format", "{{json .Labels}}", identity,
	)
	if err != nil {
		return "", errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	var labels map[string]string
	if err := json.Unmarshal(output, &labels); err != nil ||
		labels["com.xiak.matrix.managed"] != "true" ||
		labels[installationOwnerLabel(project, installationID)] != installationID ||
		labels["com.xiak.matrix.release"] != releaseID ||
		labels["com.xiak.matrix.role"] != "network-control" ||
		labels["com.docker.compose.project"] != project ||
		labels["com.docker.compose.network"] != "control" {
		return "", errors.Join(
			platformcommand.ErrEffectConflict,
			errors.New("platform control network is not installation-owned"),
		)
	}
	return identity, nil
}

func migrationArguments(
	plan platformcommand.InstallPlan,
	bundle release.VerifiedBundle,
	project string,
	networkID string,
	imageReference string,
	migration migrationDefinition,
	mode string,
) ([]string, error) {
	if mode != "apply" && mode != "verify" && !(mode == "enroll-managed-runtime" && migration.name == "managed-identity") &&
		!(mode == "enroll-devops-runtime" && migration.name == "devops-identity") &&
		!(mode == "verify-retirement" && (migration.managedOnly || migration.name == "paas" || migration.name == "devops")) {
		return nil, errors.New("migration action is unsupported")
	}
	arguments := []string{
		"run", "--rm", "--pull", "never",
		"--name", project + "-migration-" + migration.name + "-" + mode,
		"--network", networkID,
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"--security-opt", "no-new-privileges=true",
		"--cap-drop", "ALL",
		"--label", "com.xiak.matrix.managed=true",
		"--label", installationOwnerLabel(project, plan.InstallationID) + "=" + plan.InstallationID,
		"--label", "com.xiak.matrix.release=" + plan.Bundle.Manifest.Release.ID,
		"--label", "com.xiak.matrix.role=migration-" + migration.name,
	}
	for _, mount := range migration.mounts {
		source, err := managedPath(plan.Root, filepath.FromSlash(mount.relative))
		if err != nil || strings.ContainsRune(source, ',') {
			return nil, errors.New("migration secret mount path is invalid")
		}
		exists, err := managedFileExists(plan.Root, filepath.FromSlash(mount.relative))
		if err != nil || !exists {
			return nil, errors.New("migration secret mount is unavailable")
		}
		arguments = append(
			arguments,
			"--mount", "type=bind,src="+source+",dst="+mount.destination+",readonly",
			"--env", mount.environment+"="+mount.destination,
		)
	}
	for _, mount := range migration.releaseMounts {
		payload, declaration, err := bundle.OpenVerifiedPayload(mount.relative)
		if err != nil || declaration.MediaType != mount.mediaType || declaration.Executable {
			if payload != nil {
				_ = payload.Close()
			}
			return nil, errors.New("migration release input is unavailable")
		}
		if err := payload.Close(); err != nil {
			return nil, errors.New("migration release input cannot be closed")
		}
		source := filepath.Join(bundle.Root, filepath.FromSlash(mount.relative))
		if !filepath.IsAbs(source) || strings.ContainsRune(source, ',') {
			return nil, errors.New("migration release input path is invalid")
		}
		arguments = append(
			arguments,
			"--mount", "type=bind,src="+source+",dst="+mount.destination+",readonly",
			"--env", mount.environment+"="+mount.destination,
		)
	}
	if migration.bindInstallationID {
		arguments = append(
			arguments,
			"--env", migrationInstallationIDEnvironment+"="+plan.InstallationID,
		)
	}
	if migration.managedOnly {
		arguments = append(arguments, "--env", managed.ExecutionEnvironment+"="+managed.ManagedOnly)
	}
	arguments = append(arguments, "--entrypoint", migration.entrypoint, imageReference, mode)
	return arguments, nil
}

func (e *Effects) enrollProductIdentity(ctx context.Context, plan platformcommand.InstallPlan, network, project string) error {
	migration := migrationDefinition{component: "iam", name: "managed-identity", entrypoint: "/matrix/bin/matrix-iam-migrate", bindInstallationID: true, mounts: []migrationMount{
		{layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
		{layout.PlatformIAMCredential, "/run/matrix/platform-iam-credential", "MATRIX_MIGRATION_PLATFORM_IAM_CREDENTIAL_FILE"},
		{layout.ProductRoot + "/" + layout.PaaSIAMCredential, "/run/matrix/managed-iam-credential", "MATRIX_MIGRATION_MANAGED_IAM_CREDENTIAL_FILE"},
	}}
	mode := "enroll-managed-runtime"
	if app, err := topology.Application(plan.InstallationID, release.ProductDevOps); err == nil && app.ProjectName == project {
		mode = "enroll-devops-runtime"
		migration.name = "devops-identity"
		migration.mounts[2] = migrationMount{layout.DevOpsRoot + "/" + layout.DevOpsIAMCredential, "/run/matrix/devops-iam-credential", "MATRIX_MIGRATION_DEVOPS_IAM_CREDENTIAL_FILE"}
	}
	return e.runProductMigration(ctx, plan, plan.Bundle, network, project, migration, mode, "")
}
func (e *Effects) productMigration(ctx context.Context, plan platformcommand.InstallPlan, adapter release.VerifiedBundle, network, project, mode, retire string) error {
	migration := migrationDefinition{component: "paas", name: "managed-service", managedOnly: true, entrypoint: "/matrix/bin/matrix-paas-migrate", mounts: []migrationMount{
		{layout.ProductRoot + "/" + layout.PostgresMigration, "/run/matrix/migration-dsn", "MATRIX_MIGRATION_DATABASE_DSN_FILE"},
	}}
	if mode != "verify-retirement" {
		migration.mounts = append(migration.mounts, migrationMount{layout.ProductRoot + "/" + layout.PaaSAPI, "/run/matrix/paas-api-dsn", "MATRIX_MIGRATION_PAAS_API_DSN_FILE"},
			migrationMount{layout.ProductRoot + "/" + layout.PaaSWorker, "/run/matrix/paas-worker-dsn", "MATRIX_MIGRATION_PAAS_WORKER_DSN_FILE"})
	}
	return e.runProductMigration(ctx, plan, adapter, network, project, migration, mode, retire)
}

func (e *Effects) runProductMigration(ctx context.Context, plan platformcommand.InstallPlan, bundle release.VerifiedBundle, network, project string, migration migrationDefinition, mode, retire string) error {
	for _, img := range bundle.Manifest.Images {
		if img.Component != migration.component {
			continue
		}
		reference, ok, err := inspectInstalledReleaseImage(ctx, e.runtime, img)
		if err != nil || !ok {
			return platformcommand.ErrEffectVerification
		}
		args, err := migrationArguments(plan, bundle, project, network, reference, migration, mode)
		if err != nil {
			return err
		}
		if retire != "" {
			args = append(args, retire)
		}
		_, _, err = e.runtime.Run(ctx, nil, args...)
		return err
	}
	return platformcommand.ErrEffectVerification
}
