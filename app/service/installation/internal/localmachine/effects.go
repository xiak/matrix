package localmachine

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"time"

	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/nodeconfig"
	"github.com/xiak/matrix/app/service/installation/release"
)

// Effects is the concrete Phase 1 Linux local-machine provider behind mx.
// It owns no lifecycle policy; every method delegates one journaled phase to
// its existing idempotent effect boundary.
type Effects struct {
	runtime            dockerRuntime
	entropy            io.Reader
	verifier           installationVerifier
	readinessWait      platformReadinessWait
	readinessTimeout   time.Duration
	readinessPoll      time.Duration
	projectInspector   RecoveryProjectInspector
	managedInventory   func(string) (string, error)
	runnerSystem       runnerNodeSystem
	validateController func(nodeconfig.ControllerConfiguration) error
}

func NewEffects(
	projectInspector RecoveryProjectInspector,
	managedInventory func(string) (string, error),
	controllerValidators ...func(nodeconfig.ControllerConfiguration) error,
) *Effects {
	effects := &Effects{
		runtime: localDockerRuntime{}, entropy: rand.Reader,
		verifier:         newHTTPInstallationVerifier(nil),
		readinessWait:    waitForPlatformReadiness,
		readinessTimeout: platformVerificationReadinessTimeout,
		readinessPoll:    platformVerificationReadinessPollInterval,
		projectInspector: projectInspector,
		managedInventory: managedInventory,
		runnerSystem:     newRunnerNodeSystem(),
	}
	if len(controllerValidators) == 1 {
		effects.validateController = controllerValidators[0]
	}
	return effects
}

func (effects *Effects) ApplyInstallPhase(
	ctx context.Context,
	plan platformcommand.InstallPlan,
	phase lifecycle.Phase,
) error {
	if effects == nil || effects.runtime == nil || effects.entropy == nil ||
		effects.verifier == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine effects are unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch phase {
	case lifecycle.PhasePreflight:
		return preflightInstall(ctx, effects.runtime, plan)
	case lifecycle.PhaseStaging:
		return stageInstallation(plan, effects.entropy)
	case lifecycle.PhaseLoadingImages:
		return loadInstallImages(ctx, effects.runtime, plan)
	case lifecycle.PhaseConfiguring:
		return configureInstallation(ctx, effects.runtime, plan)
	case lifecycle.PhaseMigrating:
		return migrateInstallation(ctx, effects.runtime, plan)
	case lifecycle.PhaseStarting:
		return startInstallation(ctx, effects.runtime, plan)
	case lifecycle.PhaseVerifying:
		_, err := effects.verifier.Verify(ctx, plan)
		return err
	default:
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("local-machine install phase is invalid"),
		)
	}
}

func (effects *Effects) RollbackInstall(
	ctx context.Context,
	plan platformcommand.InstallPlan,
) error {
	if effects == nil || effects.runtime == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine rollback is unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return rollbackInstallation(ctx, effects.runtime, plan)
}

func (effects *Effects) ApplyUpgradePhase(
	ctx context.Context,
	plan platformcommand.UpgradePlan,
	phase lifecycle.Phase,
) error {
	if effects == nil || effects.runtime == nil || effects.entropy == nil ||
		effects.verifier == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine upgrade effects are unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch phase {
	case lifecycle.PhasePreflight:
		return preflightUpgrade(ctx, effects.runtime, plan)
	case lifecycle.PhaseBackingUp:
		return effects.CreateBackup(ctx, platformcommand.BackupPlan{
			InstalledPlan: plan.Source, BackupID: plan.BackupID,
			CreatedAt: plan.CreatedAt,
		})
	case lifecycle.PhaseStaging:
		return stageUpgradeInstallation(plan, effects.entropy)
	case lifecycle.PhaseLoadingImages:
		return loadInstallImages(ctx, effects.runtime, plan.Target)
	case lifecycle.PhaseConfiguring:
		return configureUpgrade(ctx, effects.runtime, plan)
	case lifecycle.PhaseMigrating:
		return migrateUpgrade(ctx, effects.runtime, plan)
	case lifecycle.PhaseStarting:
		return startUpgrade(ctx, effects.runtime, plan)
	case lifecycle.PhaseVerifying:
		_, err := effects.verifier.Verify(ctx, plan.Target)
		return err
	default:
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("local-machine upgrade phase is invalid"),
		)
	}
}

func (effects *Effects) RollbackUpgrade(
	ctx context.Context,
	plan platformcommand.UpgradePlan,
) error {
	if effects == nil || effects.runtime == nil || effects.verifier == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine upgrade rollback is unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return rollbackUpgrade(ctx, effects.runtime, effects.verifier, plan)
}

func (effects *Effects) ApplyRollbackPhase(
	ctx context.Context,
	plan platformcommand.RollbackPlan,
	phase lifecycle.Phase,
) error {
	if effects == nil || effects.runtime == nil || effects.verifier == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine explicit rollback is unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch phase {
	case lifecycle.PhaseRollingBack:
		return prepareReleaseRollback(ctx, effects.runtime, plan)
	case lifecycle.PhaseStarting:
		return startPreviousRelease(ctx, effects.runtime, plan)
	case lifecycle.PhaseVerifying:
		return verifyPreviousRelease(ctx, effects.runtime, effects.verifier, plan)
	default:
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("local-machine rollback phase is invalid"),
		)
	}
}

func (effects *Effects) ApplyRecoveryPhase(
	ctx context.Context,
	plan platformcommand.RecoveryPlan,
	phase lifecycle.Phase,
) error {
	if effects == nil || effects.runtime == nil || effects.verifier == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine recovery effects are unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch phase {
	case lifecycle.PhaseRecovering:
		streaming, ok := effects.runtime.(streamingDockerRuntime)
		if !ok {
			return errors.Join(
				platformcommand.ErrEffectUnavailable,
				errors.New("local-machine recovery streaming is unavailable"),
			)
		}
		return recoverBackup(
			ctx, effects, effects.runtime, streaming, effects.projectInspector, effects.managedInventory, plan,
		)
	case lifecycle.PhaseStarting:
		current, target, _, err := authenticateRecoveryPlan(plan)
		if err != nil {
			return err
		}
		defer clear(current.TrustBytes)
		defer clear(target.TrustBytes)
		if err := effects.reopenAuthenticationRecovery(ctx, plan); err != nil {
			return err
		}
		return startInstallation(ctx, effects.runtime, target)
	case lifecycle.PhaseVerifying:
		return verifyRecoveredInstallation(
			ctx, effects.runtime, effects.verifier, effects.projectInspector, plan,
		)
	default:
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("local-machine recovery phase is invalid"),
		)
	}
}

// ObserveInstallation reads only authenticated installation-owned files and
// Docker provider state. It never invokes Compose convergence or migrations.
func (effects *Effects) ObserveInstallation(
	ctx context.Context,
	installed platformcommand.InstalledPlan,
) (bool, error) {
	ready, _, err := effects.observeInstalledPlatform(ctx, installed)
	return ready, err
}

func (effects *Effects) observeInstalledPlatform(ctx context.Context, installed platformcommand.InstalledPlan) (bool, release.Manifest, error) {
	if effects == nil || effects.runtime == nil || ctx == nil {
		return false, release.Manifest{}, errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine observation is unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return false, release.Manifest{}, err
	}
	plan, err := authenticateInstalledPlan(installed)
	if err != nil {
		return false, release.Manifest{}, errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(plan.TrustBytes)
	_, expectation, err := prepareAuthenticatedPlatformObservation(ctx, effects.runtime, plan)
	if err != nil {
		return false, release.Manifest{}, err
	}
	ready, err := observePlatformProject(ctx, effects.runtime, expectation)
	return ready, plan.Bundle.Manifest, err
}

// VerifyInstallation reauthenticates the current release, checks the exact
// healthy Compose topology, verifies schema compatibility without applying
// migrations, then runs the gateway and workload checks for its signed profile.
func (effects *Effects) VerifyInstallation(
	ctx context.Context,
	installed platformcommand.InstalledPlan,
) error {
	if effects == nil || effects.runtime == nil || effects.verifier == nil || ctx == nil {
		return errors.Join(
			platformcommand.ErrEffectUnavailable,
			errors.New("local-machine verification is unavailable"),
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	plan, err := authenticateInstalledPlan(installed)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(plan.TrustBytes)
	readinessWait := effects.readinessWait
	if readinessWait == nil {
		readinessWait = waitForPlatformReadiness
	}
	readinessTimeout := effects.readinessTimeout
	if readinessTimeout <= 0 {
		readinessTimeout = platformVerificationReadinessTimeout
	}
	readinessPoll := effects.readinessPoll
	if readinessPoll <= 0 {
		readinessPoll = platformVerificationReadinessPollInterval
	}
	installation, _, _, err := inspectStableReadyAuthenticatedPlatform(
		ctx, effects.runtime, plan, readinessWait, readinessTimeout, readinessPoll,
	)
	if err != nil {
		return err
	}
	if err := verifyInstallationMigrations(
		ctx, effects.runtime, plan, installation,
	); err != nil {
		return err
	}
	_, err = effects.verifier.Verify(ctx, plan)
	return err
}

var _ platformcommand.Effects = (*Effects)(nil)
