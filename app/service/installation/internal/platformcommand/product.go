package platformcommand

import (
	"context"
	"errors"

	"github.com/xiak/matrix/app/service/installation/internal/cli"
	"github.com/xiak/matrix/app/service/installation/internal/journal"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

// ProductDeployment keeps the persisted authority separate from processes.
// An existing authority is verified, never recreated as an empty database.
type ProductDeployment struct {
	Bindings          []lifecycle.ProductBinding
	RuntimeDigest     string
	Retiring          string
	ExistingAuthority bool
	SuspendAccess     bool
}

// ProductEffects owns only authenticated host inputs and external effects.
// The use case owns serialization, commit, publication and compensation.
type ProductEffects interface {
	ProductHost(InstalledPlan) (InstallPlan, error)
	StageProduct(InstallPlan, release.VerifiedBundle, []byte) error
	ProjectProducts(InstallPlan, lifecycle.ProductInventory) error
	ReconcileProducts(context.Context, InstallPlan, ProductDeployment) error
}

// A control-plane replacement owns the lifetime of its network, never the
// product database or the tenant instances. Use the sealed bindings for both
// sides of the handoff and keep the platform command resumable on interruption.
func (backend *Backend) maintainProductAccess(ctx context.Context, host InstalledPlan, inventory lifecycle.ProductInventory, suspend bool) error {
	if len(inventory.Bindings) == 0 {
		return nil
	}
	effects, ok := backend.effects.(ProductEffects)
	if !ok {
		return ErrEffectOutcomeUnknown
	}
	plan, err := effects.ProductHost(host)
	if err != nil {
		return errors.Join(ErrEffectOutcomeUnknown, err)
	}
	defer clear(plan.TrustBytes)
	if err := effects.ReconcileProducts(ctx, plan, ProductDeployment{
		Bindings: inventory.Bindings, RuntimeDigest: inventory.Bindings[0].Current.RuntimeDigest,
		ExistingAuthority: true, SuspendAccess: suspend,
	}); err != nil {
		return errors.Join(ErrEffectOutcomeUnknown, err)
	}
	return nil
}

func acceptsProductAuthority(state lifecycle.Journal, target release.Manifest) bool {
	inventory := state.Inventory()
	return len(inventory.Bindings) == 0 && len(inventory.Retained) == 0 ||
		target.Kind == release.ControlPlaneManifestKind && topology.SupportsCandidateContract(target)
}

func (backend *Backend) RunProduct(ctx context.Context, req cli.ProductRequest) (result lifecycle.ProductInventory, returnErr error) {
	session, err := journal.AcquireExisting(ctx, req.Root)
	if err != nil {
		return result, acquireFault(err)
	}
	defer func() {
		if closeErr := session.Close(); closeErr != nil && returnErr == nil {
			returnErr = fault(cli.FaultInternal, "INSTALLATION_LOCK_RELEASE_FAILED")
		}
	}()
	state, err := readPlatformJournal(session)
	if err != nil {
		return result, fault(cli.FaultVerification, "INSTALLATION_STATE_INVALID")
	}
	if req.Action == "STATUS" {
		return state.Inventory(), nil
	}
	effects, ok := backend.effects.(ProductEffects)
	if !ok || state.CurrentReleaseID == "" {
		return result, fault(cli.FaultPrecondition, "PRODUCT_HOST_UNAVAILABLE")
	}
	plan, err := effects.ProductHost(installedPlan(session.Root(), state))
	if err != nil || plan.Bundle.Manifest.Kind != release.ControlPlaneManifestKind || !topology.SupportsCandidateContract(plan.Bundle.Manifest) {
		return result, fault(cli.FaultPrecondition, "PRODUCT_HOST_UNSUPPORTED")
	}
	defer clear(plan.TrustBytes)
	change := lifecycle.ProductChange{ProductID: req.ProductID, Action: req.Action, ExpectedGeneration: req.Generation}
	var engine, runtime release.VerifiedBundle
	var trustBytes []byte
	if req.Action == lifecycle.InstallProduct || req.Action == lifecycle.UpgradeProduct {
		key, trust, err := release.ReadTrustRootFile(req.TrustKey)
		if err != nil {
			return result, fault(cli.FaultVerification, "PRODUCT_TRUST_INVALID")
		}
		trustBytes = key
		defer clear(trustBytes)
		engine, err = release.VerifyServiceDirectory(req.Bundle, key, release.ProductID(req.ProductID))
		if err != nil {
			return result, fault(cli.FaultVerification, "PRODUCT_BUNDLE_INVALID")
		}
		current, _ := state.Inventory().Binding(req.ProductID)
		runtimeDigest := current.Current.RuntimeDigest
		if req.Action == lifecycle.InstallProduct {
			runtime, err = release.VerifyServiceDirectory(req.RuntimeBundle, plan.TrustBytes, release.ProductApplicationPaaS)
			if err != nil {
				return result, fault(cli.FaultVerification, "PRODUCT_EXECUTION_INVALID")
			}
			runtimeDigest = runtime.ManifestSHA256
		}
		change.Candidate = &lifecycle.ProductPackage{Release: engine.Manifest.Release, Digest: engine.ManifestSHA256, Signer: trust.PublicKeyFingerprint, RuntimeDigest: runtimeDigest}
	}
	pending, replay, err := lifecycle.BeginProductChange(state, change)
	if err != nil {
		return result, lifecycleFault(err)
	}
	publish := func(j lifecycle.Journal) (lifecycle.ProductInventory, error) {
		committed := j.Inventory()
		if err := effects.ProjectProducts(plan, committed); err != nil {
			return result, fault(cli.FaultUnavailable, "PRODUCT_DIRECTORY_PENDING")
		}
		if committed.Last != nil && committed.Last.Outcome == lifecycle.OutcomeRolledBack {
			return result, fault(cli.FaultVerification, "PRODUCT_CHANGE_ROLLED_BACK")
		}
		return committed, nil
	}
	if replay == lifecycle.ReplayCompleted {
		return publish(state)
	}
	if runtime.Root != "" && effects.StageProduct(plan, runtime, plan.TrustBytes) != nil {
		return result, fault(cli.FaultVerification, "PRODUCT_EXECUTION_STAGING_FAILED")
	}
	if engine.Root != "" && effects.StageProduct(plan, engine, trustBytes) != nil {
		return result, fault(cli.FaultVerification, "PRODUCT_STAGING_FAILED")
	}
	if replay == lifecycle.ReplayNone {
		if err := session.Write(pending); err != nil {
			return result, stateWriteFault(err)
		}
	}
	inventory := pending.Inventory()
	if err := effects.ProjectProducts(plan, inventory); err != nil {
		return result, fault(cli.FaultUnavailable, "PRODUCT_FENCE_PENDING")
	}
	proposed, err := inventory.ProposedBindings()
	if err != nil {
		return result, lifecycleFault(err)
	}
	retire := ""
	if req.Action == lifecycle.UninstallProduct {
		retire = req.ProductID
	}
	adapter := ""
	if len(inventory.Bindings) > 0 {
		adapter = inventory.Bindings[0].Current.RuntimeDigest
	} else if len(proposed) > 0 {
		adapter = proposed[0].Current.RuntimeDigest
	}
	target := ProductDeployment{Bindings: proposed, RuntimeDigest: adapter, Retiring: retire, ExistingAuthority: len(inventory.Bindings) > 0 || len(inventory.Retained) > 0}
	outcome := lifecycle.OutcomeSucceeded
	if err := effects.ReconcileProducts(ctx, plan, target); err != nil {
		if ctx.Err() != nil || errors.Is(err, ErrEffectOutcomeUnknown) {
			return result, fault(cli.FaultUnavailable, "PRODUCT_RECONCILIATION_PENDING")
		}
		target.Bindings = inventory.Bindings
		target.Retiring = ""
		if err := effects.ReconcileProducts(ctx, plan, target); err != nil {
			return result, fault(cli.FaultUnavailable, "PRODUCT_RESTORATION_PENDING")
		}
		outcome = lifecycle.OutcomeRolledBack
	}
	committed, err := lifecycle.FinishProductChange(pending, change, outcome)
	if err != nil {
		return result, lifecycleFault(err)
	}
	if err := session.Write(committed); err != nil {
		return result, stateWriteFault(err)
	}
	return publish(committed)
}
