package platformcommand

import (
	"bytes"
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
	// Native applications each own a project. The other products share one adapter.
	Application       string
	Predecessor       *lifecycle.ProductPackage
	Bindings          []lifecycle.ProductBinding
	RuntimeDigest     string
	Retiring          string
	ExistingAuthority bool
	SuspendAccess     bool
}

// deployment projects one execution boundary, including the departing
// package on removal or compensation of the very first admission.
func deployment(id string, prior lifecycle.ProductInventory, next []lifecycle.ProductBinding) ProductDeployment {
	var target ProductDeployment
	if lifecycle.OwnsRuntime(id) {
		target.Application = id
		if old, ok := prior.Binding(id); ok {
			target.Predecessor = &old.Current
		} else if retained, ok := prior.Retained[id]; ok {
			target.Predecessor = &retained
		}
		target.ExistingAuthority = target.Predecessor != nil
		for _, b := range next {
			if b.ID == id {
				target.Bindings = []lifecycle.ProductBinding{b}
				break
			}
		}
		return target
	}
	for _, b := range prior.Bindings {
		if !lifecycle.OwnsRuntime(b.ID) {
			target.ExistingAuthority, target.RuntimeDigest = true, b.Current.RuntimeDigest
			break
		}
	}
	for key, pkg := range prior.Retained {
		if !lifecycle.OwnsRuntime(key) {
			target.ExistingAuthority, target.RuntimeDigest = true, pkg.RuntimeDigest
			break
		}
	}
	for _, b := range next {
		if !lifecycle.OwnsRuntime(b.ID) {
			target.RuntimeDigest = b.Current.RuntimeDigest
			target.Bindings = append(target.Bindings, b)
		}
	}
	return target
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
	plan.CommandStartedAt = canonicalNow(backend.now())
	managed := false
	for _, b := range inventory.Bindings {
		if !lifecycle.OwnsRuntime(b.ID) {
			if managed {
				continue
			}
			managed = true
		}
		target := deployment(b.ID, inventory, inventory.Bindings)
		target.SuspendAccess = suspend
		if err := effects.ReconcileProducts(ctx, plan, target); err != nil {
			return errors.Join(ErrEffectOutcomeUnknown, err)
		}
	}
	return nil
}

func acceptsProductAuthority(state lifecycle.Journal, target release.Manifest) bool {
	inventory := state.Inventory()
	if len(inventory.Bindings) == 0 && len(inventory.Retained) == 0 {
		return true
	}
	if !topology.SupportsManagedServices(target) {
		return false
	}
	if topology.SupportsApplicationGateway(target) {
		return true
	}
	for _, b := range inventory.Bindings {
		if lifecycle.OwnsRuntime(b.ID) {
			return false
		}
	}
	for id := range inventory.Retained {
		if lifecycle.OwnsRuntime(id) {
			return false
		}
	}
	return true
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
	if err != nil || !topology.SupportsManagedServices(plan.Bundle.Manifest) ||
		(lifecycle.OwnsRuntime(req.ProductID) && !topology.SupportsApplicationGateway(plan.Bundle.Manifest)) {
		return result, fault(cli.FaultPrecondition, "PRODUCT_HOST_UNSUPPORTED")
	}
	defer clear(plan.TrustBytes)
	plan.CommandStartedAt = canonicalNow(backend.now())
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
		if lifecycle.OwnsRuntime(req.ProductID) {
			// These packages contain privileged executable services. A supplier
			// trusted to deliver a tenant image cannot replace a host process.
			if req.RuntimeBundle != "" || !bytes.Equal(plan.TrustBytes, key) {
				return result, fault(cli.FaultVerification, "PRODUCT_EXECUTION_INVALID")
			}
		} else if req.Action == lifecycle.InstallProduct {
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
	target := deployment(req.ProductID, inventory, proposed)
	target.Retiring = retire
	outcome := lifecycle.OutcomeSucceeded
	if err := effects.ReconcileProducts(ctx, plan, target); err != nil {
		if ctx.Err() != nil || errors.Is(err, ErrEffectOutcomeUnknown) {
			return result, fault(cli.FaultUnavailable, "PRODUCT_RECONCILIATION_PENDING")
		}
		restore := deployment(req.ProductID, inventory, inventory.Bindings)
		if len(target.Bindings) > 0 {
			if target.Application != "" {
				restore.Predecessor = &target.Bindings[0].Current
			}
			restore.RuntimeDigest = target.RuntimeDigest
		}
		if err := effects.ReconcileProducts(ctx, plan, restore); err != nil {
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
