package platformcommand

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	installationv1 "github.com/xiak/matrix/api/adapter/installation/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/installation/internal/cli"
	"github.com/xiak/matrix/app/service/installation/internal/journal"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/internal/releasetest"
	"github.com/xiak/matrix/app/service/installation/release"
)

func TestControlPlaneCannotReplaceCombinedInstallationWithoutHandoff(t *testing.T) {
	control := releasetest.ControlPlaneManifest()
	combined := releasetest.DevOpsManifest()
	if AdmitsLifecycleDatabasePair(combined, control) || AdmitsLifecycleDatabasePair(control, combined) ||
		SupportsRecoveryTarget(combined, control) || SupportsRecoveryTarget(control, combined) ||
		retainsProductInventory(combined, control) {
		t.Fatal("control-plane replacement would orphan installed tenant services")
	}
	// Matching numeric schemas alone cannot authorize a transfer of ownership.
	control.Database = combined.Database
	if AdmitsLifecycleDatabasePair(combined, control) {
		t.Fatal("schema equality bypassed product custody")
	}
}

func TestSignedControlPlaneLifecycleKeepsIdentityAcrossReleaseChanges(t *testing.T) {
	fixtures, err := releasetest.WriteControlPlaneSequence(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []lifecycle.Action{lifecycle.ActionRollback, lifecycle.ActionRecover} {
		t.Run(string(action), func(t *testing.T) {
			ctx := context.Background()
			effects := &installEffects{observeReady: true}
			backend := newTestBackend(t, effects)
			root := filepath.Join(t.TempDir(), "matrix")
			initial, err := backend.Run(ctx, installRequest(root, fixtures[0]))
			if err != nil || !initial.Changed {
				t.Fatal("install control plane", err)
			}
			materializeInstalledRelease(t, root, fixtures[0])
			if replay, err := backend.Run(ctx, installRequest(root, fixtures[0])); err != nil || replay.Changed {
				t.Fatal("replay control plane", err)
			}
			id := readJournal(t, root).InstallationID
			upgraded, err := backend.Run(ctx, upgradeRequest(root, fixtures[1]))
			if err != nil || upgraded.BackupID == "" || upgraded.PreviousID != initial.ReleaseID {
				t.Fatal("upgrade control plane", err)
			}
			materializeInstalledRelease(t, root, fixtures[1])
			request := cli.Request{Action: action, Root: root}
			if action == lifecycle.ActionRecover {
				request.BackupID = upgraded.BackupID
				effects.recoverySource = RecoverySource{
					InstallationID: id, BackupID: upgraded.BackupID,
					BackupDigest:      "sha256:" + strings.Repeat("e", 64),
					TOTPCustodyDigest: "sha256:" + strings.Repeat("c", 64),
					ReleaseID:         initial.ReleaseID, ReleaseDigest: fixtures[0].ManifestDigest,
					Database: fixtures[0].Manifest.Database,
				}
				_, err := backend.Run(ctx, request)
				assertFault(t, err, cli.FaultVerification, "RECOVERY_SOURCE_INVALID")
				effects.recoverySource.AuthenticationStateDigest = "sha256:" + strings.Repeat("d", 64)
			}
			result, err := backend.Run(ctx, request)
			if err != nil || !result.Changed || result.ReleaseID != initial.ReleaseID {
				t.Fatalf("restore control plane predecessor: %#v / %v", result, err)
			}
			state := readJournal(t, root)
			if state.Active != nil || state.CurrentReleaseDigest != fixtures[0].ManifestDigest || state.InstallationID != id {
				t.Fatal("control plane changed installation identity or lost its pinned release")
			}
		})
	}
}

type mixedProductEffects struct {
	*productEffects
	applied []ProductDeployment
}

func (e *mixedProductEffects) ReconcileProducts(_ context.Context, plan InstallPlan, target ProductDeployment) error {
	if plan.CommandStartedAt.IsZero() || plan.CommandStartedAt != plan.CommandStartedAt.UTC().Truncate(time.Microsecond) {
		return ErrEffectVerification
	}
	e.applied = append(e.applied, target)
	return nil
}

func TestExecutableProductsRequireHostApprovalAndKeepSeparateAuthorities(t *testing.T) {
	f, err := releasetest.WriteProductAdmission(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := release.ReadTrustRootFile(f[0].TrustPath)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "matrix")
	e := &mixedProductEffects{productEffects: &productEffects{installEffects: &installEffects{observeReady: true}, plan: InstallPlan{Root: root, TrustBytes: key, Bundle: release.VerifiedBundle{Manifest: f[0].Manifest}}}}
	backend := newTestBackend(t, e)
	ctx := context.Background()
	if _, err := backend.Run(ctx, installRequest(root, f[0])); err != nil {
		t.Fatal(err)
	}
	change := func(index int, action lifecycle.ProductAction, valid bool) ProductDeployment {
		t.Helper()
		id := string(f[index].Manifest.Products[0].ID)
		req := cli.ProductRequest{Root: root, ProductID: id, Action: action, Generation: readJournal(t, root).Inventory().Generation}
		if action == lifecycle.InstallProduct {
			req.Bundle = f[index].Root
			req.TrustKey = f[index].TrustPath
			if id == "redis" {
				req.RuntimeBundle = f[1].Root
			}
		}
		n := len(e.applied)
		_, err := backend.RunProduct(ctx, req)
		if !valid {
			if err == nil || len(e.applied) != n || readJournal(t, root).Inventory().Generation != req.Generation {
				t.Fatal("supplier executed privileged package", id)
			}
			return ProductDeployment{}
		}
		if err != nil || len(e.applied) != n+1 {
			t.Fatalf("execute %s %s: %v", id, action, err)
		}
		a := e.applied[n]
		if action == lifecycle.UninstallProduct {
			if len(a.Bindings) != 0 || a.Retiring != id || a.Predecessor == nil {
				t.Fatal("missing retiring application")
			}
		} else if len(a.Bindings) != 1 || a.Bindings[0].ID != id {
			t.Fatal("unrelated binding restarted", id)
		}
		if (id == "redis") != (a.Application == "" && a.RuntimeDigest != "") {
			t.Fatal("wrong runtime boundary", id)
		}
		return a
	}
	change(6, lifecycle.InstallProduct, false)
	change(7, lifecycle.InstallProduct, false)
	for _, index := range []int{1, 2, 5} {
		if change(index, lifecycle.InstallProduct, true).ExistingAuthority {
			t.Fatal("inherited unrelated database")
		}
	}
	change(1, lifecycle.CloseSales, true)
	change(1, lifecycle.UninstallProduct, true)
	recovered := change(1, lifecycle.InstallProduct, true)
	if !recovered.ExistingAuthority || !recovered.Bindings[0].SalesClosed {
		t.Fatal("lost application custody")
	}
	start := len(e.applied)
	if err := backend.maintainProductAccess(ctx, installedPlan(root, readJournal(t, root)), e.publication, true); err != nil {
		t.Fatal(err)
	}
	if len(e.applied) != start+3 {
		t.Fatal("incomplete platform handoff")
	}
	for _, a := range e.applied[start:] {
		if !a.SuspendAccess || !a.ExistingAuthority || len(a.Bindings) != 1 {
			t.Fatal("invalid handoff")
		}
	}
}

type productEffects struct {
	*installEffects
	plan                                 InstallPlan
	publication                          lifecycle.ProductInventory
	executions                           int
	failCommit, failRestore, failUpgrade bool
	suspended, failResume                bool
	activeHost                           string
}

func (p *productEffects) ProductHost(host InstalledPlan) (InstallPlan, error) {
	plan := p.plan
	plan.Bundle.Manifest.Release.ID = host.ReleaseID
	plan.TrustBytes = slices.Clone(plan.TrustBytes)
	return plan, nil
}
func (p *productEffects) StageProduct(plan InstallPlan, bundle release.VerifiedBundle, key []byte) error {
	_, err := release.StageServiceDirectory(bundle, key, filepath.Join(plan.Root, strings.TrimPrefix(bundle.ManifestSHA256, "sha256:")), bundle.Manifest.Products[0].ID)
	return err
}
func (p *productEffects) ProjectProducts(_ InstallPlan, i lifecycle.ProductInventory) error {
	if p.failCommit && i.Pending == nil {
		return ErrEffectUnavailable
	}
	p.publication = i
	return nil
}
func (p *productEffects) ReconcileProducts(_ context.Context, plan InstallPlan, target ProductDeployment) error {
	next, adapter, retiring := target.Bindings, target.RuntimeDigest, target.Retiring
	p.executions++
	if p.publication.Pending == nil && target.ExistingAuthority && reflect.DeepEqual(p.publication.Bindings, next) && len(next) > 0 && next[0].Current.RuntimeDigest == adapter {
		if !target.SuspendAccess && p.failResume {
			return ErrEffectUnavailable
		}
		p.activeHost = plan.Bundle.Manifest.Release.ID
		p.suspended = target.SuspendAccess
		return nil
	}
	if p.publication.Pending == nil || adapter == "" {
		return ErrEffectOutcomeUnknown
	}
	if retiring != "" {
		return ErrEffectVerification
	}
	if len(next) == 1 && ((next[0].Previous != nil && p.failUpgrade) || (next[0].Previous == nil && p.failRestore)) {
		return ErrEffectVerification
	}
	return nil
}

func TestSignedServiceAdmissionResumesCompensationAndPublication(t *testing.T) {
	f, err := releasetest.WriteProductAdmission(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := release.ReadTrustRootFile(f[0].TrustPath)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "matrix")
	effects := &productEffects{installEffects: &installEffects{observeReady: true}, plan: InstallPlan{Root: root, TrustBytes: key, Bundle: release.VerifiedBundle{Manifest: f[0].Manifest}}}
	backend := newTestBackend(t, effects)
	ctx := context.Background()
	if _, err := backend.Run(ctx, installRequest(root, f[0])); err != nil {
		t.Fatal(err)
	}
	initial := cli.ProductRequest{Root: root, ProductID: "redis", Action: lifecycle.InstallProduct, Bundle: f[2].Root, TrustKey: f[2].TrustPath, RuntimeBundle: f[1].Root}
	invalid := initial
	invalid.TrustKey = f[0].TrustPath
	if _, err := backend.RunProduct(ctx, invalid); err == nil || readJournal(t, root).Products != nil {
		t.Fatal("invalid signer admitted")
	}
	effects.failCommit = true
	if _, err := backend.RunProduct(ctx, initial); err == nil || readJournal(t, root).Inventory().Generation != 1 || effects.publication.Pending == nil {
		t.Fatal("publication interrupt was not fenced", err)
	}
	effects.failCommit = false
	current, err := backend.RunProduct(ctx, initial)
	if err != nil || current.Generation != 1 || effects.executions != 1 || effects.publication.Pending != nil {
		t.Fatal("publication replay", err)
	}
	next := initial
	next.RuntimeBundle = ""
	next.Action = lifecycle.UpgradeProduct
	next.Bundle = f[3].Root
	if _, err := backend.RunProduct(ctx, next); err == nil || effects.executions != 1 {
		t.Fatal("stale generation executed")
	}
	next.Generation = 1
	effects.failUpgrade, effects.failRestore = true, true
	if _, err := backend.RunProduct(ctx, next); err == nil || readJournal(t, root).Inventory().Pending == nil {
		t.Fatal("unverified restoration released the lock", err)
	}
	effects.failRestore = false
	if _, err := backend.RunProduct(ctx, next); err == nil {
		t.Fatal("failed upgrade reported success")
	}
	restored := readJournal(t, root).Inventory()
	if restored.Pending != nil || restored.Generation != 2 || restored.Last.Outcome != lifecycle.OutcomeRolledBack || restored.Bindings[0].Current.Digest != f[2].ManifestDigest {
		t.Fatal("restoration receipt", restored)
	}
	effects.failUpgrade = false
	next.Generation = 2
	if upgraded, err := backend.RunProduct(ctx, next); err != nil || upgraded.Generation != 3 || upgraded.Bindings[0].Previous == nil {
		t.Fatal("retry failed", err)
	}
	if err := os.WriteFile(filepath.Join(f[3].Root, "images", "redis.tar"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.RunProduct(ctx, next); err == nil {
		t.Fatal("replay accepted modified bytes")
	}
}

func TestPlatformReplacementPreservesCommittedProductsAcrossResumeAndCompensation(t *testing.T) {
	f, err := releasetest.WriteProductAdmission(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := release.ReadTrustRootFile(f[0].TrustPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, compensate := range []bool{false, true} {
		root := filepath.Join(t.TempDir(), "matrix")
		effects := &productEffects{installEffects: &installEffects{observeReady: true}, plan: InstallPlan{Root: root, TrustBytes: key, Bundle: release.VerifiedBundle{Manifest: f[0].Manifest}}}
		backend := newTestBackend(t, effects)
		ctx := context.Background()
		if _, err := backend.Run(ctx, installRequest(root, f[0])); err != nil {
			t.Fatal(err)
		}
		materializeInstalledRelease(t, root, f[0])
		inventory, err := backend.RunProduct(ctx, cli.ProductRequest{Root: root, ProductID: "redis", Action: lifecycle.InstallProduct, Bundle: f[2].Root, TrustKey: f[2].TrustPath, RuntimeBundle: f[1].Root})
		if err != nil {
			t.Fatal(err)
		}
		if acceptsProductAuthority(readJournal(t, root), f[1].Manifest) {
			t.Fatal("active products admitted an incompatible host")
		}
		request := upgradeRequest(root, f[4])
		want := f[4].Manifest.Release.ID
		if compensate {
			want = f[0].Manifest.Release.ID
			effects.upgradeFailPhase = lifecycle.PhaseVerifying
			effects.upgradeFailErr = ErrEffectVerification
		}
		effects.failResume = true
		if _, err := backend.Run(ctx, request); err == nil || !effects.suspended || readJournal(t, root).Active == nil {
			t.Fatal("an unconfirmed product handoff was committed", err)
		}
		effects.failResume = false
		_, err = backend.Run(ctx, request)
		journal := readJournal(t, root)
		if (err != nil) != compensate || effects.suspended || effects.activeHost != want || journal.Active != nil ||
			journal.CurrentReleaseID != want || !reflect.DeepEqual(journal.Inventory(), inventory) {
			t.Fatal("product authority changed or access stayed suspended", err)
		}
	}
}

func TestServiceTransitionsProtectExistingCapabilities(t *testing.T) {
	combined := release.Manifest{Products: []release.Product{release.ApplicationPaaSProduct("v0.1.0"), release.DevOpsProduct("v0.1.0")}}
	target := release.Manifest{Products: []release.Product{release.ApplicationHostingProduct("v0.2.0"), release.DevOpsProduct("v0.2.0")}}
	for _, binding := range combined.ManagedBindings() {
		service, ok := release.ManagedProduct(release.ProductID(binding.ID), "v0.2.0", binding.ID == "mysql")
		if !ok {
			t.Fatalf("cannot hand off %s", binding.ID)
		}
		target.Products = append(target.Products, service)
	}
	if len(target.Products) != 9 || !retainsProductInventory(combined, target) || !retainsProductInventory(target, combined) {
		t.Fatal("full handoff or rollback rejected")
	}
	for i, p := range target.Products {
		incomplete := target
		incomplete.Products = slices.Delete(slices.Clone(target.Products), i, i+1)
		if retainsProductInventory(combined, incomplete) || retainsProductInventory(target, incomplete) || SupportsRecoveryTarget(target, incomplete) {
			t.Fatalf("loss of %s accepted", p.ID)
		}
	}
}

func TestInstallCommitsPinnedReleaseOnlyAfterEffectsAndReplays(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	request := installRequest(root, fixture)

	result, err := backend.Run(context.Background(), request)
	if err != nil {
		t.Fatalf("install release: %v", err)
	}
	if result.State != "READY" || result.ReleaseID != fixture.Manifest.Release.ID ||
		!result.Changed || result.CorrelationID == "" {
		t.Fatalf("install result = %#v", result)
	}
	for _, phase := range effectingInstallPhases() {
		if effects.calls[phase] != 1 {
			t.Fatalf("phase %s calls = %d, want one", phase, effects.calls[phase])
		}
	}
	state := readJournal(t, root)
	if state.CurrentReleaseID != fixture.Manifest.Release.ID ||
		state.CurrentReleaseDigest != fixture.ManifestDigest ||
		state.NorthboundOrigin != request.NorthboundOrigin ||
		state.ReleaseTrust.KeyID != fixture.Trust.KeyID ||
		state.ReleaseTrust.Fingerprint != fixture.Trust.PublicKeyFingerprint ||
		state.Active != nil || state.Last == nil ||
		state.Last.Outcome != lifecycle.OutcomeSucceeded {
		t.Fatalf("committed journal = %#v", state)
	}

	replayed, err := backend.Run(context.Background(), request)
	if err != nil {
		t.Fatalf("replay installed release: %v", err)
	}
	if replayed.Changed || replayed.ReleaseID != result.ReleaseID ||
		replayed.CorrelationID != result.CorrelationID {
		t.Fatalf("replayed result = %#v", replayed)
	}
	for _, phase := range effectingInstallPhases() {
		if effects.calls[phase] != 1 {
			t.Fatalf("replay repeated phase %s", phase)
		}
	}
	changedOrigin := request
	changedOrigin.NorthboundOrigin = "http://other.example.test:8080"
	_, err = backend.Run(context.Background(), changedOrigin)
	assertFault(t, err, cli.FaultConflict, "NORTHBOUND_ORIGIN_CONFLICT")
}

func TestInstallRejectsUnsupportedNorthboundOriginBeforeState(t *testing.T) {
	fixture := writeReleaseFixture(t)
	backend := newTestBackend(t, &installEffects{})
	for _, origin := range []string{"", "https://matrix.example.test:0", "http://matrix.example.test:8443", "http://MATRIX.example.test:8080"} {
		root := filepath.Join(t.TempDir(), "matrix")
		request := installRequest(root, fixture)
		request.NorthboundOrigin = origin
		_, err := backend.Run(context.Background(), request)
		assertFault(t, err, cli.FaultInvalidArgument, "NORTHBOUND_ORIGIN_INVALID")
		if _, statErr := os.Stat(root); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("invalid origin %q changed installation state", origin)
		}
	}
}

func TestHTTPSInstallSealsOriginAndReplaysCanonicalInput(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	request := installRequest(root, fixture)
	request.NorthboundOrigin = "https://matrix.example.test"
	if _, err := backend.Run(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	state := readJournal(t, root)
	if state.NorthboundOrigin != "https://matrix.example.test:443" {
		t.Fatal("public origin was not sealed canonically")
	}
	for _, plan := range []InstalledPlan{installedPlan(root, state), previousInstalledPlan(root, state)} {
		if plan.Listener != "127.0.0.1" || plan.NorthboundOrigin != state.NorthboundOrigin {
			t.Fatal("lifecycle lost loopback ingress")
		}
	}
	request.NorthboundOrigin += ":443"
	result, err := backend.Run(context.Background(), request)
	if err != nil || result.Changed {
		t.Fatalf("canonical replay changed installation: %v", err)
	}
	request.NorthboundOrigin = "https://other.example.test"
	_, err = backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultConflict, "NORTHBOUND_ORIGIN_CONFLICT")
}

func TestInstallResumesUnknownEffectWithTheSameDurableCommand(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{
		failPhase: lifecycle.PhaseLoadingImages,
		failErr:   ErrEffectOutcomeUnknown,
		failOnce:  true,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	request := installRequest(root, fixture)

	_, err := backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	interrupted := readJournal(t, root)
	if interrupted.Active == nil || interrupted.Active.Phase != lifecycle.PhaseLoadingImages {
		t.Fatalf("interrupted journal = %#v", interrupted)
	}
	commandID := interrupted.Active.Command.ID
	installationID := interrupted.InstallationID

	result, err := backend.Run(context.Background(), request)
	if err != nil {
		t.Fatalf("resume install: %v", err)
	}
	if result.CorrelationID != commandID || !result.Changed {
		t.Fatalf("resumed result = %#v", result)
	}
	completed := readJournal(t, root)
	if completed.InstallationID != installationID || completed.CurrentReleaseID != result.ReleaseID {
		t.Fatalf("resumed journal = %#v", completed)
	}
	if effects.calls[lifecycle.PhasePreflight] != 1 ||
		effects.calls[lifecycle.PhaseStaging] != 1 ||
		effects.calls[lifecycle.PhaseLoadingImages] != 2 || effects.rollbackCalls != 0 {
		t.Fatalf("resume effect counts = %#v / rollback=%d", effects.calls, effects.rollbackCalls)
	}
}

func TestInstallRollsBackDefinitiveFailureAndPermitsANewAttempt(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{
		failPhase: lifecycle.PhaseStarting,
		failErr:   ErrEffectVerification,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	request := installRequest(root, fixture)

	_, err := backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultVerification, "START_VERIFICATION_FAILED")
	failed := readJournal(t, root)
	if failed.CurrentReleaseID != "" || failed.Active != nil || failed.Last == nil ||
		failed.Last.Outcome != lifecycle.OutcomeRolledBack || effects.rollbackCalls != 1 {
		t.Fatalf("rolled-back install = %#v / rollback=%d", failed, effects.rollbackCalls)
	}
	failedCommandID := failed.Last.Command.ID

	effects.failErr = nil
	result, err := backend.Run(context.Background(), request)
	if err != nil {
		t.Fatalf("retry failed install: %v", err)
	}
	if !result.Changed || result.CorrelationID == failedCommandID {
		t.Fatalf("retry result = %#v", result)
	}
	completed := readJournal(t, root)
	if completed.CurrentReleaseDigest != fixture.ManifestDigest ||
		completed.Last == nil || completed.Last.Outcome != lifecycle.OutcomeSucceeded {
		t.Fatalf("retried journal = %#v", completed)
	}
}

func TestInstallKeepsRollbackActiveWhileItsDependencyIsUnavailable(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{
		failPhase:        lifecycle.PhaseStarting,
		failErr:          ErrEffectVerification,
		rollbackErr:      ErrEffectUnavailable,
		rollbackFailOnce: true,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	request := installRequest(root, fixture)

	_, err := backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultUnavailable, "ROLLBACK_DEPENDENCY_UNAVAILABLE")
	interrupted := readJournal(t, root)
	if interrupted.Active == nil || interrupted.Active.Phase != lifecycle.PhaseRollingBack ||
		interrupted.CurrentReleaseID != "" {
		t.Fatalf("unavailable rollback journal = %#v", interrupted)
	}

	_, err = backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultVerification, "START_VERIFICATION_FAILED")
	completed := readJournal(t, root)
	if completed.Active != nil || completed.Last == nil ||
		completed.Last.Outcome != lifecycle.OutcomeRolledBack || effects.rollbackCalls != 2 {
		t.Fatalf("resumed rollback journal = %#v / calls=%d", completed, effects.rollbackCalls)
	}
}

func TestInstallRejectsAValidBundleFromAnotherTrustRoot(t *testing.T) {
	first := writeReleaseFixture(t)
	second := writeReleaseFixture(t)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(context.Background(), installRequest(root, first)); err != nil {
		t.Fatalf("install first release: %v", err)
	}

	_, err := backend.Run(context.Background(), installRequest(root, second))
	assertFault(t, err, cli.FaultConflict, "RELEASE_TRUST_CONFLICT")
}

func TestInstalledSecurityMailConfigurationCannotBeSubstituted(t *testing.T) {
	fixtures := writeReleaseSequence(t, 2)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	install := installRequest(root, fixtures[0])
	if _, err := backend.Run(context.Background(), install); err != nil {
		t.Fatalf("install security-mail fixture: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	before := readJournal(t, root)
	effects.securityMailHost = "smtp-replacement.matrix.test"

	_, err := backend.Run(context.Background(), install)
	assertFault(t, err, cli.FaultConflict, "SECURITY_MAIL_CONFIGURATION_CONFLICT")
	if !reflect.DeepEqual(readJournal(t, root), before) {
		t.Fatal("rejected install replay changed the journal")
	}
	_, err = backend.Run(context.Background(), upgradeRequest(root, fixtures[1]))
	assertFault(t, err, cli.FaultConflict, "SECURITY_MAIL_CONFIGURATION_CONFLICT")
	if !reflect.DeepEqual(readJournal(t, root), before) || len(effects.upgradeCalls) != 0 {
		t.Fatal("rejected upgrade changed state or reached lifecycle effects")
	}
}

func TestUpgradeBindsImmediatePredecessorAndBackupBeforePublishing(t *testing.T) {
	fixtures := writeReleaseSequence(t, 2)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixtures[0]),
	); err != nil {
		t.Fatalf("install upgrade source: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])

	result, err := backend.Run(context.Background(), upgradeRequest(root, fixtures[1]))
	if err != nil || result.ReleaseID != fixtures[1].Manifest.Release.ID ||
		result.PreviousID != fixtures[0].Manifest.Release.ID ||
		!result.Changed || result.BackupID == "" {
		t.Fatalf("upgrade result = %#v / %v", result, err)
	}
	wantPhases := []lifecycle.Phase{
		lifecycle.PhasePreflight, lifecycle.PhaseBackingUp, lifecycle.PhaseStaging,
		lifecycle.PhaseLoadingImages, lifecycle.PhaseConfiguring,
		lifecycle.PhaseMigrating, lifecycle.PhaseStarting, lifecycle.PhaseVerifying,
	}
	for _, phase := range wantPhases {
		if effects.upgradeCalls[phase] != 1 {
			t.Fatalf("upgrade phase %s calls = %d", phase, effects.upgradeCalls[phase])
		}
	}
	if effects.upgradePlan.Source.ReleaseID != fixtures[0].Manifest.Release.ID ||
		effects.upgradePlan.Target.Bundle.Manifest.Release.ID != fixtures[1].Manifest.Release.ID ||
		effects.upgradePlan.BackupID != result.BackupID ||
		effects.upgradePlan.CreatedAt.IsZero() ||
		effects.upgradePlan.Target.CommandStartedAt != effects.upgradePlan.CreatedAt {
		t.Fatalf("upgrade plan = %#v", effects.upgradePlan)
	}
	state := readJournal(t, root)
	if state.CurrentReleaseID != fixtures[1].Manifest.Release.ID ||
		state.CurrentReleaseDigest != fixtures[1].ManifestDigest ||
		state.PreviousRelease != fixtures[0].Manifest.Release.ID ||
		state.PreviousReleaseDigest != fixtures[0].ManifestDigest ||
		state.Last == nil || state.Last.Command.BackupID != result.BackupID {
		t.Fatalf("upgraded journal = %#v", state)
	}
}

func TestProductlessSourceCanUpgradeButNewProductsPreventUnsafeRollback(t *testing.T) {
	fixtures, err := releasetest.WriteProductFoundationUpgrade(t.TempDir())
	if err != nil {
		t.Fatalf("write product-foundation upgrade fixtures: %v", err)
	}
	legacy, target := fixtures[0], fixtures[1]
	effects := &installEffects{observeReady: true}
	backend := newTestBackend(t, effects)

	_, err = backend.Run(context.Background(), installRequest(
		filepath.Join(t.TempDir(), "strict-install"), legacy,
	))
	assertFault(t, err, cli.FaultVerification, "RELEASE_BUNDLE_INVALID")

	root := filepath.Join(t.TempDir(), "matrix")
	initializeInstalledReleaseJournal(t, root, legacy)
	materializeProductlessInstalledRelease(t, root, legacy)
	result, err := backend.Run(context.Background(), cli.Request{
		Action:                    lifecycle.ActionUpgrade,
		Root:                      root,
		Bundle:                    target.Root,
		SecurityMailConfiguration: "/private/security-mail.json",
	})
	if err != nil || result.ReleaseID != target.Manifest.Release.ID ||
		result.PreviousID != legacy.Manifest.Release.ID ||
		effects.upgradePlan.Source.ReleaseID != legacy.Manifest.Release.ID {
		t.Fatalf("upgrade productless predecessor = %#v / %v", result, err)
	}

	materializeInstalledRelease(t, root, target)
	before := readJournal(t, root)
	observations := effects.observeCalls
	_, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRollback, Root: root,
	})
	assertFault(t, err, cli.FaultPrecondition, "ROLLBACK_PRODUCT_INVENTORY_INCOMPATIBLE")
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) ||
		effects.observeCalls != observations || len(effects.explicitRollbackCalls) != 0 {
		t.Fatal("unsupported product rollback advanced state or reached provider effects")
	}
}

func TestUpgradeUnknownOutcomeResumesAndDefinitiveFailureRestoresSource(t *testing.T) {
	fixtures := writeReleaseSequence(t, 2)
	effects := &installEffects{
		upgradeFailPhase: lifecycle.PhaseLoadingImages,
		upgradeFailErr:   ErrEffectOutcomeUnknown,
		upgradeFailOnce:  true,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixtures[0]),
	); err != nil {
		t.Fatalf("install upgrade replay source: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	request := upgradeRequest(root, fixtures[1])
	_, err := backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	active := readJournal(t, root)
	if active.Active == nil || active.Active.Phase != lifecycle.PhaseLoadingImages {
		t.Fatalf("unknown upgrade journal = %#v", active)
	}
	commandID := active.Active.Command.ID
	backupID := active.Active.Command.BackupID

	effects.upgradeFailPhase = lifecycle.PhaseStarting
	effects.upgradeFailErr = ErrEffectVerification
	effects.upgradeFailOnce = false
	_, err = backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultVerification, "START_VERIFICATION_FAILED")
	restored := readJournal(t, root)
	if restored.CurrentReleaseID != fixtures[0].Manifest.Release.ID ||
		restored.PreviousRelease != "" || restored.Active != nil || restored.Last == nil ||
		restored.Last.Command.ID != commandID || restored.Last.Command.BackupID != backupID ||
		restored.Last.Outcome != lifecycle.OutcomeRolledBack ||
		effects.upgradeRollbackCalls != 1 ||
		effects.upgradeCalls[lifecycle.PhaseLoadingImages] != 2 {
		t.Fatalf("automatically restored upgrade = %#v / effects=%#v", restored, effects)
	}
}

func TestUpgradeRejectsSkippedPredecessorWithoutStartingACommand(t *testing.T) {
	fixtures := writeReleaseSequence(t, 3)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixtures[0]),
	); err != nil {
		t.Fatalf("install predecessor source: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	before := readJournal(t, root)
	_, err := backend.Run(context.Background(), upgradeRequest(root, fixtures[2]))
	assertFault(t, err, cli.FaultPrecondition, "UPGRADE_PREDECESSOR_MISMATCH")
	if !reflect.DeepEqual(readJournal(t, root), before) || len(effects.upgradeCalls) != 0 {
		t.Fatal("skipped predecessor changed state or reached upgrade effects")
	}
}

func TestExplicitRollbackReplaysUnknownOutcomeAndCommitsOnlyTheSignedPredecessor(t *testing.T) {
	fixtures := writeReleaseSequence(t, 2)
	effects := &installEffects{
		observeReady:              true,
		explicitRollbackFailPhase: lifecycle.PhaseRollingBack,
		explicitRollbackFailErr:   ErrEffectOutcomeUnknown,
		explicitRollbackFailOnce:  true,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixtures[0]),
	); err != nil {
		t.Fatalf("install rollback source: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	if _, err := backend.Run(context.Background(), upgradeRequest(root, fixtures[1])); err != nil {
		t.Fatalf("upgrade rollback fixture: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[1])

	request := cli.Request{Action: lifecycle.ActionRollback, Root: root}
	_, err := backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	active := readJournal(t, root)
	if active.Active == nil || active.Active.Command.Action != lifecycle.ActionRollback ||
		active.Active.Phase != lifecycle.PhaseRollingBack ||
		active.CurrentReleaseID != fixtures[1].Manifest.Release.ID ||
		active.PreviousRelease != fixtures[0].Manifest.Release.ID {
		t.Fatalf("unknown rollback journal = %#v", active)
	}
	commandID := active.Active.Command.ID

	result, err := backend.Run(context.Background(), request)
	if err != nil || !result.Changed || result.State != "READY" ||
		result.ReleaseID != fixtures[0].Manifest.Release.ID || result.PreviousID != "" ||
		result.CorrelationID != commandID {
		t.Fatalf("resumed rollback result = %#v / %v", result, err)
	}
	for _, phase := range []lifecycle.Phase{
		lifecycle.PhaseRollingBack, lifecycle.PhaseStarting, lifecycle.PhaseVerifying,
	} {
		want := 1
		if phase == lifecycle.PhaseRollingBack {
			want = 2
		}
		if effects.explicitRollbackCalls[phase] != want {
			t.Fatalf("rollback phase %s calls = %d, want %d", phase, effects.explicitRollbackCalls[phase], want)
		}
	}
	if effects.observeCalls != 1 ||
		effects.explicitRollbackPlan.Current.Bundle.Manifest.Release.ID != fixtures[1].Manifest.Release.ID ||
		effects.explicitRollbackPlan.Previous.ReleaseID != fixtures[0].Manifest.Release.ID {
		t.Fatalf("rollback preflight/plan = calls:%d plan:%#v", effects.observeCalls, effects.explicitRollbackPlan)
	}
	completed := readJournal(t, root)
	if completed.CurrentReleaseID != fixtures[0].Manifest.Release.ID ||
		completed.CurrentReleaseDigest != fixtures[0].ManifestDigest ||
		completed.PreviousRelease != "" || completed.PreviousReleaseDigest != "" ||
		completed.Active != nil || completed.Last == nil ||
		completed.Last.Command.ID != commandID ||
		completed.Last.Outcome != lifecycle.OutcomeSucceeded {
		t.Fatalf("completed rollback journal = %#v", completed)
	}
}

func TestDifferentDatabaseProfilesRejectBeforeEffectsOrJournalChange(t *testing.T) {
	current := release.CurrentDatabaseProfile()
	legacy := release.DatabaseProfile{SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one"}
	previousTenantProfile := release.DatabaseProfile{
		Compatibility: "identical-authority-profile", ContractRevision: 2,
		Authorities: release.AuthoritySchemas{IAM: 2, Audit: 2, PaaS: 1},
	}
	directElasticsearch := release.DatabaseProfile{
		Compatibility: "identical-authority-profile", ContractRevision: 40,
		Authorities: release.AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 8},
	}
	revised := current
	revised.ContractRevision++
	beforeSecurityMail := current
	beforeSecurityMail.ContractRevision = 6
	proofOnly := current
	proofOnly.ContractRevision = 1
	hostProof := proofOnly
	hostProof.Authorities.PaaS = 2
	profiles := []struct {
		name           string
		source, target release.DatabaseProfile
	}{
		{name: "published scalar to authorities", source: legacy, target: current},
		{name: "verified tenant release before session lineage", source: previousTenantProfile, target: current},
		{name: "session lineage to prior tenant release", source: current, target: previousTenantProfile},
		{name: "legacy scalar increase", source: legacy, target: release.DatabaseProfile{SchemaVersion: 2, Compatibility: legacy.Compatibility}},
		{name: "same schemas different authority contract", source: current, target: revised},
		{name: "direct Elasticsearch predecessor has no accepted release migration", source: directElasticsearch, target: current},
		{name: "private Elasticsearch cannot fall back to direct-port worker", source: current, target: directElasticsearch},
		{name: "same schemas before security mail topology", source: beforeSecurityMail, target: current},
		{name: "same schemas before tenant lifecycle", source: proofOnly, target: current},
		{name: "host proof composition to tenant lifecycle", source: hostProof, target: current},
	}
	for _, authority := range []string{"IAM", "Audit", "PaaS"} {
		target := current
		switch authority {
		case "IAM":
			target.Authorities.IAM++
		case "Audit":
			target.Authorities.Audit++
		case "PaaS":
			target.Authorities.PaaS++
		}
		profiles = append(profiles, struct {
			name           string
			source, target release.DatabaseProfile
		}{name: authority + " only", source: current, target: target})
	}
	for _, profile := range profiles {
		for _, action := range []lifecycle.Action{lifecycle.ActionUpgrade, lifecycle.ActionRollback, lifecycle.ActionRecover} {
			t.Run(profile.name+"/"+string(action), func(t *testing.T) {
				fixtures, err := releasetest.WriteSequence(t.TempDir(), 2, profile.source, profile.target)
				if err != nil {
					t.Fatal(err)
				}
				effects := &installEffects{observeReady: true}
				backend := newTestBackend(t, effects)
				root := filepath.Join(t.TempDir(), "matrix")
				if _, err := backend.Run(context.Background(), installRequest(root, fixtures[0])); err != nil {
					t.Fatal(err)
				}
				materializeInstalledRelease(t, root, fixtures[0])
				if action != lifecycle.ActionUpgrade {
					materializeInstalledRelease(t, root, fixtures[1])
					// A prior installer may have committed an unproved transition.
					// Even a valid sealed predecessor is not a rollback permit.
					state := readJournal(t, root)
					state.PreviousRelease, state.PreviousReleaseDigest = state.CurrentReleaseID, state.CurrentReleaseDigest
					state.CurrentReleaseID, state.CurrentReleaseDigest = fixtures[1].Manifest.Release.ID, fixtures[1].ManifestDigest
					state.Last = nil
					state.Version++
					session, err := journal.AcquireExisting(context.Background(), root)
					if err != nil {
						t.Fatal(err)
					}
					writeErr := session.Write(state)
					closeErr := session.Close()
					if writeErr != nil || closeErr != nil {
						t.Fatalf("seed committed predecessor: %v / %v", writeErr, closeErr)
					}
				}
				before := readJournal(t, root)
				request := cli.Request{Action: action, Root: root, Bundle: fixtures[1].Root}
				if action == lifecycle.ActionUpgrade {
					request.SecurityMailConfiguration = "/private/security-mail.json"
				}
				failureCode := string(action) + "_SCHEMA_INCOMPATIBLE"
				if action == lifecycle.ActionRecover {
					request.BackupID = "backup-" + strings.Repeat("d", 32)
					effects.recoverySource = RecoverySource{
						InstallationID: before.InstallationID,
						BackupID:       request.BackupID, BackupDigest: "sha256:" + strings.Repeat("e", 64),
						TOTPCustodyDigest:         "sha256:" + strings.Repeat("c", 64),
						AuthenticationStateDigest: "sha256:" + strings.Repeat("d", 64),
						ReleaseID:                 fixtures[0].Manifest.Release.ID, ReleaseDigest: fixtures[0].ManifestDigest,
						Database: fixtures[0].Manifest.Database,
					}
					failureCode = "RECOVERY_SCHEMA_INCOMPATIBLE"
				}
				_, err = backend.Run(context.Background(), request)
				assertFault(t, err, cli.FaultPrecondition, failureCode)
				if !reflect.DeepEqual(readJournal(t, root), before) || len(effects.upgradeCalls) != 0 ||
					len(effects.explicitRollbackCalls) != 0 || len(effects.recoveryCalls) != 0 || effects.observeCalls != 0 {
					t.Fatal("incompatible profile changed state or reached lifecycle effects")
				}
			})
		}
	}
}

func TestPublishedScalarProfileStillAllowsItsOwnReleasePair(t *testing.T) {
	legacy := release.DatabaseProfile{SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one"}
	fixtures, err := releasetest.WriteSequence(t.TempDir(), 2, legacy, legacy)
	if err != nil {
		t.Fatal(err)
	}
	backend := newTestBackend(t, &installEffects{observeReady: true})
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(context.Background(), installRequest(root, fixtures[0])); err != nil {
		t.Fatal(err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	if _, err := backend.Run(context.Background(), upgradeRequest(root, fixtures[1])); err != nil {
		t.Fatalf("upgrade published profile pair: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[1])
	result, err := backend.Run(context.Background(), cli.Request{Action: lifecycle.ActionRollback, Root: root})
	if err != nil || result.ReleaseID != fixtures[0].Manifest.Release.ID {
		t.Fatalf("rollback published profile pair: %#v / %v", result, err)
	}
}

func TestPublishedScalarFixtureKeepsItsAuthenticatedInventory(t *testing.T) {
	legacy := release.DatabaseProfile{SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one"}
	fixtures, err := releasetest.WriteSequence(t.TempDir(), 1, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if fixtures[0].Manifest.APIVersion != release.LegacyManifestAPIVersion ||
		slices.ContainsFunc(fixtures[0].Manifest.Files, func(file release.File) bool {
			return file.Path == release.IAMProductAuthorizationPath
		}) {
		t.Fatal("published scalar fixture acquired a current-only product authorization payload")
	}
}

func TestExplicitRollbackRequiresReadyCurrentReleaseBeforePersistingIntent(t *testing.T) {
	fixtures := writeReleaseSequence(t, 2)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixtures[0]),
	); err != nil {
		t.Fatalf("install rollback preflight source: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	if _, err := backend.Run(context.Background(), upgradeRequest(root, fixtures[1])); err != nil {
		t.Fatalf("upgrade rollback preflight fixture: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[1])
	before := readJournal(t, root)

	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRollback, Root: root,
	})
	assertFault(t, err, cli.FaultPrecondition, "ROLLBACK_SOURCE_NOT_READY")
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) ||
		len(effects.explicitRollbackCalls) != 0 {
		t.Fatalf("rollback precondition changed state: before=%#v after=%#v calls=%#v", before, after, effects.explicitRollbackCalls)
	}
}

func TestRecoveryBindsSelectedBackupAndResumesUnknownOutcome(t *testing.T) {
	fixtures := writeReleaseSequence(t, 2)
	effects := &installEffects{
		recoveryFailPhase: lifecycle.PhaseRecovering,
		recoveryFailErr:   ErrEffectOutcomeUnknown,
		recoveryFailOnce:  true,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixtures[0]),
	); err != nil {
		t.Fatalf("install recovery source: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[0])
	if _, err := backend.Run(context.Background(), upgradeRequest(root, fixtures[1])); err != nil {
		t.Fatalf("upgrade recovery fixture: %v", err)
	}
	materializeInstalledRelease(t, root, fixtures[1])
	installed := readJournal(t, root)
	backupID := "backup-" + strings.Repeat("d", 32)
	backupDigest := "sha256:" + strings.Repeat("e", 64)
	effects.recoverySource = RecoverySource{
		InstallationID:            installed.InstallationID,
		BackupID:                  backupID,
		BackupDigest:              backupDigest,
		TOTPCustodyDigest:         "sha256:" + strings.Repeat("c", 64),
		AuthenticationStateDigest: "sha256:" + strings.Repeat("d", 64),
		ReleaseID:                 fixtures[0].Manifest.Release.ID,
		ReleaseDigest:             fixtures[0].ManifestDigest,
		Database:                  fixtures[0].Manifest.Database,
	}
	request := cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: backupID,
	}

	_, err := backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	active := readJournal(t, root)
	if active.Active == nil || active.Active.Command.Action != lifecycle.ActionRecover ||
		active.Active.Phase != lifecycle.PhaseRecovering ||
		active.Active.Command.BackupID != backupID ||
		active.Active.Command.BackupDigest != backupDigest ||
		active.Active.Command.TargetReleaseID != fixtures[0].Manifest.Release.ID ||
		active.Active.Command.InputDigest != fixtures[0].ManifestDigest ||
		active.Active.Command.AuthenticationRecoveryEpoch != 1 ||
		active.Active.Command.AuthenticationRecoveryDigest == "" ||
		active.CurrentReleaseID != fixtures[1].Manifest.Release.ID {
		t.Fatalf("unknown recovery journal = %#v", active)
	}
	commandID := active.Active.Command.ID

	effects.recoverySource.BackupDigest = "sha256:" + strings.Repeat("f", 64)
	_, err = backend.Run(context.Background(), request)
	assertFault(t, err, cli.FaultConflict, "INSTALLATION_COMMAND_CONFLICT")
	if changed := readJournal(t, root); !reflect.DeepEqual(changed, active) {
		t.Fatalf("changed backup altered active recovery: before=%#v after=%#v", active, changed)
	}
	effects.recoverySource.BackupDigest = backupDigest

	result, err := backend.Run(context.Background(), request)
	if err != nil || !result.Changed || result.State != "READY" ||
		result.ReleaseID != fixtures[0].Manifest.Release.ID || result.PreviousID != "" ||
		result.BackupID != backupID || result.CorrelationID != commandID {
		t.Fatalf("resumed recovery result = %#v / %v", result, err)
	}
	for _, phase := range []lifecycle.Phase{
		lifecycle.PhaseRecovering, lifecycle.PhaseStarting, lifecycle.PhaseVerifying,
	} {
		want := 1
		if phase == lifecycle.PhaseRecovering {
			want = 2
		}
		if effects.recoveryCalls[phase] != want {
			t.Fatalf("recovery phase %s calls = %d, want %d", phase, effects.recoveryCalls[phase], want)
		}
	}
	if effects.recoveryInspectCalls != 3 || effects.recoveryPreflightCalls != 1 ||
		effects.recoveryPlan.Current.Bundle.Manifest.Release.ID != fixtures[1].Manifest.Release.ID ||
		effects.recoveryPlan.Target.Bundle.Manifest.Release.ID != fixtures[0].Manifest.Release.ID ||
		effects.recoveryPlan.BackupID != backupID ||
		effects.recoveryPlan.BackupDigest != backupDigest ||
		effects.recoveryPlan.AuthenticationIntent.Epoch != 1 ||
		effects.recoveryPlan.AuthenticationIntent.AuthenticationStateDigest != effects.recoverySource.AuthenticationStateDigest {
		t.Fatalf("recovery inspection/plan = calls:%d plan:%#v", effects.recoveryInspectCalls, effects.recoveryPlan)
	}
	completed := readJournal(t, root)
	if completed.CurrentReleaseID != fixtures[0].Manifest.Release.ID ||
		completed.CurrentReleaseDigest != fixtures[0].ManifestDigest ||
		completed.PreviousRelease != "" || completed.PreviousReleaseDigest != "" ||
		completed.Active != nil || completed.Last == nil ||
		completed.Last.Command.ID != commandID ||
		completed.Last.Outcome != lifecycle.OutcomeSucceeded ||
		completed.AuthenticationRecoveryEpoch != 1 {
		t.Fatalf("completed recovery journal = %#v", completed)
	}
}

func TestRecoveryPreflightFailureCannotPersistOrReachDestructiveEffects(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{recoveryPreflightErr: ErrEffectConflict}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
		t.Fatal(err)
	}
	materializeInstalledRelease(t, root, fixture)
	before := readJournal(t, root)
	backupID := "backup-" + strings.Repeat("a", 32)
	effects.recoverySource = RecoverySource{
		InstallationID:            before.InstallationID,
		BackupID:                  backupID,
		BackupDigest:              "sha256:" + strings.Repeat("b", 64),
		TOTPCustodyDigest:         "sha256:" + strings.Repeat("c", 64),
		AuthenticationStateDigest: "sha256:" + strings.Repeat("d", 64),
		ReleaseID:                 fixture.Manifest.Release.ID,
		ReleaseDigest:             fixture.ManifestDigest,
		Database:                  fixture.Manifest.Database,
	}
	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: backupID,
	})
	assertFault(t, err, cli.FaultConflict, "OWNERSHIP_CONFLICT")
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) ||
		effects.recoveryPreflightCalls != 1 || len(effects.recoveryCalls) != 0 {
		t.Fatalf("failed recovery preflight changed state: before=%#v after=%#v effects=%#v", before, after, effects)
	}
}

func TestRecoveryRejectsUntrustedSourceBeforePersistingIntent(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixture),
	); err != nil {
		t.Fatalf("install cross-install recovery fixture: %v", err)
	}
	materializeInstalledRelease(t, root, fixture)
	before := readJournal(t, root)
	backupID := "backup-" + strings.Repeat("a", 32)

	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: "../foreign-backup",
	})
	assertFault(t, err, cli.FaultInvalidArgument, "BACKUP_ID_INVALID")
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) ||
		effects.recoveryInspectCalls != 0 {
		t.Fatalf("invalid recovery path changed state: before=%#v after=%#v effects=%#v", before, after, effects)
	}

	effects.recoverySource = RecoverySource{
		InstallationID:            before.InstallationID,
		BackupID:                  backupID,
		BackupDigest:              "sha256:" + strings.Repeat("c", 64),
		TOTPCustodyDigest:         "sha256:" + strings.Repeat("d", 64),
		AuthenticationStateDigest: "sha256:" + strings.Repeat("e", 64),
		ReleaseID:                 "matrix-v0.9.9-ffffffffffff",
		ReleaseDigest:             "sha256:" + strings.Repeat("f", 64),
		Database:                  fixture.Manifest.Database,
	}
	_, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: backupID,
	})
	assertFault(t, err, cli.FaultVerification, "RECOVERY_RELEASE_INVALID")
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) ||
		effects.recoveryInspectCalls != 1 || len(effects.recoveryCalls) != 0 {
		t.Fatalf("unstaged recovery release changed state: before=%#v after=%#v effects=%#v", before, after, effects)
	}

	effects.recoverySource.InstallationID = "mxi-" + strings.Repeat("b", 32)
	effects.recoverySource.ReleaseID = fixture.Manifest.Release.ID
	effects.recoverySource.ReleaseDigest = fixture.ManifestDigest
	_, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: backupID,
	})
	assertFault(t, err, cli.FaultVerification, "RECOVERY_SOURCE_INVALID")
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) ||
		effects.recoveryInspectCalls != 2 || len(effects.recoveryCalls) != 0 {
		t.Fatalf("cross-install recovery changed state: before=%#v after=%#v effects=%#v", before, after, effects)
	}
	effects.recoverySource.InstallationID = before.InstallationID
	effects.recoverySource.Database.Authorities.Audit++
	_, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: backupID,
	})
	assertFault(t, err, cli.FaultVerification, "RECOVERY_RELEASE_INVALID")
	if !reflect.DeepEqual(readJournal(t, root), before) || len(effects.recoveryCalls) != 0 {
		t.Fatal("backup profile substitution reached destructive recovery")
	}
}

func TestRecoveryDefinitiveFailureRequiresManualIntervention(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{
		recoveryFailPhase: lifecycle.PhaseRecovering,
		recoveryFailErr:   ErrEffectVerification,
	}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(
		context.Background(), installRequest(root, fixture),
	); err != nil {
		t.Fatalf("install failed-recovery fixture: %v", err)
	}
	materializeInstalledRelease(t, root, fixture)
	before := readJournal(t, root)
	backupID := "backup-" + strings.Repeat("b", 32)
	effects.recoverySource = RecoverySource{
		InstallationID:            before.InstallationID,
		BackupID:                  backupID,
		BackupDigest:              "sha256:" + strings.Repeat("d", 64),
		TOTPCustodyDigest:         "sha256:" + strings.Repeat("e", 64),
		AuthenticationStateDigest: "sha256:" + strings.Repeat("f", 64),
		ReleaseID:                 fixture.Manifest.Release.ID,
		ReleaseDigest:             fixture.ManifestDigest,
		Database:                  fixture.Manifest.Database,
	}

	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionRecover, Root: root, BackupID: backupID,
	})
	assertFault(t, err, cli.FaultVerification, "RECOVERY_VERIFICATION_FAILED")
	failed := readJournal(t, root)
	if failed.CurrentReleaseID != before.CurrentReleaseID ||
		failed.CurrentReleaseDigest != before.CurrentReleaseDigest ||
		failed.Active != nil || failed.Last == nil ||
		failed.Last.Command.Action != lifecycle.ActionRecover ||
		failed.Last.Outcome != lifecycle.OutcomeManualIntervention ||
		failed.Last.Phase != lifecycle.PhaseManualIntervention ||
		failed.Last.FailureCode != "RECOVERY_VERIFICATION_FAILED" ||
		effects.recoveryCalls[lifecycle.PhaseRecovering] != 1 {
		t.Fatalf("failed recovery journal = %#v / effects=%#v", failed, effects)
	}
}

func TestStatusIsReadOnlyForStableAndActiveInstallations(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{observeReady: true}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
		t.Fatalf("install status fixture: %v", err)
	}
	before := readJournal(t, root)

	result, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionStatus, Root: root,
	})
	if err != nil || result.State != "READY" || result.Changed || result.ConfigurationDigest != "sha256:"+strings.Repeat("a", 64) ||
		result.ReleaseID != before.CurrentReleaseID || effects.observeCalls != 1 {
		t.Fatalf("ready status = %#v / %v / calls=%d", result, err, effects.observeCalls)
	}
	effects.observeReady = false
	result, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionStatus, Root: root,
	})
	if err != nil || result.State != "NOT_READY" || result.ConfigurationDigest != "sha256:"+strings.Repeat("a", 64) || effects.observeCalls != 2 {
		t.Fatalf("not-ready status = %#v / %v / calls=%d", result, err, effects.observeCalls)
	}
	if after := readJournal(t, root); !reflect.DeepEqual(after, before) {
		t.Fatalf("status changed the sealed journal: before=%#v after=%#v", before, after)
	}

	activeEffects := &installEffects{
		failPhase: lifecycle.PhaseLoadingImages,
		failErr:   ErrEffectOutcomeUnknown,
		failOnce:  true,
	}
	activeBackend := newTestBackend(t, activeEffects)
	activeRoot := filepath.Join(t.TempDir(), "matrix")
	_, err = activeBackend.Run(
		context.Background(), installRequest(activeRoot, writeReleaseFixture(t)),
	)
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	activeBefore := readJournal(t, activeRoot)
	result, err = activeBackend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionStatus, Root: activeRoot,
	})
	if err != nil || activeBefore.Active == nil ||
		result.State != string(activeBefore.Active.Phase) ||
		result.CorrelationID != activeBefore.Active.Command.ID ||
		activeEffects.observeCalls != 0 {
		t.Fatalf("active status = %#v / %v / journal=%#v", result, err, activeBefore)
	}
	if after := readJournal(t, activeRoot); !reflect.DeepEqual(after, activeBefore) {
		t.Fatal("active status changed the sealed journal")
	}
}

func TestStatusDoesNotCreateAMissingInstallation(t *testing.T) {
	effects := &installEffects{}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionStatus, Root: root,
	})
	assertFault(t, err, cli.FaultPrecondition, "PLATFORM_NOT_INSTALLED")
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status created installation state: %v", err)
	}
}

func TestVerifyCommitsOnlyItsExecutionAndResumesUnknownOutcome(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		fixture := writeReleaseFixture(t)
		effects := &installEffects{}
		backend := newTestBackend(t, effects)
		root := filepath.Join(t.TempDir(), "matrix")
		if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
			t.Fatalf("install verification fixture: %v", err)
		}
		before := readJournal(t, root)
		result, err := backend.Run(context.Background(), cli.Request{
			Action: lifecycle.ActionVerify, Root: root,
		})
		if err != nil || result.State != "READY" || result.Changed ||
			result.ReleaseID != before.CurrentReleaseID || effects.verifyCalls != 1 {
			t.Fatalf("verification result = %#v / %v / calls=%d", result, err, effects.verifyCalls)
		}
		after := readJournal(t, root)
		if after.CurrentReleaseID != before.CurrentReleaseID ||
			after.CurrentReleaseDigest != before.CurrentReleaseDigest ||
			after.PreviousRelease != before.PreviousRelease ||
			after.PreviousReleaseDigest != before.PreviousReleaseDigest ||
			after.Active != nil || after.Last == nil ||
			after.Last.Command.Action != lifecycle.ActionVerify ||
			after.Last.Outcome != lifecycle.OutcomeSucceeded {
			t.Fatalf("verified journal = %#v", after)
		}
	})

	t.Run("definitive failure", func(t *testing.T) {
		fixture := writeReleaseFixture(t)
		effects := &installEffects{verifyErr: ErrEffectVerification}
		backend := newTestBackend(t, effects)
		root := filepath.Join(t.TempDir(), "matrix")
		if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
			t.Fatalf("install failure fixture: %v", err)
		}
		before := readJournal(t, root)
		_, err := backend.Run(context.Background(), cli.Request{
			Action: lifecycle.ActionVerify, Root: root,
		})
		assertFault(t, err, cli.FaultVerification, "PLATFORM_VERIFICATION_FAILED")
		after := readJournal(t, root)
		if after.CurrentReleaseID != before.CurrentReleaseID ||
			after.CurrentReleaseDigest != before.CurrentReleaseDigest ||
			after.Active != nil || after.Last == nil ||
			after.Last.Command.Action != lifecycle.ActionVerify ||
			after.Last.Outcome != lifecycle.OutcomeFailed {
			t.Fatalf("failed verification journal = %#v", after)
		}
	})

	t.Run("unknown outcome", func(t *testing.T) {
		fixture := writeReleaseFixture(t)
		effects := &installEffects{verifyErr: ErrEffectOutcomeUnknown}
		backend := newTestBackend(t, effects)
		root := filepath.Join(t.TempDir(), "matrix")
		if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
			t.Fatalf("install replay fixture: %v", err)
		}
		_, err := backend.Run(context.Background(), cli.Request{
			Action: lifecycle.ActionVerify, Root: root,
		})
		assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
		active := readJournal(t, root)
		if active.Active == nil || active.Active.Command.Action != lifecycle.ActionVerify ||
			active.Active.Phase != lifecycle.PhaseVerifying {
			t.Fatalf("unknown verification journal = %#v", active)
		}
		commandID := active.Active.Command.ID
		effects.verifyErr = nil
		result, err := backend.Run(context.Background(), cli.Request{
			Action: lifecycle.ActionVerify, Root: root,
		})
		if err != nil || result.CorrelationID != commandID || effects.verifyCalls != 2 {
			t.Fatalf("resumed verification = %#v / %v / calls=%d", result, err, effects.verifyCalls)
		}
	})
}

func TestBackupBindsItsIdentityAndResumesUnknownOutcome(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{backupErr: ErrEffectOutcomeUnknown}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
		t.Fatalf("install backup fixture: %v", err)
	}
	before := readJournal(t, root)

	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionBackup, Root: root,
	})
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	active := readJournal(t, root)
	if active.Active == nil || active.Active.Command.Action != lifecycle.ActionBackup ||
		active.Active.Phase != lifecycle.PhaseBackingUp ||
		active.Active.Command.BackupID == "" ||
		effects.backupPlan.BackupID != active.Active.Command.BackupID {
		t.Fatalf("active backup journal=%#v plan=%#v", active, effects.backupPlan)
	}
	commandID := active.Active.Command.ID
	backupID := active.Active.Command.BackupID
	effects.backupErr = nil
	result, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionBackup, Root: root,
	})
	if err != nil || result.State != "READY" || !result.Changed ||
		result.CorrelationID != commandID || result.BackupID != backupID ||
		effects.backupCalls != 2 {
		t.Fatalf("resumed backup result=%#v err=%v calls=%d", result, err, effects.backupCalls)
	}
	after := readJournal(t, root)
	if after.CurrentReleaseID != before.CurrentReleaseID ||
		after.CurrentReleaseDigest != before.CurrentReleaseDigest ||
		after.Active != nil || after.Last == nil ||
		after.Last.Command.BackupID != backupID ||
		after.Last.Outcome != lifecycle.OutcomeSucceeded {
		t.Fatalf("completed backup journal = %#v", after)
	}
}

func TestSupportBindsOwnedOutputWithoutPersistingItsPath(t *testing.T) {
	fixture := writeReleaseFixture(t)
	effects := &installEffects{supportErr: ErrEffectOutcomeUnknown}
	backend := newTestBackend(t, effects)
	root := filepath.Join(t.TempDir(), "matrix")
	if _, err := backend.Run(context.Background(), installRequest(root, fixture)); err != nil {
		t.Fatalf("install support fixture: %v", err)
	}
	before := readJournal(t, root)
	outside := filepath.Join(filepath.Dir(root), "support.json")
	_, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionSupport, Root: root, SupportOutput: outside,
	})
	assertFault(t, err, cli.FaultInvalidArgument, "SUPPORT_OUTPUT_INVALID")
	if effects.supportCalls != 0 || !reflect.DeepEqual(readJournal(t, root), before) {
		t.Fatal("invalid support output reached effects or changed the journal")
	}

	output := filepath.Join(root, filepath.FromSlash(layout.SupportDirectory), "evidence.json")
	_, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionSupport, Root: root, SupportOutput: output,
	})
	assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
	active := readJournal(t, root)
	if active.Active == nil || active.Active.Command.Action != lifecycle.ActionSupport ||
		active.Active.Command.InputDigest == "" ||
		strings.Contains(active.Active.Command.InputDigest, output) ||
		effects.supportPlan.Output != output {
		t.Fatalf("active support journal=%#v plan=%#v", active, effects.supportPlan)
	}
	commandID := active.Active.Command.ID
	changedOutput := filepath.Join(root, filepath.FromSlash(layout.SupportDirectory), "different.json")
	_, err = backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionSupport, Root: root, SupportOutput: changedOutput,
	})
	assertFault(t, err, cli.FaultConflict, "INSTALLATION_COMMAND_CONFLICT")

	effects.supportErr = nil
	result, err := backend.Run(context.Background(), cli.Request{
		Action: lifecycle.ActionSupport, Root: root, SupportOutput: output,
	})
	if err != nil || result.State != "READY" || !result.Changed ||
		result.CorrelationID != commandID || effects.supportCalls != 2 {
		t.Fatalf("resumed support result=%#v err=%v calls=%d", result, err, effects.supportCalls)
	}
	after := readJournal(t, root)
	if after.CurrentReleaseID != before.CurrentReleaseID ||
		after.CurrentReleaseDigest != before.CurrentReleaseDigest ||
		after.Active != nil || after.Last == nil ||
		after.Last.Command.Action != lifecycle.ActionSupport ||
		after.Last.Outcome != lifecycle.OutcomeSucceeded {
		t.Fatalf("completed support journal = %#v", after)
	}
}

type installEffects struct {
	securityMailHost          string
	calls                     map[lifecycle.Phase]int
	failPhase                 lifecycle.Phase
	failErr                   error
	failOnce                  bool
	failed                    bool
	rollbackCalls             int
	rollbackErr               error
	rollbackFailOnce          bool
	rollbackFailed            bool
	observeCalls              int
	observeReady              bool
	observeErr                error
	verifyCalls               int
	verifyErr                 error
	backupCalls               int
	backupErr                 error
	backupPlan                BackupPlan
	supportCalls              int
	supportErr                error
	supportPlan               SupportPlan
	upgradeCalls              map[lifecycle.Phase]int
	upgradePlan               UpgradePlan
	upgradeFailPhase          lifecycle.Phase
	upgradeFailErr            error
	upgradeFailOnce           bool
	upgradeFailed             bool
	upgradeRollbackCalls      int
	upgradeRollbackErr        error
	explicitRollbackCalls     map[lifecycle.Phase]int
	explicitRollbackPlan      RollbackPlan
	explicitRollbackFailPhase lifecycle.Phase
	explicitRollbackFailErr   error
	explicitRollbackFailOnce  bool
	explicitRollbackFailed    bool
	recoveryInspectCalls      int
	recoveryInspectErr        error
	recoverySource            RecoverySource
	recoveryPreflightCalls    int
	recoveryPreflightErr      error
	recoveryCalls             map[lifecycle.Phase]int
	recoveryPlan              RecoveryPlan
	recoveryFailPhase         lifecycle.Phase
	recoveryFailErr           error
	recoveryFailOnce          bool
	recoveryFailed            bool
}

func (effects *installEffects) ReadSecurityMailConfiguration(
	_ context.Context,
	path string,
) (SecurityMailInput, error) {
	if path == "" {
		return SecurityMailInput{}, ErrEffectVerification
	}
	password, err := iamv1.NewSecret("smtp-private-password")
	if err != nil {
		return SecurityMailInput{}, err
	}
	host := effects.securityMailHost
	if host == "" {
		host = "smtp.matrix.test"
	}
	configuration := installationv1.SecurityMailConfiguration{
		APIVersion: installationv1.SecurityMailConfigurationAPIVersion,
		Kind:       installationv1.SecurityMailConfigurationKind,
		Host:       host, Port: 587, TLSMode: iamv1.SecurityMailSTARTTLS,
		Username: "matrix-sender", Password: password, From: "security@matrix.test",
	}
	digest, err := installationv1.SecurityMailConfigurationDigest(configuration)
	if err != nil {
		return SecurityMailInput{}, err
	}
	return SecurityMailInput{Digest: digest, Configuration: configuration}, nil
}

func (effects *installEffects) InstallationStatus(ctx context.Context, plan InstalledPlan) (bool, string, error) {
	ready, err := effects.ObserveInstallation(ctx, plan)
	return ready, "sha256:" + strings.Repeat("a", 64), err
}

func (effects *installEffects) PrepareNodeConnections(
	context.Context, InstalledPlan, string, string, *lifecycle.Execution,
) (NodeConnectionsPlan, error) {
	return NodeConnectionsPlan{}, ErrEffectPrecondition
}

func (effects *installEffects) ApplyNodeConnectionsPhase(
	context.Context, NodeConnectionsPlan, lifecycle.Phase,
) error {
	return ErrEffectPrecondition
}

func (effects *installEffects) PrepareCredentialRecovery(
	_ context.Context,
	installed InstalledPlan,
	_ string,
	_ *lifecycle.Execution,
) (CredentialRecoveryPlan, error) {
	return CredentialRecoveryPlan{InstalledPlan: installed}, ErrEffectPrecondition
}

func (effects *installEffects) ApplyCredentialRecoveryPhase(
	context.Context, CredentialRecoveryPlan, lifecycle.Phase,
) error {
	return ErrEffectPrecondition
}

func (effects *installEffects) ApplyInstallPhase(
	_ context.Context,
	plan InstallPlan,
	phase lifecycle.Phase,
) error {
	if effects.calls == nil {
		effects.calls = make(map[lifecycle.Phase]int)
	}
	effects.calls[phase]++
	if strings.HasPrefix(plan.NorthboundOrigin, "https://") && plan.Listener != "127.0.0.1" {
		return errors.New("HTTPS installation escaped loopback")
	}
	if plan.Root == "" || plan.InstallationID == "" || plan.Bundle.Manifest.Release.ID == "" ||
		plan.CorrelationID == "" || plan.Trust.KeyID == "" ||
		len(plan.TrustBytes) == 0 || plan.Port == 0 || plan.NorthboundOrigin == "" || plan.SecurityMail.Digest == "" ||
		installationv1.ValidateSecurityMailConfiguration(plan.SecurityMail.Configuration) != nil {
		return errors.New("install plan is incomplete")
	}
	if phase == effects.failPhase && effects.failErr != nil && (!effects.failOnce || !effects.failed) {
		effects.failed = true
		return effects.failErr
	}
	return nil
}

func (effects *installEffects) RollbackInstall(context.Context, InstallPlan) error {
	effects.rollbackCalls++
	if effects.rollbackErr != nil && (!effects.rollbackFailOnce || !effects.rollbackFailed) {
		effects.rollbackFailed = true
		return effects.rollbackErr
	}
	return nil
}

func (effects *installEffects) ApplyUpgradePhase(
	_ context.Context,
	plan UpgradePlan,
	phase lifecycle.Phase,
) error {
	if effects.upgradeCalls == nil {
		effects.upgradeCalls = make(map[lifecycle.Phase]int)
	}
	effects.upgradeCalls[phase]++
	effects.upgradePlan = plan
	if plan.Source.ReleaseID == "" || plan.Source.ReleaseDigest == "" ||
		plan.Target.Bundle.Manifest.Release.ID == "" || plan.BackupID == "" ||
		plan.CreatedAt.IsZero() || plan.Source.CorrelationID == "" ||
		plan.Source.CorrelationID != plan.Target.CorrelationID ||
		plan.Source.NorthboundOrigin == "" || plan.Source.NorthboundOrigin != plan.Target.NorthboundOrigin ||
		plan.Target.SecurityMail.Digest == "" ||
		installationv1.ValidateSecurityMailConfiguration(plan.Target.SecurityMail.Configuration) != nil {
		return errors.New("upgrade plan is incomplete")
	}
	if phase == effects.upgradeFailPhase && effects.upgradeFailErr != nil &&
		(!effects.upgradeFailOnce || !effects.upgradeFailed) {
		effects.upgradeFailed = true
		return effects.upgradeFailErr
	}
	return nil
}

func (effects *installEffects) RollbackUpgrade(context.Context, UpgradePlan) error {
	effects.upgradeRollbackCalls++
	return effects.upgradeRollbackErr
}

func (effects *installEffects) ApplyRollbackPhase(
	_ context.Context,
	plan RollbackPlan,
	phase lifecycle.Phase,
) error {
	if effects.explicitRollbackCalls == nil {
		effects.explicitRollbackCalls = make(map[lifecycle.Phase]int)
	}
	effects.explicitRollbackCalls[phase]++
	effects.explicitRollbackPlan = plan
	if plan.Current.Bundle.Manifest.Release.ID == "" ||
		plan.Previous.ReleaseID == "" || plan.Previous.ReleaseDigest == "" ||
		plan.Current.CorrelationID == "" ||
		plan.Current.CorrelationID != plan.Previous.CorrelationID ||
		plan.Current.NorthboundOrigin == "" || plan.Current.NorthboundOrigin != plan.Previous.NorthboundOrigin {
		return errors.New("explicit rollback plan is incomplete")
	}
	if phase == effects.explicitRollbackFailPhase &&
		effects.explicitRollbackFailErr != nil &&
		(!effects.explicitRollbackFailOnce || !effects.explicitRollbackFailed) {
		effects.explicitRollbackFailed = true
		return effects.explicitRollbackFailErr
	}
	return nil
}

func (effects *installEffects) InspectBackup(
	_ context.Context,
	plan InstalledPlan,
	backupID string,
) (RecoverySource, error) {
	effects.recoveryInspectCalls++
	if plan.Root == "" || plan.InstallationID == "" || plan.ReleaseID == "" ||
		plan.ReleaseDigest == "" || plan.TrustKeyID == "" || plan.TrustFingerprint == "" ||
		plan.Port == 0 || plan.NorthboundOrigin == "" || backupID == "" {
		return RecoverySource{}, errors.New("recovery inspection plan is incomplete")
	}
	if effects.recoveryInspectErr != nil {
		return RecoverySource{}, effects.recoveryInspectErr
	}
	return effects.recoverySource, nil
}

func (effects *installEffects) PreflightRecovery(
	_ context.Context,
	plan RecoveryPlan,
) error {
	effects.recoveryPreflightCalls++
	effects.recoveryPlan = plan
	if installationv1.ValidateCurrentAuthenticationRecoveryIntent(plan.AuthenticationIntent) != nil ||
		plan.AuthenticationIntent.CommandID != plan.Current.CorrelationID ||
		plan.AuthenticationIntent.InstallationID != plan.Current.InstallationID {
		return errors.New("recovery preflight plan is incomplete")
	}
	return effects.recoveryPreflightErr
}

func (effects *installEffects) ApplyRecoveryPhase(
	_ context.Context,
	plan RecoveryPlan,
	phase lifecycle.Phase,
) error {
	if effects.recoveryCalls == nil {
		effects.recoveryCalls = make(map[lifecycle.Phase]int)
	}
	effects.recoveryCalls[phase]++
	effects.recoveryPlan = plan
	if plan.Current.Root == "" || plan.Current.Root != plan.Target.Root ||
		plan.Current.InstallationID == "" ||
		plan.Current.InstallationID != plan.Target.InstallationID ||
		plan.Current.Bundle.Manifest.Release.ID == "" ||
		plan.Target.Bundle.Manifest.Release.ID == "" ||
		plan.Current.NorthboundOrigin == "" || plan.Current.NorthboundOrigin != plan.Target.NorthboundOrigin ||
		plan.BackupID == "" || plan.BackupDigest == "" ||
		plan.Current.CorrelationID == "" ||
		plan.Current.CorrelationID != plan.Target.CorrelationID {
		return errors.New("recovery plan is incomplete")
	}
	if phase == effects.recoveryFailPhase && effects.recoveryFailErr != nil &&
		(!effects.recoveryFailOnce || !effects.recoveryFailed) {
		effects.recoveryFailed = true
		return effects.recoveryFailErr
	}
	return nil
}

func (effects *installEffects) ObserveInstallation(
	_ context.Context,
	plan InstalledPlan,
) (bool, error) {
	effects.observeCalls++
	if plan.Root == "" || plan.InstallationID == "" || plan.ReleaseID == "" ||
		plan.ReleaseDigest == "" || plan.TrustKeyID == "" || plan.TrustFingerprint == "" ||
		plan.Port == 0 || plan.NorthboundOrigin == "" {
		return false, errors.New("installed plan is incomplete")
	}
	return effects.observeReady, effects.observeErr
}

func (effects *installEffects) VerifyInstallation(
	_ context.Context,
	plan InstalledPlan,
) error {
	effects.verifyCalls++
	if plan.Root == "" || plan.InstallationID == "" || plan.ReleaseID == "" ||
		plan.ReleaseDigest == "" || plan.TrustKeyID == "" || plan.TrustFingerprint == "" ||
		plan.Port == 0 || plan.NorthboundOrigin == "" || plan.CorrelationID == "" {
		return errors.New("installed plan is incomplete")
	}
	return effects.verifyErr
}

func (effects *installEffects) CreateBackup(
	_ context.Context,
	plan BackupPlan,
) error {
	effects.backupCalls++
	effects.backupPlan = plan
	if plan.Root == "" || plan.InstallationID == "" || plan.ReleaseID == "" ||
		plan.NorthboundOrigin == "" || plan.BackupID == "" || plan.CreatedAt.IsZero() {
		return errors.New("backup plan is incomplete")
	}
	return effects.backupErr
}

func (effects *installEffects) WriteSupportEvidence(
	_ context.Context,
	plan SupportPlan,
) error {
	effects.supportCalls++
	effects.supportPlan = plan
	if plan.Root == "" || plan.InstallationID == "" || plan.ReleaseID == "" ||
		plan.NorthboundOrigin == "" || plan.Output == "" || plan.CorrelationID == "" || plan.GeneratedAt.IsZero() {
		return errors.New("support plan is incomplete")
	}
	return effects.supportErr
}

func effectingInstallPhases() []lifecycle.Phase {
	return []lifecycle.Phase{
		lifecycle.PhasePreflight,
		lifecycle.PhaseStaging,
		lifecycle.PhaseLoadingImages,
		lifecycle.PhaseConfiguring,
		lifecycle.PhaseMigrating,
		lifecycle.PhaseStarting,
		lifecycle.PhaseVerifying,
	}
}

func newTestBackend(t *testing.T, effects Effects) *Backend {
	t.Helper()
	backend, err := NewBackend(effects)
	if err != nil {
		t.Fatalf("create backend: %v", err)
	}
	return backend
}

func installRequest(root string, fixture releasetest.Fixture) cli.Request {
	return cli.Request{
		Action: lifecycle.ActionInstall, Root: root,
		Bundle: fixture.Root, TrustKey: fixture.TrustPath,
		SecurityMailConfiguration: "/private/security-mail.json",
		NorthboundOrigin:          "http://matrix.example.test:8080",
	}
}

func upgradeRequest(root string, fixture releasetest.Fixture) cli.Request {
	return cli.Request{
		Action: lifecycle.ActionUpgrade, Root: root,
		Bundle: fixture.Root, SecurityMailConfiguration: "/private/security-mail.json",
	}
}

func readJournal(t *testing.T, root string) lifecycle.Journal {
	t.Helper()
	session, err := journal.Acquire(context.Background(), root)
	if err != nil {
		t.Fatalf("acquire journal: %v", err)
	}
	defer session.Close()
	state, err := session.Read()
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	return state
}

func assertFault(t *testing.T, err error, class cli.FaultClass, code string) {
	t.Helper()
	var value *cli.Fault
	if !errors.As(err, &value) || value.Class != class || value.Code != code {
		t.Fatalf("fault = %#v / %v, want %s/%s", value, err, class, code)
	}
}

func writeReleaseFixture(t *testing.T) releasetest.Fixture {
	t.Helper()
	fixture, err := releasetest.Write(t.TempDir())
	if err != nil {
		t.Fatalf("write release fixture: %v", err)
	}
	return fixture
}

func writeReleaseSequence(t *testing.T, count int) []releasetest.Fixture {
	t.Helper()
	fixtures, err := releasetest.WriteSequence(t.TempDir(), count)
	if err != nil {
		t.Fatalf("write release fixture sequence: %v", err)
	}
	return fixtures
}

func materializeInstalledRelease(
	t *testing.T,
	root string,
	fixture releasetest.Fixture,
) {
	t.Helper()
	trustBytes, err := os.ReadFile(fixture.TrustPath)
	if err != nil {
		t.Fatalf("read fixture trust: %v", err)
	}
	verified, err := release.VerifyDirectory(fixture.Root, trustBytes)
	if err != nil {
		t.Fatalf("verify fixture release: %v", err)
	}
	releases := filepath.Join(root, "releases")
	if err := os.MkdirAll(releases, 0o700); err != nil {
		t.Fatalf("create installed release directory: %v", err)
	}
	trustTarget := filepath.Join(root, filepath.FromSlash(layout.ReleaseTrust))
	if err := os.MkdirAll(filepath.Dir(trustTarget), 0o700); err != nil {
		t.Fatalf("create installed trust directory: %v", err)
	}
	if err := os.WriteFile(
		trustTarget, trustBytes, 0o600,
	); err != nil {
		t.Fatalf("write installed trust: %v", err)
	}
	if _, err := release.StageDirectory(
		verified, trustBytes,
		filepath.Join(root, filepath.FromSlash(layout.ReleaseDirectory(fixture.Manifest.Release.ID))),
	); err != nil {
		t.Fatalf("stage installed release: %v", err)
	}
}

func materializeProductlessInstalledRelease(
	t *testing.T,
	root string,
	fixture releasetest.Fixture,
) {
	t.Helper()
	trustBytes, err := os.ReadFile(fixture.TrustPath)
	if err != nil {
		t.Fatalf("read productless fixture trust: %v", err)
	}
	if _, err := release.VerifyInstalledDirectory(fixture.Root, trustBytes); err != nil {
		t.Fatalf("verify productless fixture release: %v", err)
	}
	trustTarget := filepath.Join(root, filepath.FromSlash(layout.ReleaseTrust))
	if err := os.MkdirAll(filepath.Dir(trustTarget), 0o700); err != nil {
		t.Fatalf("create productless trust directory: %v", err)
	}
	if err := os.WriteFile(trustTarget, trustBytes, 0o600); err != nil {
		t.Fatalf("write productless installed trust: %v", err)
	}
	destination := filepath.Join(
		root, filepath.FromSlash(layout.ReleaseDirectory(fixture.Manifest.Release.ID)),
	)
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatalf("create productless release parent: %v", err)
	}
	if err := os.CopyFS(destination, os.DirFS(fixture.Root)); err != nil {
		t.Fatalf("copy productless installed release: %v", err)
	}
}

func initializeInstalledReleaseJournal(
	t *testing.T,
	root string,
	fixture releasetest.Fixture,
) {
	t.Helper()
	state, err := lifecycle.New(
		"mxi-11111111111111111111111111111111",
		lifecycle.ReleaseTrust{
			KeyID: fixture.Trust.KeyID, Fingerprint: fixture.Trust.PublicKeyFingerprint,
		},
	)
	if err != nil {
		t.Fatalf("create installed predecessor journal: %v", err)
	}
	at := time.Date(2026, 9, 7, 1, 0, 0, 0, time.UTC)
	securityMail, err := (&installEffects{}).ReadSecurityMailConfiguration(
		context.Background(),
		"/private/security-mail.json",
	)
	if err != nil {
		t.Fatalf("read installed predecessor security mail configuration: %v", err)
	}
	defer func() { securityMail.Configuration.Password = iamv1.Secret{} }()
	started, err := lifecycle.Start(state, lifecycle.Command{
		ID: "cmd-11111111111111111111111111111111", Action: lifecycle.ActionInstall,
		InputDigest: fixture.ManifestDigest, TargetReleaseID: fixture.Manifest.Release.ID,
		SecurityMailDigest: securityMail.Digest,
		NorthboundOrigin:   "http://matrix.example.test:8080",
		RequestedAt:        at,
	})
	if err != nil {
		t.Fatalf("start installed predecessor journal: %v", err)
	}
	state = started.Journal
	for state.Active != nil {
		next, ok := lifecycle.NextPhase(state.Active.Command.Action, state.Active.Phase)
		if !ok {
			t.Fatalf("installed predecessor phase %s has no successor", state.Active.Phase)
		}
		at = at.Add(time.Microsecond)
		state, err = lifecycle.Advance(state, state.Active.Command.ID, next, at)
		if err != nil {
			t.Fatalf("advance installed predecessor journal: %v", err)
		}
	}
	session, err := journal.Acquire(context.Background(), root)
	if err != nil {
		t.Fatalf("acquire installed predecessor journal: %v", err)
	}
	defer session.Close()
	if err := session.Initialize(state); err != nil {
		t.Fatalf("initialize installed predecessor journal: %v", err)
	}
}

func TestRollbackRequiresEveryCurrentProductComponent(t *testing.T) {
	current := release.Manifest{Products: []release.Product{release.ApplicationPaaSProduct("v0.3.0"), release.DevOpsProduct("v0.3.0")}}
	target := release.Manifest{Products: []release.Product{release.ApplicationPaaSProduct("v0.2.0"), release.DevOpsProduct("v0.2.0")}}
	if !retainsProductInventory(current, target) {
		t.Fatal("unchanged product inventory cannot roll back")
	}
	for _, missing := range current.Products[0].RequiredComponents {
		prior := release.ApplicationPaaSProduct("v0.2.0")
		prior.RequiredComponents = slices.DeleteFunc(prior.RequiredComponents, func(component string) bool { return component == missing })
		candidate := target
		candidate.Products = []release.Product{prior, target.Products[1]}
		if retainsProductInventory(current, candidate) {
			t.Fatalf("rollback lost the %s management path", missing)
		}
	}
	target.Products[0].RequiredComponents = []string{"elasticsearch", "mysql", "paas", "rabbitmq"}
	if retainsProductInventory(current, target) {
		t.Fatal("Logstash would lose its management path after rollback")
	}
	target.Products = []release.Product{release.ApplicationPaaSProduct("v0.2.0")}
	if retainsProductInventory(current, target) {
		t.Fatal("optional product would lose its authority after rollback")
	}
}

func TestProductExpansionFailureResumesAfterCandidateMayAcceptResources(t *testing.T) {
	for _, phase := range []lifecycle.Phase{lifecycle.PhaseLoadingImages, lifecycle.PhaseStarting, lifecycle.PhaseVerifying} {
		t.Run(string(phase), func(t *testing.T) {
			fixtures, err := releasetest.WriteProductFoundationUpgrade(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			legacy, target := fixtures[0], fixtures[1]
			effects := &installEffects{upgradeFailPhase: phase, upgradeFailErr: ErrEffectVerification, upgradeFailOnce: true}
			backend := newTestBackend(t, effects)
			root := filepath.Join(t.TempDir(), "matrix")
			initializeInstalledReleaseJournal(t, root, legacy)
			materializeProductlessInstalledRelease(t, root, legacy)
			request := upgradeRequest(root, target)
			_, err = backend.Run(context.Background(), request)
			state := readJournal(t, root)
			if phase == lifecycle.PhaseLoadingImages {
				assertFault(t, err, cli.FaultVerification, "IMAGE_VERIFICATION_FAILED")
				if state.Active != nil || state.Last == nil || state.Last.Outcome != lifecycle.OutcomeRolledBack || effects.upgradeRollbackCalls != 1 {
					t.Fatal("pre-start failure did not restore the source")
				}
				return
			}
			assertFault(t, err, cli.FaultUnavailable, "EFFECT_OUTCOME_UNKNOWN")
			if state.Active == nil || state.Active.Phase != phase || state.CurrentReleaseID != legacy.Manifest.Release.ID || effects.upgradeRollbackCalls != 0 {
				t.Fatal("product expansion discarded the candidate or advanced its release")
			}
			commandID, backupID := state.Active.Command.ID, state.Active.Command.BackupID
			result, err := backend.Run(context.Background(), request)
			if err != nil || result.ReleaseID != target.Manifest.Release.ID {
				t.Fatalf("resume candidate: %#v / %v", result, err)
			}
			state = readJournal(t, root)
			if state.Active != nil || state.Last == nil || state.Last.Command.ID != commandID || state.Last.Command.BackupID != backupID || state.Last.Outcome != lifecycle.OutcomeSucceeded || effects.upgradeRollbackCalls != 0 {
				t.Fatal("resumed upgrade replaced intent or attempted unsafe rollback")
			}
		})
	}
}
