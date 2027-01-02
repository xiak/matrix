package mainline

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func TestWorkbenchSeparatesChecksReplaysAndDeploymentEvidence(t *testing.T) {
	a, s := approvedSource(t)
	r := s.Run
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	enrollment := domain.Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: a.Destination,
		Target: domain.DeliveryTarget{Application: "shop", Deployment: "shop-web", Component: "api", Version: 8, Generation: 3}}
	head := r.Input.Change
	candidate := domain.Candidate{RunID: r.ID, Head: head.HeadCommit, Base: head.TrustedBaseCommit, Number: head.Number, Revision: r.Input.PipelineRevisionDigest,
		Input: r.InputDigest, Binding: r.Input.RepositoryBindingDigest, MergeID: "merge", PushID: "push", Commit: a.MergeCommit}
	d := domain.Delivery{Candidate: candidate, ObservedAt: r.UpdatedAt.Add(time.Second), Phase: domain.Pending}
	state := Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: candidate.Revision, Enrollment: &enrollment, Deliveries: []domain.Delivery{d}}
	evidence := RunEvidence{Run: r}
	project := func() ChangeFlow {
		t.Helper()
		out, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{evidence})
		if err != nil || len(out.Flows) != 1 {
			t.Fatalf("project %s: %v", d.Phase, err)
		}
		return out.Flows[0]
	}
	// Original check has fallen out of the MR window but its delivery remains.
	if f := project(); f.Stages[mergeStage].State != "SUCCEEDED" || f.Stages[buildStage].State != "WAITING" || len(f.History) != 0 {
		t.Fatal(f)
	}
	state.Executor = &ExecutorStatus{Command: domain.ExecutorCommand{Paused: true}}
	if f := project(); f.Reason != "EXECUTOR_PAUSED" || f.Stages[buildStage].State != "BLOCKED" {
		t.Fatal(f)
	}
	state.Executor = nil
	t.Run("separate signed build cannot enter the publisher", func(t *testing.T) {
		sign := func(c domain.Transition) domain.SignedTransition {
			return domain.SignedTransition{Change: c, Signature: hex.EncodeToString(ed25519.Sign(key, c.SigningBytes(enrollment)))}
		}
		q := domain.BuildRequest{Candidate: candidate, Version: 1, ClaimDigest: domain.ContentDigest([]byte("claim")), ReceiptDigest: domain.ContentDigest([]byte("receipt")), PoolVersion: 2}
		claim := sign(q.ClaimStatement())
		lease, err := d.Advance(enrollment, claim.Change, d.ObservedAt.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		q.Claim = &claim
		q.Until = lease.LeaseUntil
		old := q.Task()
		q.Challenge.Nonce = "fresh"
		q.Challenge.Renewal = "renewed"
		if q.Task() != old {
			t.Fatal("renewal changed task identity")
		}
		for _, alter := range []func(*domain.BuildRequest){
			func(x *domain.BuildRequest) { x.PoolVersion++ },
			func(x *domain.BuildRequest) { x.Challenge.Assignment.Version++ },
			func(x *domain.BuildRequest) { x.Challenge.Workload = "other" },
			func(x *domain.BuildRequest) { x.Challenge.Consent = "other" },
			func(x *domain.BuildRequest) { x.ReceiptDigest = "other" },
			func(x *domain.BuildRequest) { x.ClaimDigest = "other" },
			func(x *domain.BuildRequest) { x.Version++ },
			func(x *domain.BuildRequest) { x.Candidate.Input = "other" },
		} {
			changed := q
			alter(&changed)
			if changed.Task() == old {
				t.Fatal("lease was transferable")
			}
		}
		result := q.Result(&domain.BuildEvidence{SourceDigest: domain.ContentDigest([]byte("src")), ManifestDigest: domain.ContentDigest([]byte("oci")), BinaryDigest: domain.ContentDigest([]byte("app")), Toolchain: devops.Go126OfflineToolchainImageDigest})
		now := lease.ObservedAt.Add(time.Second)
		if _, err = lease.Advance(enrollment, result, lease.LeaseUntil); err == nil {
			t.Fatal("accepted an expired receipt")
		}
		bad := *result.Build
		bad.Toolchain = bad.BinaryDigest
		if _, err = lease.Advance(enrollment, q.Result(&bad), now); err == nil {
			t.Fatal("accepted a substitute toolchain")
		}
		built, err := lease.Advance(enrollment, result, now)
		if err != nil || built.Artifact != nil || built.Claimable(now) || !built.LeaseUntil.IsZero() {
			t.Fatal("invalid built state", err)
		}
		st := state
		st.Deliveries = []domain.Delivery{built}
		records := RunEvidence{Run: r, Records: []RecordedTransition{{Delivery: lease, Receipt: claim}, {Delivery: built, Receipt: sign(result)}}}
		w, err := st.project(t.Context(), r.Scope.TenantID, []RunEvidence{records})
		if err != nil || len(w.Flows) != 1 || w.Flows[0].Stages[buildStage].State != "SUCCEEDED" || w.Flows[0].Stages[publishStage].State != "BLOCKED" || w.Flows[0].Reason != "PUBLICATION_AUTHORIZATION_REQUIRED" {
			t.Fatal("unexpected publication", err)
		}
		result.Task = domain.ContentDigest([]byte("other-lease"))
		records.Records[1].Receipt = sign(result)
		if _, err = st.project(t.Context(), r.Scope.TenantID, []RunEvidence{records}); err == nil {
			t.Fatal("accepted signature from a different lease")
		}
		st.Deliveries = []domain.Delivery{lease}
		records.Records = records.Records[:1]
		auth := port.Authorization{TenantID: r.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "writer"}, DecisionID: "write", Action: iam.ActionDevOpsPipelineActivate, Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(r.PipelineID)}, RequestID: "order", CorrelationID: "test"}
		ledger := Ledger{Store: &changeArchive{now: st, evidence: records}}
		publish := domain.Transition{RunID: r.ID, Commit: candidate.Commit, Phase: domain.Publishing, Expected: lease.Version}
		for _, s := range []domain.SignedTransition{claim, sign(publish), sign(result)} {
			if _, err := ledger.Report(t.Context(), auth, r.PipelineID, s); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("user took over delegated build", err)
			}
		}
	})
	step := func(phase domain.DeliveryPhase, h domain.Handoff, v *domain.ArtifactVersion) {
		t.Helper()
		change := domain.Transition{RunID: r.ID, Commit: candidate.Commit, Phase: phase, Expected: d.Version, Handoff: h, Artifact: v}
		sig := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(enrollment)))}
		next, err := d.Advance(enrollment, change, d.ObservedAt.Add(time.Second))
		if err != nil {
			t.Fatal(phase, err)
		}
		d = next
		state.Deliveries[0] = next
		evidence.Records = append(evidence.Records, RecordedTransition{Delivery: next, Receipt: sig})
	}
	for _, p := range []domain.DeliveryPhase{domain.Building, domain.Publishing, domain.PublishFailed, domain.Building, domain.Publishing} {
		step(p, domain.Handoff{}, nil)
	}
	if f := project(); f.Reason != "" || f.Stages[publishStage].State != "RUNNING" || f.History[2].Phase != domain.PublishFailed || f.History[4].Attempt != 2 {
		t.Fatal(f)
	}
	v := domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: a.Destination, RunID: r.ID, InputDigest: candidate.Input, BindingDigest: candidate.Binding, MergeCommit: candidate.Commit, SourceDigest: domain.ContentDigest([]byte("source")), Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: domain.ContentDigest([]byte("manifest"))}
	id, err := v.CommandID()
	if err != nil {
		t.Fatal(err)
	}
	v.ID = id
	step(domain.Published, domain.Handoff{}, &v)
	evidence.Artifact = &v
	decision := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) port.Authorization {
		return port.Authorization{TenantID: r.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "reviewer"}, DecisionID: "read", Action: action,
			Resource: iam.ResourceReference{Kind: kind, ID: string(id)}, RequestID: "request", CorrelationID: "correlation"}
	}
	t.Run("package proof remains readable without joint deployment authority", func(t *testing.T) {
		archive := &changeArchive{now: state, evidence: evidence}
		// No flow, deployment or approval reader is installed here.
		proof, err := (Ledger{Store: archive}).SupplyChain(t.Context(), r.ProjectID, r.PipelineID, r.ID,
			decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID),
			decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, r.PipelineID),
			decision(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, r.ID))
		if err != nil || proof.ArtifactID != v.ID || proof.ManifestDigest != v.ManifestDigest {
			t.Fatal("package evidence required a hosting lookup", err)
		}
	})
	t.Run("publication retry must repeat the signed inventory", func(t *testing.T) {
		archive := &changeArchive{now: state, evidence: evidence}
		archive.evidence.Records = slices.Clone(evidence.Records)
		ledger := Ledger{Store: archive}
		auth := port.Authorization{TenantID: r.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "writer"}, DecisionID: "write",
			Action: iam.ActionDevOpsPipelineActivate, Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(r.PipelineID)}, RequestID: "request", CorrelationID: "correlation"}
		last := &archive.evidence.Records[len(archive.evidence.Records)-1].Receipt
		old := *last
		sign := func(inventory *domain.GoInventory) domain.SignedTransition {
			signed := old
			signed.Change.Inventory = inventory
			signed.Signature = hex.EncodeToString(ed25519.Sign(key, signed.Change.SigningBytes(enrollment)))
			return signed
		}
		inventory := domain.GoInventory{GoVersion: "go1.26.8", Module: "example.org/freight", BinaryDigest: domain.ContentDigest([]byte("executable")), Modules: []domain.LinkedModule{}}
		*last = sign(&inventory)
		if saved, err := ledger.Report(t.Context(), auth, r.PipelineID, *last); err != nil || saved.Version != d.Version {
			t.Fatal("lost acknowledgment", err)
		}
		other := inventory
		other.BinaryDigest = domain.ContentDigest([]byte("different"))
		for _, resigned := range []domain.SignedTransition{old, sign(&other)} {
			if _, err := ledger.Report(t.Context(), auth, r.PipelineID, resigned); !errors.Is(err, ErrStale) {
				t.Fatal("retry replaced evidence", err)
			}
		}
		retry := *last
		last.Change.Inventory = nil
		if _, err := ledger.Report(t.Context(), auth, r.PipelineID, retry); !errors.Is(err, ErrStale) {
			t.Fatal("acknowledged a corrupted stored statement", err)
		}
		archive.now.Deliveries = []domain.Delivery{archive.evidence.Records[len(archive.evidence.Records)-2].Delivery}
		illegal := archive.evidence.Records[len(archive.evidence.Records)-2].Receipt
		illegal.Change.Inventory = &inventory
		illegal.Signature = hex.EncodeToString(ed25519.Sign(key, illegal.Change.SigningBytes(enrollment)))
		if _, err := ledger.Report(t.Context(), auth, r.PipelineID, illegal); !errors.Is(err, ErrStale) {
			t.Fatal("accepted inventory on a publishing retry", err)
		}
	})
	state.DeploymentHeld = true
	if f := project(); f.Reason != "JOINT_RELEASE_PENDING" || f.Stages[deployStage].State != "BLOCKED" {
		t.Fatal(f)
	}
	if err := ReconcileHosting(t.Context(), nil, enrollment, d, state, false, nil); err != nil {
		t.Fatal("waiting for approval must not issue a hosting request", err)
	}
	state.DeploymentHeld = false
	sources := []ReleaseSource{{Timeline: state, Evidence: []RunEvidence{evidence}, SourceID: "one", Repository: "team/one"}}
	members, err := verifyRelease(t.Context(), r.Scope.TenantID, sources)
	if err != nil || len(members) != 1 || members[0].Attempt != 2 || members[0].Manifest != v.ManifestDigest || members[0].Target != enrollment.Target {
		t.Fatal("invalid release projection", err)
	}
	invalid := evidence
	invalid.Artifact = nil
	if joined, err := verifyRelease(t.Context(), r.Scope.TenantID, append(sources, ReleaseSource{Timeline: state, Evidence: []RunEvidence{invalid}})); err == nil || joined != nil {
		t.Fatal("partial join on invalid artifact")
	}

	h := domain.Handoff{SourceGeneration: 3, Previous: "old", Expected: 8, Generation: 4}
	t.Run("split release authority across two signed repositories", func(t *testing.T) { checkReleaseAuthority(t, sources[0], false, key, h) })
	t.Run("version calendar pins both signed repositories", func(t *testing.T) { checkReleaseAuthority(t, sources[0], true, key, h) })
	checkJointFence(t, state, members[0], key, h)
	step(domain.Deploying, h, nil)
	h.Operation, h.Revision, h.Observed = "deploy", "new", 9
	t.Run("business acceptance binds the exact live deployment", func(t *testing.T) {
		change := domain.Transition{RunID: r.ID, Commit: candidate.Commit, Phase: domain.Deployed, Expected: d.Version, Handoff: h}
		receipt := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(enrollment)))}
		done, err := d.Advance(enrollment, change, d.ObservedAt.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		live := state
		live.Deliveries = []domain.Delivery{done}
		proof := evidence
		proof.Records = append(slices.Clone(proof.Records), RecordedTransition{Delivery: done, Receipt: receipt})
		item := domain.Requirement{RequirementSummary: domain.RequirementSummary{ID: "quote", Version: 2, State: "REVIEWED"}, Scope: r.Scope, Project: r.ProjectID, Changes: []domain.RequirementChange{{Pipeline: r.PipelineID, Run: r.ID, InputDigest: r.InputDigest}}}
		reads := map[devops.ResourceID]port.Authorization{r.PipelineID: {Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(r.PipelineID)}}}
		inspect := func() error {
			tx := &releaseChecks{sources: map[devops.ResourceID]ReleaseSource{r.PipelineID: {Timeline: live, Evidence: []RunEvidence{proof}}}}
			check, err := checkDeployments(t.Context(), tx, item, reads)
			if err != nil {
				return err
			}
			attested, err := check.Confirm(check.Digest)
			if err == nil && (len(attested) != 1 || attested[0].Manifest != v.ManifestDigest || attested[0].Run != r.ID || attested[0].Operation != h.Operation || attested[0].Version != done.Version) {
				t.Fatal("wrong deployment attestation")
			}
			return err
		}
		if err := inspect(); err != nil {
			t.Fatal("valid signed deployment", err)
		}
		last := &proof.Records[len(proof.Records)-1].Receipt
		saved := *last
		last.Change.HostingIntent = domain.ContentDigest([]byte("other dispatch"))
		last.Signature = hex.EncodeToString(ed25519.Sign(key, last.Change.SigningBytes(enrollment)))
		if err := inspect(); err == nil {
			t.Fatal("accepted terminal signature for another dispatch")
		}
		*last = saved
		live.Rollback = &domain.RollbackRequest{RunID: r.ID}
		if err := inspect(); err == nil {
			t.Fatal("rollback pending")
		}
		live.Rollback = nil
		item.Changes[0].InputDigest = domain.ContentDigest([]byte("other"))
		if err := inspect(); err == nil {
			t.Fatal("substituted commit")
		}
		item.Changes[0].InputDigest = r.InputDigest
		proof.Records[len(proof.Records)-1].Receipt.Signature = ""
		if err := inspect(); err == nil {
			t.Fatal("missing signed receipt")
		}
	})
	step(domain.DeployFailed, h, nil)
	if f := project(); f.Reason != "DEPLOY_FAILED" || f.Stages[deployStage].State != "FAILED" {
		t.Fatal(f)
	}
	state.Rollback = &domain.RollbackRequest{RunID: r.ID, ArtifactID: devops.ResourceID(v.ID), Deployment: "shop-web", Generation: 4, Previous: "old", Version: d.Version}
	t.Run("rollback authority binds the observed deployment", func(t *testing.T) { checkRollbackAuthority(t, state, key) })
	if f := project(); f.Reason != "ROLLBACK_REQUESTED" || f.Stages[rollbackStage].State != "WAITING" {
		t.Fatal(f)
	}
	h = domain.Handoff{SourceGeneration: 3, Previous: "old", Expected: 9, Generation: 5}
	step(domain.RollingBack, h, nil)
	h.Operation, h.Revision, h.Observed = "rollback", "old", 10
	step(domain.RolledBack, h, nil)
	t.Run("batch impact uses the exact rollback receipt", func(t *testing.T) {
		src := sources[0]
		src.Timeline, src.Evidence = state, []RunEvidence{evidence}
		live := []ReleaseSource{src}
		verified, err := verifyRelease(t.Context(), r.Scope.TenantID, live)
		if err != nil {
			t.Fatal(err)
		}
		batch := domain.ReleaseFlow{Digest: "frozen", Members: members, State: "RELEASING"}
		got := releaseView(batch, verified, live, d.ObservedAt).Candidates[0]
		if got.Handoff == nil || *got.Handoff != h || got.Phase != "ROLLED_BACK" ||
			got.Generation != 3 || got.ResourceVersion != 8 || got.Component != enrollment.Target.Component {
			t.Fatalf("rollback mixed with the initial deployment: %#v", got)
		}
		for _, change := range []func(*domain.ReleaseMember){
			func(m *domain.ReleaseMember) { m.SourceID = "other" },
			func(m *domain.ReleaseMember) { m.ArtifactID = "other" },
			func(m *domain.ReleaseMember) { m.Target.Version++ },
			func(m *domain.ReleaseMember) { m.Target.Component = "other" },
			func(m *domain.ReleaseMember) { m.Revision = "other" },
		} {
			frozen := members[0]
			change(&frozen)
			batch.Members = []domain.ReleaseMember{frozen}
			item := releaseView(batch, verified, live, d.ObservedAt).Candidates[0]
			if item.Handoff != nil || item.Phase != frozen.Phase {
				t.Fatal("substituted release evidence", item)
			}
		}
	})
	if f := project(); f.Stages[deployStage].State != "FAILED" || f.Stages[rollbackStage].State != "SUCCEEDED" || len(f.History) != 10 || f.Reason != "" ||
		f.History[5].Handoff != nil || f.History[6].Handoff == nil || f.History[6].Handoff.Operation != "" ||
		f.History[7].Handoff == nil || f.History[7].Handoff.Operation != "deploy" || f.History[7].Handoff.Revision != "new" ||
		f.History[9].Handoff == nil || *f.History[9].Handoff != h {
		t.Fatal(f)
	}

	t.Run("delivery history keeps retry, failed deployment and confirmed recovery independent", func(t *testing.T) {
		at := d.ObservedAt.Add(time.Second)
		pair := r.Status.CompletedAt.Add(317 * time.Microsecond)
		source := DeliveryEvidence{Enrollment: enrollment, MergeReceivedAt: pair, PushReceivedAt: *r.Status.CompletedAt, Artifact: &v, Records: slices.Clone(evidence.Records)}
		for _, rec := range source.Records {
			source.Stages = append(source.Stages, StageReceipt{SourceDigest: domain.ContentDigest([]byte(rec.Receipt.Signature)), ReceivedAt: rec.Delivery.ObservedAt, ProcessedAt: &at})
		}
		row := CheckRecord{Run: r, Delivery: &source}
		var p HistoryProgress
		sample, bad := p.reconcileDelivery(row, at)
		if bad || sample == nil || p.DeliveryIndexed != 10 || sample.Steps[5].Attempt != 2 || sample.ArtifactID != v.ID {
			t.Fatal("lost stage", p)
		}
		got, err := domain.SummarizeDeliveries([]domain.DeliverySample{*sample})
		if err != nil || got.Tracked != 1 || got.Published != 1 || got.Deployed != 0 || got.DeployFailed != 1 || got.RolledBack != 1 ||
			got.RollbackFailed != 0 || got.TimeToDeploy.P50 != nil || got.TimeToDeploy.Samples != 0 ||
			*got.MergeWait.P50 != 317 || *got.TimeToPublish.P99 != source.Records[5].Delivery.ObservedAt.Sub(pair).Microseconds() ||
			*got.TimeToRollback.P95 != 1000000 {
			t.Fatal("mixed failed deployment and recovery", got, err)
		}
		for name, mutate := range map[string]func(*DeliveryEvidence){
			"missing push":    func(x *DeliveryEvidence) { x.PushReceivedAt = time.Time{} },
			"late pair":       func(x *DeliveryEvidence) { x.MergeReceivedAt = at },
			"reordered":       func(x *DeliveryEvidence) { x.Records[1], x.Records[2] = x.Records[2], x.Records[1] },
			"wrong signature": func(x *DeliveryEvidence) { x.Records[4].Receipt = x.Records[1].Receipt },
			"absent artifact": func(x *DeliveryEvidence) { x.Artifact = nil },
			"unknown revision": func(x *DeliveryEvidence) {
				x.Enrollment.Destination.RevisionDigest = domain.ContentDigest([]byte("new"))
			},
			"receipt before observation": func(x *DeliveryEvidence) { x.Stages[3].ReceivedAt = pair },
			"processing after snapshot":  func(x *DeliveryEvidence) { later := at.Add(time.Microsecond); x.Stages[2].ProcessedAt = &later },
		} {
			t.Run(name, func(t *testing.T) {
				c := source
				c.Records = slices.Clone(c.Records)
				c.Stages = slices.Clone(c.Stages)
				mutate(&c)
				var p HistoryProgress
				if sample, conflict := p.reconcileDelivery(CheckRecord{Run: r, Delivery: &c}, at); !conflict || sample != nil || p.DeliveryConflicts == 0 || p.DeliveryExpected != p.DeliveryConflicts+p.DeliveryIndexed {
					t.Fatal("accepted conflicting evidence", p)
				}
			})
		}
	})
	t.Run("exact run read explains the check without disclosing it to a different grant", func(t *testing.T) {
		stopped := r
		stopped.Status.State, stopped.Status.Stage, stopped.Status.Reason = devops.PipelineRunFailed, devops.PipelineRunStageFetch, devops.PipelineRunReasonCommitMismatch
		ledger := Ledger{Store: &changeArchive{evidence: RunEvidence{Run: stopped}}}
		read := func(id devops.ResourceID) (ChangeDetail, error) {
			return ledger.Change(t.Context(), r.ProjectID, r.PipelineID, r.ID, decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID),
				decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, r.PipelineID), decision(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, id))
		}
		if detail, err := read(r.ID); err != nil || detail.Issue == nil || detail.Issue.Stage != "FETCH" || detail.Issue.Reason != "COMMIT_MISMATCH" || detail.Flow.Reason != "CHECK_FAILED" {
			t.Fatal(detail.Issue, err)
		}
		if detail, err := read("another"); err == nil || detail.Issue != nil {
			t.Fatal("crossed run authorization", detail.Issue)
		}
	})
	t.Run("historical project detail uses the original signed deployment and rollback", func(t *testing.T) {
		now := Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: domain.ContentDigest([]byte("replacement"))}
		repo := &changeArchive{now: now, evidence: evidence, enrollment: enrollment}
		ledger := Ledger{Store: repo}
		load := func() (ChangeDetail, error) {
			return ledger.Change(t.Context(), r.ProjectID, r.PipelineID, r.ID,
				decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID),
				decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, r.PipelineID),
				decision(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, r.ID))
		}
		detail, err := load()
		if err != nil || detail.Target == nil || *detail.Target != enrollment.Target || detail.Delivery == nil || detail.Delivery.Phase != domain.RolledBack ||
			detail.Flow.Revision != r.Input.PipelineRevisionDigest || len(detail.Flow.History) != 10 ||
			detail.Flow.History[7].Handoff.Operation != "deploy" || detail.Flow.History[9].Handoff.Operation != "rollback" {
			t.Fatalf("historical chain: %+v %v", detail, err)
		}
		loadProof := func() (SupplyChain, error) {
			return ledger.SupplyChain(t.Context(), r.ProjectID, r.PipelineID, r.ID,
				decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID),
				decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, r.PipelineID),
				decision(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, r.ID))
		}
		projectRead := decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID)
		collection := decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection")
		collection.List = true
		loadUsage := func(anchor string, revoke bool) (ModuleUsagePage, error) {
			checked := false
			return ledger.ModuleUsage(t.Context(), r.ProjectID, projectRead, collection, anchor, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
				if kind == iam.ResourcePipelineRun {
					if checked && revoke {
						return port.Authorization{}, port.ErrPermissionDenied
					}
					checked = true
				}
				return decision(action, kind, id), nil
			})
		}
		legacy, err := loadUsage("", false)
		if err != nil || len(legacy.Items) != 1 || legacy.Items[0].InventoryStatus != "MISSING" || legacy.Items[0].Inventory != nil || legacy.Items[0].Target == nil || *legacy.Items[0].Target != enrollment.Target {
			t.Fatal("legacy rollback lost its original target", err)
		}
		if revoked, err := loadUsage("", true); !errors.Is(err, domain.ErrPublicationDenied) || revoked.Items != nil {
			t.Fatal("lost grant returned a publication", err)
		}
		if end, err := loadUsage(v.ID, false); err != nil || end.Items == nil || len(end.Items) != 0 || end.NextAfter != "" {
			t.Fatal("repeated a page anchor", err)
		}
		historical, err := loadProof()
		if err != nil || historical.Inventory != nil || historical.InventoryStatus != "MISSING" || historical.ManifestDigest != v.ManifestDigest {
			t.Fatal("invented legacy evidence", err)
		}
		repo.evidence.Records = slices.Clone(repo.evidence.Records)
		i := slices.IndexFunc(repo.evidence.Records, func(x RecordedTransition) bool { return x.Delivery.Phase == domain.Published })
		row := &repo.evidence.Records[i]
		row.Receipt.Change.Inventory = &domain.GoInventory{Module: "shop", GoVersion: "go1.26.8", BinaryDigest: domain.ContentDigest([]byte("binary")), Modules: []domain.LinkedModule{}}
		if got, err := loadProof(); !errors.Is(err, errEvidence) || got.ArtifactID != "" {
			t.Fatal("unsigned inventory disclosed", err)
		}
		if got, err := loadUsage("", false); !errors.Is(err, errEvidence) || got.Items != nil {
			t.Fatal("unsigned inventory reached usage", err)
		}
		row.Receipt.Signature = hex.EncodeToString(ed25519.Sign(key, row.Receipt.Change.SigningBytes(enrollment)))
		proof, err := loadProof()
		if err != nil || proof.InventoryStatus != "VERIFIED" || proof.Inventory == nil || !proof.RecordedAt.Equal(row.Delivery.ObservedAt) ||
			proof.SignerDigest != domain.ContentDigest(key.Public().(ed25519.PublicKey)) || proof.MergeCommit != candidate.Commit || proof.SourceDigest != v.SourceDigest || proof.RevisionDigest != candidate.Revision {
			t.Fatal("unverified proof", err)
		}
		usage, err := loadUsage("", false)
		if err != nil || len(usage.Items) != 1 || usage.Items[0].InventoryStatus != "VERIFIED" || usage.Items[0].Inventory.BinaryDigest != proof.Inventory.BinaryDigest || usage.Items[0].RecordedAt != proof.RecordedAt || usage.Items[0].ManifestDigest != proof.ManifestDigest {
			t.Fatal("repeated or lost publication after rollback", err)
		}
		repo.evidence.Records = evidence.Records
		repo.enrollment.Target.Generation++
		if got, e := load(); !errors.Is(e, errEvidence) || got.Delivery != nil || got.Target != nil {
			t.Fatal("accepted target substituted after delivery", e)
		}
		repo.enrollment = enrollment
		repo.evidence.Records = slices.Clone(evidence.Records)
		repo.evidence.Records[0].Receipt.Signature = strings.Repeat("0", 128)
		if got, e := load(); !errors.Is(e, errEvidence) || got.Flow.RunID != "" {
			t.Fatal("exposed partial chain with invalid signature", e)
		}
	})
	replay, err := domain.ReplayPipelineRun(r, devops.ResourceID("operation-"+strings.Repeat("9", 64)), devops.SubjectRef{Kind: devops.SubjectUser, ID: "approver"}, d.ObservedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []devops.PipelineRunState{devops.PipelineRunFetching, devops.PipelineRunVerifying, devops.PipelineRunReporting, devops.PipelineRunSucceeded} {
		var reason devops.PipelineRunReason
		if p == devops.PipelineRunSucceeded {
			reason = devops.PipelineRunReasonCompleted
		}
		replay, err = domain.AdvancePipelineRun(replay, p, reason, replay.UpdatedAt.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	state.Checks = []Check{{RunID: replay.ID, Head: head.HeadCommit, Number: head.Number, Phase: replay.Status.State, UpdatedAt: replay.UpdatedAt}}
	out, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{evidence, {Run: replay}})
	if err != nil || len(out.Flows) != 2 || out.Flows[0].ReplayOf != r.ID || out.Flows[0].Reason != "REPLAY_ONLY" || len(out.Flows[0].History) != 0 || out.Flows[1].RunID != r.ID {
		t.Fatal("replay inherited deployment evidence", err)
	}
	t.Run("replay follows only its separately authorized direct original", func(t *testing.T) {
		now := Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: domain.ContentDigest([]byte("replacement"))}
		repo := &changeArchive{now: now, evidence: evidence, enrollment: enrollment, replay: &replay}
		ledger := Ledger{Store: repo}
		projectRead := decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID)
		pipelineRead := decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, r.PipelineID)
		runRead := func(id devops.ResourceID) port.Authorization {
			return decision(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, id)
		}
		load := func(id devops.ResourceID, grant port.Authorization, allow ProjectAuthorization) (ChangeDetail, error) {
			return ledger.OriginalChange(t.Context(), r.ProjectID, r.PipelineID, id, projectRead, pipelineRead, grant, allow)
		}
		var requested devops.ResourceID
		allow := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
			requested = id
			d := decision(action, kind, id)
			d.DecisionID = "independent-source-read"
			return d, nil
		}
		detail, err := load(replay.ID, runRead(replay.ID), allow)
		if err != nil || requested != r.ID || detail.Flow.RunID != r.ID || detail.Flow.ReplayOf != "" || len(detail.Flow.History) != 10 || detail.Flow.History[9].Handoff.Operation != "rollback" {
			t.Fatal("did not return the original verified history", err)
		}
		deny := func(id devops.ResourceID, grant port.Authorization, auth ProjectAuthorization) {
			t.Helper()
			if got, e := load(id, grant, auth); e == nil || got.Flow.RunID != "" || got.Delivery != nil || got.InputDigest != "" {
				t.Fatal("exposed an unrelated or unauthorized check", e)
			}
		}
		requested = ""
		deny(replay.ID, runRead(r.ID), allow)
		deny(r.ID, runRead(r.ID), allow)
		if requested != "" {
			t.Fatal("looked up source for invalid replay")
		}
		deny(replay.ID, runRead(replay.ID), func(iam.Action, iam.ResourceKind, devops.ResourceID) (port.Authorization, error) {
			return port.Authorization{}, port.ErrPermissionDenied
		})
		for _, alter := range []func(*port.Authorization){
			func(d *port.Authorization) { d.Subject.ID = "another-reader" },
			func(d *port.Authorization) { d.TenantID = "another-tenant" },
			func(d *port.Authorization) { d.Resource.ID = string(replay.ID) },
			func(d *port.Authorization) { d.DecisionID = projectRead.DecisionID },
		} {
			deny(replay.ID, runRead(replay.ID), func(a iam.Action, k iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
				d, _ := allow(a, k, id)
				alter(&d)
				return d, nil
			})
		}
		repo.evidence.Records = slices.Clone(evidence.Records)
		repo.evidence.Records[0].Receipt.Signature = strings.Repeat("0", 128)
		deny(replay.ID, runRead(replay.ID), allow)
		nested, err := domain.ReplayPipelineRun(replay, devops.ResourceID("operation-"+strings.Repeat("8", 64)), replay.Replay.RequestedBy, replay.UpdatedAt.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		repo.replay = &nested
		repo.evidence = RunEvidence{Run: replay}
		deny(nested.ID, runRead(nested.ID), allow)
	})
	state.Checks = nil
	for _, tc := range []struct {
		name   string
		change func(*RunEvidence)
	}{
		{"foreign tenant", func(e *RunEvidence) { e.Run.Scope.TenantID = "another" }},
		{"missing signed step", func(e *RunEvidence) { e.Records = e.Records[1:] }},
		{"bad signature", func(e *RunEvidence) { e.Records[1].Receipt.Signature = strings.Repeat("0", 128) }},
		{"unrelated receipt", func(e *RunEvidence) { e.Records[1] = e.Records[4] }},
		{"edited record", func(e *RunEvidence) { e.Records[0].Delivery.Attempt++ }},
		{"missing artifact", func(e *RunEvidence) { e.Artifact = nil }},
		{"different digest", func(e *RunEvidence) {
			other := v
			other.ManifestDigest = domain.ContentDigest([]byte("other"))
			e.Artifact = &other
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := evidence
			broken.Records = append([]RecordedTransition(nil), evidence.Records...)
			tc.change(&broken)
			if out, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{broken}); !errors.Is(err, errEvidence) || len(out.Flows) > 0 || len(out.Deliveries) > 0 {
				t.Fatal("unverified evidence exposed", err)
			}
		})
	}
}

func TestWorkbenchNeedsBothEventsAndCurrentRevision(t *testing.T) {
	a, s := approvedSource(t)
	r := s.Run
	check := Check{RunID: r.ID, Number: r.Input.Change.Number, Head: r.Input.Change.HeadCommit, Phase: r.Status.State, UpdatedAt: r.UpdatedAt}
	state := Timeline{ProjectID: r.ProjectID, PipelineID: r.PipelineID, Revision: a.Destination.RevisionDigest, Checks: []Check{check}}
	want := func(reason string) {
		t.Helper()
		result, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{{Run: r}})
		if err != nil || len(result.Flows) != 1 || result.Flows[0].Reason != reason || result.Flows[0].Stages[mergeStage].State == "SUCCEEDED" {
			t.Fatal(reason, err)
		}
	}
	want("NOT_ENROLLED")
	state.Enrollment = &domain.Enrollment{Destination: a.Destination, PublicKey: strings.Repeat("a", 64)}
	want("AWAITING_MERGE")
	state.Enrollment = nil
	state.Revision = domain.ContentDigest([]byte("changed"))
	want("REVISION_CHANGED")
	for _, data := range [][]RunEvidence{nil, {{Run: r}, {Run: r}}} {
		if _, err := state.project(t.Context(), r.Scope.TenantID, data); !errors.Is(err, errEvidence) {
			t.Fatal("accepted missing or duplicate evidence")
		}
	}
}

// A stale runner can still have a valid signing key and an old snapshot.
// The server checks authority again at the commit of the first hosting intent.
type changeArchive struct {
	Transaction
	now        Timeline
	evidence   RunEvidence
	replay     *devops.PipelineRun
	enrollment domain.Enrollment
}

func (r *changeArchive) WithinMainline(_ context.Context, _ port.Authorization, fn func(Transaction, time.Time) error) error {
	return fn(r, time.Now().UTC())
}
func (r *changeArchive) Snapshot(context.Context) (Timeline, error) { return r.now, nil }
func (r *changeArchive) ChangeSnapshot(context.Context, devops.ResourceID) (Timeline, error) {
	return r.now, nil
}
func (r *changeArchive) PublicationIndex(_ context.Context, anchor string, after PublicationKey, _ int) ([]PublicationKey, error) {
	k := PublicationKey{ArtifactID: r.evidence.Artifact.ID, PipelineID: r.evidence.Run.PipelineID, RunID: r.evidence.Run.ID, ConfirmedAt: r.evidence.Run.UpdatedAt}
	if anchor != "" && anchor != k.ArtifactID || after.ArtifactID != "" {
		return nil, nil
	}
	return []PublicationKey{k}, nil
}
func (r *changeArchive) FlowEvidence(_ context.Context, checks, _ []devops.ResourceID) ([]RunEvidence, error) {
	if r.replay != nil && len(checks) == 1 && checks[0] == r.replay.ID {
		return []RunEvidence{{Run: *r.replay}}, nil
	}
	return []RunEvidence{r.evidence}, nil
}
func (r *changeArchive) HistoricalEnrollment(context.Context, devops.PipelineRun, domain.Candidate) (domain.Enrollment, error) {
	return r.enrollment, nil
}

type backlogChecks struct {
	Transaction
	index     []CheckKey
	unsettled []CheckKey
}

func (b backlogChecks) UnsettledDeliveries(_ context.Context, _ time.Time, limit int) ([]CheckKey, error) {
	return b.unsettled[:min(limit, len(b.unsettled))], nil
}

func (b backlogChecks) CheckIndex(_ context.Context, _ CheckSelection, _ CheckKey, limit int) ([]CheckKey, error) {
	return b.index[:min(limit, len(b.index))], nil
}

func (b backlogChecks) OpenRiskOrigins(context.Context, domain.CheckWindow, int) ([]RiskOrigin, error) {
	return nil, nil
}

func TestLongRunningClaimsRequireStableHeadsAndBoundedWindows(t *testing.T) {
	end := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	h := CheckHistory{Projects: []devops.ResourceID{"shop"}, Window: domain.CheckWindow{From: end.Add(-7 * 24 * time.Hour), Until: end}}
	at := end.Add(-90*24*time.Hour + time.Millisecond)
	key := CheckKey{ProjectID: "shop", PipelineID: "orders", RunID: "earlier", StartedAt: at}
	p := priorRisks{discover: true, unsettled: []CheckKey{key}}
	current := []domain.DeliveryRisk{{Kind: "STALLED", State: "ACTIVE", StepVersion: 1, RunIDs: []devops.ResourceID{"latest"}}}
	for _, index := range [][]CheckKey{nil, {key}, {{ProjectID: "shop", PipelineID: "orders", RunID: "changed", StartedAt: at}}} {
		tx := backlogChecks{unsettled: index}
		items, earlier, incomplete, e := p.collect(t.Context(), tx, end, h, current, nil)
		if e != nil || !incomplete || len(earlier) != 0 || len(items) != 1 || !slices.Equal(items[0].RunIDs, current[0].RunIDs) {
			t.Fatal("missing source or changed delivery displaced current work", items, earlier, incomplete, e)
		}
	}
	for i := 1; i <= maxPriorWindows; i++ {
		p.unsettled = append(p.unsettled, CheckKey{StartedAt: at.Add(time.Duration(i) * time.Second)})
	}
	if windows := p.deliveryWindows(h.Window); len(windows) != maxPriorWindows || !p.incomplete {
		t.Fatal("unbounded historical recheck", windows)
	}
	p = priorRisks{}
	for i := 0; i <= domain.MaxCheckSamples; i++ {
		p.unsettled = append(p.unsettled, CheckKey{StartedAt: at.Add(time.Duration(i) * time.Millisecond)})
	}
	if windows := p.deliveryWindows(h.Window); len(windows) != 1 || len(windows[h.Window.EarlierDelivery(at)]) != domain.MaxCheckSamples || !p.incomplete {
		t.Fatal("failed to share an admission second or signal overflow")
	}
}

func TestFirstClaimRequiresCompleteHistoryAndStableCoverage(t *testing.T) {
	end := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	h := CheckHistory{Projects: []devops.ResourceID{"shop"}, Window: domain.CheckWindow{From: end.Add(-7 * 24 * time.Hour), Until: end},
		Items: make([]HistoryItem, domain.MaxCheckSamples-1)}
	admitted := end.Add(-9*24*time.Hour + 250*time.Millisecond)
	tx := backlogChecks{index: []CheckKey{{StartedAt: admitted}}}
	source, limited, err := claimWindow(t.Context(), tx, h)
	if err != nil || limited || !source.Valid() || source.From != admitted.Truncate(time.Second) || source.Until != end {
		t.Fatal("lost the first admission or later recovery", source, limited, err)
	}
	// A recheck that no longer covers all earlier triggers must keep the
	// current queue, mark it incomplete and never offer a partial first claim.
	current := []domain.DeliveryRisk{{Kind: "STALLED", State: "ACTIVE", StepVersion: 1, RunIDs: []devops.ResourceID{"latest"}}}
	for _, index := range [][]CheckKey{nil, {{StartedAt: admitted.Add(-time.Hour)}}, {{StartedAt: admitted}, {StartedAt: admitted.Add(-time.Hour)}}} {
		tx.index = index
		p := priorRisks{discover: true, discovery: source}
		items, earlier, incomplete, e := p.collect(t.Context(), tx, end, h, current, nil)
		if e != nil || !incomplete || len(earlier) != 0 || len(items) != 1 || items[0].Episode() != current[0].Episode() {
			t.Fatal("incorrect coverage after the index changed", items, earlier, incomplete, e)
		}
	}
	if source, limited, e := claimWindow(t.Context(), tx, h); e != nil || !limited || source.Valid() {
		t.Fatal("accepted a truncated prior window", source, e)
	}
}

type publicationHistory struct {
	Transaction
	keys     []PublicationKey
	archives map[string]*changeArchive
}

func (h *publicationHistory) WithinMainline(ctx context.Context, a port.Authorization, fn func(Transaction, time.Time) error) error {
	if a.Resource.Kind == iam.ResourceDevOpsProject {
		return fn(h, time.Now().UTC())
	}
	return h.archives[a.Resource.ID].WithinMainline(ctx, a, fn)
}
func (h *publicationHistory) PublicationIndex(_ context.Context, anchor string, after PublicationKey, n int) ([]PublicationKey, error) {
	var result []PublicationKey
	for _, k := range h.keys {
		if (anchor == "" || k.ArtifactID == anchor) && (after.ArtifactID == "" || k.ArtifactID < after.ArtifactID) {
			result = append(result, k)
			if len(result) == n {
				break
			}
		}
	}
	return result, nil
}

func TestModulePagesApplyRunGrantsBeforeCountingAndSeeking(t *testing.T) {
	store := &publicationHistory{archives: map[string]*changeArchive{}}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	confirmed := time.Now().UTC()
	for i := range 10 {
		suffix := string(rune('0' + i))
		a, src := approvedRepository(t, "component-"+suffix, "42"+suffix, "team/lib"+suffix)
		r := src.Run
		enrollment := domain.Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: a.Destination}
		head := r.Input.Change
		c := domain.Candidate{RunID: r.ID, Head: head.HeadCommit, Base: head.TrustedBaseCommit, Number: head.Number, Revision: r.Input.PipelineRevisionDigest,
			Input: r.InputDigest, Binding: r.Input.RepositoryBindingDigest, MergeID: "merge", PushID: "push", Commit: a.MergeCommit}
		v := domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: a.Destination, RunID: r.ID, InputDigest: c.Input, BindingDigest: c.Binding,
			MergeCommit: c.Commit, SourceDigest: domain.ContentDigest([]byte("src")), Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: domain.ContentDigest([]byte(suffix))}
		id, err := v.CommandID()
		if err != nil {
			t.Fatal(err)
		}
		v.ID = id
		d := domain.Delivery{Candidate: c, ObservedAt: r.UpdatedAt.Add(time.Second), Phase: domain.Pending}
		evidence := RunEvidence{Run: r, Artifact: &v}
		for _, change := range []domain.Transition{{Phase: domain.Building}, {Phase: domain.Publishing}, {Phase: domain.Published, Artifact: &v}} {
			change.RunID, change.Commit, change.Expected = r.ID, c.Commit, d.Version
			d, err = d.Advance(enrollment, change, d.ObservedAt.Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			signed := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(enrollment)))}
			evidence.Records = append(evidence.Records, RecordedTransition{Delivery: d, Receipt: signed})
		}
		store.keys = append(store.keys, PublicationKey{PipelineID: r.PipelineID, RunID: r.ID, ArtifactID: id, ConfirmedAt: confirmed})
		store.archives[string(r.PipelineID)] = &changeArchive{now: Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: c.Revision, Enrollment: &enrollment, Deliveries: []domain.Delivery{d}}, evidence: evidence}
	}
	slices.SortFunc(store.keys, func(a, b PublicationKey) int { return strings.Compare(b.ArtifactID, a.ArtifactID) })
	first := store.archives[string(store.keys[0].PipelineID)].evidence.Run
	denied := map[devops.ResourceID]bool{store.keys[1].RunID: true}
	auth := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if denied[id] {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		return port.Authorization{TenantID: first.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "reader"}, DecisionID: "read", Action: action,
			Resource: iam.ResourceReference{Kind: kind, ID: string(id)}, RequestID: "request", CorrelationID: "correlation"}, nil
	}
	p, _ := auth(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, first.ProjectID)
	list, _ := auth(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, "collection")
	list.List = true
	read := func(anchor string) (ModuleUsagePage, error) {
		return (Ledger{Store: store}).ModuleUsage(t.Context(), first.ProjectID, p, list, anchor, auth)
	}
	page, e := read("")
	if e != nil || len(page.Items) != 8 || page.NextAfter != store.keys[8].ArtifactID || page.Items[1].RunID != store.keys[2].RunID {
		t.Fatal("wrong visible page", e)
	}
	tail, e := read(page.NextAfter)
	if e != nil || len(tail.Items) != 1 || tail.Items[0].RunID != store.keys[9].RunID || tail.NextAfter != "" {
		t.Fatal("wrong continuation", e)
	}
	denied[store.keys[9].PipelineID] = true
	if hidden, e := read(""); e != nil || len(hidden.Items) != 8 || hidden.NextAfter != "" {
		t.Fatal("denied lookahead disclosed", e)
	}
	denied[store.keys[8].RunID] = true
	if stale, e := read(page.NextAfter); !errors.Is(e, ErrStale) || stale.Items != nil {
		t.Fatal("continued after lost anchor grant", e)
	}
}

type releaseFence struct {
	last RecordedTransition
	Transaction
	state  Timeline
	gate   domain.ReleaseFlow
	writes int
}

func (r *releaseFence) WithinMainline(_ context.Context, _ port.Authorization, fn func(Transaction, time.Time) error) error {
	return fn(r, time.Now().UTC())
}
func (r *releaseFence) Snapshot(context.Context) (Timeline, error) { return r.state, nil }
func (r *releaseFence) ReleaseFlow(context.Context, devops.ResourceID, string) (domain.ReleaseFlow, string, error) {
	return r.gate, "", nil
}
func (r *releaseFence) FlowEvidence(_ context.Context, _ []devops.ResourceID, ids []devops.ResourceID) ([]RunEvidence, error) {
	if len(ids) != 1 || r.last.Receipt.Change.RunID != ids[0] {
		return nil, ErrStale
	}
	return []RunEvidence{{Run: devops.PipelineRun{ID: ids[0]}, Records: []RecordedTransition{r.last}}}, nil
}
func (r *releaseFence) Append(_ context.Context, d domain.Delivery, signed domain.SignedTransition) error {
	r.last = RecordedTransition{Delivery: d, Receipt: signed}
	r.writes++
	r.state.Deliveries[0] = d
	return nil
}

// Use the same signed run as the workbench. Isolate the authorization
// boundary after the graph has already selected its approval path.
type releaseChecks struct {
	planTasks []domain.TeamTask
	reader    string
	limits    domain.PlanLimits
	heads     []domain.Requirement
	releaseFence
	sources  map[devops.ResourceID]ReleaseSource
	proof    iam.ProjectReview
	decision string
}

func (r *releaseChecks) WorkCandidates(_ context.Context, after devops.ResourceID, _ int) ([]WorkCandidate, error) {
	if r.gate.Project <= after {
		return nil, nil
	}
	return []WorkCandidate{{Project: r.gate.Project, Waiting: true, Participant: r.reader == r.gate.Author || r.reader == r.gate.ActivatedBy || r.reader == r.gate.StartedBy}}, nil
}
func (r *releaseChecks) WithinMainline(_ context.Context, _ port.Authorization, fn func(Transaction, time.Time) error) error {
	return fn(r, time.Now().UTC())
}
func (r *releaseChecks) TeamTasks(_ context.Context, id string, revision uint64) ([]domain.TeamTask, error) {
	if id != "" || revision != 0 || len(r.planTasks) == 0 {
		return nil, domain.ErrPublicationDenied
	}
	return r.planTasks, nil
}

func (r *releaseChecks) PlanPolicy(_ context.Context, project devops.ResourceID, version *uint64, key string) (PlanPolicyRecord, error) {
	if project != r.gate.Project || version != nil || key != "" || len(r.heads) == 0 {
		return PlanPolicyRecord{}, domain.ErrPublicationDenied
	}
	p := domain.NewPlanPolicy(r.heads[0].Scope.TenantID, project, 1, r.limits)
	return PlanPolicyRecord{Revision: PlanPolicyRevision{Scope: r.heads[0].Scope, Project: project, PlanPolicy: p}}, nil
}
func (r *releaseChecks) ReleaseRequirements(_ context.Context, project devops.ResourceID, label string) ([]domain.Requirement, error) {
	if project != r.gate.Project || label != "checkout-1" {
		return nil, domain.ErrPublicationDenied
	}
	return r.heads, nil
}
func (r *releaseChecks) ReleaseSource(_ context.Context, _ devops.ResourceID, d port.Authorization, _ devops.ResourceID) (ReleaseSource, error) {
	s, ok := r.sources[devops.ResourceID(d.Resource.ID)]
	if !ok {
		return ReleaseSource{}, domain.ErrPublicationDenied
	}
	return s, nil
}
func (r *releaseChecks) SaveRelease(_ context.Context, f domain.ReleaseFlow, action, _, _ string, decisions []string) error {
	if action == "APPROVE" {
		f.ReviewDecision = decisions[1]
	}
	if action == "RELEASE" && decisions[len(decisions)-1] != r.gate.ReviewDecision {
		return domain.ErrPublicationDenied
	}
	r.gate = f
	r.writes++
	return nil
}
func (r *releaseChecks) VerifyProjectReview(_ context.Context, credential string, q iam.VerifyProjectReviewRequest) (iam.ProjectReview, error) {
	if credential != "Bearer execute" || q.ReviewDecisionID != r.gate.ReviewDecision || q.ExecuteDecisionID != "execute-action" {
		return iam.ProjectReview{}, port.ErrPermissionDenied
	}
	return r.proof, nil
}
func (r *releaseChecks) RollbackAuthority(context.Context, devops.ResourceID) (devops.ResourceID, bool, error) {
	return r.state.ProjectID, r.gate.Enforced, nil
}
func (r *releaseChecks) RequestRollback(_ context.Context, req domain.RollbackRequest, decision string) error {
	r.writes++
	r.decision = decision
	r.state.Rollback = &req
	return nil
}

func releaseViewer(s Timeline, actor string) port.Authorization {
	return port.Authorization{TenantID: s.Enrollment.Destination.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: actor}, DecisionID: actor + "-view", Action: iam.ActionDevOpsProjectRead, Resource: iam.ResourceReference{Kind: iam.ResourceDevOpsProject, ID: string(s.ProjectID)}, RequestID: "request", CorrelationID: "correlation"}
}
func TestRouteRenewalAuthorityAndFreshnessAreSeparate(t *testing.T) {
	stamp := time.Now().UTC()
	status := RouteHeartbeatStatus{HeartbeatStatus: HeartbeatStatus{Binding: "real", ObservedAt: stamp, Current: true}}
	for _, tc := range []struct {
		binding iam.WorkloadRoleBindingID
		want    string
		change  func(*RouteHeartbeatStatus)
	}{
		{"", "INACTIVE", nil}, {"stale", "BLOCKED", nil}, {"real", "CURRENT", nil},
		{"real", "PENDING", func(s *RouteHeartbeatStatus) { s.ObservedAt = time.Time{} }},
		{"real", "STALE", func(s *RouteHeartbeatStatus) { s.Current = false }},
		{"real", "BLOCKED", func(s *RouteHeartbeatStatus) { s.Blocked = true; s.WaitingPool = true }},
		{"real", "PAUSED", func(s *RouteHeartbeatStatus) { s.Paused = true; s.WaitingPool = true }},
		{"real", "WAITING_POOL", func(s *RouteHeartbeatStatus) { s.WaitingPool = true }},
	} {
		s := status
		if tc.change != nil {
			tc.change(&s)
		}
		got, seen := s.display(tc.binding)
		if got != tc.want || (got == "CURRENT" || got == "STALE") != seen.Equal(stamp) {
			t.Fatal(tc.want, got, seen)
		}
	}
}

// Exercise a policy change while the installation is inspecting the route.
// A valid signature alone cannot extend readiness after authority is lost.
type routeAuthorityChange struct {
	port.WorkloadDelegations
	HeartbeatStore
	HeartbeatGateway
	RouteReadinessStore
	key         ed25519.PrivateKey
	reported    bool
	afterReport error
	blocked     *RouteRenewal
	saved       *ReadinessProof
}

func (*routeAuthorityChange) Configured(string) bool { return true }

func (s *routeAuthorityChange) AuthorizeWorkload(_ context.Context, b iam.WorkloadRoleBinding, action iam.Action) (iam.AuthorizationDecision, error) {
	id := "before"
	if s.reported {
		if s.afterReport != nil {
			return iam.AuthorizationDecision{}, s.afterReport
		}
		id = "after"
	}
	req, err := iam.NewAuthorizationRequest(action, b.Workload, iam.AuthorizationResourceInstance, "", id, "signed-route")
	if err != nil {
		return iam.AuthorizationDecision{}, err
	}
	return iam.AuthorizationDecision{APIVersion: iam.APIVersion, Kind: "AuthorizationDecision", ID: iam.DecisionID(id), Allowed: true, Reason: iam.DecisionAllowed,
		TenantID: b.AccountID, Subject: &iam.Subject{Type: iam.SubjectRole, ID: string(b.RoleID), RoleSession: &iam.RoleSessionReference{SessionID: "workload", SourceServicePrincipalID: "service-devops"}},
		Action: action, Resource: b.Workload, ResourceMode: req.ResourceMode, RequestID: req.RequestID, CorrelationID: req.CorrelationID, Profile: &req.Profile, DecidedAt: time.Now().UTC().Truncate(time.Microsecond)}, nil
}

func (s *routeAuthorityChange) AttestRoute(_ context.Context, q domain.RouteChallenge) (domain.RouteAttestation, error) {
	report := domain.RouteAttestation{ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
	report.Signature = hex.EncodeToString(ed25519.Sign(s.key, report.SigningBytes(q)))
	s.reported = true
	return report, nil
}

func (s *routeAuthorityChange) CommitReadiness(_ context.Context, p ReadinessProof) error {
	s.saved = &p
	return nil
}

func (s *routeAuthorityChange) BlockReadiness(_ context.Context, c RouteRenewal) error {
	s.blocked = &c
	return nil
}

func assignedBuildRoute(t *testing.T) (Approval, domain.MainlineSource, ed25519.PrivateKey, RouteRenewal) {
	t.Helper()
	a, source := approvedSource(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	signer := hex.EncodeToString(pub)
	scope := a.Destination.Scope
	digest := domain.ContentDigest([]byte("profile"))
	r := domain.DeliveryRoute{Pool: domain.PoolWorkload{Tenant: scope.TenantID, Connection: source.Connection.Metadata.ID, Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "user-owner"}, Pool: "orders", Signer: signer},
		RevisionID: source.Run.Input.PipelineRevisionID, BindingID: source.Run.Input.RepositoryBindingID, BindingDigest: source.Run.Input.RepositoryBindingDigest,
		Assignment: domain.Assignment{Pipeline: a.Destination.PipelineID, Version: 1, Command: domain.ExecutorCommand{ExecutorID: "release", ProfileDigest: digest, Revision: a.Destination.RevisionDigest}, Enrollment: domain.Enrollment{Destination: a.Destination, PublicKey: signer}}}
	id, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	b := iam.WorkloadRoleBinding{APIVersion: iam.APIVersion, Kind: "WorkloadRoleBinding", ID: iam.WorkloadRoleBindingID("wrb-" + strings.Repeat("1", 64)), AccountID: iam.AccountID(scope.TenantID), RoleID: "readiness",
		Workload: iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id},
		Template: routeTemplate(t, iam.ActionDevOpsRouteHeartbeat, domain.ContentDigest([]byte("heartbeat"))),
		Status:   iam.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: now, UpdatedAt: now}
	c := RouteRenewal{Route: r, Binding: b, Generation: 3, PoolVersion: 5, PoolGeneration: 9, Renewal: domain.ContentDigest([]byte("capacity"))}
	return a, source, key, c
}

func routeTemplate(t *testing.T, action iam.Action, digest string) iam.ServiceRoleTemplateReference {
	t.Helper()
	role, ok := port.WorkloadRole(action)
	if !ok || role.ResourceKind() != iam.ResourceDevOpsDeliveryRoute {
		t.Fatalf("missing delivery route role for %s", action)
	}
	return iam.ServiceRoleTemplateReference{ID: role.Template, Version: role.CurrentVersion(), ContentDigest: digest}
}

func TestRouteAttestationRequiresAuthorityAfterTheInstallationReplies(t *testing.T) {
	_, _, key, c := assignedBuildRoute(t)
	for _, tc := range []struct {
		name    string
		changed error
		blocked bool
	}{
		{"active", nil, false}, {"revoked", port.ErrActionDenied, true}, {"credential refused", port.ErrUnauthenticated, true}, {"IAM unreachable", port.ErrAuthorizationUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &routeAuthorityChange{key: key, afterReport: tc.changed}
			ledger := Ledger{Delegations: s, Heartbeats: s, Renewals: s, Attestations: s, Readiness: s}
			err := ledger.renewRoute(t.Context(), c)
			if !s.reported || !errors.Is(err, tc.changed) || (s.blocked != nil) != tc.blocked || s.blocked != nil && *s.blocked != c {
				t.Fatal("incorrect disposition for this consent and generation", err)
			}
			if tc.changed != nil {
				if s.saved != nil {
					t.Fatal("lost authority extended readiness")
				}
				return
			}
			if s.saved == nil || s.saved.Claim != c || s.saved.Decision.ID != "after" || !s.saved.Valid(time.Now()) {
				t.Fatal("proof must reference the final decision for the signed route")
			}
		})
	}
}

// A signed answer can outlive one of the two independently revocable
// grants. Only an authorization for this change at commit may advance it.
type buildRevocation struct {
	routeAuthorityChange
	offer                               BuildOffer
	deny                                iam.Action
	afterExchange, contacted, committed bool
}

func (s *buildRevocation) PendingBuild(_ context.Context, p ReadinessProof) (BuildOffer, error) {
	s.offer.Readiness = p
	s.offer.Request.Challenge = p.Challenge
	s.offer.Request.Proof = p.Report
	return s.offer, nil
}
func (s *buildRevocation) ConfigureRouteTask(context.Context, domain.DeliveryRoute, iam.Action, iam.WorkloadRoleBinding) error {
	panic("cannot rebind while dispatching")
}
func (s *buildRevocation) AuthorizeTask(ctx context.Context, b iam.WorkloadRoleBinding, a iam.Action, digest string) (iam.AuthorizationDecision, error) {
	if s.deny == a && s.contacted == s.afterExchange {
		return iam.AuthorizationDecision{}, port.ErrActionDenied
	}
	d, err := s.AuthorizeWorkload(ctx, b, a)
	d.CorrelationID = "slot-" + digest[len("sha256:"):]
	d.RequestID = d.CorrelationID + "-decision"
	return d, err
}
func (s *buildRevocation) sign(c domain.Transition) *domain.SignedTransition {
	return &domain.SignedTransition{Change: c, Signature: hex.EncodeToString(ed25519.Sign(s.key, c.SigningBytes(s.offer.Readiness.Claim.Route.Assignment.Enrollment)))}
}
func (s *buildRevocation) ExchangeBuild(_ context.Context, q domain.BuildRequest) (domain.BuildReply, error) {
	s.contacted = true
	c := q.ClaimStatement()
	if q.Claim != nil {
		digest := domain.ContentDigest([]byte("freight"))
		c = q.Result(&domain.BuildEvidence{SourceDigest: digest, BinaryDigest: digest, ManifestDigest: digest, Toolchain: devops.Go126OfflineToolchainImageDigest})
	}
	return domain.BuildReply{Transition: s.sign(c)}, nil
}
func (s *buildRevocation) CommitBuild(_ context.Context, o BuildOffer, reply domain.SignedTransition, d iam.AuthorizationDecision) error {
	s.committed = true
	return nil
}

func TestRevokeDuringMainlineExchange(t *testing.T) {
	a, src, key, c := assignedBuildRoute(t)
	head := src.Run.Input.Change
	grant := func(action iam.Action, name, hexDigit string) iam.WorkloadRoleBinding {
		v := c.Binding
		v.ID = iam.WorkloadRoleBindingID("wrb-" + strings.Repeat(hexDigit, 64))
		v.Template = routeTemplate(t, action, domain.ContentDigest([]byte(name)))
		v.RoleID = iam.RoleID(name)
		return v
	}
	offer := BuildOffer{Claim: grant(iam.ActionDevOpsRouteBuildClaim, "claim", "2"), Receipt: grant(iam.ActionDevOpsRouteBuildReceipt, "receipt", "3")}
	offer.Request = domain.BuildRequest{Version: 1, Source: src, PoolVersion: c.PoolVersion, ClaimDigest: domain.ContentDigest([]byte(offer.Claim.ID)), ReceiptDigest: domain.ContentDigest([]byte(offer.Receipt.ID)),
		Candidate: domain.Candidate{RunID: src.Run.ID, Head: head.HeadCommit, Base: head.TrustedBaseCommit, Number: head.Number, Revision: src.Run.Input.PipelineRevisionDigest, Input: src.Run.InputDigest, Binding: src.Run.Input.RepositoryBindingDigest, MergeID: "merge", PushID: "push", Commit: a.MergeCommit}}
	for _, tc := range []struct {
		name          string
		deny          iam.Action
		result, after bool
	}{
		{"claim", "", false, false}, {"result", "", true, false},
		{"claim withdrawn", iam.ActionDevOpsRouteBuildClaim, false, false}, {"receipt withdrawn", iam.ActionDevOpsRouteBuildReceipt, false, false},
		{"claim revoked before commit", iam.ActionDevOpsRouteBuildClaim, false, true}, {"receipt revoked before commit", iam.ActionDevOpsRouteBuildReceipt, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &buildRevocation{routeAuthorityChange: routeAuthorityChange{key: key}, offer: offer, deny: tc.deny, afterExchange: tc.after}
			l := Ledger{Delegations: s, Heartbeats: s, Renewals: s, Attestations: s, Readiness: s, BuildRoutes: s, Builder: s}
			if err := l.renewRoute(t.Context(), c); err != nil || s.saved == nil {
				t.Fatal("missing signed route", err)
			}
			if tc.result {
				s.offer.Readiness = *s.saved
				q := &s.offer.Request
				q.Challenge = s.saved.Challenge
				q.Claim = s.sign(q.ClaimStatement())
				q.Until = time.Now().UTC().Add(time.Minute)
			}
			err := l.advanceBuild(t.Context(), *s.saved)
			if tc.deny == "" {
				if err != nil || !s.committed || !s.contacted {
					t.Fatal("valid build refused", err)
				}
			} else if !errors.Is(err, port.ErrActionDenied) || s.committed || s.contacted != tc.after {
				t.Fatalf("unsafe build decision: contacted=%v committed=%v err=%v", s.contacted, s.committed, err)
			}
		})
	}
}

type publicationRevocation struct {
	buildRevocation
	pub               PublicationOffer
	write, wrongImage bool
}

func (s *publicationRevocation) PendingPublication(context.Context, ReadinessProof) (PublicationOffer, error) {
	return s.pub, nil
}
func (s *publicationRevocation) CommitPublication(context.Context, PublicationOffer, domain.SignedTransition, iam.AuthorizationDecision) error {
	s.committed = true
	return nil
}
func (s *publicationRevocation) ExchangePublication(_ context.Context, q domain.PublicationRequest) (domain.SignedTransition, error) {
	s.contacted = true
	s.write = q.Write
	if q.Intent == nil {
		return *s.sign(q.IntentStatement()), nil
	}
	result, err := q.Published(&domain.GoInventory{Module: "shop/freight", GoVersion: "go1.26.8", BinaryDigest: q.Built.Change.Build.BinaryDigest, Modules: []domain.LinkedModule{}})
	if err != nil {
		return domain.SignedTransition{}, err
	}
	if s.wrongImage {
		result.Artifact.ManifestDigest = domain.ContentDigest([]byte("different"))
	}
	return *s.sign(result), nil
}

func TestPublicationConsentDoesNotTransferToAnotherEffect(t *testing.T) {
	const read = iam.ActionDevOpsRoutePublicationRead
	const write = iam.ActionDevOpsRoutePublicationWrite
	a, src, key, c := assignedBuildRoute(t)
	head := src.Run.Input.Change
	grant := func(action iam.Action, name, hexDigit string) iam.WorkloadRoleBinding {
		v := c.Binding
		v.ID = iam.WorkloadRoleBindingID("wrb-" + strings.Repeat(hexDigit, 64))
		v.Template = routeTemplate(t, action, domain.ContentDigest([]byte(name)))
		v.RoleID = iam.RoleID("publication-" + name)
		return v
	}
	for _, tc := range []struct {
		name                                 string
		deny                                 iam.Action
		intent, after, withdrawn, wrongImage bool
		contacted, allowWrite, committed     bool
	}{
		{name: "sign intent without writing", contacted: true, committed: true},
		{name: "read only cannot sign", withdrawn: true},
		{name: "no implicit write", deny: write},
		{name: "no blind write", deny: read, intent: true},
		{name: "read revoked while signing", deny: read, after: true, contacted: true},
		{name: "write revoked while signing", deny: write, after: true, contacted: true},
		{name: "upload with both grants", intent: true, contacted: true, allowWrite: true, committed: true},
		{name: "direct IAM write revocation", intent: true, deny: write, contacted: true, committed: true},
		{name: "read after writer removed", intent: true, withdrawn: true, contacted: true, committed: true},
		{name: "read revoked at commit", intent: true, deny: read, after: true, contacted: true, allowWrite: true},
		{name: "different signed manifest", intent: true, wrongImage: true, contacted: true, allowWrite: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &publicationRevocation{buildRevocation: buildRevocation{routeAuthorityChange: routeAuthorityChange{key: key}, deny: tc.deny, afterExchange: tc.after}, wrongImage: tc.wrongImage}
			l := Ledger{Delegations: s, Heartbeats: s, Renewals: s, Attestations: s, Readiness: s, Publications: s, Publisher: s}
			if err := l.renewRoute(t.Context(), c); err != nil || s.saved == nil {
				t.Fatal("readiness", err)
			}
			s.offer.Readiness = *s.saved
			q := domain.BuildRequest{Challenge: s.saved.Challenge, Version: 1, Source: src, PoolVersion: c.PoolVersion, ClaimDigest: domain.ContentDigest([]byte("claim")), ReceiptDigest: domain.ContentDigest([]byte("receipt")), Candidate: domain.Candidate{RunID: src.Run.ID, Head: head.HeadCommit, Base: head.TrustedBaseCommit, Number: head.Number, Revision: src.Run.Input.PipelineRevisionDigest, Input: src.Run.InputDigest, Binding: src.Run.Input.RepositoryBindingDigest, MergeID: "merge", PushID: "push", Commit: a.MergeCommit}}
			hash := domain.ContentDigest([]byte("freight"))
			built := s.sign(q.Result(&domain.BuildEvidence{SourceDigest: hash, BinaryDigest: hash, ManifestDigest: hash, Toolchain: devops.Go126OfflineToolchainImageDigest}))
			s.pub = PublicationOffer{Readiness: *s.saved, Reader: grant(read, "read", "4"), Writer: grant(write, "write", "5"), Request: domain.PublicationRequest{Candidate: q.Candidate, Challenge: q.Challenge, Source: src, Proof: s.saved.Report, PoolVersion: q.PoolVersion, Built: *built}}
			if tc.withdrawn {
				s.pub.Writer = iam.WorkloadRoleBinding{}
			}
			if tc.intent {
				s.pub.Request.Intent = s.sign(s.pub.Request.IntentStatement())
			}
			err := l.advancePublication(t.Context(), *s.saved)
			if s.contacted != tc.contacted || s.committed != tc.committed || s.write != tc.allowWrite || (err == nil) != tc.committed {
				t.Fatalf("contact=%v write=%v commit=%v err=%v", s.contacted, s.write, s.committed, err)
			}
			foreign := s.pub.Request
			foreign.Candidate.PushID = "another"
			if foreign.Valid(c.Route, time.Now()) {
				t.Fatal("transferred a signed build to a different merge event")
			}
			now := time.Now().UTC()
			d := domain.Delivery{Candidate: q.Candidate, Version: 2, Attempt: 1, Phase: domain.Built, Build: built.Change.Build}
			pending, err := d.Advance(c.Route.Assignment.Enrollment, s.pub.Request.IntentStatement(), now)
			if err != nil || pending.Phase != domain.Publishing || pending.Build != nil || pending.Claimable(now.Add(time.Hour)) {
				t.Fatal("uncertain upload became claimable", err)
			}
			if _, err := pending.Advance(c.Route.Assignment.Enrollment, domain.Transition{RunID: q.Candidate.RunID, Commit: q.Candidate.Commit, Phase: domain.PublishFailed, Expected: 3}, now); err == nil {
				t.Fatal("unknown outcome was converted into a failure")
			}
		})
	}
}

func TestBuildDecisionCannotCrossPurposeAttemptOrAuthorizationPoint(t *testing.T) {
	b := iam.WorkloadRoleBinding{AccountID: "tenant", RoleID: "build", Workload: iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: "route-" + strings.Repeat("a", 64)}}
	o := BuildOffer{Claim: b, Receipt: b, Request: domain.BuildRequest{Version: 1}}
	for _, action := range []iam.Action{iam.ActionDevOpsRouteBuildClaim, iam.ActionDevOpsRouteBuildReceipt} {
		var auth routeAuthorityChange
		d, err := auth.AuthorizeWorkload(t.Context(), b, action)
		if err != nil {
			t.Fatal(err)
		}
		key := "slot-" + o.decisionKey(action, "commit")[len("sha256:"):]
		d.RequestID = key + "-decision"
		d.CorrelationID = key
		now := d.DecidedAt
		if !o.accepts(action, "commit", d, now) {
			t.Fatal("fresh role decision refused", action)
		}
		retry := o
		retry.Request.Version++
		other := iam.ActionDevOpsRouteBuildClaim
		if action == other {
			other = iam.ActionDevOpsRouteBuildReceipt
		}
		if retry.accepts(action, "commit", d, now) || o.accepts(other, "commit", d, now) || o.accepts(action, "dispatch", d, now) || o.accepts(action, "commit", d, now.Add(6*time.Second)) {
			t.Fatal("misapplied a decision", action)
		}
		d.CorrelationID = "an-unrelated-lease"
		if o.accepts(action, "commit", d, now) {
			t.Fatal("accepted decision from another authorization")
		}
	}
}

func TestRouteConsentRequiresTheSameOwnerAndPipelineBeforeLookup(t *testing.T) {
	pipeline := devops.ResourceID("orders")
	read := port.Authorization{TenantID: "one", Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "operator"}, DecisionID: "read", Action: iam.ActionDevOpsPipelineRead,
		Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(pipeline)}, RequestID: "request", CorrelationID: "correlation"}
	activate := read
	activate.Action, activate.DecisionID = iam.ActionDevOpsPipelineActivate, "activate"
	command := RouteDelegationCommand{Action: "BIND", Workload: "route-" + strings.Repeat("1", 64), Version: 1, TemplateDigest: domain.ContentDigest([]byte("reference"))}
	for _, action := range []string{"BIND", "RESUME", "REVOKE", "CHECK"} {
		cmd := command
		cmd.Action = action
		if action != "BIND" {
			cmd.Binding = iam.WorkloadRoleBindingID("wrb-" + strings.Repeat("1", 64))
			cmd.TemplateDigest = ""
		}
		want := domain.ErrPublicationDenied
		switch action {
		case "CHECK":
			want = domain.ErrInvalidFlow
		case "REVOKE":
			want = port.ErrAuthorizationUnavailable
		}
		l := Ledger{SalesClosed: true}
		if got, err := l.DelegateRouteRole(context.Background(), read, activate, pipeline, "credential", "intent", cmd, iam.ActionDevOpsRouteHeartbeat); !errors.Is(err, want) || got != (RouteDelegationReceipt{}) {
			t.Errorf("closed %s: %v", action, err)
		}
	}
	try := func(l Ledger, reader, actor port.Authorization, cmd RouteDelegationCommand, want error) {
		t.Helper()
		result, err := l.DelegateRouteRole(context.Background(), reader, actor, pipeline, "credential", "intent", cmd, iam.ActionDevOpsRouteDiscover)
		if !errors.Is(err, want) || result != (RouteDelegationReceipt{}) {
			t.Fatalf("unexpected %s reply %v", cmd.Action, err)
		}
	}
	for _, change := range []func(*port.Authorization){
		func(a *port.Authorization) { a.TenantID = "other" },
		func(a *port.Authorization) { a.Subject.ID = "reviewer" },
		func(a *port.Authorization) { a.Subject.Kind = devops.SubjectServiceAccount },
		func(a *port.Authorization) { a.Resource.ID = "another" },
		func(a *port.Authorization) { a.List = true },
	} {
		changed := activate
		change(&changed)
		try(Ledger{}, read, changed, command, domain.ErrPublicationDenied)
	}
	try(Ledger{}, read, read, command, domain.ErrPublicationDenied)
	try(Ledger{}, activate, activate, command, domain.ErrPublicationDenied)
	closed := Ledger{SalesClosed: true}
	try(closed, read, activate, command, domain.ErrPublicationDenied)
	command.TemplateDigest = ""
	command.Binding = iam.WorkloadRoleBindingID("wrb-" + strings.Repeat("2", 64))
	for _, action := range []string{"CHECK", "REVOKE"} {
		command.Action = action
		// Sales closure still permits the read and cleanup paths. No store is configured.
		try(closed, read, activate, command, port.ErrAuthorizationUnavailable)
	}
	for _, action := range []string{"RESUME", "RELEASE", "APPROVE", "BIND"} {
		command.Action = action
		try(Ledger{}, read, activate, command, domain.ErrInvalidFlow)
	}
}

func TestProjectReleaseChecksOnlyTheRequestedActionBeforeMutating(t *testing.T) {
	v := uint64(7)
	digest := domain.ContentDigest([]byte("snapshot"))
	graph := &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{ID: "verify", Kind: "VERIFY", Pipeline: "freight"}}, Edges: []domain.ReleaseEdge{}}
	update := domain.ReleaseCommand{Action: "REPIN", Reason: "approved version", Expected: &v, TeamTasks: []domain.TeamTaskRef{{ID: "team-" + digest[7:39], Version: 2, DefinitionDigest: digest}}}
	commands := []struct {
		command domain.ReleaseCommand
		want    iam.Action
	}{
		{domain.ReleaseCommand{Action: "SAVE", Graph: graph}, iam.ActionDevOpsReleaseEdit},
		{domain.ReleaseCommand{Action: "ACTIVATE"}, iam.ActionDevOpsReleaseActivate},
		{update, iam.ActionDevOpsReleaseActivate},
		{domain.ReleaseCommand{Action: "DEACTIVATE"}, iam.ActionDevOpsReleaseActivate},
		{domain.ReleaseCommand{Action: "START", Inputs: []domain.ReleaseInput{{Pipeline: "freight", Run: "a"}, {Pipeline: "tax", Run: "b"}}}, iam.ActionDevOpsReleaseStart},
		{domain.ReleaseCommand{Action: "APPROVE", Reason: "ready", Digest: digest}, iam.ActionDevOpsReleaseReview},
		{domain.ReleaseCommand{Action: "REJECT", Reason: "stop", Digest: digest}, iam.ActionDevOpsReleaseReview},
		{domain.ReleaseCommand{Action: "RELEASE", Digest: digest}, iam.ActionDevOpsReleaseExecute},
		{domain.ReleaseCommand{Action: "CANCEL", Reason: "stop", Digest: digest}, iam.ActionDevOpsReleaseCancel},
		{domain.ReleaseCommand{Action: "RESET"}, iam.ActionDevOpsReleaseReset},
	}
	r := &releaseChecks{}
	r.gate = domain.ReleaseFlow{Project: "shop", Version: v, Enforced: true, State: "ARMED", Graph: graph}
	l := Ledger{Store: r}
	viewer := port.Authorization{TenantID: "tenant", Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "operator"}, DecisionID: "read", Action: iam.ActionDevOpsProjectRead, Resource: iam.ResourceReference{Kind: iam.ResourceDevOpsProject, ID: "shop"}, RequestID: "request", CorrelationID: "trace"}
	for _, tc := range commands {
		t.Run(tc.command.Action, func(t *testing.T) {
			tc.command.Expected = &v
			seen := false
			_, err := l.Release(t.Context(), "", "shop", viewer, &tc.command, "key", func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
				if action != tc.want || kind != iam.ResourceDevOpsProject || id != "shop" {
					t.Fatalf("unexpected action %s %s %s", action, kind, id)
				}
				seen = true
				return port.Authorization{}, port.ErrPermissionDenied
			})
			if !seen || !errors.Is(err, port.ErrPermissionDenied) || r.writes != 0 {
				t.Fatalf("unprotected %s: %v", tc.command.Action, err)
			}
		})
	}
	grant := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		d := viewer
		d.Action = action
		d.Resource = iam.ResourceReference{Kind: kind, ID: string(id)}
		d.DecisionID = "allowed"
		return d, nil
	}
	for _, enforce := range []bool{false, true} {
		r.gate.Enforced = enforce
		_, err := l.Release(t.Context(), "", "shop", viewer, &update, "repin", func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
			if action == iam.ActionDevOpsReleaseEdit {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return grant(action, kind, id)
		})
		if !errors.Is(err, port.ErrPermissionDenied) || r.writes != 0 {
			t.Fatal("repinning without editor grant", enforce, err)
		}
		if _, err := l.Release(t.Context(), "", "shop", viewer, &update, "repin", grant); !errors.Is(err, domain.ErrPublicationDenied) || r.writes != 0 {
			t.Fatal("repin reused approval identity", enforce, err)
		}
	}
	command := EnforceReleasePermissions{Action: "ENFORCE", Expected: &v, Confirm: "shop"}
	if _, err := l.EnforcePermissions(t.Context(), "shop", viewer, command, "mode", grant); !errors.Is(err, ErrStale) {
		t.Fatal("in-flight adoption", err)
	}
	l.SalesClosed = true
	if _, err := l.EnforcePermissions(t.Context(), "shop", viewer, command, "mode", grant); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal("closed product adoption", err)
	}
	l.SalesClosed = false
	r.gate.State = "DRAFT"
	r.gate.Enforced = false
	_, err := l.Release(t.Context(), "", "shop", viewer, &domain.ReleaseCommand{Action: "SAVE", Expected: &v, Graph: graph}, "edit", func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action == iam.ActionDevOpsPipelineActivate {
			r.gate.Enforced = true
		}
		return grant(action, kind, id)
	})
	if !errors.Is(err, ErrStale) || r.writes != 0 {
		t.Fatal("cutover race admitted old writer", err)
	}
}

// Create a second, distinct signed history with the same change number.
func publishedCompanion(t *testing.T) ReleaseSource {
	t.Helper()
	approval, src := approvedRepository(t, "two", "43", "team/packing")
	approval.Destination.Repository = "team/packing"
	r := src.Run
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("2", ed25519.SeedSize)))
	e := domain.Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: approval.Destination,
		Target: domain.DeliveryTarget{Application: "shop", Deployment: "packing", Component: "api", Version: 5, Generation: 2}}
	c := r.Input.Change
	d := domain.Delivery{Candidate: domain.Candidate{RunID: r.ID, Head: c.HeadCommit, Base: c.TrustedBaseCommit, Number: c.Number, Revision: r.Input.PipelineRevisionDigest,
		Input: r.InputDigest, Binding: r.Input.RepositoryBindingDigest, MergeID: "packing-merge", PushID: "packing-push", Commit: approval.MergeCommit}, ObservedAt: r.UpdatedAt.Add(time.Second), Phase: domain.Pending}
	artifact := &domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: e.Destination, RunID: r.ID, InputDigest: r.InputDigest, BindingDigest: r.Input.RepositoryBindingDigest, MergeCommit: approval.MergeCommit, SourceDigest: domain.ContentDigest([]byte("packing-source")), Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: domain.ContentDigest([]byte("packing-manifest"))}
	id, err := artifact.CommandID()
	if err != nil {
		t.Fatal(err)
	}
	artifact.ID = id
	evidence := RunEvidence{Run: r, Artifact: artifact}
	for _, phase := range []domain.DeliveryPhase{domain.Building, domain.Publishing, domain.Published} {
		change := domain.Transition{RunID: r.ID, Commit: approval.MergeCommit, Phase: phase, Expected: d.Version}
		if phase == domain.Published {
			change.Artifact = artifact
		}
		signed := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(e)))}
		d, err = d.Advance(e, change, d.ObservedAt.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		evidence.Records = append(evidence.Records, RecordedTransition{Delivery: d, Receipt: signed})
	}
	return ReleaseSource{Timeline: Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: r.Input.PipelineRevisionDigest, Enrollment: &e, Deliveries: []domain.Delivery{d}}, Evidence: []RunEvidence{evidence}, SourceID: "two", Repository: "team/packing"}
}

func TestReleaseInventoryUsesOnlyTheVerifiedPublication(t *testing.T) {
	src := publishedCompanion(t)
	gate := &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{ID: "modules", Kind: "INVENTORY_CHECK", InventoryPolicy: "NO_LOCAL_REPLACEMENTS_V1"}}}
	enrollment := *src.Timeline.Enrollment
	read := func(g *domain.ReleaseGraph) (domain.ReleaseMember, error) {
		result, err := verifyBatch(t.Context(), enrollment.Destination.Scope.TenantID, []ReleaseSource{src}, g, false)
		if err != nil {
			return domain.ReleaseMember{}, err
		}
		return result[0], nil
	}
	m, err := read(gate)
	if err != nil || m.InventoryPresent || m.SignatureDigest == "" {
		t.Fatal("legacy publication", err)
	}
	records := src.Evidence[0].Records
	last := &records[len(records)-1].Receipt
	last.Change.Inventory = &domain.GoInventory{Module: "example.org/packing", GoVersion: "go1.26.8", BinaryDigest: domain.ContentDigest([]byte("packing")), Modules: []domain.LinkedModule{
		{Path: "example.org/box", Version: "v1.0.0", Local: true},
		{Path: "example.org/label", Version: "v1.0.0", Replacement: &domain.ModuleVersion{Path: "example.org/label", Version: "v1.2.0"}},
	}}
	if _, err := read(gate); !errors.Is(err, errEvidence) {
		t.Fatal("accepted unsigned inventory", err)
	}
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("2", ed25519.SeedSize)))
	sig := ed25519.Sign(key, last.Change.SigningBytes(enrollment))
	last.Signature = hex.EncodeToString(sig)
	m, err = read(gate)
	if err != nil || !m.InventoryPresent || m.LocalReplacements != 1 || m.SignatureDigest != domain.ContentDigest(sig) {
		t.Fatal("wrong receipt", m, err)
	}
	m, err = read(nil)
	if err != nil || m.InventoryPresent || m.LocalReplacements != 0 || m.SignatureDigest != "" {
		t.Fatal("changed ordinary batch", err)
	}
}

func checkReleaseAuthority(t *testing.T, source ReleaseSource, planned bool, key ed25519.PrivateKey, handoff domain.Handoff) {
	t.Helper()
	s := source.Timeline
	other := publishedCompanion(t)
	second := other.Timeline.PipelineID
	r := &releaseChecks{sources: map[devops.ResourceID]ReleaseSource{s.PipelineID: source, second: other}}
	r.gate = domain.ReleaseFlow{Project: s.ProjectID, Enforced: true, State: "EMPTY"}
	l := Ledger{Store: r, Reviews: r}
	viewer := releaseViewer(s, "reviewer")
	allowed := iam.ActionDevOpsReleaseReview
	var deniedRead iam.Action
	var plan *domain.ReleasePlan
	if planned {
		start := time.Now().UTC().Truncate(time.Second)
		plan = &domain.ReleasePlan{Release: "checkout-1", OpensAt: start.Add(-time.Minute), ClosesAt: start.Add(time.Hour)}
		for i, repo := range []Timeline{s, other.Timeline} {
			c := repo.Deliveries[0].Candidate
			id := []string{"delivery", "packing"}[i]
			plan.Requirements = append(plan.Requirements, domain.PlannedRequirement{ID: id, Version: 2})
			r.heads = append(r.heads, domain.Requirement{RequirementSummary: domain.RequirementSummary{ID: id, Release: plan.Release, State: "REVIEWED", PlannedAt: start, Version: 2}, Scope: repo.Enrollment.Destination.Scope, Project: repo.ProjectID, Changes: []domain.RequirementChange{{Pipeline: repo.PipelineID, Run: c.RunID, InputDigest: c.Input}}})
		}
	}
	permit := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		readPlan := planned && (action == iam.ActionDevOpsRunRead || action == iam.ActionDevOpsRequirementRead)
		if action == deniedRead || !readPlan && action != allowed && action != iam.ActionDevOpsPipelineRead && action != iam.ActionDevOpsProjectRead {
			return port.Authorization{}, port.ErrActionDenied
		}
		d := viewer
		d.Action, d.Resource, d.DecisionID = action, iam.ResourceReference{Kind: kind, ID: string(id)}, viewer.Subject.ID+"-action"
		if readPlan {
			d.DecisionID = "read-" + string(id)
		}
		if action == iam.ActionDevOpsPipelineRead {
			d.DecisionID = viewer.Subject.ID + "-member"
		}
		return d, nil
	}
	graph := &domain.ReleaseGraph{
		PlanRequired: planned,
		Nodes:        []domain.ReleaseNode{{ID: "freight", Kind: "VERIFY", Pipeline: s.PipelineID}, {ID: "packing", Kind: "VERIFY", Pipeline: second}, {ID: "review", Kind: "APPROVAL"}, {ID: "ship", Kind: "RELEASE"}},
		Edges:        []domain.ReleaseEdge{{From: "freight", To: "review"}, {From: "packing", To: "review"}, {From: "review", To: "ship"}},
	}
	if planned {
		var zero uint64
		now := time.Now().UTC()
		candidate, err := (domain.TeamTask{}).Apply(viewer.TenantID, s.ProjectID, viewer.Subject, domain.TeamTaskCommand{Action: "SUBMIT", Expected: &zero, Name: "Linked service", MinimumPipelines: 1, Reason: "check the schedule"}, now)
		if err != nil {
			t.Fatal(err)
		}
		active, err := candidate.Apply(viewer.TenantID, s.ProjectID, releaseViewer(s, "task-reviewer").Subject,
			domain.TeamTaskCommand{Action: "APPROVE", Expected: &candidate.Revision, ID: candidate.ID, Digest: candidate.Latest.DefinitionDigest, Reason: "confirmed"}, now)
		if err != nil {
			t.Fatal(err)
		}
		r.planTasks = []domain.TeamTask{active}
		graph.Nodes = append(graph.Nodes, domain.ReleaseNode{ID: "links", Kind: "PLAN_CHECK", Task: &active.Active.TeamTaskRef})
		graph.Edges = append(graph.Edges, domain.ReleaseEdge{From: "links", To: "review"})
	}
	review := func(status string) {
		t.Helper()
		item, err := l.ProjectReview(t.Context(), s.ProjectID, viewer, permit)
		if err != nil || item.Status != status || item.Mode != releaseMode(r.gate) || item.Version != r.gate.Version || item.Project != s.ProjectID || (status == "READY") != (item.Flow != nil) {
			t.Fatal("review task", item.Status, status, err)
		}
		if item.Flow != nil && (item.Flow.Digest != r.gate.Digest || item.Flow.State != "WAITING_APPROVAL" || len(item.Flow.Candidates) != 2 || item.Flow.Candidates[0].Run == item.Flow.Candidates[1].Run) {
			t.Fatal("wrong frozen release")
		}
	}
	review("NONE")
	approve := domain.ReleaseCommand{Action: "APPROVE", Expected: &r.gate.Version, Digest: r.gate.Digest, Reason: "reviewed"}
	apply := func(c domain.ReleaseCommand, want error) {
		t.Helper()
		_, err := l.Release(t.Context(), "Bearer "+viewer.Subject.ID, s.ProjectID, viewer, &c, c.Action, permit)
		if !errors.Is(err, want) {
			t.Fatalf("%s %s: %v want %v", viewer.Subject.ID, c.Action, err, want)
		}
	}
	for _, step := range []struct {
		user    string
		action  iam.Action
		command domain.ReleaseCommand
	}{
		{"editor", iam.ActionDevOpsReleaseEdit, domain.ReleaseCommand{Action: "SAVE", Graph: graph}},
		{"activator", iam.ActionDevOpsReleaseActivate, domain.ReleaseCommand{Action: "ACTIVATE"}},
		{"starter", iam.ActionDevOpsReleaseStart, domain.ReleaseCommand{Action: "START", Inputs: []domain.ReleaseInput{{Pipeline: s.PipelineID, Run: s.Deliveries[0].Candidate.RunID}, {Pipeline: second, Run: other.Timeline.Deliveries[0].Candidate.RunID}}}},
	} {
		viewer = releaseViewer(s, step.user)
		allowed = step.action
		step.command.Expected = &r.gate.Version
		if planned && step.command.Action == "START" {
			apply(step.command, domain.ErrFlowConflict)
			step.command.Plan = plan
			r.limits = domain.PlanLimits{MaxRequirements: 2, MaxWindowMinutes: 60}
			apply(step.command, domain.ErrFlowConflict)
			r.limits.MaxWindowMinutes = 61
			ref := r.heads[1].Changes[0]
			r.heads[1].Changes[0].InputDigest = domain.ContentDigest([]byte("old"))
			apply(step.command, domain.ErrFlowConflict)
			r.heads[1].Changes[0] = r.heads[0].Changes[0]
			apply(step.command, domain.ErrFlowConflict)
			r.heads[1].Changes[0] = ref
			r.heads[1].Scope.TenantID = "other"
			apply(step.command, domain.ErrFlowConflict)
			r.heads[1].Scope.TenantID = viewer.TenantID
			r.heads[0].TaskGate = &domain.TaskGate{Revision: 2, Status: "BLOCKED", Total: 1, Merged: 1, OpenDefects: 1, Digest: domain.ContentDigest([]byte("defect"))}
			apply(step.command, domain.ErrFlowConflict)
			r.heads[0].TaskGate = &domain.TaskGate{Revision: 2, Status: "READY", Total: 1, Merged: 1, Passed: 1, Digest: domain.ContentDigest([]byte("retested"))}
		}
		apply(step.command, nil)
	}
	if planned {
		if len(r.gate.PlanChecks) != 1 || r.gate.PlanChecks[0].Status != "PASSED" || r.gate.PlanChecks[0].NodeID != "links" {
			t.Fatal("missing joint plan evidence")
		}
		// No further access to the mutable directory. Only the frozen
		// predicate and exact requirement revisions accompany this release.
		r.planTasks = nil
		if r.gate.PlanPolicy == nil || r.gate.PlanPolicy.Version != 1 || r.gate.PlanPolicy.Limits != r.limits {
			t.Fatal("policy snapshot not captured at START")
		}
		r.limits.MaxRequirements = 1
	} else if r.gate.PlanPolicy != nil {
		t.Fatal("plan policy used on an unplanned workflow")
	}
	if r.writes != 3 || r.gate.State != "WAITING_APPROVAL" {
		t.Fatal("failed to freeze both candidates")
	}
	approve.Digest = r.gate.Digest
	allowed = iam.ActionDevOpsReleaseReview
	work := func(expect string) {
		t.Helper()
		list := viewer
		list.Resource.ID = "collection"
		list.List = true
		r.reader = viewer.Subject.ID
		page, err := l.PersonalWork(t.Context(), list, "", permit, func() (port.Authorization, error) { return port.Authorization{}, port.ErrAuthorizationUnavailable }, nil)
		if err != nil {
			t.Fatal(err)
		}
		if expect == "NONE" {
			if len(page.Items) != 0 {
				t.Fatal("unavailable review disclosed", page.Items)
			}
			return
		}
		if len(page.Items) != 1 || page.Items[0].Project != s.ProjectID {
			t.Fatal("personal project", page.Items)
		}
		item := page.Items[0]
		if expect == "SELF" {
			if item.Release == nil || item.Release.State != r.gate.State || item.Review != nil {
				t.Fatal("participant cannot self-review", item)
			}
		} else if item.Release != nil || item.Review == nil || item.Review.Version != r.gate.Version || item.Review.Digest != r.gate.Digest ||
			!item.Review.Expires.Equal(r.gate.Expires) || planned && item.Review.Title != r.gate.Plan.Release {
			t.Fatal("wrong review", item)
		}
	}
	for _, actor := range []string{"editor", "starter", "activator"} {
		viewer = releaseViewer(s, actor)
		review("SELF")
		work("SELF")
		apply(approve, domain.ErrPublicationDenied)
	}
	viewer = releaseViewer(s, "reviewer")
	allowed = iam.ActionDevOpsPipelineActivate
	review("DENIED")
	work("NONE")
	r.gate.Enforced = false
	review("READY")
	work("READY")
	r.gate.Enforced = true
	apply(approve, port.ErrPermissionDenied)
	allowed = iam.ActionDevOpsReleaseReview
	review("READY")
	work("READY")
	if planned {
		for _, deniedRead = range []iam.Action{iam.ActionDevOpsRequirementRead, iam.ActionDevOpsRunRead} {
			if result, e := l.ProjectReview(t.Context(), s.ProjectID, viewer, permit); !errors.Is(e, domain.ErrPublicationDenied) || result.Flow != nil {
				t.Fatal("revoked plan read", e)
			}
			apply(approve, domain.ErrPublicationDenied)
		}
		deniedRead = ""
		if r.gate.TaskDigest == "" {
			t.Fatal("task snapshot missing")
		}
		before := r.heads[0].TaskGate.Digest
		r.heads[0].TaskGate.Digest = domain.ContentDigest([]byte("another-passing-test"))
		review("BLOCKED")
		apply(approve, domain.ErrFlowConflict)
		r.heads[0].TaskGate.Digest = before
		r.heads[0].Version++
		review("BLOCKED")
		apply(approve, domain.ErrFlowConflict)
		r.heads[0].Version--
		task, e := l.ProjectReview(t.Context(), s.ProjectID, viewer, permit)
		if e != nil || task.Flow == nil || task.Flow.Plan == nil || task.Flow.PlanStatus != "OPEN" || len(task.Flow.Plan.Requirements) != 2 {
			t.Fatal("missing schedule", e)
		}
	}
	l.SalesClosed = true
	review("CLOSED")
	l.SalesClosed = false
	frozen := r.gate.Digest
	r.gate.Digest = domain.ContentDigest([]byte("unrelated"))
	review("BLOCKED")
	r.gate.Digest = frozen
	expires := r.gate.Expires
	r.gate.Expires = time.Now().Add(-time.Minute)
	review("EXPIRED")
	work("NONE")
	r.gate.Expires = expires
	changed := other
	changed.SourceID = "replaced"
	r.sources[second] = changed
	review("BLOCKED")
	r.sources[second] = other
	denied, err := l.ProjectReview(t.Context(), s.ProjectID, viewer, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action == iam.ActionDevOpsPipelineRead && id == second {
			return port.Authorization{}, port.ErrActionDenied
		}
		return permit(action, kind, id)
	})
	if !errors.Is(err, domain.ErrPublicationDenied) || denied != (ProjectReview{}) {
		t.Fatal("partial review leaked")
	}
	if leak, err := l.ProjectReview(t.Context(), s.ProjectID, viewer, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action == iam.ActionDevOpsProjectRead {
			return port.Authorization{}, port.ErrActionDenied
		}
		return permit(action, kind, id)
	}); !errors.Is(err, domain.ErrPublicationDenied) || leak != (ProjectReview{}) {
		t.Fatal("revoked project still visible")
	}
	unavailable, err := l.ProjectReview(t.Context(), s.ProjectID, viewer, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action == iam.ActionDevOpsReleaseReview {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}
		return permit(action, kind, id)
	})
	if !errors.Is(err, port.ErrAuthorizationUnavailable) || unavailable != (ProjectReview{}) {
		t.Fatal("unavailable policy became a denial or permit")
	}
	changedView, err := l.ProjectReview(t.Context(), s.ProjectID, viewer, func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action == iam.ActionDevOpsReleaseReview {
			r.gate.Version++
		}
		return permit(action, kind, id)
	})
	if !errors.Is(err, ErrStale) || changedView != (ProjectReview{}) {
		t.Fatal("review escaped concurrent edit")
	}
	r.gate.Version--
	apply(approve, nil)
	review("NONE")
	if r.writes != 4 || r.gate.ApprovedBy != "reviewer" || r.gate.ReviewDecision != "reviewer-action" {
		t.Fatal("approval lost exact receipt")
	}
	execute := domain.ReleaseCommand{Action: "RELEASE", Expected: &r.gate.Version, Digest: r.gate.Digest}
	apply(execute, port.ErrPermissionDenied)
	viewer = releaseViewer(s, "execute")
	allowed = iam.ActionDevOpsReleaseExecute
	apply(execute, domain.ErrPublicationDenied)
	proof := iam.ProjectReview{TenantID: iam.AccountID(viewer.TenantID), ProjectID: string(s.ProjectID), ViewerDecisionID: viewer.DecisionID, ExecuteDecisionID: "execute-action", ReviewDecisionID: "reviewer-action", ReviewerID: "reviewer"}
	for _, change := range []func(*iam.ProjectReview){
		func(p *iam.ProjectReview) { p.TenantID = "other" }, func(p *iam.ProjectReview) { p.ProjectID = "other" },
		func(p *iam.ProjectReview) { p.ReviewerID = "editor" }, func(p *iam.ProjectReview) { p.ReviewDecisionID = "another" },
		func(p *iam.ProjectReview) { p.ExecuteDecisionID = "another" }, func(p *iam.ProjectReview) { p.ViewerDecisionID = "another" },
	} {
		r.proof = proof
		change(&r.proof)
		apply(execute, domain.ErrPublicationDenied)
	}
	r.proof = proof
	bad := execute
	bad.Digest = domain.ContentDigest([]byte("changed"))
	apply(bad, ErrStale)
	if r.writes != 4 {
		t.Fatal("release without proof")
	}
	if planned {
		r.heads[1].TaskGate = &domain.TaskGate{Revision: 2, Status: "BLOCKED", Total: 1, Digest: domain.ContentDigest([]byte("new task"))}
		apply(execute, domain.ErrFlowConflict)
		r.heads[1].TaskGate = nil
		extra := r.heads[0]
		extra.ID = "tax"
		r.heads = append(r.heads, extra)
		apply(execute, domain.ErrFlowConflict)
		r.heads = r.heads[:2]
	}
	apply(execute, nil)
	if r.writes != 5 || r.gate.State != "RELEASING" {
		t.Fatal("no release after exact approval verification")
	}
	if planned {
		checkHeld := func(held bool) {
			t.Helper()
			got, e := applyDeploymentGate(t.Context(), r, time.Now().UTC(), s)
			if e != nil || got.DeploymentHeld != held {
				t.Fatalf("gate held=%t, wanted %t: %v", got.DeploymentHeld, held, e)
			}
		}
		before := r.heads[0].TaskGate
		r.heads[0].TaskGate = nil
		checkHeld(true)
		r.heads[0].TaskGate = before
		checkHeld(false)
		r.gate.PlanChecks[0].MinimumPipelines++
		checkHeld(true)
		r.gate.PlanChecks[0].MinimumPipelines--
		checkHeld(false)
		// Compare the two orderings of the same signed deployment and a
		// revision change. Only a previously committed receipt can replay.
		r.state = s
		committed := *r
		committed.state.Deliveries = slices.Clone(s.Deliveries)
		live := Ledger{Store: &committed}
		writer := viewer
		writer.Action, writer.Resource = iam.ActionDevOpsPipelineActivate, iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(s.PipelineID)}
		d := s.Deliveries[0]
		change := domain.Transition{RunID: d.Candidate.RunID, Commit: d.Candidate.Commit, Phase: domain.Deploying, Expected: d.Version, Handoff: handoff}
		signed := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(*s.Enrollment)))}
		if _, err := live.Report(t.Context(), writer, s.PipelineID, signed); err != nil || committed.writes != 6 {
			t.Fatal("verified deployment", err)
		}
		r.heads[1].Version++
		checkHeld(true)
		if _, err := l.Report(t.Context(), writer, s.PipelineID, signed); !errors.Is(err, ErrStale) || r.writes != 5 {
			t.Fatal("stale signed task deployed", err)
		}
		if _, err := live.Report(t.Context(), writer, s.PipelineID, signed); err != nil || committed.writes != 6 {
			t.Fatal("lost ack caused another write", err)
		}
		held := committed.last
		committed.last.Receipt.Change.HostingIntent = domain.ContentDigest([]byte("service handoff"))
		committed.last.Receipt.Signature = hex.EncodeToString(ed25519.Sign(key, committed.last.Receipt.Change.SigningBytes(*s.Enrollment)))
		if _, err := live.Report(t.Context(), writer, s.PipelineID, signed); !errors.Is(err, domain.ErrPublicationDenied) || committed.writes != 6 {
			t.Fatal("human receipt adopted service intent", err)
		}
		committed.last = held
		view, e := l.Release(t.Context(), "Bearer execute", s.ProjectID, viewer, nil, "", permit)
		if e != nil || view.State != "FAILED" || view.PlanStatus != "CHANGED" {
			t.Fatal("redeemed stale release", e, view.State, view.PlanStatus)
		}
	}
}

func checkRollbackAuthority(t *testing.T, s Timeline, key ed25519.PrivateKey) {
	t.Helper()
	expected := *s.Rollback
	s.Rollback = nil
	s.Executor = &ExecutorStatus{}
	r := &releaseChecks{}
	r.state = s
	r.gate.Enforced = true
	l := Ledger{Store: r}
	actor := releaseViewer(s, "on-call")
	actor.Action = iam.ActionDevOpsPipelineRead
	actor.Resource = iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(s.PipelineID)}
	allowed := iam.ActionDevOpsPipelineActivate
	permit := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		if action != allowed && action != iam.ActionDevOpsProjectRead {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		if kind != iam.ResourceDevOpsProject || id != s.ProjectID {
			t.Fatal("wrong project")
		}
		d := actor
		d.Action = action
		d.Resource = iam.ResourceReference{Kind: kind, ID: string(id)}
		d.DecisionID = "on-call-" + string(action)
		return d, nil
	}
	request := func(q domain.RollbackRequest, want error) {
		t.Helper()
		if err := l.RequestRollback(t.Context(), actor, s.PipelineID, q, permit); !errors.Is(err, want) {
			t.Fatalf("rollback %v want %v", err, want)
		}
	}
	// Even a valid transition signature cannot stand in for a registered
	// executor and the user request after adoption.
	r.state.Executor = nil
	delivery := s.Deliveries[0]
	h := delivery.Handoff
	start := domain.Transition{Phase: domain.RollingBack, RunID: expected.RunID, Commit: delivery.Candidate.Commit, Expected: expected.Version,
		Handoff: domain.Handoff{SourceGeneration: h.SourceGeneration, Previous: h.Previous, Expected: h.Observed, Generation: h.Generation + 1}}
	signed := domain.SignedTransition{Change: start, Signature: hex.EncodeToString(ed25519.Sign(key, start.SigningBytes(*s.Enrollment)))}
	signer := actor
	signer.Action = iam.ActionDevOpsPipelineActivate
	if signed.Verify(*s.Enrollment) != nil {
		t.Fatal("invalid rollback fixture")
	}
	if _, err := l.Report(t.Context(), signer, s.PipelineID, signed); !errors.Is(err, ErrStale) {
		t.Fatal("direct rollback without registration", err)
	}
	r.state.Executor = s.Executor
	request(expected, port.ErrPermissionDenied)
	actor.Action = iam.ActionDevOpsPipelineActivate
	request(expected, domain.ErrPublicationDenied)
	actor.Action = iam.ActionDevOpsPipelineRead
	allowed = iam.ActionDevOpsReleaseRollback
	stale := expected
	stale.Generation++
	request(stale, ErrStale)
	request(expected, nil)
	request(expected, nil)
	allowed = iam.ActionDevOpsReleaseExecute
	request(expected, port.ErrPermissionDenied)
	if r.writes != 1 || r.decision != "on-call-devops.release.rollback" {
		t.Fatal("rollback decision not bound exactly once")
	}
	r.gate.Enforced = false
	r.state.Rollback = nil
	actor.Action = iam.ActionDevOpsPipelineActivate
	request(expected, nil)
	if r.writes != 2 || r.decision != "" {
		t.Fatal("legacy executor rollback changed")
	}
}

func checkJointFence(t *testing.T, state Timeline, member domain.ReleaseMember, key ed25519.PrivateKey, h domain.Handoff) {
	t.Helper()
	state.Deliveries = []domain.Delivery{state.Deliveries[0]}
	f := domain.ReleaseFlow{Project: state.ProjectID, State: "ARMED", Graph: &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{Kind: "VERIFY", Pipeline: state.PipelineID}}}}
	repo := &releaseFence{state: state, gate: f}
	ledger := Ledger{Store: repo}
	write := port.Authorization{TenantID: state.Enrollment.Destination.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "user"}, DecisionID: "decision", Action: iam.ActionDevOpsPipelineActivate, Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(state.PipelineID)}, RequestID: "request", CorrelationID: "correlation"}
	change := domain.Transition{RunID: member.Run, Commit: member.Commit, Phase: domain.Deploying, Expected: state.Deliveries[0].Version, Handoff: h}
	send := func(want error) {
		t.Helper()
		signed := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(*state.Enrollment)))}
		if _, err := ledger.Report(t.Context(), write, state.PipelineID, signed); !errors.Is(err, want) {
			t.Fatalf("signed deployment got %v want %v", err, want)
		}
	}
	send(ErrStale)
	repo.gate.State = "RELEASING"
	repo.gate.Members = []domain.ReleaseMember{member}
	repo.gate.ApprovedBy = "other"
	repo.gate.Expires = time.Now().Add(time.Hour)
	change.Handoff.Expected++
	send(ErrStale)
	change.Handoff = h
	send(nil)
	send(nil)
	if repo.writes != 1 {
		t.Fatalf("intents %d", repo.writes)
	}
}

type hostingChange struct {
	buildRevocation
	HostingObservationStore
	proposal     HostingOffer
	evidence     HostingEvidence
	otherRequest bool
}

func (s *hostingChange) ClaimHosting(context.Context, ReadinessProof) (HostingOffer, error) {
	return s.proposal, nil
}
func (s *hostingChange) AuthorizeTask(ctx context.Context, b iam.WorkloadRoleBinding, a iam.Action, key string) (iam.AuthorizationDecision, error) {
	d, err := s.buildRevocation.AuthorizeTask(ctx, b, a, key)
	d.ID = iam.DecisionID(d.CorrelationID)
	if err == nil {
		d.Subject.RoleSession.SessionID = iam.RoleSessionID(d.CorrelationID)
	}
	return d, err
}
func (s *hostingChange) Probe(_ context.Context, q paas.DeliveryProbe) (paas.DeliveryProof, error) {
	s.contacted = true
	if s.otherRequest {
		q.ProjectID = "another-project"
	}
	return paas.DeliveryProof{RequestDigest: q.Digest(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		Observation: paas.DeliveryObservation{Generation: 1, ResourceVersion: 1, Phase: paas.DeploymentPending, CheckedAt: time.Now().UTC(), RevisionID: "v1", DecisionID: "confirm"}}, nil
}
func (s *hostingChange) RecordHosting(_ context.Context, _ HostingOffer, e HostingEvidence) error {
	s.committed = true
	s.evidence = e
	return nil
}
func TestHostingObservationRequiresLivePairAndPublishedEvidence(t *testing.T) {
	a, src, key, c := assignedBuildRoute(t)
	c.Route.Assignment.Enrollment.Target = domain.DeliveryTarget{Application: "shop", Deployment: "freight", Component: "api", Version: 1, Generation: 1}
	c.Route.Assignment.Command.Deploy = true
	var err error
	c.Binding.Workload.ID, err = c.Route.ID()
	if err != nil {
		t.Fatal(err)
	}
	digest := domain.ContentDigest([]byte("freight"))
	art := domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: a.Destination, RunID: src.Run.ID,
		InputDigest: src.Run.InputDigest, BindingDigest: c.Route.BindingDigest, MergeCommit: a.MergeCommit,
		SourceDigest: digest, Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: digest}
	art.ID, err = art.CommandID()
	if err != nil {
		t.Fatal(err)
	}
	v := c.Binding
	v.ID = "wrb-" + iam.WorkloadRoleBindingID(strings.Repeat("6", 64))
	v.RoleID = "hosting"
	v.Template = routeTemplate(t, iam.ActionDevOpsRouteHostingObserve, digest)
	for _, tc := range []struct {
		name              string
		contacts, commits bool
	}{
		{"authorized", true, true}, {"denied", false, false}, {"revoked during probe", true, false},
		{"different response", true, false}, {"missing inventory", false, false}, {"another route", false, false},
		{"identical grants", false, false}, {"mixed handoff", false, false}, {"missing task", false, false}, {"sales closed", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &hostingChange{buildRevocation: buildRevocation{routeAuthorityChange: routeAuthorityChange{key: key}}}
			l := Ledger{Delegations: s, Heartbeats: s, Renewals: s, Attestations: s, Readiness: s, HostingStore: s, Hosting: s, Installation: "matrix-test"}
			if err := l.renewRoute(t.Context(), c); err != nil || s.saved == nil {
				t.Fatal("route", err)
			}
			s.offer.Readiness = *s.saved
			change := domain.Transition{Phase: domain.Published, Expected: 3, RunID: art.RunID, Commit: art.MergeCommit, Task: digest, Artifact: &art, Inventory: &domain.GoInventory{Module: "shop/freight", GoVersion: "go1.26.12", BinaryDigest: digest, Modules: []domain.LinkedModule{}}}
			s.proposal = HostingOffer{Readiness: *s.saved, Binding: v, TargetBinding: "wrb-" + strings.Repeat("7", 64)}
			switch tc.name {
			case "denied", "revoked during probe":
				s.deny = iam.ActionDevOpsRouteHostingObserve
				s.afterExchange = tc.contacts
			case "different response":
				s.otherRequest = true
			case "missing inventory":
				change.Inventory = nil
			case "another route":
				s.proposal.Binding.Workload.ID = "route-" + strings.Repeat("8", 64)
			case "identical grants":
				s.proposal.TargetBinding = string(v.ID)
			case "mixed handoff":
				change.Handoff.Generation = 1
			case "missing task":
				change.Task = ""
			case "sales closed":
				l.SalesClosed = true
			}
			s.proposal.Publication = *s.sign(change)
			err := l.observeHosting(t.Context(), *s.saved)
			if tc.contacts != s.contacted || tc.commits != s.committed || (err == nil) != tc.commits {
				t.Fatalf("contacted=%t stored=%t error=%v", s.contacted, s.committed, err)
			}
			if !tc.commits {
				return
			}
			now := time.Now().UTC()
			o, e := s.proposal, s.evidence
			if !o.Accepts(e, now) || o.Accepts(e, e.Request.Until) {
				t.Fatal("invalid evidence validity window")
			}
			e.Proof.Observation.CheckedAt = now.Add(time.Second)
			if o.Accepts(e, now) {
				t.Fatal("future proof")
			}
			e = s.evidence
			e.Commit = e.Dispatch
			if o.Accepts(e, now) {
				t.Fatal("dispatch substituted for commit")
			}
			e = s.evidence
			copied := *e.Commit.Subject
			copied.RoleSession = e.Dispatch.Subject.RoleSession
			e.Commit.Subject = &copied
			if o.Accepts(e, now) {
				t.Fatal("dispatch session reused at commit")
			}
			o.TargetBinding = "wrb-" + strings.Repeat("8", 64)
			if o.Accepts(s.evidence, now) {
				t.Fatal("proof reused after rebind")
			}
		})
	}
}

// The fixture signs real transitions. The target can lose a receipt after
// applying it, explicitly prove absence, or return a stale observation.
type interruptedHandoff struct {
	hostingChange
	HostingEffectStore
	order    EffectOffer
	log      []string
	behavior string
	applied  string
	evidence []EffectEvidence
}

func (s *interruptedHandoff) PendingEffect(context.Context, ReadinessProof, string) (EffectOffer, error) {
	return s.order, nil
}
func (s *interruptedHandoff) ConfirmEffect(_ context.Context, o EffectOffer, d iam.AuthorizationDecision) error {
	if s.behavior == "superseded" || len(s.evidence) == 0 || !o.AllowsDispatch(d, time.Now()) {
		return ErrStale
	}
	return nil
}
func (s *interruptedHandoff) CommitEffect(_ context.Context, o EffectOffer, e EffectEvidence) error {
	if s.behavior == "lost lease" || !o.Accepts(e, time.Now()) {
		return ErrStale
	}
	s.evidence = append(s.evidence, e)
	s.order.Request.Started = &e.Signed
	return nil
}
func (s *interruptedHandoff) SignHosting(_ context.Context, q domain.HostingSignature) (domain.SignedTransition, error) {
	if !q.Valid(s.order.Readiness.Claim.Route, time.Now()) {
		return domain.SignedTransition{}, domain.ErrPublicationDenied
	}
	v := q.Statement
	if s.behavior == "altered signature" {
		v.HostingIntent = domain.ContentDigest([]byte("substitute"))
	}
	return *s.sign(v), nil
}
func (s *interruptedHandoff) Probe(_ context.Context, q paas.DeliveryProbe) (paas.DeliveryProof, error) {
	v := paas.DeliveryObservation{CheckedAt: time.Now().UTC(), Phase: paas.DeploymentReady, Generation: 1, ResourceVersion: 1, RevisionID: "initial", DecisionID: "observation"}
	if s.applied != "" {
		v.Generation, v.ResourceVersion, v.RevisionID = 2, 3, "released"
	}
	if s.behavior == "other deployment" {
		v.RevisionID = "other"
	}
	v.ObservedGeneration, v.ObservedRevisionID = v.Generation, v.RevisionID
	return paas.DeliveryProof{RequestDigest: q.Digest(), ExpiresAt: time.Now().UTC().Add(time.Hour), Observation: v}, nil
}
func (s *interruptedHandoff) Deliver(_ context.Context, q paas.DeliveryEffect) (paas.DeliveryReceipt, bool, error) {
	s.log = append(s.log, q.Mode)
	if q.Mode == "APPLY" {
		if len(s.evidence) != 1 || s.evidence[0].Signed.Change.HostingIntent != q.Intent || s.applied != "" {
			panic("uncommitted or duplicate apply")
		}
		if s.behavior != "before write" {
			s.applied = q.Intent
		}
		return paas.DeliveryReceipt{}, false, ErrSource
	}
	if s.behavior == "uncertain" {
		return paas.DeliveryReceipt{}, false, nil
	}
	if s.applied == "" {
		return paas.DeliveryReceipt{RequestDigest: q.Digest()}, false, nil
	}
	if q.Intent != s.applied {
		panic("recovery changed the operation identity")
	}
	return paas.DeliveryReceipt{RequestDigest: q.Digest(), OperationID: paas.OperationID("operation-" + strings.Repeat("a", 64)), Generation: 2, RevisionID: "released", State: paas.OperationSucceeded}, true, nil
}

func TestDelegatedHandoffRequiresDurableIntentAndVerifiedRecovery(t *testing.T) {
	for _, mode := range []string{"after write", "before write", "other deployment", "lost lease", "superseded", "altered signature", "waiting approval", "tampered scope", "revoked before apply"} {
		t.Run(mode, func(t *testing.T) {
			a, src, key, c := assignedBuildRoute(t)
			c.Route.Assignment.Enrollment.Target = domain.DeliveryTarget{Application: "shop", Deployment: "freight", Component: "api", Generation: 1, Version: 1}
			c.Route.Assignment.Command.Deploy = true
			route, err := c.Route.ID()
			if err != nil {
				t.Fatal(err)
			}
			c.Binding.Workload.ID = route
			s := &interruptedHandoff{behavior: mode}
			s.key = key
			l := Ledger{Delegations: s, Heartbeats: s, Renewals: s, Readiness: s, Attestations: s, Hosting: s, HostingStore: s, Signer: s, Writer: s, Effects: s, Installation: "matrix"}
			if err = l.renewRoute(t.Context(), c); err != nil || s.saved == nil {
				t.Fatal("renew", err)
			}
			p := *s.saved
			s.offer.Readiness = p
			role := func(action iam.Action, digit string) iam.WorkloadRoleBinding {
				v := c.Binding
				spec, _ := port.WorkloadRole(action)
				v.RoleID = iam.RoleID("role-" + digit)
				v.ID = iam.WorkloadRoleBindingID("wrb-" + strings.Repeat(digit, 64))
				v.Template = iam.ServiceRoleTemplateReference{ID: spec.Template, Version: spec.CurrentVersion(), ContentDigest: domain.ContentDigest([]byte(digit))}
				return v
			}
			d := a.Destination
			sc := paas.DeliveryPermitScope{ProjectID: string(d.ProjectID), PipelineID: string(d.PipelineID), ApplicationID: "shop", Component: "api", RegistryPin: d.RegistryPin,
				Repository: d.Repository, Generation: 1, ResourceVersion: 1, RevisionID: "initial", ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
			h := domain.ContentDigest([]byte("release"))
			art := domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: d, RunID: src.Run.ID, BindingDigest: c.Route.BindingDigest, InputDigest: src.Run.InputDigest,
				MergeCommit: a.MergeCommit, SourceDigest: h, Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: h}
			art.ID, err = art.CommandID()
			if err != nil {
				t.Fatal(err)
			}
			v := s.sign(domain.Transition{Phase: domain.Published, Expected: 3, RunID: art.RunID, Commit: art.MergeCommit, Task: h, Artifact: &art, Inventory: &domain.GoInventory{Module: "shop/freight", GoVersion: "go1.26.12", BinaryDigest: h, Modules: []domain.LinkedModule{}}})
			const action = iam.ActionDevOpsRouteHostingRelease
			s.order = EffectOffer{Readiness: p, Reader: role(iam.ActionDevOpsRouteHostingObserve, "2"), ReadTarget: "wrb-" + strings.Repeat("3", 64),
				Order: HostingOrder{Installation: "matrix", Gate: h, Route: route, Assignment: c.Route.Assignment.Version, Publication: v.Signature, Action: action,
					Permit: HostingPermit{Binding: role(action, "4"), Target: "wrb-" + strings.Repeat("5", 64), Scope: &sc}},
				Request: domain.HostingSignature{Challenge: p.Challenge, Proof: p.Report, PoolVersion: c.PoolVersion, Publication: *v,
					Candidate: domain.Candidate{RunID: art.RunID, Commit: art.MergeCommit, Binding: c.Route.BindingDigest, Input: src.Run.InputDigest, Revision: d.RevisionDigest}},
				CanApply: mode != "waiting approval"}
			if !s.order.Valid(time.Now()) {
				t.Fatal("invalid fixture")
			}
			if mode == "tampered scope" {
				sc.PipelineID = "foreign"
			}
			if mode == "revoked before apply" {
				s.deny = action
			}
			run := func() error { return l.advanceEffect(t.Context(), p) }
			if run() == nil {
				t.Fatal("lost confirmation appeared successful")
			}
			if mode != "after write" && mode != "before write" {
				if len(s.log) > 0 || len(s.evidence) != 0 && mode != "superseded" {
					t.Fatal("unguarded dispatch", s.log)
				}
				return
			}
			if len(s.evidence) != 1 || !slices.Equal(s.log, []string{"APPLY"}) {
				t.Fatal("missing signed intent", s.log)
			}
			if mode == "before write" {
				s.behavior = "uncertain"
				if run() == nil || !slices.Equal(s.log, []string{"APPLY", "LOOKUP"}) {
					t.Fatal("unknown operation retried")
				}
				s.behavior = "after write"
				if run() == nil || !slices.Equal(s.log, []string{"APPLY", "LOOKUP", "LOOKUP", "APPLY"}) {
					t.Fatal("known absence did not retry the original intent")
				}
			}
			s.order.CanApply = false
			s.deny = action
			s.behavior = "other deployment"
			if run() == nil || len(s.evidence) != 1 {
				t.Fatal("wrong target confirmed")
			}
			pending := s.order
			s.behavior = "reconcile"
			if err := run(); err != nil || len(s.evidence) != 2 || s.log[len(s.log)-1] != "LOOKUP" || s.evidence[1].Signed.Change.Phase != domain.Deployed {
				t.Fatal("recovery with read grant only", err)
			}
			changed := s.evidence[1]
			changed.Lookup = changed.Read
			if pending.Accepts(changed, time.Now()) {
				t.Fatal("target observation cannot stand in for receipt lookup")
			}

		})
	}
}
