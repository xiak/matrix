package buildexecution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
)

func TestGraphRecoveryKeepsReservedCommandsAndStopsNewWorkOnCancel(t *testing.T) {
	base, err := requestForCommand(buildCommand(t, runlifecycle.ClaimExecute))
	if err != nil {
		t.Fatal(err)
	}
	base.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	base.Steps = devopsbuildv1.Steps[devopsv1.VerificationStep]{}
	base.RunnerSet = devopsv1.PoolRunnerPrefix(base.TenantID) + strings.Repeat("3", 64)
	tasks := devopsv1.SourceTaskVersions()
	graph := devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[1], Needs: []string{}}, {Task: tasks[0], Needs: []string{}},
	}}
	first, err := ReconcileNodes(base, graph, nil, false)
	if err != nil || len(first.Ready) != 2 || first.Ready[0].Node.Task != tasks[0] {
		t.Fatal("noncanonical dispatch", err)
	}
	reserved := []NodeExecution{{Request: first.Ready[1]}}
	after, err := ReconcileNodes(base, graph, reserved, false)
	if err != nil || len(after.Ready) != 1 || after.Ready[0] != first.Ready[0] || after.Conclusion != "" {
		t.Fatal("uncertain command recreated", err)
	}
	stopping, err := ReconcileNodes(base, graph, reserved, true)
	if err != nil || len(stopping.Ready) != 0 || stopping.Conclusion != "" || len(stopping.Cancel) != 1 || stopping.Cancel[0] != reserved[0].Request {
		t.Fatal("cancel failed to contain open commands", err)
	}
	id, _ := devopsbuildv1.ExecutionID(reserved[0].Request)
	reserved[0].Observation = &devopsbuildv1.Observation{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.ObservationKind, ExecutionID: id, State: devopsbuildv1.ExecutionCancellationRequested}
	stopping, err = ReconcileNodes(base, graph, reserved, false)
	if err != nil || len(stopping.Ready) != 0 || len(stopping.Cancel) != 1 || stopping.Conclusion != "" {
		t.Fatal("gateway cancellation lost", err)
	}
	reserved[0].Observation.State = devopsbuildv1.ExecutionCancelled
	cancelled, err := ReconcileNodes(base, graph, reserved, true)
	if err != nil || cancelled.Conclusion != devopsbuildv1.ConclusionCancelled || len(cancelled.Cancel) != 0 || len(cancelled.Ready) != 0 {
		t.Fatal("cancelled plan continued", err)
	}
	reserved[0].Observation.ExecutionID, _ = devopsbuildv1.ExecutionID(first.Ready[0])
	if _, err := ReconcileNodes(base, graph, reserved, false); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatal("sibling cancellation accepted", err)
	}
	reserved[0].Observation = nil
	for _, change := range []func(*devopsbuildv1.Request){
		func(r *devopsbuildv1.Request) {
			r.TenantID = "other"
			r.RunnerSet = devopsv1.PoolRunnerPrefix(r.TenantID) + strings.Repeat("3", 64)
		},
		func(r *devopsbuildv1.Request) { r.InputDigest = "sha256:" + strings.Repeat("f", 64) },
		func(r *devopsbuildv1.Request) { r.SourceArchiveBytes++ },
		func(r *devopsbuildv1.Request) { r.PipelineRevisionDigest = "sha256:" + strings.Repeat("d", 64) },
	} {
		changed := base
		change(&changed)
		if _, err := ReconcileNodes(changed, graph, reserved, false); !errors.Is(err, ErrInvalidCommand) {
			t.Fatal("changed authority recovered", err)
		}
	}
}

func TestScheduleRecoversOneFrozenPlanAcrossCheckoutUpgrade(t *testing.T) {
	// Published GO_1_26_OFFLINE_DAG_V1 wire values on either side of
	// explicit CHECKOUT. Recompiling them here would mask a breaking change.
	const (
		parallel = "sha256:ef2b979466dfb3a74f10caedc82d78d0ad9766d8ed8c3cf354f3710a51d632f2"
		explicit = "sha256:2530ee9234ffc9b42bcfc6a9a6667103e7ad30fc18d7e34db776ef8dc70c1235"
		trial    = "sha256:535fc6e394f454ffb2f5756fb06067c2c2b4d7796ed7f945605ecfedf056ceb8"
		vetFirst = "sha256:53537af7bb04a3ddf34a6c408825aa303d44867d35572b95ac53df1a8161ad56"
	)
	graph := vetFirstGraph()
	graph.Nodes[0].Needs = []string{}
	c := commandForProfile(t, runlifecycle.ClaimObserve, graph)
	current, err := Schedule(c, nil)
	if err != nil || len(current.Ready) != 2 || current.Ready[0].Node.PlanDigest != explicit || current.Ready[1].Node.PlanDigest != explicit {
		t.Fatal("new work must use the explicit checkout plan", err)
	}
	slot := func(q devopsbuildv1.Request) Reservation {
		t.Helper()
		digest, err := devopsbuildv1.DigestRequest(q)
		if err != nil {
			t.Fatal(err)
		}
		return Reservation{CommandID: q.CommandID, RequestDigest: digest}
	}
	test, vet := current.Ready[0], current.Ready[1]
	test.Node.PlanDigest, vet.Node.PlanDigest = parallel, parallel
	reserved := map[string]Reservation{"GO_VET": slot(vet)}
	resumed, err := Schedule(c, reserved)
	if err != nil || len(resumed.Observe) != 1 || resumed.Observe[0] != vet || len(resumed.Ready) != 1 || resumed.Ready[0] != test {
		t.Fatal("partial reservation changed identity or split the plan", err)
	}
	reserved["GO_TEST"] = slot(current.Ready[0])
	if _, err = Schedule(c, reserved); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("mixed plan encodings", err)
	}
	for _, digest := range []string{trial, vetFirst} {
		wrong := vet
		wrong.Node.PlanDigest = digest
		if _, err = Schedule(c, map[string]Reservation{"GO_VET": slot(wrong)}); !errors.Is(err, ErrInvalidCommand) {
			t.Fatal("changed checkout or dependencies", err)
		}
	}
	reserved["GO_TEST"] = slot(test)
	stop := time.Now().UTC().Truncate(time.Microsecond)
	c.Lease.Run.Status.CancellationRequestedAt = &stop
	c.Lease.Run.Status.ObservedAt = stop
	c.Lease.Run.UpdatedAt = stop
	cancelled, err := Schedule(c, reserved)
	if err != nil || len(cancelled.Cancel) != 2 || cancelled.Cancel[0] != test || cancelled.Cancel[1] != vet || len(cancelled.Ready)+len(cancelled.Observe) != 0 {
		t.Fatal("did not cancel both original node commands", err)
	}
}

func TestGraphReusesSlotBeforeSiblingFinishes(t *testing.T) {
	graph := vetFirstGraph()
	for _, id := range []string{"script-1", "script-2"} {
		graph.Nodes = append(graph.Nodes, devopsv1.VerificationNode{NodeID: id, Task: devopsv1.FileSizeTask(), Needs: []string{"GO_VET"},
			Script: &devopsv1.FileSizeParameters{ScriptDigest: devopsv1.FileSizeScriptDigest, FileSet: "GO", MaxFileKiB: 32}})
	}
	command := commandForProfile(t, runlifecycle.ClaimExecute, graph)
	repo := newBuildRepository(command)
	var slots []NodeExecution
	released := make(chan struct{})
	repo.reconcile = func(done *NodeExecution) (NodeDecision, error) {
		if done != nil {
			for i, item := range slots {
				if item.Request == done.Request {
					if item.Observation != nil {
						t.Fatal("duplicate completion", done.Request.Node.Key())
					}
					slots[i] = *done
					if done.Request.Node.Key() == "script-2" {
						close(released)
					}
					break
				}
			}
		}
		next, err := ReconcileNodes(commandInput(command), *graph, slots, false)
		if err != nil {
			return NodeDecision{}, err
		}
		if next.Conclusion != "" {
			next.JoinedAt = time.Now().UTC()
		}
		// GO_TEST occupies one slot until both script instances finish in the other.
		next.Ready = next.Ready[:min(len(next.Ready), 2-len(next.Observe))]
		for _, q := range next.Ready {
			slots = append(slots, NodeExecution{Request: q})
		}
		return next, nil
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	executor := &fakeBuildExecutor{}
	executor.executeNode = func(ctx context.Context, q devopsbuildv1.Request) (devopsbuildv1.Receipt, error) {
		if q.Node.Key() == "GO_TEST" {
			select {
			case <-released:
			case <-ctx.Done():
				return devopsbuildv1.Receipt{}, ctx.Err()
			}
		}
		r := executor.receipt(q)
		r.Node, r.ExecutorID = q.Node, q.RunnerSet
		r.Steps[1] = devopsbuildv1.StepReceipt{}
		r.ContentDigest = devopsbuildv1.DigestReceipt(r)
		id, err := devopsbuildv1.ExecutionID(q)
		if err != nil {
			return r, err
		}
		data, err := devopsbuildv1.CompletionSigningBytes(q, devopsbuildv1.Completion{
			APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind,
			ExecutionID: id, FencingToken: 1, Receipt: r,
		})
		if err != nil {
			return r, err
		}
		return devopsbuildv1.AttestReceipt(q, r, 1, der, ed25519.Sign(key, data))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	archives := &fakeArchiveReader{}
	service := buildService(t, repo, archives, executor)
	verdict, err := service.drainGraph(ctx, command, false)
	if err != nil || verdict != devopsbuildv1.ConclusionPassed || archives.openCalls != 4 || executor.observeCalls != 0 {
		t.Fatalf("slot not reused exactly once: conclusion=%q open=%d observe=%d err=%v", verdict, archives.openCalls, executor.observeCalls, err)
	}
}

func TestGraphRecoveryObservesOnlyReservedWorkAndCannotReportUnconfirmedResults(t *testing.T) {
	for _, scenario := range []string{"cancelled", "expired", "absent", "unknown", "no capacity", "joined", "new dependent"} {
		t.Run(scenario, func(t *testing.T) {
			command := commandForProfile(t, runlifecycle.ClaimObserve, vetFirstGraph())
			if scenario == "cancelled" {
				stamp := time.Now().UTC().Truncate(time.Microsecond)
				command.Lease.Run.Status.CancellationRequestedAt = &stamp
				command.Lease.Run.Status.ObservedAt = stamp
				command.Lease.Run.UpdatedAt = stamp
			}
			if scenario == "expired" || scenario == "no capacity" {
				shift := -ExecutionDeadline - 2*time.Minute
				command.Revision.ActivatedAt = command.Revision.ActivatedAt.Add(shift)
				command.Lease.Run.CreatedAt = command.Lease.Run.CreatedAt.Add(shift)
				command.Lease.Run.UpdatedAt = command.Lease.Run.UpdatedAt.Add(shift)
				command.Lease.Run.Status.ObservedAt = command.Lease.Run.Status.ObservedAt.Add(shift)
				command.StartedAt = command.StartedAt.Add(shift)
				command.DeadlineAt = command.DeadlineAt.Add(shift)
			}
			_, requests, e := devopsbuildv1.NodeRequests(commandInput(command), *command.Revision.Spec.VerificationGraph)
			if e != nil {
				t.Fatal(e)
			}
			q := requests["GO_VET"]
			digest, _ := devopsbuildv1.DigestRequest(q)
			slot := Reservation{CommandID: q.CommandID, RequestDigest: digest}
			repository := newBuildRepository(command)
			executor := &fakeBuildExecutor{observeErr: port.ErrBuildUnavailable, cancelErr: port.ErrBuildUnavailable, executeErr: port.ErrBuildOutcomeUnknown}
			archives := &fakeArchiveReader{}
			if scenario == "unknown" {
				executor.observeErr = port.ErrBuildOutcomeUnknown
			}
			repository.reconcile = func(done *NodeExecution) (NodeDecision, error) {
				switch scenario {
				case "no capacity":
					return NodeDecision{}, nil
				case "new dependent":
					return NodeDecision{Ready: []devopsbuildv1.Request{requests["GO_TEST"]}}, nil
				case "joined":
					return NodeDecision{Conclusion: devopsbuildv1.ConclusionPassed, JoinedAt: time.Now()}, nil
				}
				if done != nil {
					if done.Request != q || done.Observation == nil || done.Observation.State != devopsbuildv1.ExecutionCancelled {
						t.Fatal("unexpected settlement")
					}
					slot.Observation = done.Observation
				}
				d, e := Schedule(command, map[string]Reservation{"GO_VET": slot})
				if d.Conclusion != "" {
					d.JoinedAt = time.Now()
				}
				return d, e
			}
			out, e := buildService(t, repository, archives, executor).BuildOnce(context.Background())
			if scenario == "new dependent" {
				if !errors.Is(e, ErrExecutionUncertain) || executor.request != requests["GO_TEST"] || archives.openCalls != 1 || executor.executeCalls != 1 || repository.completeCalls != 0 {
					t.Fatal("missed new reservation on an existing lease", e)
				}
				return
			}
			if archives.openCalls != 0 || executor.executeCalls != 0 {
				t.Fatal("resubmitted a reserved node")
			}
			if scenario == "unknown" {
				if !errors.Is(e, ErrExecutionUncertain) || executor.observeCalls != 1 || repository.completeCalls != 0 || slot.Observation != nil {
					t.Fatal("uncertainty lost the reservation", e)
				}
				return
			}
			if e != nil || repository.completeCalls != 1 || repository.completion.Receipt != nil {
				t.Fatal("unexpected graph completion", e)
			}
			want := map[string]devopsv1.PipelineRunReason{
				"cancelled": devopsv1.PipelineRunReasonCancelled, "expired": devopsv1.PipelineRunReasonDeadlineExceeded,
				"absent": devopsv1.PipelineRunReasonExecutorUnavailable, "no capacity": devopsv1.PipelineRunReasonDeadlineExceeded,
			}
			if out.Run.Status.Reason != want[scenario] || (executor.cancelCalls == 1) != (scenario == "cancelled" || scenario == "expired") ||
				(executor.observeCalls == 1) != (scenario == "absent") || (out.Run.Status.State == devopsv1.PipelineRunReporting) != (scenario == "joined") {
				t.Fatal("incorrect resolution", out.Run.Status, executor.cancelCalls, executor.observeCalls)
			}
		})
	}
}

func TestBuildWorkerExecutesClosedCommandAndHandsPassedOrFailedReceiptToReporter(t *testing.T) {
	for _, conclusion := range []devopsbuildv1.Conclusion{
		devopsbuildv1.ConclusionPassed,
		devopsbuildv1.ConclusionFailed,
	} {
		t.Run(string(conclusion), func(t *testing.T) {
			command := buildCommand(t, runlifecycle.ClaimExecute)
			repository := newBuildRepository(command)
			archives := &fakeArchiveReader{content: []byte("source archive")}
			executor := &fakeBuildExecutor{conclusion: conclusion}
			service := buildService(t, repository, archives, executor)

			result, err := service.BuildOnce(context.Background())
			if err != nil || !result.Claimed || result.CommandID != command.Lease.Intent.CommandID ||
				result.Run.Status.State != devopsv1.PipelineRunReporting {
				t.Fatalf("build result=%#v err=%v", result, err)
			}
			if archives.openCalls != 1 || executor.executeCalls != 1 ||
				executor.observeCalls != 0 || executor.cancelCalls != 0 ||
				repository.completeCalls != 1 || repository.completion.Receipt == nil ||
				repository.completion.Receipt.Conclusion != conclusion ||
				!bytes.Equal(executor.archive, archives.content) {
				t.Fatalf(
					"build boundaries archive=%d execute=%d observe=%d cancel=%d completion=%#v",
					archives.openCalls,
					executor.executeCalls,
					executor.observeCalls,
					executor.cancelCalls,
					repository.completion,
				)
			}
			if devopsbuildv1.ValidateRequest(executor.request) != nil ||
				executor.request.SourceArchiveDigest != command.Archive.ArchiveDigest ||
				executor.request.PipelineRevisionDigest != command.Revision.ContentDigest {
				t.Fatalf("executor request=%#v", executor.request)
			}
		})
	}
}

func TestRecoveredBuildOnlyObservesTheDeterministicCommand(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimObserve)
	repository := newBuildRepository(command)
	archives := &fakeArchiveReader{content: []byte("must not be opened")}
	executor := &fakeBuildExecutor{
		conclusion: devopsbuildv1.ConclusionPassed, observeFound: true,
	}
	service := buildService(t, repository, archives, executor)

	result, err := service.BuildOnce(context.Background())
	if err != nil || result.Run.Status.State != devopsv1.PipelineRunReporting ||
		archives.openCalls != 0 || executor.executeCalls != 0 || executor.observeCalls != 1 ||
		repository.completeCalls != 1 {
		t.Fatalf(
			"recovered result=%#v err=%v open=%d execute=%d observe=%d complete=%d",
			result,
			err,
			archives.openCalls,
			executor.executeCalls,
			executor.observeCalls,
			repository.completeCalls,
		)
	}
}

func TestCancellationDoesNotStartAndRecoveredEffectIsCancelled(t *testing.T) {
	requestedAt := time.Now().UTC().Truncate(time.Microsecond)
	for _, mode := range []runlifecycle.ClaimMode{
		runlifecycle.ClaimExecute,
		runlifecycle.ClaimObserve,
	} {
		t.Run(string(mode), func(t *testing.T) {
			command := buildCommand(t, mode)
			command.Lease.Run.Status.CancellationRequestedAt = &requestedAt
			command.Lease.Run.Status.ObservedAt = requestedAt
			command.Lease.Run.UpdatedAt = requestedAt
			if mode == runlifecycle.ClaimObserve {
				command.StartedAt = requestedAt.Add(-time.Microsecond)
				command.DeadlineAt = command.StartedAt.Add(ExecutionDeadline)
				for _, invalid := range []time.Time{command.Lease.Run.CreatedAt.Add(-time.Microsecond), requestedAt.Add(time.Microsecond)} {
					changed := command
					changed.StartedAt, changed.DeadlineAt = invalid, invalid.Add(ExecutionDeadline)
					if !errors.Is(ValidateCommand(changed), ErrInvalidCommand) {
						t.Fatal("accepted a recovered task outside the original run and cancellation interval")
					}
				}
			} else if !command.StartedAt.After(requestedAt) {
				command.StartedAt = requestedAt.Add(time.Microsecond)
				command.DeadlineAt = command.StartedAt.Add(ExecutionDeadline)
				command.Lease.LeaseExpiresAt = command.StartedAt.Add(LeaseDuration)
			}
			repository := newBuildRepository(command)
			archives := &fakeArchiveReader{content: []byte("must not be opened")}
			executor := &fakeBuildExecutor{
				conclusion:  devopsbuildv1.ConclusionCancelled,
				cancelFound: mode == runlifecycle.ClaimObserve,
			}
			service := buildService(t, repository, archives, executor)

			result, err := service.BuildOnce(context.Background())
			if err != nil || result.Run.Status.State != devopsv1.PipelineRunCancelled ||
				archives.openCalls != 0 || executor.executeCalls != 0 ||
				executor.cancelCalls != map[bool]int{false: 0, true: 1}[mode == runlifecycle.ClaimObserve] ||
				repository.completeCalls != 1 {
				t.Fatalf(
					"cancel result=%#v err=%v open=%d execute=%d cancel=%d completion=%#v",
					result,
					err,
					archives.openCalls,
					executor.executeCalls,
					executor.cancelCalls,
					repository.completion,
				)
			}
			if (mode == runlifecycle.ClaimObserve) != (repository.completion.Receipt != nil) {
				t.Fatalf("cancel receipt=%#v", repository.completion.Receipt)
			}
		})
	}
}

func TestExecutorUncertaintyRetainsIntentWithoutLeakingNativeFailure(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	repository := newBuildRepository(command)
	secret := "native failure contained token-secret-value"
	executor := &fakeBuildExecutor{executeErr: errors.New(secret)}
	service := buildService(
		t,
		repository,
		&fakeArchiveReader{content: []byte("source archive")},
		executor,
	)

	result, err := service.BuildOnce(context.Background())
	if !errors.Is(err, ErrExecutionUncertain) || strings.Contains(err.Error(), secret) ||
		!result.Claimed || repository.completeCalls != 0 {
		t.Fatalf("uncertain result=%#v err=%v complete=%d", result, err, repository.completeCalls)
	}
}

func TestDefinitiveExecutorAbsenceAndInvalidReceiptFailClosed(t *testing.T) {
	for name, executor := range map[string]*fakeBuildExecutor{
		"unavailable": {executeErr: port.ErrBuildUnavailable},
		"invalid receipt": {
			conclusion: devopsbuildv1.ConclusionPassed,
			mutateReceipt: func(value *devopsbuildv1.Receipt) {
				value.SourceArchiveDigest = "sha256:" + strings.Repeat("f", 64)
				value.ContentDigest = devopsbuildv1.DigestReceipt(*value)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			command := buildCommand(t, runlifecycle.ClaimExecute)
			repository := newBuildRepository(command)
			service := buildService(
				t,
				repository,
				&fakeArchiveReader{content: []byte("source archive")},
				executor,
			)
			result, err := service.BuildOnce(context.Background())
			if err != nil || result.Run.Status.State != devopsv1.PipelineRunFailed ||
				result.Run.Status.Reason != devopsv1.PipelineRunReasonExecutorUnavailable ||
				repository.completeCalls != 1 || repository.completion.Receipt != nil {
				t.Fatalf("failed-closed result=%#v err=%v completion=%#v", result, err, repository.completion)
			}
		})
	}
}

func TestUnsignedPoolReceiptCanOnlyBeReadAsHistoricalEvidence(t *testing.T) {
	cmd := buildCommand(t, runlifecycle.ClaimExecute)
	cmd.RunnerSet = devopsv1.PoolRunnerPrefix(cmd.Lease.TenantID) + strings.Repeat("1", 64)
	request, err := requestForCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	executor := &fakeBuildExecutor{mutateReceipt: func(r *devopsbuildv1.Receipt) { r.ExecutorID = cmd.RunnerSet }}
	legacy := executor.receipt(request)
	if err := devopsbuildv1.ValidateReceipt(request, legacy); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCompletion(Completion{Command: cmd, State: devopsv1.PipelineRunReporting, Receipt: &legacy}); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("unsigned report: %v", err)
	}
	repo := newBuildRepository(cmd)
	svc := buildService(t, repo, &fakeArchiveReader{content: []byte("source archive")}, executor)
	r, err := svc.BuildOnce(t.Context())
	if err != nil || !r.Claimed || r.Superseded || r.Run.Status.State != devopsv1.PipelineRunFailed ||
		r.Run.Status.Reason != devopsv1.PipelineRunReasonExecutorUnavailable || repo.completion.Receipt != nil {
		t.Fatalf("unsigned receipt reached reporting: state=%s err=%v", r.Run.Status.State, err)
	}
}

func TestUnavailableSourceArchiveFailsClosedWithoutLeakingAdapterFailure(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	repository := newBuildRepository(command)
	secret := "archive path contained credential-secret-value"
	archives := &fakeArchiveReader{err: errors.New(secret)}
	executor := &fakeBuildExecutor{}
	service := buildService(t, repository, archives, executor)

	result, err := service.BuildOnce(context.Background())
	if err != nil || strings.Contains(string(result.Run.Status.Reason), secret) ||
		result.Run.Status.State != devopsv1.PipelineRunFailed ||
		result.Run.Status.Reason != devopsv1.PipelineRunReasonExecutorUnavailable ||
		archives.openCalls != 1 || executor.executeCalls != 0 ||
		repository.completeCalls != 1 {
		t.Fatalf(
			"archive failure result=%#v err=%v open=%d execute=%d complete=%d",
			result,
			err,
			archives.openCalls,
			executor.executeCalls,
			repository.completeCalls,
		)
	}
}

func expiredBuildCommand(t *testing.T) Command {
	t.Helper()
	command := buildCommand(t, runlifecycle.ClaimObserve)
	shift := -ExecutionDeadline - 2*time.Minute
	command.Revision.ActivatedAt = command.Revision.ActivatedAt.Add(shift)
	command.Lease.Run.CreatedAt = command.Lease.Run.CreatedAt.Add(shift)
	command.Lease.Run.UpdatedAt = command.Lease.Run.UpdatedAt.Add(shift)
	command.Lease.Run.Status.ObservedAt = command.Lease.Run.Status.ObservedAt.Add(shift)
	command.StartedAt = command.StartedAt.Add(shift)
	command.DeadlineAt = command.DeadlineAt.Add(shift)
	command.Lease.LeaseExpiresAt = time.Now().UTC().Add(LeaseDuration).Truncate(time.Microsecond)
	return command
}

func TestExpiredDedicatedExecutionNeedsDefinitiveGatewayEvidence(t *testing.T) {
	for _, scenario := range []string{
		"expired", "user requested", "still live", "unknown", "logs unavailable",
		"mixed error", "contradiction", "passed before deadline",
	} {
		t.Run(scenario, func(t *testing.T) {
			command := expiredBuildCommand(t)
			if scenario == "still live" {
				command = buildCommand(t, runlifecycle.ClaimObserve)
			}
			if scenario == "user requested" || scenario == "still live" {
				at := time.Now().UTC().Truncate(time.Microsecond)
				command.Lease.Run.Status.CancellationRequestedAt = &at
				command.Lease.Run.Status.ObservedAt = at
				command.Lease.Run.UpdatedAt = at
			}
			repository := newBuildRepository(command)
			executor := &fakeBuildExecutor{cancelErr: port.ErrBuildDeadlineFenced}
			archives := &fakeArchiveReader{content: []byte("must not be opened")}
			service := buildService(t, repository, archives, executor)
			q, err := requestForCommand(command)
			if err != nil {
				t.Fatal(err)
			}
			first := buildLogBatch(t, q, q.Steps[0], devopsbuildv1.LogProgress{}, []string{"[stdout] retained before cutoff\n"})
			logs := &fakeBuildLogSource{batches: []devopsbuildv1.LogBatch{first}}
			service.logs = logs
			switch scenario {
			case "unknown":
				executor.cancelErr = port.ErrBuildOutcomeUnknown
			case "mixed error":
				executor.cancelErr = errors.Join(port.ErrBuildDeadlineFenced, port.ErrBuildOutcomeUnknown)
			case "logs unavailable":
				logs.err = port.ErrBuildUnavailable
			case "contradiction":
				executor.cancelFound = true
			case "passed before deadline":
				executor.cancelFound = true
				executor.cancelErr = nil
				executor.conclusion = devopsbuildv1.ConclusionPassed
			}
			result, err := service.BuildOnce(context.Background())
			if archives.openCalls != 0 || executor.executeCalls != 0 || executor.cancelCalls != 1 {
				t.Fatalf("unexpected repeated effects: %v", err)
			}
			switch scenario {
			case "expired", "user requested":
				if err != nil || result.Run.Status.State != devopsv1.PipelineRunFailed ||
					result.Run.Status.Reason != devopsv1.PipelineRunReasonDeadlineExceeded ||
					repository.completion.Receipt != nil || strings.Join(repository.events, ",") != "logs,complete" {
					t.Fatalf("missing timeout with preserved logs: %v, %v", result.Run.Status, err)
				}
			case "passed before deadline":
				if err != nil || result.Run.Status.State != devopsv1.PipelineRunReporting || repository.completion.Receipt == nil {
					t.Fatalf("lost committed receipt: %v", err)
				}
			default:
				if !errors.Is(err, ErrExecutionUncertain) || repository.completeCalls != 0 {
					t.Fatalf("completed without proof: %v", err)
				}
			}
		})
	}
}

func TestExpiredRecoveredBuildCancelsBeforeCommittingDeadline(t *testing.T) {
	command := expiredBuildCommand(t)
	repository := newBuildRepository(command)
	executor := &fakeBuildExecutor{
		conclusion: devopsbuildv1.ConclusionCancelled, cancelFound: true,
	}
	service := buildService(
		t,
		repository,
		&fakeArchiveReader{content: []byte("must not be opened")},
		executor,
	)

	result, err := service.BuildOnce(context.Background())
	if err != nil || result.Run.Status.State != devopsv1.PipelineRunFailed ||
		result.Run.Status.Reason != devopsv1.PipelineRunReasonDeadlineExceeded ||
		executor.cancelCalls != 1 || executor.observeCalls != 0 ||
		repository.completion.Receipt == nil {
		t.Fatalf("expired result=%#v err=%v completion=%#v", result, err, repository.completion)
	}
}

func TestBuildRenewsLeaseDuringExecutorCall(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	repository := newBuildRepository(command)
	executor := &fakeBuildExecutor{
		conclusion: devopsbuildv1.ConclusionPassed, delay: 40 * time.Millisecond,
	}
	service := buildService(
		t,
		repository,
		&fakeArchiveReader{content: []byte("source archive")},
		executor,
	)
	service.renewalInterval = 5 * time.Millisecond

	result, err := service.BuildOnce(context.Background())
	if err != nil || result.Run.Status.State != devopsv1.PipelineRunReporting ||
		repository.renewCalls() == 0 {
		t.Fatalf("renewed build result=%#v err=%v renewals=%d", result, err, repository.renewCalls())
	}
}

func TestBuildPersistsOrderedLogBatchesBeforeCompletingReceipt(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	request, err := requestForCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	first := buildLogBatch(
		t, request, request.Steps[0], devopsbuildv1.LogProgress{},
		[]string{"[stdout] test ok\n", "[stdout] coverage ok\n"},
	)
	second := buildLogBatch(
		t, request, request.Steps[1], first.Next, []string{"[stdout] vet ok\n"},
	)
	repository := newBuildRepository(command)
	service, err := NewService(
		repository,
		&fakeArchiveReader{content: []byte("source archive")},
		&fakeBuildExecutor{conclusion: devopsbuildv1.ConclusionPassed},
		&fakeBuildLogSource{batches: []devopsbuildv1.LogBatch{first, second}},
		Config{
			WorkerID: "build-worker-one", LeaseDuration: LeaseDuration,
			Deadline: ExecutionDeadline, CancelGrace: CancellationGrace,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.BuildOnce(context.Background())
	if err != nil || result.Run.Status.State != devopsv1.PipelineRunReporting ||
		len(repository.logBatches) != 2 ||
		repository.logBatches[0].ContentDigest != first.ContentDigest ||
		repository.logBatches[1].ContentDigest != second.ContentDigest ||
		strings.Join(repository.events, ",") != "logs,logs,complete" {
		t.Fatalf(
			"result=%#v err=%v logs=%#v events=%v",
			result, err, repository.logBatches, repository.events,
		)
	}
}

type observingBuildRepository struct {
	*fakeBuildRepository
	visible chan struct{}
}

func (r *observingBuildRepository) AppendLogs(ctx context.Context, c Command, b devopsbuildv1.LogBatch) error {
	if len(r.logBatches) > 0 && r.logBatches[0].ContentDigest == b.ContentDigest {
		return nil
	}
	if err := r.fakeBuildRepository.AppendLogs(ctx, c, b); err != nil {
		return err
	}
	if len(r.logBatches) == 1 {
		close(r.visible)
	}
	return nil
}

type waitingBuildExecutor struct {
	*fakeBuildExecutor
	visible <-chan struct{}
}

func (e waitingBuildExecutor) Execute(ctx context.Context, request devopsbuildv1.Request, archive io.Reader) (devopsbuildv1.Receipt, error) {
	select {
	case <-ctx.Done():
		return devopsbuildv1.Receipt{}, ctx.Err()
	case <-e.visible:
		return e.fakeBuildExecutor.Execute(ctx, request, archive)
	}
}

func TestSealedFirstStepVisibleBeforeReceiptAndRevalidatedAtDrain(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	request, err := requestForCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	first := buildLogBatch(t, request, request.Steps[0], devopsbuildv1.LogProgress{}, []string{"[stdout] test ok\n"})
	second := buildLogBatch(t, request, request.Steps[1], first.Next, []string{"[stdout] vet ok\n"})
	repository := &observingBuildRepository{newBuildRepository(command), make(chan struct{})}
	executor := waitingBuildExecutor{&fakeBuildExecutor{conclusion: devopsbuildv1.ConclusionPassed}, repository.visible}
	service := buildService(t, repository, &fakeArchiveReader{content: []byte("source archive")}, executor)
	service.logs = &fakeBuildLogSource{batches: []devopsbuildv1.LogBatch{first, second}}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	result, err := service.BuildOnce(ctx)
	if err != nil || result.Run.Status.State != devopsv1.PipelineRunReporting || len(repository.logBatches) != 2 ||
		repository.logBatches[1].ContentDigest != second.ContentDigest {
		t.Fatalf("result %v %v", result, err)
	}
	for _, src := range []*fakeBuildLogSource{{}, {batches: []devopsbuildv1.LogBatch{second}}} {
		service.logs = src
		if err := service.drainLogs(ctx, command, request, first.ContentDigest); !errors.Is(err, ErrInvalidLogs) {
			t.Fatalf("lost prefix: %v", err)
		}
	}
	request.RunnerSet = "dedicated"
	if d := service.followVerifiedStep(ctx, command, request)(); d != "" {
		t.Fatal("nonterminal runner-set evidence escaped")
	}
}

func TestBuildRetainsIntentWhenLogDrainCannotBeProved(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	for name, source := range map[string]*fakeBuildLogSource{
		"unavailable": {err: errors.New("gateway exposed token-secret-value")},
		"invalid chain": {
			forceFirst: true,
			batches: []devopsbuildv1.LogBatch{func() devopsbuildv1.LogBatch {
				request, err := requestForCommand(command)
				if err != nil {
					t.Fatal(err)
				}
				previous := devopsbuildv1.LogProgress{
					NativeBytes: 4, NormalizedBytes: 4, LastSequence: 1,
				}
				return buildLogBatch(
					t, request, request.Steps[1], previous, []string{"[stdout] late\n"},
				)
			}()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			repository := newBuildRepository(command)
			service, err := NewService(
				repository,
				&fakeArchiveReader{content: []byte("source archive")},
				&fakeBuildExecutor{conclusion: devopsbuildv1.ConclusionPassed},
				source,
				Config{
					WorkerID: "build-worker-one", LeaseDuration: LeaseDuration,
					Deadline: ExecutionDeadline, CancelGrace: CancellationGrace,
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			result, buildErr := service.BuildOnce(context.Background())
			if !errors.Is(buildErr, ErrExecutionUncertain) ||
				strings.Contains(buildErr.Error(), "token-secret-value") ||
				!result.Claimed || repository.completeCalls != 0 {
				t.Fatalf(
					"result=%#v err=%v complete=%d",
					result, buildErr, repository.completeCalls,
				)
			}
		})
	}
}

func TestBuildYieldsOnlyTheFencedClaimOnCancellation(t *testing.T) {
	for _, stage := range []string{"renew", "logs", "complete"} {
		t.Run(stage, func(t *testing.T) {
			cmd := buildCommand(t, runlifecycle.ClaimExecute)
			repo := newBuildRepository(cmd)
			executor := &fakeBuildExecutor{}
			svc := buildService(t, repo, &fakeArchiveReader{content: []byte("source archive")}, executor)
			stale := errors.Join(errors.New("database fence"), runlifecycle.ErrStaleLease)
			wantAttempts := 0
			switch stage {
			case "renew":
				svc.renewalInterval = 5 * time.Millisecond
				repo.renewErr = stale
				executor.delay = time.Second
			case "logs":
				repo.appendErr = stale
				request, err := requestForCommand(cmd)
				if err != nil {
					t.Fatal(err)
				}
				svc.logs = &fakeBuildLogSource{batches: []devopsbuildv1.LogBatch{
					buildLogBatch(t, request, request.Steps[0], devopsbuildv1.LogProgress{}, []string{"[stdout] test\n"}),
				}}
			case "complete":
				repo.completeErr = stale
				wantAttempts = 1
			}
			r, err := svc.BuildOnce(t.Context())
			if err != nil || !r.Claimed || !r.Superseded || r.Run.ID != "" || r.CommandID != cmd.Lease.Intent.CommandID || executor.executeCalls != 1 ||
				len(repo.logBatches) > 0 || repo.completeCalls != wantAttempts {
				t.Fatalf("superseded=%t claimed=%t err=%v execution=%d completions=%d", r.Superseded, r.Claimed, err, executor.executeCalls, repo.completeCalls)
			}
		})
	}
}

func TestBuildLeaseLossCancelsEffectAndRetainsIntentForObservation(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	repository := newBuildRepository(command)
	secret := "stale lease contained database-secret-value"
	repository.renewErr = errors.New(secret)
	executor := &fakeBuildExecutor{
		conclusion: devopsbuildv1.ConclusionPassed, delay: time.Second,
	}
	service := buildService(
		t,
		repository,
		&fakeArchiveReader{content: []byte("source archive")},
		executor,
	)
	service.renewalInterval = 5 * time.Millisecond

	result, err := service.BuildOnce(context.Background())
	if !errors.Is(err, ErrExecutionUncertain) || strings.Contains(err.Error(), secret) ||
		!result.Claimed || executor.executeCalls != 1 || repository.renewCalls() == 0 ||
		repository.completeCalls != 0 {
		t.Fatalf(
			"lease loss result=%#v err=%v execute=%d renewals=%d complete=%d",
			result,
			err,
			executor.executeCalls,
			repository.renewCalls(),
			repository.completeCalls,
		)
	}
}

func TestBuildCommandBindsRunRevisionArchiveAndDeadlineBeforeEffects(t *testing.T) {
	valid := buildCommand(t, runlifecycle.ClaimExecute)
	if err := ValidateCommand(valid); err != nil {
		t.Fatalf("validate build command: %v", err)
	}
	mutations := map[string]func(*Command){
		"state": func(value *Command) {
			value.Lease.Run.Status.State = devopsv1.PipelineRunQueued
		},
		"revision": func(value *Command) {
			value.Revision.ContentDigest = "sha256:" + strings.Repeat("f", 64)
		},
		"archive run": func(value *Command) {
			value.Archive.RunID = "pipeline-run-" + devopsv1.ResourceID(strings.Repeat("e", 48))
		},
		"archive digest": func(value *Command) {
			value.Archive.ArchiveDigest = "invalid"
		},
		"started before run": func(value *Command) {
			value.StartedAt = value.Lease.Run.UpdatedAt.Add(-time.Microsecond)
		},
		"deadline": func(value *Command) {
			value.DeadlineAt = value.DeadlineAt.Add(time.Second)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			repository := newBuildRepository(candidate)
			archives := &fakeArchiveReader{content: []byte("source archive")}
			executor := &fakeBuildExecutor{}
			service := buildService(t, repository, archives, executor)

			if _, err := service.BuildOnce(context.Background()); !errors.Is(err, ErrInvalidCommand) {
				t.Fatalf("invalid command error=%v", err)
			}
			if archives.openCalls != 0 || executor.executeCalls != 0 ||
				executor.observeCalls != 0 || executor.cancelCalls != 0 ||
				repository.completeCalls != 0 {
				t.Fatalf(
					"invalid command caused effects open=%d execute=%d observe=%d cancel=%d complete=%d",
					archives.openCalls,
					executor.executeCalls,
					executor.observeCalls,
					executor.cancelCalls,
					repository.completeCalls,
				)
			}
		})
	}
}

func TestBuildServiceRejectsOpenConfiguration(t *testing.T) {
	command := buildCommand(t, runlifecycle.ClaimExecute)
	repository := newBuildRepository(command)
	archives := &fakeArchiveReader{}
	executor := &fakeBuildExecutor{}
	valid := Config{
		WorkerID: "build-worker-one", LeaseDuration: LeaseDuration,
		Deadline: ExecutionDeadline, CancelGrace: CancellationGrace,
	}
	for name, mutate := range map[string]func(*Config){
		"worker":       func(value *Config) { value.WorkerID = "invalid worker" },
		"lease":        func(value *Config) { value.LeaseDuration++ },
		"deadline":     func(value *Config) { value.Deadline++ },
		"cancel grace": func(value *Config) { value.CancelGrace++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if _, err := NewService(
				repository, archives, executor, &fakeBuildLogSource{}, candidate,
			); err == nil {
				t.Fatal("open build configuration was accepted")
			}
		})
	}
	if _, err := NewService(
		nil, archives, executor, &fakeBuildLogSource{}, valid,
	); err == nil {
		t.Fatal("nil build repository was accepted")
	}
	if _, err := NewService(repository, archives, executor, nil, valid); err == nil {
		t.Fatal("nil build log source was accepted")
	}
}

type fakeBuildRepository struct {
	reconcile              func(*NodeExecution) (NodeDecision, error)
	mu                     sync.Mutex
	command                Command
	claimed                bool
	completion             Completion
	completeCalls          int
	renewCount             int
	renewErr               error
	appendErr, completeErr error
	lastExpiry             time.Time
	logBatches             []devopsbuildv1.LogBatch
	events                 []string
}

func newBuildRepository(command Command) *fakeBuildRepository {
	return &fakeBuildRepository{command: command, lastExpiry: command.Lease.LeaseExpiresAt}
}

func (repository *fakeBuildRepository) Heartbeat(context.Context, string) (time.Time, error) {
	return time.Now().UTC().Truncate(time.Microsecond), nil
}

func (repository *fakeBuildRepository) Claim(
	context.Context,
	string,
	time.Duration,
) (Command, bool, error) {
	if repository.claimed {
		return Command{}, false, nil
	}
	repository.claimed = true
	return repository.command, true, nil
}

func (repository *fakeBuildRepository) Renew(
	context.Context,
	runlifecycle.LeaseGuard,
	time.Duration,
) (time.Time, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.renewCount++
	if repository.renewErr != nil {
		return time.Time{}, repository.renewErr
	}
	repository.lastExpiry = repository.lastExpiry.Add(LeaseDuration)
	return repository.lastExpiry, nil
}

func (repository *fakeBuildRepository) ReconcileNodes(_ context.Context, _ Command, completed *NodeExecution) (NodeDecision, error) {
	if repository.reconcile != nil {
		return repository.reconcile(completed)
	}
	return NodeDecision{}, ErrInvalidCommand
}

func (repository *fakeBuildRepository) AppendLogs(
	_ context.Context,
	command Command,
	batch devopsbuildv1.LogBatch,
) error {
	if err := ValidateLogAppend(command, batch); err != nil {
		return err
	}
	if repository.appendErr != nil {
		return repository.appendErr
	}
	repository.logBatches = append(repository.logBatches, batch)
	repository.events = append(repository.events, "logs")
	return nil
}

func (repository *fakeBuildRepository) renewCalls() int {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	return repository.renewCount
}

func (repository *fakeBuildRepository) Complete(
	_ context.Context,
	completion Completion,
) (devopsv1.PipelineRun, error) {
	repository.completeCalls++
	if repository.completeErr != nil {
		return devopsv1.PipelineRun{}, repository.completeErr
	}
	repository.completion = completion
	repository.events = append(repository.events, "complete")
	return domain.AdvancePipelineRun(
		completion.Command.Lease.Run,
		completion.State,
		completion.Reason,
		completion.Command.Lease.Run.UpdatedAt.Add(time.Microsecond),
	)
}

func (repository *fakeBuildRepository) Readiness(context.Context) (devopsv1.Readiness, error) {
	return devopsv1.Readiness{
		APIVersion:    devopsv1.APIVersion,
		Kind:          "Readiness",
		State:         devopsv1.ReadinessReady,
		SchemaVersion: 1,
		CheckedAt:     time.Now().UTC().Truncate(time.Microsecond),
	}, nil
}

type fakeArchiveReader struct {
	mu        sync.Mutex
	content   []byte
	err       error
	openCalls int
}

func (reader *fakeArchiveReader) Open(
	context.Context,
	sourcearchive.Receipt,
) (io.ReadCloser, error) {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	reader.openCalls++
	if reader.err != nil {
		return nil, reader.err
	}
	return io.NopCloser(bytes.NewReader(reader.content)), nil
}

type fakeBuildExecutor struct {
	executeNode   func(context.Context, devopsbuildv1.Request) (devopsbuildv1.Receipt, error)
	conclusion    devopsbuildv1.Conclusion
	executeErr    error
	observeErr    error
	cancelErr     error
	observeFound  bool
	cancelFound   bool
	delay         time.Duration
	mutateReceipt func(*devopsbuildv1.Receipt)
	executeCalls  int
	observeCalls  int
	cancelCalls   int
	request       devopsbuildv1.Request
	archive       []byte
}

type fakeBuildLogSource struct {
	batches    []devopsbuildv1.LogBatch
	err        error
	forceFirst bool
}

func (source *fakeBuildLogSource) ReadLogs(
	_ context.Context,
	_ devopsbuildv1.Request,
	afterSequence uint64,
) (devopsbuildv1.LogBatch, bool, error) {
	if source.err != nil {
		return devopsbuildv1.LogBatch{}, false, source.err
	}
	if source.forceFirst && len(source.batches) > 0 {
		return source.batches[0], true, nil
	}
	for _, batch := range source.batches {
		if batch.Previous.LastSequence == afterSequence {
			return batch, true, nil
		}
	}
	return devopsbuildv1.LogBatch{}, false, nil
}

func buildLogBatch(
	t *testing.T,
	request devopsbuildv1.Request,
	step devopsv1.VerificationStep,
	previous devopsbuildv1.LogProgress,
	contents []string,
) devopsbuildv1.LogBatch {
	t.Helper()
	executionID, err := devopsbuildv1.ExecutionID(request)
	if err != nil {
		t.Fatal(err)
	}
	batch := devopsbuildv1.LogBatch{
		ExecutionID: executionID,
		Step:        step,
		Previous:    previous,
		Next:        previous,
		Chunks:      make([]devopsbuildv1.LogChunk, len(contents)),
	}
	for index, content := range contents {
		batch.Chunks[index] = devopsbuildv1.LogChunk{
			Sequence: previous.LastSequence + uint64(index) + 1,
			Content:  content,
		}
		batch.Chunks[index].ContentDigest = devopsbuildv1.DigestLogChunk(
			batch.ExecutionID, batch.Step, batch.Chunks[index],
		)
		batch.Next.NativeBytes += int64(len(content))
		batch.Next.NormalizedBytes += int64(len(content))
	}
	batch.Next.LastSequence += uint64(len(contents))
	batch.ContentDigest = devopsbuildv1.DigestLogBatch(batch)
	if err := devopsbuildv1.ValidateLogBatch(request, batch); err != nil {
		t.Fatal(err)
	}
	return batch
}

func (executor *fakeBuildExecutor) Execute(
	ctx context.Context,
	request devopsbuildv1.Request,
	archive io.Reader,
) (devopsbuildv1.Receipt, error) {
	if executor.executeNode != nil {
		return executor.executeNode(ctx, request)
	}
	executor.executeCalls++
	executor.request = request
	executor.archive, _ = io.ReadAll(archive)
	if executor.delay > 0 {
		select {
		case <-ctx.Done():
			return devopsbuildv1.Receipt{}, ctx.Err()
		case <-time.After(executor.delay):
		}
	}
	if executor.executeErr != nil {
		return devopsbuildv1.Receipt{}, executor.executeErr
	}
	return executor.receipt(request), nil
}

func (executor *fakeBuildExecutor) Observe(
	_ context.Context,
	request devopsbuildv1.Request,
) (devopsbuildv1.Receipt, bool, error) {
	executor.observeCalls++
	executor.request = request
	if executor.observeErr != nil {
		return devopsbuildv1.Receipt{}, executor.observeFound, executor.observeErr
	}
	if !executor.observeFound {
		return devopsbuildv1.Receipt{}, false, nil
	}
	return executor.receipt(request), true, nil
}

func (executor *fakeBuildExecutor) Cancel(
	_ context.Context,
	request devopsbuildv1.Request,
) (devopsbuildv1.Receipt, bool, error) {
	executor.cancelCalls++
	executor.request = request
	if executor.cancelErr != nil {
		return devopsbuildv1.Receipt{}, executor.cancelFound, executor.cancelErr
	}
	if !executor.cancelFound {
		return devopsbuildv1.Receipt{}, false, nil
	}
	return executor.receipt(request), true, nil
}

func (executor *fakeBuildExecutor) receipt(request devopsbuildv1.Request) devopsbuildv1.Receipt {
	conclusion := executor.conclusion
	if conclusion == "" {
		conclusion = devopsbuildv1.ConclusionPassed
	}
	first := devopsbuildv1.StepConclusionPassed
	second := devopsbuildv1.StepConclusionPassed
	switch conclusion {
	case devopsbuildv1.ConclusionFailed:
		second = devopsbuildv1.StepConclusionFailed
	case devopsbuildv1.ConclusionCancelled:
		first = devopsbuildv1.StepConclusionCancelled
		second = devopsbuildv1.StepConclusionNotRun
	}
	receipt := devopsbuildv1.Receipt{
		TenantID:               request.TenantID,
		RunID:                  request.RunID,
		CommandID:              request.CommandID,
		InputDigest:            request.InputDigest,
		SourceArchiveDigest:    request.SourceArchiveDigest,
		PipelineRevisionID:     request.PipelineRevisionID,
		PipelineRevisionDigest: request.PipelineRevisionDigest,
		ExecutorID:             "executor-one",
		ExecutorProfile:        request.ExecutorProfile,
		ToolchainImageDigest:   request.ToolchainImageDigest,
		Conclusion:             conclusion,
		Steps: [2]devopsbuildv1.StepReceipt{
			{Ordinal: request.Steps[0].Ordinal, Kind: request.Steps[0].Kind, Conclusion: first},
			{Ordinal: request.Steps[1].Ordinal, Kind: request.Steps[1].Kind, Conclusion: second},
		},
	}
	if executor.mutateReceipt != nil {
		executor.mutateReceipt(&receipt)
	}
	if receipt.ContentDigest == "" {
		receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
	}
	return receipt
}

func buildService(
	t *testing.T,
	repository Repository,
	archives ArchiveReader,
	executor port.BuildExecutor,
) *Service {
	t.Helper()
	service, err := NewService(
		repository, archives, executor, &fakeBuildLogSource{}, Config{
			WorkerID:      "build-worker-one",
			LeaseDuration: LeaseDuration,
			Deadline:      ExecutionDeadline,
			CancelGrace:   CancellationGrace,
		})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func buildCommand(t *testing.T, mode runlifecycle.ClaimMode) Command {
	t.Helper()
	return commandForProfile(t, mode, nil)
}

func vetFirstGraph() *devopsv1.VerificationGraph {
	tasks := devopsv1.SourceTaskVersions()
	return &devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{tasks[1].ID}}, {Task: tasks[1], Needs: []string{}},
	}}
}

func commandForProfile(t *testing.T, mode runlifecycle.ClaimMode, graph *devopsv1.VerificationGraph) Command {
	t.Helper()
	base := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	scope := devopsv1.ResourceScope{TenantID: "tenant-one"}
	pipelineID := devopsv1.ResourceID("pipeline-one")
	projectID := devopsv1.ResourceID("project-one")
	repositoryBindingID := devopsv1.ResourceID("binding-one")
	repositoryBindingDigest := "sha256:" + strings.Repeat("1", 64)
	revisionSpec := devopsv1.PipelineRevisionSpec{
		RepositoryBindingID:     repositoryBindingID,
		RepositoryBindingDigest: repositoryBindingDigest,
		TriggerPolicy:           devopsv1.TriggerChange,
		VerificationProfile:     devopsv1.VerificationGo126OfflineV1,
		ExecutorProfile:         devopsv1.ExecutorMatrixNativeIsolatedV1,
		ToolchainImageDigest:    devopsv1.Go126OfflineToolchainImageDigest,
		DependencyEgress:        devopsv1.DependencyEgressNone,
		ReporterPolicy:          devopsv1.ReporterChangeCheckV1,
		Steps:                   devopsv1.FixedVerificationSteps(),
		Limits:                  devopsv1.FixedVerificationLimits(),
	}
	var roster string
	if graph != nil {
		revisionSpec.VerificationGraph = graph
		revisionSpec.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
		roster = devopsv1.PoolRunnerPrefix(scope.TenantID) + strings.Repeat("3", 64)
	}
	revisionDigest := devopsv1.PipelineRevisionSpecDigest(revisionSpec)
	revisionID, err := devopsv1.PipelineRevisionID(scope, pipelineID, 1, revisionDigest)
	if err != nil {
		t.Fatal(err)
	}
	revision := devopsv1.PipelineRevision{
		APIVersion:    devopsv1.APIVersion,
		Kind:          "PipelineRevision",
		ID:            revisionID,
		Scope:         scope,
		PipelineID:    pipelineID,
		ProjectID:     projectID,
		Revision:      1,
		Spec:          revisionSpec,
		ContentDigest: revisionDigest,
		ActivatedBy:   devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-one"},
		ActivatedAt:   base,
	}
	input := devopsv1.PipelineRunInput{
		SourceEventID:           "source-event-" + devopsv1.ResourceID(strings.Repeat("2", 48)),
		SourceEventDigest:       "sha256:" + strings.Repeat("3", 64),
		PipelineRevisionID:      revision.ID,
		PipelineRevisionDigest:  revision.ContentDigest,
		RepositoryBindingID:     repositoryBindingID,
		RepositoryBindingDigest: repositoryBindingDigest,
		Change: devopsv1.ChangeIdentity{
			Number:            7,
			Action:            devopsv1.ChangeUpdated,
			HeadCommit:        strings.Repeat("4", 40),
			TrustedBaseCommit: strings.Repeat("5", 40),
		},
	}
	inputDigest := devopsv1.PipelineRunInputDigest(input)
	runID, err := devopsv1.PipelineRunID(scope, input.SourceEventID, revision.ID, inputDigest)
	if err != nil {
		t.Fatal(err)
	}
	updatedAt := base.Add(time.Second)
	run := devopsv1.PipelineRun{
		APIVersion:  devopsv1.APIVersion,
		Kind:        "PipelineRun",
		ID:          runID,
		Scope:       scope,
		ProjectID:   projectID,
		PipelineID:  pipelineID,
		Input:       input,
		InputDigest: inputDigest,
		Status: devopsv1.PipelineRunStatus{
			State:           devopsv1.PipelineRunVerifying,
			Stage:           devopsv1.PipelineRunStageVerify,
			ResourceVersion: 3,
			ObservedAt:      updatedAt,
		},
		CreatedAt: base,
		UpdatedAt: updatedAt,
	}
	startedAt := updatedAt.Add(time.Microsecond)
	intent := runlifecycle.TaskIntent{
		RunID:       run.ID,
		InputDigest: run.InputDigest,
		Stage:       devopsv1.PipelineRunStageVerify,
		Attempt:     1,
	}
	intent.CommandID = runlifecycle.TaskCommandID(intent.RunID, intent.Stage, intent.Attempt)
	fence := uint64(1)
	if mode == runlifecycle.ClaimObserve {
		fence = 2
	}
	return Command{
		RunnerSet: roster,
		Lease: runlifecycle.Lease{
			TenantID:       scope.TenantID,
			Run:            run,
			Intent:         intent,
			Mode:           mode,
			WorkerID:       "build-worker-one",
			FencingToken:   fence,
			LeaseExpiresAt: time.Now().UTC().Add(LeaseDuration).Truncate(time.Microsecond),
		},
		Revision: revision,
		Archive: sourcearchive.Receipt{
			TenantID:          scope.TenantID,
			RunID:             run.ID,
			CommandID:         runlifecycle.TaskCommandID(run.ID, devopsv1.PipelineRunStageFetch, 1),
			InputDigest:       run.InputDigest,
			HeadCommit:        run.Input.Change.HeadCommit,
			TrustedBaseCommit: run.Input.Change.TrustedBaseCommit,
			MediaType:         sourcearchive.MediaType,
			ArchiveDigest:     "sha256:" + strings.Repeat("6", 64),
			ArchiveBytes:      1024,
			ExpandedBytes:     4096,
			PathCount:         3,
		},
		StartedAt:  startedAt,
		DeadlineAt: startedAt.Add(ExecutionDeadline),
	}
}
