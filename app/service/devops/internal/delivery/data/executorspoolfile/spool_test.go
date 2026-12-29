package executorspoolfile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
)

func TestSpoolPublishesOnceObservesAcrossRestartAndConflictsOnChangedReplay(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	request, archive := executionFixture(t, 'a', fixtureStart())
	created, err := spool.Create(context.Background(), submissionFrame(t, request, archive))
	if err != nil || created.State != devopsbuildv1.ExecutionQueued {
		t.Fatalf("create execution = %#v / %v", created, err)
	}

	restarted, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := restarted.Observe(context.Background(), request)
	if err != nil || !reflect.DeepEqual(observed, created) {
		t.Fatalf("observe restarted execution = %#v / %v", observed, err)
	}
	replayed, err := restarted.Create(
		context.Background(), submissionFrame(t, request, archive),
	)
	if err != nil || !reflect.DeepEqual(replayed, created) {
		t.Fatalf("replay execution = %#v / %v", replayed, err)
	}

	changed := request
	changed.SourceExpandedBytes++
	if _, err := restarted.Create(
		context.Background(), submissionFrame(t, changed, archive),
	); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay error=%v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("published spool entries=%#v err=%v", entries, err)
	}
}

func TestConcurrentEqualCreatePublishesOneExecution(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	request, archive := executionFixture(t, 'a', fixtureStart())
	var framed bytes.Buffer
	if err := devopsbuildv1.WriteSubmission(
		&framed, request, bytes.NewReader(archive),
	); err != nil {
		t.Fatal(err)
	}
	frame := append([]byte(nil), framed.Bytes()...)
	const callers = 8
	start := make(chan struct{})
	errorsByCaller := make(chan error, callers)
	var group sync.WaitGroup
	for caller := 0; caller < callers; caller++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			observation, createErr := spool.Create(
				context.Background(), bytes.NewReader(frame),
			)
			if createErr == nil && observation.State != devopsbuildv1.ExecutionQueued {
				createErr = errors.New("equal create returned a non-queued execution")
			}
			errorsByCaller <- createErr
		}()
	}
	close(start)
	group.Wait()
	close(errorsByCaller)
	for createErr := range errorsByCaller {
		if createErr != nil {
			t.Fatalf("concurrent equal create: %v", createErr)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("concurrent spool entries=%#v err=%v", entries, err)
	}
}

func TestQueuedCancellationIsDurableIdempotentAndNeverAssigned(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	request, archive := executionFixture(t, 'a', fixtureStart())
	if _, err := spool.Create(
		context.Background(), submissionFrame(t, request, archive),
	); err != nil {
		t.Fatal(err)
	}
	cancelled, err := spool.Cancel(context.Background(), request)
	if err != nil || cancelled.State != devopsbuildv1.ExecutionCancelled ||
		cancelled.Receipt != nil {
		t.Fatalf("cancel queued execution = %#v / %v", cancelled, err)
	}
	replayed, err := spool.Cancel(context.Background(), request)
	if err != nil || !reflect.DeepEqual(replayed, cancelled) {
		t.Fatalf("replay cancellation = %#v / %v", replayed, err)
	}

	restarted, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := restarted.Observe(context.Background(), request)
	if err != nil || !reflect.DeepEqual(observed, cancelled) {
		t.Fatalf("observe cancellation = %#v / %v", observed, err)
	}
	assignment, archiveReader, found, err := restarted.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, request.StartedAt.Add(time.Second),
	)
	if err != nil || found || archiveReader != nil || assignment != (devopsbuildv1.Assignment{}) {
		t.Fatalf("claim cancelled = %#v / %v / %t / %v", assignment, archiveReader, found, err)
	}
}

func TestMissingExecutionIsDistinctFromUnavailableStorage(t *testing.T) {
	spool, err := New(spoolRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	request, _ := executionFixture(t, 'a', fixtureStart())
	if _, err := spool.Observe(
		context.Background(), request,
	); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing execution error=%v", err)
	}
	if _, err := spool.Cancel(
		context.Background(), request,
	); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing cancellation error=%v", err)
	}
}

func TestRunnerAssignmentRenewalCancellationAndTerminalReplayAreFenced(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	request, archive := executionFixture(t, 'a', fixtureStart())
	if _, err := spool.Create(
		context.Background(), submissionFrame(t, request, archive),
	); err != nil {
		t.Fatal(err)
	}
	claimedAt := request.StartedAt.Add(time.Second)
	assignment, archiveReader, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, claimedAt,
	)
	if err != nil || !found || assignment.Mode != devopsbuildv1.AssignmentExecute ||
		assignment.FencingToken != 1 || archiveReader == nil {
		t.Fatalf("claim execution = %#v / %v / %t / %v", assignment, archiveReader, found, err)
	}
	receivedArchive, readErr := io.ReadAll(archiveReader)
	closeErr := archiveReader.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(receivedArchive, archive) {
		t.Fatalf("claimed archive = %d bytes / %v / %v", len(receivedArchive), readErr, closeErr)
	}
	if _, _, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-two"}, claimedAt.Add(time.Second),
	); err != nil || found {
		t.Fatalf("second runner active claim found=%t err=%v", found, err)
	}

	renewedAt := claimedAt.Add(10 * time.Second)
	renewal, err := spool.Renew(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, renewedAt,
	)
	if err != nil || !renewal.LeaseExpiresAt.Equal(renewedAt.Add(RunnerLeaseDuration)) ||
		renewal.CancellationRequested {
		t.Fatalf("renew assignment = %#v / %v", renewal, err)
	}
	cancelling, err := spool.Cancel(context.Background(), request)
	if err != nil || cancelling.State != devopsbuildv1.ExecutionCancellationRequested {
		t.Fatalf("request cancellation = %#v / %v", cancelling, err)
	}
	renewal, err = spool.Renew(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, renewedAt.Add(10*time.Second),
	)
	if err != nil || !renewal.CancellationRequested {
		t.Fatalf("renew cancellation = %#v / %v", renewal, err)
	}

	receipt := receiptFixture(
		request,
		devopsbuildv1.ConclusionCancelled,
		devopsbuildv1.StepConclusionCancelled,
		devopsbuildv1.StepConclusionNotRun,
	)
	completedAt := renewedAt.Add(11 * time.Second)
	mismatchedRunner := receipt
	mismatchedRunner.ExecutorID = "runner-two"
	mismatchedRunner.ContentDigest = devopsbuildv1.DigestReceipt(mismatchedRunner)
	if _, err := spool.Complete(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, mismatchedRunner, completedAt,
	); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched runner receipt error=%v", err)
	}
	terminal, err := spool.Complete(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, receipt, completedAt,
	)
	if err != nil || terminal.State != devopsbuildv1.ExecutionTerminal ||
		terminal.Receipt == nil || *terminal.Receipt != receipt {
		t.Fatalf("complete assignment = %#v / %v", terminal, err)
	}
	replayed, err := spool.Complete(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, receipt, completedAt.Add(time.Second),
	)
	if err != nil || replayed.Receipt == nil || *replayed.Receipt != receipt {
		t.Fatalf("replay completion = %#v / %v", replayed, err)
	}
	changed := receipt
	changed.ExecutorID = "executor-other"
	changed.ContentDigest = devopsbuildv1.DigestReceipt(changed)
	if _, err := spool.Complete(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, changed, completedAt.Add(time.Second),
	); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed completion error=%v", err)
	}
	if _, err := spool.Renew(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, completedAt.Add(time.Second),
	); !errors.Is(err, ErrStaleAssignment) {
		t.Fatalf("terminal renewal error=%v", err)
	}

	restarted, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := restarted.Observe(context.Background(), request)
	if err != nil || observed.Receipt == nil || *observed.Receipt != receipt {
		t.Fatalf("observe restarted terminal = %#v / %v", observed, err)
	}
}

func TestExpiredAssignmentCanOnlyReturnToSameRunnerInRecoveryModes(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	request, archive := executionFixture(t, 'a', fixtureStart())
	if _, err := spool.Create(
		context.Background(), submissionFrame(t, request, archive),
	); err != nil {
		t.Fatal(err)
	}
	claimedAt := request.StartedAt.Add(time.Second)
	first, firstArchive, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, claimedAt,
	)
	if err != nil || !found || firstArchive == nil {
		t.Fatalf("first claim = %#v / %t / %v", first, found, err)
	}
	_ = firstArchive.Close()
	recoveryAt := first.LeaseExpiresAt.Add(time.Microsecond)
	if _, _, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-two"}, recoveryAt,
	); err != nil || found {
		t.Fatalf("different runner recovery found=%t err=%v", found, err)
	}
	second, secondArchive, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, recoveryAt,
	)
	if err != nil || !found || secondArchive != nil ||
		second.Mode != devopsbuildv1.AssignmentObserve || second.FencingToken != 2 {
		t.Fatalf("observe recovery = %#v / %v / %t / %v", second, secondArchive, found, err)
	}
	if _, err := spool.Renew(
		context.Background(), RunnerPeer{ID: "runner-one"}, first.ExecutionID,
		first.FencingToken, recoveryAt.Add(time.Second),
	); !errors.Is(err, ErrStaleAssignment) {
		t.Fatalf("stale first fence renewal error=%v", err)
	}
	if _, err := spool.Cancel(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	thirdAt := second.LeaseExpiresAt.Add(time.Microsecond)
	third, thirdArchive, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, thirdAt,
	)
	if err != nil || !found || thirdArchive != nil ||
		third.Mode != devopsbuildv1.AssignmentCancel || third.FencingToken != 3 {
		t.Fatalf("cancel recovery = %#v / %v / %t / %v", third, thirdArchive, found, err)
	}
}

func TestRunnerLeaseNeverCrossesFixedBuildDeadline(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	request, archive := executionFixture(t, 'a', fixtureStart())
	if _, err := spool.Create(
		context.Background(), submissionFrame(t, request, archive),
	); err != nil {
		t.Fatal(err)
	}
	claimedAt := request.DeadlineAt.Add(-10 * time.Second)
	assignment, archiveReader, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, claimedAt,
	)
	if archiveReader != nil {
		defer archiveReader.Close()
	}
	if err != nil || !found || !assignment.LeaseExpiresAt.Equal(request.DeadlineAt) {
		t.Fatalf("deadline claim = %#v / %t / %v", assignment, found, err)
	}
	renewal, err := spool.Renew(
		context.Background(), RunnerPeer{ID: "runner-one"}, assignment.ExecutionID,
		assignment.FencingToken, request.DeadlineAt.Add(-5*time.Second),
	)
	if err != nil || !renewal.LeaseExpiresAt.Equal(request.DeadlineAt) {
		t.Fatalf("deadline renewal = %#v / %v", renewal, err)
	}
}

func TestClaimChoosesOldestEligibleExecution(t *testing.T) {
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	start := fixtureStart()
	newer, newerArchive := executionFixture(t, 'b', start.Add(time.Second))
	older, olderArchive := executionFixture(t, 'a', start)
	for _, fixture := range []struct {
		request devopsbuildv1.Request
		archive []byte
	}{
		{request: newer, archive: newerArchive},
		{request: older, archive: olderArchive},
	} {
		if _, err := spool.Create(
			context.Background(), submissionFrame(t, fixture.request, fixture.archive),
		); err != nil {
			t.Fatal(err)
		}
	}
	assignment, archiveReader, found, err := spool.Claim(
		context.Background(), RunnerPeer{ID: "runner-one"}, start.Add(2*time.Second),
	)
	if archiveReader != nil {
		defer archiveReader.Close()
	}
	if err != nil || !found || assignment.Request != older {
		t.Fatalf("oldest claim = %#v / %t / %v", assignment, found, err)
	}
}

func TestSpoolRejectsNonArchiveAndDetectsPublishedTampering(t *testing.T) {
	request, _ := executionFixture(t, 'a', fixtureStart())
	invalidArchive := []byte("not a canonical source archive")
	request.SourceArchiveBytes = int64(len(invalidArchive))
	request.SourceArchiveDigest = digestBytes(invalidArchive)
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Create(
		context.Background(), submissionFrame(t, request, invalidArchive),
	); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid source archive error=%v", err)
	}

	for name, tamper := range map[string]func(string){
		"submission": func(directory string) {
			path := filepath.Join(directory, submissionName)
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			content = bytes.Replace(content, []byte(`"request":`), []byte(`"extra":true,"request":`), 1)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"archive": func(directory string) {
			path := filepath.Join(directory, archiveName)
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			content[len(content)-1] ^= 0xff
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"state": func(directory string) {
			path := filepath.Join(directory, stateFileName(1))
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			content = bytes.Replace(content, []byte(`"phase":"QUEUED"`), []byte(`"phase":"TERMINAL"`), 1)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := spoolRoot(t)
			spool, err := New(root)
			if err != nil {
				t.Fatal(err)
			}
			validRequest, archive := executionFixture(t, 'a', fixtureStart())
			if _, err := spool.Create(
				context.Background(), submissionFrame(t, validRequest, archive),
			); err != nil {
				t.Fatal(err)
			}
			executionID, _ := devopsbuildv1.ExecutionID(validRequest)
			tamper(filepath.Join(root, executionKey(executionID)))
			if _, err := spool.Observe(
				context.Background(), validRequest,
			); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("tampered %s observation error=%v", name, err)
			}
		})
	}
}

func TestSpoolStartupRemovesOnlyStrictTemporaryEntries(t *testing.T) {
	root := spoolRoot(t)
	staging := filepath.Join(root, ".staging-"+strings.Repeat("a", 16))
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	temporary := filepath.Join(
		root,
		".state-"+strings.Repeat("b", 64)+"-00000000000000000002-"+
			strings.Repeat("c", 16)+".tmp",
	)
	if err := os.WriteFile(temporary, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	logTemporary := filepath.Join(
		root,
		".logs-"+strings.Repeat("d", 64)+"-00000000000000000001-"+
			strings.Repeat("e", 16)+".tmp",
	)
	if err := os.WriteFile(logTemporary, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(root); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{staging, temporary, logTemporary} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temporary path survived recovery %s: %v", path, err)
		}
	}
}

func spoolRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func fixtureStart() time.Time {
	return time.Date(2026, 9, 8, 10, 11, 12, 123000, time.UTC)
}

func executionFixture(
	t *testing.T,
	identity byte,
	startedAt time.Time,
) (devopsbuildv1.Request, []byte) {
	t.Helper()
	fileContent := []byte("module example.invalid/project\n\ngo 1.26.0\n")
	var archive bytes.Buffer
	content, err := sourcearchive.Write(
		context.Background(),
		&archive,
		[]sourcearchive.File{
			{
				Path: "go.mod", Size: int64(len(fileContent)),
				Open: func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(fileContent)), nil
				},
			},
		},
	)
	if err != nil {
		t.Fatalf("create source archive: %v", err)
	}
	runID := devopsv1.ResourceID("pipeline-run-" + strings.Repeat(string(identity), 48))
	request := devopsbuildv1.Request{
		TenantID: "tenant-one", RunID: runID,
		CommandID:           string(runID) + ":verify:1",
		InputDigest:         "sha256:" + strings.Repeat("1", 64),
		SourceArchiveDigest: digestBytes(archive.Bytes()),
		SourceArchiveBytes:  int64(archive.Len()),
		SourceExpandedBytes: content.ExpandedBytes,
		SourcePathCount:     content.PathCount,
		PipelineRevisionID: "pipeline-revision-" +
			devopsv1.ResourceID(strings.Repeat(string(identity), 48)),
		PipelineRevisionDigest: "sha256:" + strings.Repeat("2", 64),
		VerificationProfile:    devopsv1.VerificationGo126OfflineV1,
		ExecutorProfile:        devopsv1.ExecutorMatrixNativeIsolatedV1,
		ToolchainImageDigest:   devopsv1.Go126OfflineToolchainImageDigest,
		DependencyEgress:       devopsv1.DependencyEgressNone,
		Steps: [2]devopsv1.VerificationStep{
			{Ordinal: 1, Kind: devopsv1.VerificationStepGoTest},
			{Ordinal: 2, Kind: devopsv1.VerificationStepGoVet},
		},
		Limits: devopsv1.FixedVerificationLimits(), StartedAt: startedAt,
		DeadlineAt: startedAt.Add(
			time.Duration(devopsv1.FixedRunTimeoutSeconds) * time.Second,
		),
	}
	if err := devopsbuildv1.ValidateRequest(request); err != nil {
		t.Fatalf("validate execution fixture: %v", err)
	}
	return request, append([]byte(nil), archive.Bytes()...)
}

func submissionFrame(
	t *testing.T,
	request devopsbuildv1.Request,
	archive []byte,
) io.Reader {
	t.Helper()
	var frame bytes.Buffer
	if err := devopsbuildv1.WriteSubmission(
		&frame, request, bytes.NewReader(archive),
	); err != nil {
		t.Fatalf("frame submission: %v", err)
	}
	return bytes.NewReader(frame.Bytes())
}

func receiptFixture(
	request devopsbuildv1.Request,
	conclusion devopsbuildv1.Conclusion,
	first devopsbuildv1.StepConclusion,
	second devopsbuildv1.StepConclusion,
) devopsbuildv1.Receipt {
	receipt := devopsbuildv1.Receipt{
		TenantID:               request.TenantID,
		RunID:                  request.RunID,
		CommandID:              request.CommandID,
		InputDigest:            request.InputDigest,
		SourceArchiveDigest:    request.SourceArchiveDigest,
		PipelineRevisionID:     request.PipelineRevisionID,
		PipelineRevisionDigest: request.PipelineRevisionDigest,
		ExecutorID:             "runner-one",
		ExecutorProfile:        request.ExecutorProfile,
		ToolchainImageDigest:   request.ToolchainImageDigest,
		Conclusion:             conclusion,
		Steps: [2]devopsbuildv1.StepReceipt{
			{
				Ordinal: request.Steps[0].Ordinal,
				Kind:    request.Steps[0].Kind, Conclusion: first,
			},
			{
				Ordinal: request.Steps[1].Ordinal,
				Kind:    request.Steps[1].Kind, Conclusion: second,
			},
		},
	}
	receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
	return receipt
}

func digestBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func TestPreviewIsBoundToTheSignedNodeAndLiveLease(t *testing.T) {
	ctx := t.Context()
	base, src := executionFixture(t, 'b', fixtureStart())
	base.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	base.Steps = devopsbuildv1.Steps[devopsv1.VerificationStep]{}
	base.RunnerSet = devopsv1.PoolRunnerPrefix(base.TenantID) + strings.Repeat("1", 64)
	tasks := devopsv1.SourceTaskVersions()
	_, commands, err := devopsbuildv1.NodeRequests(base, devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{}}, {Task: tasks[1], Needs: []string{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var seen []domain.VerificationAccess
	spool, err := NewWithVerification(spoolRoot(t), func(_ context.Context, v domain.VerificationAccess) error {
		if !v.Valid() {
			t.Fatal("invalid slot decision")
		}
		seen = append(seen, v)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	q := commands["GO_TEST"]
	if _, err = spool.Create(ctx, submissionFrame(t, q, src)); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	peer := RunnerPeer{ID: base.RunnerSet, PublicKey: der, SupportsNodes: true}
	at := q.StartedAt.Add(time.Second)
	a, body, ok, err := spool.Claim(ctx, peer, at)
	if !ok || err != nil {
		t.Fatal("claim", err)
	}
	body.Close()
	sample, err := devopsbuildv1.NewLogPreview(a, 24, "[stdout] live\n", at)
	if err != nil {
		t.Fatal(err)
	}
	doc, sign, err := sample.SigningBytes(q, peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	signed := peer
	signed.Signature = ed25519.Sign(key, sign)
	if err := spool.Preview(ctx, signed, a.ExecutionID, doc, at); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[1].Effect != "PREVIEW" || *seen[1].Preview != sample.Sample {
		t.Fatal("missing or changed preview")
	}
	if _, ok, err := spool.ReadLogs(ctx, q, 0); ok || err != nil {
		t.Fatal("preview became durable", err)
	}
	for _, test := range []struct {
		peer RunnerPeer
		data []byte
		when time.Time
	}{
		{peer, doc, at}, {signed, bytes.Replace(doc, []byte("live"), []byte("late"), 1), at},
		{signed, doc, sample.Sample.ExpiresAt}, {signed, doc, at.Add(-time.Microsecond)},
	} {
		if spool.Preview(ctx, test.peer, a.ExecutionID, test.data, test.when) == nil {
			t.Fatal("accepted unverified or stale sample")
		}
	}
	if _, err = devopsbuildv1.VerifyLogPreview(commands["GO_VET"], peer.ID, der, signed.Signature, doc); err == nil {
		t.Fatal("cross-node sample")
	}
	for _, text := range []string{"[stdout] partial", "unlabelled\n", "[stdout] a\nraw\n", "[stdout] \x1b\n"} {
		if _, err = devopsbuildv1.NewLogPreview(a, 100, text, at); err == nil {
			t.Fatal("invalid line")
		}
	}
	sample.FencingToken++
	doc, sign, err = sample.SigningBytes(q, peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	signed.Signature = ed25519.Sign(key, sign)
	if spool.Preview(ctx, signed, a.ExecutionID, doc, at) == nil || len(seen) != 2 {
		t.Fatal("invalid preview reached the authority")
	}
}

func TestPooledVerificationUsesFreshSlotAndFencesPreviousLogsAndResult(t *testing.T) {
	ctx := t.Context()
	root := spoolRoot(t)
	spool, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	req, src := executionFixture(t, 'a', fixtureStart())
	first := devopsv1.PoolRunnerPrefix(req.TenantID) + strings.Repeat("1", 64)
	second := devopsv1.PoolRunnerPrefix(req.TenantID) + strings.Repeat("2", 64)
	foreign := devopsv1.PoolRunnerPrefix("tenant-two") + strings.Repeat("1", 64)
	req.RunnerSet = first + "," + foreign
	if devopsbuildv1.ValidateRequest(req) == nil {
		t.Fatal("accepted another tenant's slot")
	}
	req.RunnerSet = first + "," + second
	if _, err = spool.Create(ctx, submissionFrame(t, req, src)); err != nil {
		t.Fatal(err)
	}
	at := req.StartedAt.Add(time.Second)
	slot := func(id string) (RunnerPeer, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if !devopsv1.IsPoolRunner(id) {
			der = nil
		}
		return RunnerPeer{ID: id, PublicKey: der}, key
	}
	one, _ := slot(first)
	two, key := slot(second)
	if _, r, ok, err := spool.Claim(ctx, RunnerPeer{ID: first}, at); ok || r != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("unsigned claim", err)
	}
	for _, id := range []string{foreign, "runner-one", devopsv1.PoolRunnerPrefix(req.TenantID) + strings.Repeat("3", 64)} {
		other, _ := slot(id)
		if _, r, ok, err := spool.Claim(ctx, other, at); ok || r != nil || err != nil {
			t.Fatal("foreign claim", err)
		}
	}
	if _, body, ok, err := spool.Claim(ctx, one, at); ok || body != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("unconfigured pool delivered source", err)
	}
	seen := map[string]bool{}
	block := "CLAIM"
	gate := func(ctx context.Context, v domain.VerificationAccess) error {
		if !v.Valid() || v.Run != req.RunID || v.Input != req.InputDigest || v.Nodes != req.RunnerSet || seen[v.Digest()] ||
			(v.Fence == 1 && v.Key != domain.ContentDigest(one.PublicKey)) || (v.Fence == 2 && v.Key != domain.ContentDigest(two.PublicKey)) {
			t.Fatal("unbound request")
		}
		seen[v.Digest()] = true
		if v.Effect == block {
			return domain.ErrPublicationDenied
		}
		return nil
	}
	spool, err = NewWithVerification(root, gate)
	if err != nil {
		t.Fatal(err)
	}
	if _, body, ok, err := spool.Claim(ctx, one, at); ok || body != nil || err != nil {
		t.Fatal("denied claim delivered source", err)
	}
	block = ""
	a, r, ok, err := spool.Claim(ctx, one, at)
	if err != nil || !ok || r == nil {
		t.Fatal(err)
	}
	r.Close()
	prior := spoolLogBatch(req, 0, devopsbuildv1.LogProgress{}, []string{"[stdout] partial\n"})
	if err = spool.AppendLogs(ctx, one, a.ExecutionID, a.FencingToken, prior, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, found, err := spool.ReadLogs(ctx, req, 0); err != nil || found {
		t.Fatal("provisional logs escaped", err)
	}
	if _, _, ok, err = spool.Claim(ctx, two, a.LeaseExpiresAt.Add(-time.Microsecond)); err != nil || ok {
		t.Fatal("early takeover")
	}
	restarted, err := NewWithVerification(root, gate)
	if err != nil {
		t.Fatal(err)
	}
	b, r, ok, err := restarted.Claim(ctx, two, a.LeaseExpiresAt)
	if err != nil || !ok || r == nil || b.FencingToken != 2 || b.Mode != devopsbuildv1.AssignmentExecute || a.Request != b.Request {
		t.Fatal("no takeover", err)
	}
	recovered, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(recovered, src) {
		t.Fatal("changed source")
	}
	at = a.LeaseExpiresAt.Add(time.Second)
	receipt := receiptFixture(req, devopsbuildv1.ConclusionPassed, devopsbuildv1.StepConclusionPassed, devopsbuildv1.StepConclusionPassed)
	receipt.ExecutorID = first
	receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
	if _, err = restarted.Complete(ctx, one, a.ExecutionID, 1, receipt, at); !errors.Is(err, ErrStaleAssignment) {
		t.Fatal(err)
	}
	if err = restarted.AppendLogs(ctx, one, a.ExecutionID, 1, prior, at); !errors.Is(err, ErrStaleAssignment) {
		t.Fatal(err)
	}
	current := spoolLogBatch(req, 0, devopsbuildv1.LogProgress{}, []string{"[stdout] recovered\n"})
	block = "RENEW"
	if _, e := restarted.Renew(ctx, two, b.ExecutionID, 2, at); !errors.Is(e, ErrStaleAssignment) {
		t.Fatal("denied renewal", e)
	}
	block = "LOG"
	if e := restarted.AppendLogs(ctx, two, b.ExecutionID, 2, current, at); !errors.Is(e, ErrStaleAssignment) {
		t.Fatal("denied logs", e)
	}
	block = ""
	if err = restarted.AppendLogs(ctx, two, b.ExecutionID, 2, current, at); err != nil {
		t.Fatal(err)
	}
	receipt.ExecutorID = second
	receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
	sign := func(in devopsbuildv1.Request, fence uint64, priv ed25519.PrivateKey) RunnerPeer {
		msg, e := devopsbuildv1.CompletionSigningBytes(in, devopsbuildv1.Completion{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind, ExecutionID: b.ExecutionID, FencingToken: fence, Receipt: receipt})
		if e != nil {
			t.Fatal(e)
		}
		peer := two
		peer.Signature = ed25519.Sign(priv, msg)
		return peer
	}
	rotated, otherKey := slot(second)
	if _, err := restarted.Renew(ctx, rotated, b.ExecutionID, 2, at); !errors.Is(err, ErrStaleAssignment) {
		t.Fatal("a different key renewed the lease", err)
	}
	if err := restarted.AppendLogs(ctx, rotated, b.ExecutionID, 2, current, at); !errors.Is(err, ErrStaleAssignment) {
		t.Fatal("a different key wrote logs", err)
	}
	changed := req
	changed.RunnerSet = second
	for _, bad := range []RunnerPeer{two, sign(req, 1, key), sign(req, 2, otherKey), sign(changed, 2, key)} {
		if _, e := restarted.Complete(ctx, bad, b.ExecutionID, 2, receipt, at); !errors.Is(e, ErrInvalid) {
			t.Fatal("missing, stale or substituted proof accepted", e)
		}
	}
	signed := sign(req, 2, key)
	block = "RECEIPT"
	if _, e := restarted.Complete(ctx, signed, b.ExecutionID, 2, receipt, at); !errors.Is(e, ErrStaleAssignment) {
		t.Fatal("denied receipt", e)
	}
	block = ""
	if _, err = restarted.Complete(ctx, signed, b.ExecutionID, 2, receipt, at); err != nil {
		t.Fatal(err)
	}
	restarted, err = New(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.Complete(ctx, signed, b.ExecutionID, 2, receipt, at); err != nil {
		t.Fatal("lost reply", err)
	}
	if _, err = restarted.Complete(ctx, two, b.ExecutionID, 2, receipt, at); !errors.Is(err, ErrConflict) {
		t.Fatal("unsigned replay", err)
	}
	got, found, err := restarted.ReadLogs(ctx, req, 0)
	if err != nil || !found || !reflect.DeepEqual(got, current) {
		t.Fatal("wrong winning logs", err)
	}
}

func TestPooledClaimFailsClosedAcrossOutageAndConcurrentCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, src := executionFixture(t, 'a', fixtureStart())
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	req.RunnerSet = devopsv1.PoolRunnerPrefix(req.TenantID) + strings.Repeat("a", 64)
	peer := RunnerPeer{ID: req.RunnerSet, PublicKey: key}
	waiting, release := make(chan struct{}), make(chan struct{})
	offline := true
	spool, err := NewWithVerification(spoolRoot(t), func(ctx context.Context, v domain.VerificationAccess) error {
		if offline {
			return errors.New("authority unavailable")
		}
		close(waiting)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Create(ctx, submissionFrame(t, req, src)); err != nil {
		t.Fatal(err)
	}
	at := req.StartedAt.Add(time.Second)
	if _, r, found, err := spool.Claim(ctx, peer, at); !errors.Is(err, ErrUnavailable) || found || r != nil {
		t.Fatal("authority outage released source", err)
	}
	offline = false
	done := make(chan error, 1)
	go func() {
		_, body, ok, err := spool.Claim(ctx, peer, at)
		if body != nil {
			body.Close()
		}
		if ok || body != nil {
			err = errors.New("late decision released source")
		}
		done <- err
	}()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Cancellation must be able to commit while IAM is still in flight.
	if _, err := spool.Cancel(ctx, req); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPooledCancellationWhileReceiptAuthorizationIsInFlight(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		name := "success"
		if cancelled {
			name = "cancellation"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			req, src := executionFixture(t, 'a', fixtureStart())
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key, err := x509.MarshalPKIXPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			req.RunnerSet = devopsv1.PoolRunnerPrefix(req.TenantID) + strings.Repeat("a", 64)
			peer := RunnerPeer{ID: req.RunnerSet, PublicKey: key}
			root := spoolRoot(t)
			var spool *Spool
			seen := false
			spool, err = NewWithVerification(root, func(ctx context.Context, v domain.VerificationAccess) error {
				if v.Effect == "CLAIM" {
					return nil
				}
				if (v.Effect == "CANCELLED") != cancelled || seen {
					t.Fatal("unexpected receipt authorization", v.Effect)
				}
				seen = true
				// The worker observes a cancellation while the independently signed
				// answer is already on its way through the IAM round trip.
				_, e := spool.Cancel(ctx, req)
				return e
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := spool.Create(ctx, submissionFrame(t, req, src)); err != nil {
				t.Fatal(err)
			}
			at := req.StartedAt.Add(time.Second)
			a, body, ok, err := spool.Claim(ctx, peer, at)
			if err != nil || !ok {
				t.Fatal("claim", err)
			}
			body.Close()
			r := receiptFixture(req, devopsbuildv1.ConclusionPassed, devopsbuildv1.StepConclusionPassed, devopsbuildv1.StepConclusionPassed)
			if cancelled {
				r = receiptFixture(req, devopsbuildv1.ConclusionCancelled, devopsbuildv1.StepConclusionCancelled, devopsbuildv1.StepConclusionNotRun)
			}
			r.ExecutorID = peer.ID
			r.ContentDigest = devopsbuildv1.DigestReceipt(r)
			msg, err := devopsbuildv1.CompletionSigningBytes(req, devopsbuildv1.Completion{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind, ExecutionID: a.ExecutionID, FencingToken: a.FencingToken, Receipt: r})
			if err != nil {
				t.Fatal(err)
			}
			peer.Signature = ed25519.Sign(priv, msg)
			_, err = spool.Complete(ctx, peer, a.ExecutionID, a.FencingToken, r, at.Add(time.Second))
			if !seen {
				t.Fatal("receipt did not pass through the control plane")
			}
			if !cancelled {
				if !errors.Is(err, ErrStaleAssignment) {
					t.Fatal("success after concurrent cancellation", err)
				}
				return
			}
			if err != nil {
				t.Fatal("lost valid signed cancellation", err)
			}
			reopened, err := New(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.Complete(ctx, peer, a.ExecutionID, a.FencingToken, r, at.Add(time.Minute)); err != nil {
				t.Fatal("retry after restart", err)
			}
		})
	}
}
