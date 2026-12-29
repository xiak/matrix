// Package executorspoolfile owns the private durable execution spool used by
// the Matrix Native executor gateway. It has no database or product authority.
package executorspoolfile

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"time"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

const RunnerLeaseDuration = 30 * time.Second

var (
	ErrInvalid         = errors.New("executor spool input is invalid")
	ErrNotFound        = errors.New("executor spool execution was not found")
	ErrUnavailable     = errors.New("executor spool is unavailable")
	ErrConflict        = errors.New("executor spool identity conflicts")
	ErrOutcomeUnknown  = errors.New("executor spool outcome is unknown")
	ErrStaleAssignment = errors.New("executor assignment is stale")
)

type Spool struct {
	verify   func(context.Context, domain.VerificationAccess) error
	rootPath string
	mutex    sync.Mutex
}

func New(rootPath string) (*Spool, error) {
	return NewWithVerification(rootPath, nil)
}

// A gateway without a trusted verifier can serve dedicated, unpooled work
// only. It cannot fall back to peer identity for a pooled MR.
func NewWithVerification(rootPath string, verify func(context.Context, domain.VerificationAccess) error) (*Spool, error) {
	cleaned, err := validateRoot(rootPath)
	if err != nil {
		return nil, err
	}
	spool := &Spool{rootPath: cleaned, verify: verify}
	root, err := spool.openRoot()
	if err != nil {
		return nil, err
	}
	recoveryErr := recoverTemporaryEntries(root)
	if recoveryErr == nil {
		_, recoveryErr = listExecutionKeys(root)
	}
	closeErr := root.Close()
	if recoveryErr != nil || closeErr != nil {
		return nil, errors.Join(ErrUnavailable, recoveryErr, closeErr)
	}
	return spool, nil
}

// Create validates and durably publishes one framed submission. Equal replay
// observes the original execution; changed authority at the same deterministic
// identity conflicts.
func (spool *Spool) Create(
	ctx context.Context,
	submission io.Reader,
) (devopsbuildv1.Observation, error) {
	if spool == nil || ctx == nil || submission == nil {
		return devopsbuildv1.Observation{}, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	defer root.Close()
	staging, err := createStaging(root)
	if err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	published := false
	defer func() {
		if !published && validStagingName(staging) {
			_ = root.RemoveAll(staging)
		}
	}()

	archiveFile, err := root.OpenFile(
		staging+"/"+archiveName,
		os.O_CREATE|os.O_EXCL|os.O_WRONLY,
		0o600,
	)
	if err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	trackedArchive := &errorTrackingWriter{destination: archiveFile}
	request, submissionErr := devopsbuildv1.ReadSubmission(
		&contextReader{ctx: ctx, reader: submission},
		trackedArchive,
	)
	var syncErr error
	if submissionErr == nil {
		syncErr = archiveFile.Sync()
	}
	closeErr := archiveFile.Close()
	if err := ctx.Err(); err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if trackedArchive.err != nil || syncErr != nil || closeErr != nil {
		return devopsbuildv1.Observation{}, errors.Join(
			ErrUnavailable, trackedArchive.err, syncErr, closeErr,
		)
	}
	if submissionErr != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrInvalid, submissionErr)
	}
	executionID, err := devopsbuildv1.ExecutionID(request)
	if err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrInvalid, err)
	}
	key := executionKey(executionID)
	if existing, found, readErr := readExecution(ctx, root, key, &request, true); readErr != nil {
		return devopsbuildv1.Observation{}, readErr
	} else if found {
		return observation(existing.request, existing.state)
	}

	verifiedArchive, err := openVerifiedArchive(
		ctx, root, staging+"/"+archiveName, request,
	)
	if err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrInvalid, err)
	}
	if err := verifiedArchive.Close(); err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	submissionDocument, err := devopsbuildv1.EncodeSubmission(request)
	if err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrInvalid, err)
	}
	if err := writePrivateFile(root, staging+"/"+submissionName, submissionDocument); err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	state, err := initialState(request)
	if err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrInvalid, err)
	}
	stateDocument, err := encodeState(request, state)
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if err := writePrivateFile(
		root, staging+"/"+stateFileName(state.Version), stateDocument,
	); err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	if err := syncDirectory(root, staging); err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	if err := ctx.Err(); err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if err := root.Rename(staging, key); err != nil {
		if existing, found, readErr := readExecution(ctx, root, key, &request, true); readErr == nil && found {
			return observation(existing.request, existing.state)
		}
		return devopsbuildv1.Observation{}, errors.Join(ErrUnavailable, err)
	}
	published = true
	if err := syncDirectory(root, "."); err != nil {
		return devopsbuildv1.Observation{}, errors.Join(ErrOutcomeUnknown, err)
	}
	return observation(request, state)
}

func (spool *Spool) Observe(
	ctx context.Context,
	request devopsbuildv1.Request,
) (devopsbuildv1.Observation, error) {
	if spool == nil || ctx == nil || devopsbuildv1.ValidateRequest(request) != nil {
		return devopsbuildv1.Observation{}, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	defer root.Close()
	executionID, _ := devopsbuildv1.ExecutionID(request)
	execution, found, err := readExecution(
		ctx, root, executionKey(executionID), &request, true,
	)
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if !found {
		return devopsbuildv1.Observation{}, ErrNotFound
	}
	return observation(execution.request, execution.state)
}

func (spool *Spool) Cancel(
	ctx context.Context,
	request devopsbuildv1.Request,
) (devopsbuildv1.Observation, error) {
	if spool == nil || ctx == nil || devopsbuildv1.ValidateRequest(request) != nil {
		return devopsbuildv1.Observation{}, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	defer root.Close()
	executionID, _ := devopsbuildv1.ExecutionID(request)
	execution, found, err := readExecution(
		ctx, root, executionKey(executionID), &request, true,
	)
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if !found {
		return devopsbuildv1.Observation{}, ErrNotFound
	}
	current := execution.state
	switch current.Phase {
	case phaseQueued:
		next := nextState(current)
		next.Phase = phaseCancelled
		next.CancellationRequested = true
		sealState(&next)
		if err := appendState(ctx, root, execution, next); err != nil {
			return devopsbuildv1.Observation{}, err
		}
		current = next
	case phaseAssigned:
		if !current.CancellationRequested {
			next := nextState(current)
			next.CancellationRequested = true
			sealState(&next)
			if err := appendState(ctx, root, execution, next); err != nil {
				return devopsbuildv1.Observation{}, err
			}
			current = next
		}
	case phaseTerminal, phaseCancelled:
	default:
		return devopsbuildv1.Observation{}, ErrUnavailable
	}
	return observation(request, current)
}

// verifySlot is called with the spool lock. No network I/O holds that lock.
// Reopen the authoritative record after the round trip. A concurrent renewal
// can advance expiry but cannot change the runner or fence. A newly
// recorded stop is compatible only with a stop notification or its signed
// cancellation receipt, never with logs, success, or a lease extension.
func (spool *Spool) verifySlot(ctx context.Context, root *os.Root, e *storedExecution, peer RunnerPeer, fence uint64, at time.Time, effect, evidence string, preview *devopsv1.VerificationLogPreview) error {
	q := e.request
	if q.RunnerSet == "" {
		return nil
	}
	if spool.verify == nil {
		return ErrUnavailable
	}
	digest, err := devopsbuildv1.DigestRequest(q)
	if err != nil {
		return ErrInvalid
	}
	v := domain.VerificationAccess{Tenant: q.TenantID, Run: q.RunID, Command: q.CommandID, Input: q.InputDigest, Source: q.SourceArchiveDigest,
		Revision: q.PipelineRevisionDigest, Nodes: q.RunnerSet, Runner: peer.ID, Key: domain.ContentDigest(peer.PublicKey), Fence: fence,
		Request: digest, Effect: effect, Evidence: evidence, Preview: preview, Nonce: domain.ContentDigest([]byte(rand.Text()))}
	if !v.Valid() {
		return ErrInvalid
	}
	start := time.Now()
	func() {
		spool.mutex.Unlock()
		defer spool.mutex.Lock()
		life, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		err = spool.verify(life, v)
		if life.Err() != nil {
			err = ErrUnavailable
		}
	}()
	stopping := errors.Is(err, domain.ErrPipelineRunCancellationSet) && effect == "RENEW" && fence == e.state.FencingToken
	if stopping {
		err = nil
	}
	if errors.Is(err, domain.ErrPublicationDenied) {
		return ErrStaleAssignment
	}
	if err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	current, ok, err := readExecution(ctx, root, e.key, nil, false)
	if err != nil || !ok {
		return ErrUnavailable
	}
	now := at.Add(time.Since(start))
	if current.request != q || !now.Before(q.DeadlineAt) || time.Since(start) >= 5*time.Second {
		return ErrStaleAssignment
	}
	if fence != e.state.FencingToken {
		if current.state.ContentDigest != e.state.ContentDigest {
			return ErrStaleAssignment
		}
	} else if current.state.Phase != phaseAssigned || !peer.matches(current.state) || current.state.FencingToken != fence ||
		current.state.LeaseExpiresAt == nil || !now.Before(*current.state.LeaseExpiresAt) ||
		current.state.CancellationRequested && (effect == "RECEIPT" ||
			!e.state.CancellationRequested && !stopping && effect != "CANCELLED") {
		return ErrStaleAssignment
	}
	*e = current
	if stopping {
		return domain.ErrPipelineRunCancellationSet
	}
	return nil
}

// Claim returns the oldest eligible assignment. A first claim may execute;
// an expired pooled verification can be rerun only by an unused authorized
// slot with the original immutable source and a strictly newer fence.
func (spool *Spool) Claim(
	ctx context.Context,
	peer RunnerPeer,
	observedAt time.Time,
) (devopsbuildv1.Assignment, io.ReadCloser, bool, error) {
	runnerID := peer.ID
	if spool == nil || ctx == nil || !peer.validClaim() || validateSpoolTime(observedAt) != nil {
		return devopsbuildv1.Assignment{}, nil, false, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Assignment{}, nil, false, err
	}
	defer root.Close()
	keys, err := listExecutionKeys(root)
	if err != nil {
		return devopsbuildv1.Assignment{}, nil, false, errors.Join(ErrUnavailable, err)
	}
	type candidate struct {
		execution storedExecution
		mode      devopsbuildv1.AssignmentMode
	}
	candidates := make([]candidate, 0, len(keys))
	for _, key := range keys {
		execution, found, readErr := readExecution(ctx, root, key, nil, false)
		if readErr != nil || !found {
			return devopsbuildv1.Assignment{}, nil, false, errors.Join(ErrUnavailable, readErr)
		}
		if observedAt.Before(execution.request.StartedAt) ||
			!observedAt.Before(execution.request.DeadlineAt) {
			continue
		}
		if execution.request.Node != (devopsbuildv1.Node{}) && !peer.SupportsNodes {
			continue
		}
		if !devopsv1.PoolAllows(execution.request.RunnerSet, runnerID) {
			continue
		}
		switch execution.state.Phase {
		case phaseQueued:
			candidates = append(candidates, candidate{
				execution: execution,
				mode:      devopsbuildv1.AssignmentExecute,
			})
		case phaseAssigned:
			if execution.request.RunnerSet != "" && !execution.used[runnerID] && !execution.state.CancellationRequested &&
				execution.state.LeaseExpiresAt != nil && !observedAt.Before(*execution.state.LeaseExpiresAt) {
				candidates = append(candidates, candidate{execution: execution, mode: devopsbuildv1.AssignmentExecute})
				continue
			}
			if execution.state.RunnerID == runnerID &&
				execution.state.LeaseExpiresAt != nil &&
				!observedAt.Before(*execution.state.LeaseExpiresAt) {
				mode := devopsbuildv1.AssignmentObserve
				if execution.state.CancellationRequested {
					mode = devopsbuildv1.AssignmentCancel
				}
				candidates = append(candidates, candidate{
					execution: execution,
					mode:      mode,
				})
			}
		}
	}
	if len(candidates) == 0 {
		return devopsbuildv1.Assignment{}, nil, false, nil
	}
	sort.Slice(candidates, func(left, right int) bool {
		leftRequest := candidates[left].execution.request
		rightRequest := candidates[right].execution.request
		if leftRequest.StartedAt.Equal(rightRequest.StartedAt) {
			return candidates[left].execution.key < candidates[right].execution.key
		}
		return leftRequest.StartedAt.Before(rightRequest.StartedAt)
	})
	started := time.Now()
	for _, selected := range candidates {
		execution, found, err := readExecution(
			ctx, root, selected.execution.key, nil, true,
		)
		if err != nil || !found {
			return devopsbuildv1.Assignment{}, nil, false, errors.Join(ErrUnavailable, err)
		}
		if execution.state.ContentDigest != selected.execution.state.ContentDigest {
			continue
		}
		if _, err := readLogBatches(ctx, root, execution); err != nil {
			return devopsbuildv1.Assignment{}, nil, false, err
		}
		leaseExpiresAt := observedAt.Add(RunnerLeaseDuration)
		if leaseExpiresAt.After(execution.request.DeadlineAt) {
			leaseExpiresAt = execution.request.DeadlineAt
		}
		next := nextState(execution.state)
		next.Phase = phaseAssigned
		next.RunnerID = runnerID
		next.RunnerKey = peer.PublicKey
		next.LeaseExpiresAt = &leaseExpiresAt
		if execution.state.Phase == phaseQueued {
			next.FencingToken = 1
		} else {
			if next.FencingToken == devopsv1.MaximumContractInteger {
				return devopsbuildv1.Assignment{}, nil, false, ErrUnavailable
			}
			next.FencingToken++
		}
		effect := "CLAIM"
		if selected.mode != devopsbuildv1.AssignmentExecute {
			effect = "RENEW"
		}
		if err := spool.verifySlot(ctx, root, &execution, peer, next.FencingToken, observedAt.Add(time.Since(started)), effect, "", nil); err != nil {
			if errors.Is(err, ErrStaleAssignment) && time.Since(started) < 5*time.Second {
				continue
			}
			return devopsbuildv1.Assignment{}, nil, false, err
		}
		if !observedAt.Add(time.Since(started)).Before(leaseExpiresAt) {
			return devopsbuildv1.Assignment{}, nil, false, ErrStaleAssignment
		}
		sealState(&next)

		var archive io.ReadCloser
		if selected.mode == devopsbuildv1.AssignmentExecute {
			archive, err = openVerifiedArchive(
				ctx, root, execution.key+"/"+archiveName, execution.request,
			)
			if err != nil {
				return devopsbuildv1.Assignment{}, nil, false, err
			}
		}
		if err := appendState(ctx, root, execution, next); err != nil {
			if archive != nil {
				_ = archive.Close()
			}
			return devopsbuildv1.Assignment{}, nil, false, err
		}
		assignment := devopsbuildv1.Assignment{
			APIVersion:     devopsbuildv1.APIVersion,
			Kind:           devopsbuildv1.AssignmentKind,
			Mode:           selected.mode,
			ExecutionID:    execution.state.ExecutionID,
			FencingToken:   next.FencingToken,
			LeaseExpiresAt: leaseExpiresAt,
			Request:        execution.request,
		}
		if err := devopsbuildv1.ValidateAssignment(assignment); err != nil {
			if archive != nil {
				_ = archive.Close()
			}
			return devopsbuildv1.Assignment{}, nil, false, errors.Join(ErrUnavailable, err)
		}
		return assignment, archive, true, nil
	}
	return devopsbuildv1.Assignment{}, nil, false, nil
}

func (spool *Spool) Renew(
	ctx context.Context,
	peer RunnerPeer,
	executionID string,
	fencingToken uint64,
	observedAt time.Time,
) (devopsbuildv1.Renewal, error) {
	if spool == nil || ctx == nil || !peer.validClaim() ||
		executionKey(executionID) == "" || fencingToken == 0 ||
		fencingToken > devopsv1.MaximumContractInteger || validateSpoolTime(observedAt) != nil {
		return devopsbuildv1.Renewal{}, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Renewal{}, err
	}
	defer root.Close()
	execution, found, err := readExecution(
		ctx, root, executionKey(executionID), nil, false,
	)
	if err != nil {
		return devopsbuildv1.Renewal{}, err
	}
	if !found || execution.state.Phase != phaseAssigned ||
		!peer.matches(execution.state) ||
		execution.state.FencingToken != fencingToken ||
		execution.state.LeaseExpiresAt == nil ||
		!observedAt.Before(*execution.state.LeaseExpiresAt) ||
		!observedAt.Before(execution.request.DeadlineAt) {
		return devopsbuildv1.Renewal{}, ErrStaleAssignment
	}
	err = spool.verifySlot(ctx, root, &execution, peer, fencingToken, observedAt, "RENEW", "", nil)
	stopping := errors.Is(err, domain.ErrPipelineRunCancellationSet)
	if err != nil && !stopping {
		return devopsbuildv1.Renewal{}, err
	}
	leaseExpiresAt := observedAt.Add(RunnerLeaseDuration)
	if leaseExpiresAt.After(execution.request.DeadlineAt) {
		leaseExpiresAt = execution.request.DeadlineAt
	}
	if !stopping && leaseExpiresAt.After(*execution.state.LeaseExpiresAt) {
		next := nextState(execution.state)
		next.LeaseExpiresAt = &leaseExpiresAt
		sealState(&next)
		if err := appendState(ctx, root, execution, next); err != nil {
			return devopsbuildv1.Renewal{}, err
		}
		execution.state = next
	}
	renewal := devopsbuildv1.Renewal{
		APIVersion:            devopsbuildv1.APIVersion,
		Kind:                  devopsbuildv1.RenewalKind,
		ExecutionID:           executionID,
		FencingToken:          fencingToken,
		LeaseExpiresAt:        *execution.state.LeaseExpiresAt,
		CancellationRequested: stopping || execution.state.CancellationRequested,
	}
	if err := devopsbuildv1.ValidateRenewal(execution.request, renewal); err != nil {
		return devopsbuildv1.Renewal{}, errors.Join(ErrUnavailable, err)
	}
	return renewal, nil
}

func (spool *Spool) Complete(
	ctx context.Context,
	peer RunnerPeer,
	executionID string,
	fencingToken uint64,
	receipt devopsbuildv1.Receipt,
	observedAt time.Time,
) (devopsbuildv1.Observation, error) {
	if spool == nil || ctx == nil || devopsv1.ValidateID("runnerId", peer.ID) != nil ||
		executionKey(executionID) == "" || fencingToken == 0 ||
		fencingToken > devopsv1.MaximumContractInteger || validateSpoolTime(observedAt) != nil {
		return devopsbuildv1.Observation{}, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	defer root.Close()
	execution, found, err := readExecution(
		ctx, root, executionKey(executionID), nil, true,
	)
	if err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if !found {
		return devopsbuildv1.Observation{}, ErrNotFound
	}
	if _, err := readLogBatches(ctx, root, execution); err != nil {
		return devopsbuildv1.Observation{}, err
	}
	if execution.state.Phase == phaseTerminal {
		if peer.matches(execution.state) &&
			peer.verifies(execution.request, fencingToken, receipt) &&
			execution.state.FencingToken == fencingToken &&
			execution.state.Receipt != nil && *execution.state.Receipt == receipt {
			return observation(execution.request, execution.state)
		}
		return devopsbuildv1.Observation{}, ErrConflict
	}
	if execution.state.Phase != phaseAssigned ||
		!peer.matches(execution.state) ||
		execution.state.FencingToken != fencingToken ||
		execution.state.LeaseExpiresAt == nil ||
		!observedAt.Before(*execution.state.LeaseExpiresAt) ||
		!observedAt.Before(execution.request.DeadlineAt) {
		return devopsbuildv1.Observation{}, ErrStaleAssignment
	}
	if err := devopsbuildv1.ValidateReceipt(execution.request, receipt); err != nil ||
		!peer.verifies(execution.request, fencingToken, receipt) {
		return devopsbuildv1.Observation{}, errors.Join(ErrInvalid, err)
	}
	effect := "RECEIPT"
	if receipt.Conclusion == devopsbuildv1.ConclusionCancelled {
		effect = "CANCELLED"
	}
	if err := spool.verifySlot(ctx, root, &execution, peer, fencingToken, observedAt, effect, receipt.ContentDigest, nil); err != nil {
		return devopsbuildv1.Observation{}, err
	}
	next := nextState(execution.state)
	next.Phase = phaseTerminal
	next.LeaseExpiresAt = nil
	next.Receipt = &receipt
	next.RunnerSignature = peer.Signature
	sealState(&next)
	if err := appendState(ctx, root, execution, next); err != nil {
		return devopsbuildv1.Observation{}, err
	}
	return observation(execution.request, next)
}

// Request returns the immutable request already owned by one execution. It is
// intended for gateway transport validation before accepting runner output.
func (spool *Spool) Request(
	ctx context.Context,
	executionID string,
) (devopsbuildv1.Request, error) {
	if spool == nil || ctx == nil || executionKey(executionID) == "" {
		return devopsbuildv1.Request{}, ErrInvalid
	}
	spool.mutex.Lock()
	defer spool.mutex.Unlock()
	root, err := spool.openRoot()
	if err != nil {
		return devopsbuildv1.Request{}, err
	}
	defer root.Close()
	execution, found, err := readExecution(
		ctx, root, executionKey(executionID), nil, false,
	)
	if err != nil {
		return devopsbuildv1.Request{}, err
	}
	if !found {
		return devopsbuildv1.Request{}, ErrNotFound
	}
	return execution.request, nil
}
