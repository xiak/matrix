// Package buildexecution owns the fenced VERIFY workflow that turns one
// immutable source archive into verified execution evidence.
package buildexecution

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
)

const (
	LeaseDuration       = 30 * time.Second
	HeartbeatInterval   = 10 * time.Second
	HeartbeatMaximumAge = 30 * time.Second
	ExecutionDeadline   = time.Duration(devopsv1.FixedRunTimeoutSeconds) * time.Second
	CancellationGrace   = 30 * time.Second
)

var (
	ErrInvalidCommand     = errors.New("build execution command is invalid")
	ErrInvalidReceipt     = errors.New("build execution receipt is invalid")
	ErrInvalidLogs        = errors.New("build execution logs are invalid")
	ErrArchiveUnavailable = errors.New("source archive is unavailable to the build executor")
	ErrExecutionUncertain = errors.New("build execution requires fenced observation")
)

// Command closes every mutable lookup before an executor effect. Revision and
// Archive are the exact immutable records selected by the PipelineRun input.
type Command struct {
	RunnerSet  string
	Lease      runlifecycle.Lease
	Revision   devopsv1.PipelineRevision
	Archive    sourcearchive.Receipt
	StartedAt  time.Time
	DeadlineAt time.Time
}

type Repository interface {
	Heartbeat(context.Context, string) (time.Time, error)
	Claim(context.Context, string, time.Duration) (Command, bool, error)
	Renew(context.Context, runlifecycle.LeaseGuard, time.Duration) (time.Time, error)
	AppendLogs(context.Context, Command, devopsbuildv1.LogBatch) error
	ReconcileNodes(context.Context, Command, *NodeExecution) (NodeDecision, error)
	Complete(context.Context, Completion) (devopsv1.PipelineRun, error)
	Readiness(context.Context) (devopsv1.Readiness, error)
}

type ArchiveReader interface {
	Open(context.Context, sourcearchive.Receipt) (io.ReadCloser, error)
}

type Completion struct {
	Command Command
	State   devopsv1.PipelineRunState
	Reason  devopsv1.PipelineRunReason
	Receipt *devopsbuildv1.Receipt
}

type Config struct {
	WorkerID      string
	LeaseDuration time.Duration
	Deadline      time.Duration
	CancelGrace   time.Duration
}

type Result struct {
	// Superseded means the database fenced this claim. It carries neither
	// an authoritative run transition nor permission to repeat the effect.
	Superseded bool
	Claimed    bool
	CommandID  string
	Run        devopsv1.PipelineRun
}

func ValidateCommand(value Command) error {
	var problems []error
	problems = append(problems,
		runlifecycle.ValidateLease(value.Lease),
		devopsv1.ValidatePipelineRevision(value.Revision),
		sourcearchive.ValidateReceipt(value.Archive),
		validateCanonicalTime("build.startedAt", value.StartedAt),
		validateCanonicalTime("build.deadlineAt", value.DeadlineAt),
	)
	lease := value.Lease
	run := lease.Run
	if run.Status.State != devopsv1.PipelineRunVerifying ||
		lease.Intent.Stage != devopsv1.PipelineRunStageVerify ||
		lease.ReconciliationAttempts != 0 {
		problems = append(problems, errors.New("lease is not a VERIFY command"))
	}
	if value.Revision.Scope.TenantID != lease.TenantID ||
		value.Revision.ID != run.Input.PipelineRevisionID ||
		value.Revision.ContentDigest != run.Input.PipelineRevisionDigest ||
		value.Revision.PipelineID != run.PipelineID ||
		value.Revision.ProjectID != run.ProjectID ||
		value.Revision.Spec.RepositoryBindingID != run.Input.RepositoryBindingID ||
		value.Revision.Spec.RepositoryBindingDigest != run.Input.RepositoryBindingDigest ||
		value.Revision.ActivatedAt.After(run.CreatedAt) {
		problems = append(problems, errors.New("PipelineRevision does not bind the PipelineRun"))
	}
	if value.Revision.Spec.Checkout().Mode == devopsv1.CheckoutMergeCandidate {
		if run.MergeTrial == nil || run.MergeTrial.Status != "PREPARED" || run.MergeTrial.ArchiveDigest != value.Archive.ArchiveDigest || run.MergeTrial.MergeBase != value.Archive.MergeBase {
			problems = append(problems, errors.New("verification requires the prepared merge archive"))
		}
	} else if run.MergeTrial != nil || value.Archive.MergeBase != "" {
		problems = append(problems, errors.New("unexpected merge archive"))
	}
	if value.Archive.TenantID != lease.TenantID ||
		value.Archive.RunID != run.ID ||
		value.Archive.InputDigest != run.InputDigest ||
		value.Archive.HeadCommit != run.Input.Change.HeadCommit ||
		value.Archive.TrustedBaseCommit != run.Input.Change.TrustedBaseCommit ||
		value.Archive.MediaType != sourcearchive.MediaType ||
		!validStageCommandID(value.Archive.CommandID, run.ID, "fetch") {
		problems = append(problems, errors.New("source archive does not bind the PipelineRun"))
	}
	// Cancellation advances the run version and fences the original worker.
	// An observer must cancel the *same* request, including its start and
	// deadline, even though the cancellation was recorded after task creation.
	startValid := !value.StartedAt.Before(run.UpdatedAt)
	if cancelledAt := run.Status.CancellationRequestedAt; cancelledAt != nil && lease.Mode == runlifecycle.ClaimObserve {
		startValid = !value.StartedAt.Before(run.CreatedAt) && !value.StartedAt.After(*cancelledAt)
	}
	if !startValid ||
		!value.StartedAt.Before(lease.LeaseExpiresAt) ||
		value.DeadlineAt.Sub(value.StartedAt) != ExecutionDeadline {
		problems = append(problems, errors.New("build execution time boundary is invalid"))
	}
	if graph := value.Revision.Spec.VerificationGraph; graph != nil {
		_, _, err := devopsbuildv1.NodeRequests(commandInput(value), *graph)
		problems = append(problems, err)
	} else {
		_, err := requestForCommand(value)
		problems = append(problems, err)
	}
	if err := errors.Join(problems...); err != nil {
		return errors.Join(ErrInvalidCommand, err)
	}
	return nil
}

func commandInput(value Command) devopsbuildv1.Request {
	return devopsbuildv1.Request{
		RunnerSet:              value.RunnerSet,
		TenantID:               value.Lease.TenantID,
		RunID:                  value.Lease.Run.ID,
		CommandID:              value.Lease.Intent.CommandID,
		InputDigest:            value.Lease.Run.InputDigest,
		SourceArchiveDigest:    value.Archive.ArchiveDigest,
		SourceArchiveBytes:     value.Archive.ArchiveBytes,
		SourceExpandedBytes:    value.Archive.ExpandedBytes,
		SourcePathCount:        value.Archive.PathCount,
		PipelineRevisionID:     value.Revision.ID,
		PipelineRevisionDigest: value.Revision.ContentDigest,
		VerificationProfile:    value.Revision.Spec.VerificationProfile,
		ExecutorProfile:        value.Revision.Spec.ExecutorProfile,
		ToolchainImageDigest:   value.Revision.Spec.ToolchainImageDigest,
		DependencyEgress:       value.Revision.Spec.DependencyEgress,
		Limits:                 value.Revision.Spec.Limits,
		StartedAt:              value.StartedAt,
		DeadlineAt:             value.DeadlineAt,
	}
}

func requestForCommand(value Command) (devopsbuildv1.Request, error) {
	steps := value.Revision.Spec.Steps
	if len(steps) != 2 || value.Revision.Spec.VerificationGraph != nil {
		return devopsbuildv1.Request{}, ErrInvalidCommand
	}
	request := commandInput(value)
	request.Steps = [2]devopsv1.VerificationStep{steps[0], steps[1]}
	if err := devopsbuildv1.ValidateRequest(request); err != nil {
		return devopsbuildv1.Request{}, errors.Join(ErrInvalidCommand, err)
	}
	return request, nil
}

// Existing evidence can predate pool signatures. A new completion from the
// gateway must carry the verified proof whenever this claim froze a pool.
func validateGatewayReceipt(request devopsbuildv1.Request, receipt devopsbuildv1.Receipt) error {
	if request.RunnerSet != "" && receipt.RunnerProof == (devopsbuildv1.RunnerProof{}) {
		return ErrInvalidReceipt
	}
	if err := devopsbuildv1.ValidateReceipt(request, receipt); err != nil {
		return errors.Join(ErrInvalidReceipt, err)
	}
	return nil
}

// NodeExecution is one reserved command with its latest authenticated
// gateway observation. A missing observation is an uncertain effect, never
// permission to dispatch again. The gateway owns the runner key and fence.
type NodeExecution struct {
	Request     devopsbuildv1.Request
	Observation *devopsbuildv1.Observation
}

// NodeDecision is recomputed from one coherent snapshot. The caller must
// still reserve capacity and commit the join under the run version guard.
type NodeDecision struct {
	Ready      []devopsbuildv1.Request
	Observe    []devopsbuildv1.Request
	Cancel     []devopsbuildv1.Request
	Conclusion devopsbuildv1.Conclusion
	Joined     bool // true only for the transaction that persisted the verdict
	JoinedAt   time.Time
}

// ReconcileNodes accepts no caller-provided waves or aggregate verdict. It
// only authorizes a successor whose prerequisites have signed passes.
func ReconcileNodes(base devopsbuildv1.Request, graph devopsv1.VerificationGraph, reserved []NodeExecution, cancelling bool) (NodeDecision, error) {
	plan, commands, err := devopsbuildv1.NodeRequests(base, graph)
	if err != nil || len(reserved) > len(commands) {
		return NodeDecision{}, ErrInvalidCommand
	}
	return reconcilePlan(plan, commands, reserved, cancelling)
}

func reconcilePlan(plan devopsv1.VerificationPlan, commands map[string]devopsbuildv1.Request, reserved []NodeExecution, cancelling bool) (NodeDecision, error) {
	results := make(map[string]devopsbuildv1.Conclusion, len(reserved))
	for _, item := range reserved {
		id := item.Request.Node.Key()
		expected, ok := commands[id]
		if _, duplicate := results[id]; duplicate || !ok || item.Request != expected {
			return NodeDecision{}, ErrInvalidCommand
		}
		results[id] = ""
		if item.Observation == nil {
			continue
		}
		if devopsbuildv1.ValidateObservation(expected, *item.Observation) != nil {
			return NodeDecision{}, ErrInvalidReceipt
		}
		switch item.Observation.State {
		case devopsbuildv1.ExecutionTerminal:
			results[id] = item.Observation.Receipt.Conclusion
		case devopsbuildv1.ExecutionCancelled:
			results[id] = devopsbuildv1.ConclusionCancelled
		case devopsbuildv1.ExecutionCancellationRequested:
			cancelling = true
		}
		if results[id] == devopsbuildv1.ConclusionCancelled {
			cancelling = true
		}
	}
	var decision NodeDecision
	pending, failed := false, false
	for _, node := range plan.Graph.Nodes {
		id := node.Key()
		result, started := results[id]
		ready := true
		for _, need := range node.Needs {
			if results[need] != devopsbuildv1.ConclusionPassed {
				ready = false
			}
		}
		switch {
		case started && !ready:
			return NodeDecision{}, ErrInvalidCommand
		case !started && ready && !cancelling:
			decision.Ready = append(decision.Ready, commands[id])
		case started && result == "":
			pending = true
			if cancelling {
				decision.Cancel = append(decision.Cancel, commands[id])
			} else {
				decision.Observe = append(decision.Observe, commands[id])
			}
		case result == devopsbuildv1.ConclusionFailed:
			failed = true
		}
	}
	if pending || len(decision.Ready) > 0 {
		return decision, nil
	}
	switch {
	case cancelling:
		decision.Conclusion = devopsbuildv1.ConclusionCancelled
	case failed:
		decision.Conclusion = devopsbuildv1.ConclusionFailed
	case len(results) == len(commands):
		decision.Conclusion = devopsbuildv1.ConclusionPassed
	default:
		return NodeDecision{}, ErrInvalidCommand
	}
	return decision, nil
}

// Reservation contains no caller-provided steps or execution parameters.
// Approval is the independent per-effect authorization recorded by the
// gateway path, not a credential or an assertion from the build worker.
type Reservation struct {
	CommandID     string                     `json:"commandId"`
	RequestDigest string                     `json:"requestDigest"`
	Approval      *domain.VerificationAccess `json:"approval,omitempty"`
	Observation   *devopsbuildv1.Observation `json:"observation,omitempty"`
}

func matchesReservations(commands map[string]devopsbuildv1.Request, reservations map[string]Reservation) bool {
	for id, slot := range reservations {
		q, ok := commands[id]
		if !ok || slot.CommandID != q.CommandID {
			return false
		}
		digest, err := devopsbuildv1.DigestRequest(q)
		if err != nil || slot.RequestDigest != digest {
			return false
		}
	}
	return true
}

// Schedule reconstructs every request from the immutable claim. Ready is a
// list of candidates until the caller has committed the pool reservations.
func Schedule(command Command, reservations map[string]Reservation) (NodeDecision, error) {
	graph := command.Revision.Spec.VerificationGraph
	if graph == nil || ValidateCommand(command) != nil {
		return NodeDecision{}, ErrInvalidCommand
	}
	plan, commands, err := devopsbuildv1.NodeRequests(commandInput(command), *graph)
	if err != nil {
		return NodeDecision{}, ErrInvalidCommand
	}
	// A committed reservation pins the encoding for the entire graph,
	// including successors that have not yet acquired capacity. Never
	// select an encoding per node or retry a failed receipt validation.
	if !matchesReservations(commands, reservations) {
		plan.PlanDigest = plan.ReservationDigestV1()
		if plan.PlanDigest == "" {
			return NodeDecision{}, ErrInvalidCommand
		}
		for id, q := range commands {
			q.Node.PlanDigest = plan.PlanDigest
			commands[id] = q
		}
		if !matchesReservations(commands, reservations) {
			return NodeDecision{}, ErrInvalidCommand
		}
	}
	reserved := make([]NodeExecution, 0, len(reservations))
	cancelling := command.Lease.Run.Status.CancellationRequestedAt != nil
	for id, slot := range reservations {
		q := commands[id]
		if observed := slot.Observation; observed != nil {
			if devopsbuildv1.ValidateObservation(q, *observed) != nil {
				return NodeDecision{}, ErrInvalidReceipt
			}
			switch observed.State {
			case devopsbuildv1.ExecutionTerminal:
				if !approvedReceipt(q, slot, *observed.Receipt) {
					return NodeDecision{}, ErrInvalidReceipt
				}
			case devopsbuildv1.ExecutionCancelled:
				// A definitive absence closes only an unapproved reservation.
				if slot.Approval != nil {
					return NodeDecision{}, ErrInvalidReceipt
				}
			default:
				return NodeDecision{}, ErrInvalidReceipt
			}
		}
		reserved = append(reserved, NodeExecution{Request: q, Observation: slot.Observation})
	}
	return reconcilePlan(plan, commands, reserved, cancelling)
}

// Receipt approval is for the unsigned content that the gateway verified
// before adding its proof. A valid signature under an unrelated key is not
// evidence that the gateway assigned or authorized this slot.
func approvedReceipt(q devopsbuildv1.Request, slot Reservation, r devopsbuildv1.Receipt) bool {
	a, proof := slot.Approval, r.RunnerProof
	if a == nil || !a.Valid() || a.Request != slot.RequestDigest || a.Command != q.CommandID ||
		a.Tenant != q.TenantID || a.Run != q.RunID || a.Input != q.InputDigest || a.Revision != q.PipelineRevisionDigest ||
		a.Source != q.SourceArchiveDigest || a.Nodes != q.RunnerSet || a.Runner != r.ExecutorID || a.Fence != proof.FencingToken {
		return false
	}
	effect := "RECEIPT"
	if r.Conclusion == devopsbuildv1.ConclusionCancelled {
		effect = "CANCELLED"
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(proof.PublicKey)
	r.RunnerProof = devopsbuildv1.RunnerProof{}
	return err == nil && a.Key == domain.ContentDigest(key) && a.Effect == effect && a.Evidence == devopsbuildv1.DigestReceipt(r)
}

func ValidateCompletion(value Completion) error {
	if err := ValidateCommand(value.Command); err != nil {
		return err
	}
	if err := domain.ValidatePipelineRunTransition(
		value.Command.Lease.Run.Status.State,
		value.State,
		value.Reason,
	); err != nil {
		return fmt.Errorf("build execution completion is invalid: %w", err)
	}
	if value.Command.Revision.Spec.VerificationGraph != nil {
		// The transaction constructs the aggregate exclusively from committed
		// node observations. A worker may never submit a replacement receipt.
		cancelled := value.Command.Lease.Run.Status.CancellationRequestedAt != nil
		if value.Receipt == nil && (cancelled && value.State == devopsv1.PipelineRunCancelled && value.Reason == devopsv1.PipelineRunReasonCancelled ||
			!cancelled && (value.State == devopsv1.PipelineRunReporting && value.Reason == "" ||
				value.State == devopsv1.PipelineRunFailed && (value.Reason == devopsv1.PipelineRunReasonExecutorUnavailable || value.Reason == devopsv1.PipelineRunReasonDeadlineExceeded))) {
			return nil
		}
		return ErrInvalidReceipt
	}
	request, err := requestForCommand(value.Command)
	if err != nil {
		return err
	}
	if value.Receipt != nil {
		if err := validateGatewayReceipt(request, *value.Receipt); err != nil {
			return err
		}
	}
	switch value.State {
	case devopsv1.PipelineRunReporting:
		if value.Reason != "" || value.Receipt == nil ||
			value.Command.Lease.Run.Status.CancellationRequestedAt != nil ||
			(value.Receipt.Conclusion != devopsbuildv1.ConclusionPassed &&
				value.Receipt.Conclusion != devopsbuildv1.ConclusionFailed) {
			return errors.New("reporting requires one definitive build receipt")
		}
	case devopsv1.PipelineRunFailed:
		if value.Reason != devopsv1.PipelineRunReasonExecutorUnavailable &&
			value.Reason != devopsv1.PipelineRunReasonDeadlineExceeded {
			return errors.New("failed build execution has an invalid reason")
		}
		if value.Receipt != nil &&
			value.Receipt.Conclusion != devopsbuildv1.ConclusionCancelled {
			return errors.New("failed build execution has a contradictory receipt")
		}
	case devopsv1.PipelineRunCancelled:
		if value.Reason != devopsv1.PipelineRunReasonCancelled ||
			value.Command.Lease.Run.Status.CancellationRequestedAt == nil {
			return errors.New("cancelled build execution has invalid evidence")
		}
	default:
		return errors.New("build execution completion target is invalid")
	}
	return nil
}

func ValidateLogAppend(command Command, batch devopsbuildv1.LogBatch) error {
	if err := ValidateCommand(command); err != nil {
		return err
	}
	if graph := command.Revision.Spec.VerificationGraph; graph != nil {
		_, nodes, err := devopsbuildv1.NodeRequests(commandInput(command), *graph)
		if err == nil && batch.Previous == (devopsbuildv1.LogProgress{}) {
			for _, request := range nodes {
				if request.Steps[0] == batch.Step && devopsbuildv1.ValidateLogBatch(request, batch) == nil {
					return nil
				}
			}
		}
		return ErrInvalidLogs
	}
	request, err := requestForCommand(command)
	if err != nil || devopsbuildv1.ValidateLogBatch(request, batch) != nil {
		return errors.Join(ErrInvalidLogs, err)
	}
	return nil
}

func validStageCommandID(
	commandID string,
	runID devopsv1.ResourceID,
	stage string,
) bool {
	prefix := string(runID) + ":" + stage + ":"
	attemptText := strings.TrimPrefix(commandID, prefix)
	attempt, err := strconv.ParseUint(attemptText, 10, 64)
	return err == nil && attempt >= 1 && attempt <= 100 &&
		strconv.FormatUint(attempt, 10) == attemptText && commandID == prefix+attemptText
}

func validateCanonicalTime(name string, value time.Time) error {
	if value.IsZero() || value.Location() != time.UTC || value != value.Round(0) ||
		value.Nanosecond()%1_000 != 0 {
		return fmt.Errorf("%s is invalid", name)
	}
	return nil
}
