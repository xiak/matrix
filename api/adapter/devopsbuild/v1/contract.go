// Package devopsbuildv1 owns the versioned cross-process contract between the
// Matrix DevOps build worker and an isolated build-executor gateway.
package devopsbuildv1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

const (
	APIVersion        = "devopsbuild.adapter.matrix.xiak.com/v1"
	SubmissionKind    = "BuildSubmission"
	ReceiptKind       = "BuildReceipt"
	DocumentMediaType = "application/vnd.matrix.devops.build.v1+json"
	FramedMediaType   = "application/vnd.matrix.devops.build-frame.v1"

	MaximumDocumentBytes = 64 * 1024
)

var (
	ErrInvalidRequest    = errors.New("build request is invalid")
	ErrInvalidReceipt    = errors.New("build receipt is invalid")
	ErrInvalidDocument   = errors.New("build document is invalid")
	ErrInvalidSubmission = errors.New("build submission is invalid")
)

type Conclusion string
type StepConclusion string

const (
	ConclusionPassed    Conclusion = "PASSED"
	ConclusionFailed    Conclusion = "FAILED"
	ConclusionCancelled Conclusion = "CANCELLED"
)

const (
	StepConclusionPassed    StepConclusion = "PASSED"
	StepConclusionFailed    StepConclusion = "FAILED"
	StepConclusionCancelled StepConclusion = "CANCELLED"
	StepConclusionNotRun    StepConclusion = "NOT_RUN"
)

// Node pins a single task to the compiled verification plan. An absent
// node keeps the original ordered, two-step command and its wire digest.
type Node struct {
	NodeID     string                      `json:"nodeId,omitempty"`
	Script     devopsv1.FileSizeParameters `json:"script,omitzero"`
	Task       devopsv1.TaskVersion        `json:"task"`
	PlanDigest string                      `json:"planDigest"`
}

// Steps is bounded and comparable because requests and receipts are replay
// keys. A one-task command has exactly one element on the wire. Its ordinal
// stays the catalog ordinal, independent of its position in this command.
type Steps[T comparable] [2]T

func (s Steps[T]) Len() int {
	var empty T
	if s[1] == empty {
		return 1
	}
	return len(s)
}

func (s Steps[T]) MarshalJSON() ([]byte, error) { return json.Marshal(s[:s.Len()]) }

// Request is the complete, provider-neutral authority an executor needs. It
// contains neither source layout, mutable Pipeline configuration, arbitrary
// argv, environment values, nor a credential.
type Request struct {
	Node                   Node                             `json:"node,omitzero"`
	RunnerSet              string                           `json:"runnerSet,omitempty"`
	TenantID               devopsv1.TenantID                `json:"tenantId"`
	RunID                  devopsv1.ResourceID              `json:"runId"`
	CommandID              string                           `json:"commandId"`
	InputDigest            string                           `json:"inputDigest"`
	SourceArchiveDigest    string                           `json:"sourceArchiveDigest"`
	SourceArchiveBytes     int64                            `json:"sourceArchiveBytes"`
	SourceExpandedBytes    int64                            `json:"sourceExpandedBytes"`
	SourcePathCount        uint64                           `json:"sourcePathCount"`
	PipelineRevisionID     devopsv1.ResourceID              `json:"pipelineRevisionId"`
	PipelineRevisionDigest string                           `json:"pipelineRevisionDigest"`
	VerificationProfile    devopsv1.VerificationProfile     `json:"verificationProfile"`
	ExecutorProfile        devopsv1.ExecutorProfile         `json:"executorProfile"`
	ToolchainImageDigest   string                           `json:"toolchainImageDigest"`
	DependencyEgress       devopsv1.DependencyEgressPolicy  `json:"dependencyEgress"`
	Steps                  Steps[devopsv1.VerificationStep] `json:"steps"`
	Limits                 devopsv1.VerificationLimits      `json:"limits"`
	StartedAt              time.Time                        `json:"startedAt"`
	DeadlineAt             time.Time                        `json:"deadlineAt"`
}

type StepReceipt struct {
	Ordinal    uint32                        `json:"ordinal"`
	Kind       devopsv1.VerificationStepKind `json:"kind"`
	Conclusion StepConclusion                `json:"conclusion"`
}

// Receipt is the normalized terminal evidence returned by an executor.
// Native output, exit text, host paths, container IDs, and runner diagnostics
// are deliberately absent.
type Receipt struct {
	Node                   Node                     `json:"node,omitzero"`
	RunnerProof            RunnerProof              `json:"runnerProof,omitzero"`
	TenantID               devopsv1.TenantID        `json:"tenantId"`
	RunID                  devopsv1.ResourceID      `json:"runId"`
	CommandID              string                   `json:"commandId"`
	InputDigest            string                   `json:"inputDigest"`
	SourceArchiveDigest    string                   `json:"sourceArchiveDigest"`
	PipelineRevisionID     devopsv1.ResourceID      `json:"pipelineRevisionId"`
	PipelineRevisionDigest string                   `json:"pipelineRevisionDigest"`
	ExecutorID             string                   `json:"executorId"`
	ExecutorProfile        devopsv1.ExecutorProfile `json:"executorProfile"`
	ToolchainImageDigest   string                   `json:"toolchainImageDigest"`
	Conclusion             Conclusion               `json:"conclusion"`
	Steps                  Steps[StepReceipt]       `json:"steps"`
	ContentDigest          string                   `json:"contentDigest"`
}

type Submission struct {
	APIVersion string  `json:"apiVersion"`
	Kind       string  `json:"kind"`
	Request    Request `json:"request"`
}

type ReceiptDocument struct {
	APIVersion string  `json:"apiVersion"`
	Kind       string  `json:"kind"`
	Receipt    Receipt `json:"receipt"`
}

// NodeRequests binds one compiled plan to the run's immutable inputs. The
// scheduler still has to verify dependencies and reserve capacity.
func NodeRequests(base Request, graph devopsv1.VerificationGraph) (devopsv1.VerificationPlan, map[string]Request, error) {
	if base.VerificationProfile != devopsv1.VerificationGo126OfflineDAGV1 ||
		base.Node != (Node{}) || base.Steps != (Steps[devopsv1.VerificationStep]{}) {
		return devopsv1.VerificationPlan{}, nil, ErrInvalidRequest
	}
	plan, err := devopsv1.CompileVerificationGraph(graph)
	if err != nil {
		return devopsv1.VerificationPlan{}, nil, errors.Join(ErrInvalidRequest, err)
	}
	commands := make(map[string]Request, len(plan.Graph.Nodes))
	for _, node := range plan.Graph.Nodes {
		command := base
		command.Node = Node{NodeID: node.NodeID, Task: node.Task, PlanDigest: plan.PlanDigest}
		if node.Script != nil {
			command.Node.Script = *node.Script
		}
		command.CommandID += command.Node.suffix()
		steps, ok := command.Node.steps()
		if !ok {
			return devopsv1.VerificationPlan{}, nil, ErrInvalidRequest
		}
		command.Steps = steps
		if err := ValidateRequest(command); err != nil {
			return devopsv1.VerificationPlan{}, nil, err
		}
		commands[node.Key()] = command
	}
	return plan, commands, nil
}

// Key locates the instance within one frozen plan. A task version may
// occur in more than one independently signed command.
func (n Node) Key() string {
	if n.NodeID != "" {
		return n.NodeID
	}
	return n.Task.ID
}

func (n Node) suffix() string {
	if n == (Node{}) {
		return ""
	}
	suffix := ":" + n.Task.ID + ":" + strconv.FormatUint(n.Task.Version, 10)
	if n.NodeID != "" {
		suffix += ":" + n.NodeID
	}
	return suffix
}

func (n Node) steps() (Steps[devopsv1.VerificationStep], bool) {
	if n == (Node{}) {
		return fixedSteps(), true
	}
	if devopsv1.ValidateDigest("node.planDigest", n.PlanDigest) == nil {
		if n.Task == devopsv1.FileSizeTask() && devopsv1.ValidScriptNodeID(n.NodeID) && n.Script.Valid() {
			// Ordinal 3 belongs to the mainline compiler. Ordinals describe
			// closed execution profiles, never instance IDs or execution order.
			step, ok := devopsv1.VerificationStepForKey(n.NodeID)
			return Steps[devopsv1.VerificationStep]{step}, ok
		}
		if n.NodeID != "" || n.Script != (devopsv1.FileSizeParameters{}) {
			return Steps[devopsv1.VerificationStep]{}, false
		}
		for i, task := range devopsv1.SourceTaskVersions() {
			if n.Task == task {
				return Steps[devopsv1.VerificationStep]{fixedSteps()[i]}, true
			}
		}
	}
	return Steps[devopsv1.VerificationStep]{}, false
}

func validCommandID(run devopsv1.ResourceID, command string, node Node) bool {
	prefix := string(run) + ":verify:"
	suffix := node.suffix()
	attemptText := strings.TrimSuffix(strings.TrimPrefix(command, prefix), suffix)
	attempt, err := strconv.ParseUint(attemptText, 10, 64)
	return err == nil && attempt >= 1 && attempt <= 100 &&
		strconv.FormatUint(attempt, 10) == attemptText && command == prefix+attemptText+suffix
}

func ValidateRequest(value Request) error {
	if !devopsv1.ValidPoolNodes(value.TenantID, value.RunnerSet) {
		return ErrInvalidDocument
	}
	var problems []error
	problems = append(problems,
		devopsv1.ValidateID("build.tenantId", string(value.TenantID)),
		devopsv1.ValidatePipelineRunID("build.runId", value.RunID),
		devopsv1.ValidateID("build.commandId", value.CommandID),
		devopsv1.ValidateDigest("build.inputDigest", value.InputDigest),
		devopsv1.ValidateDigest("build.sourceArchiveDigest", value.SourceArchiveDigest),
		devopsv1.ValidateID("build.pipelineRevisionId", string(value.PipelineRevisionID)),
		devopsv1.ValidateDigest("build.pipelineRevisionDigest", value.PipelineRevisionDigest),
		devopsv1.ValidateDigest("build.toolchainImageDigest", value.ToolchainImageDigest),
		validateCanonicalTime("build.startedAt", value.StartedAt),
		validateCanonicalTime("build.deadlineAt", value.DeadlineAt),
	)
	if !validCommandID(value.RunID, value.CommandID, value.Node) {
		problems = append(problems, errors.New("build command identity is invalid"))
	}
	if value.SourceArchiveBytes < 1 ||
		value.SourceArchiveBytes > devopsv1.MaximumSourceArchiveBytes ||
		value.SourceExpandedBytes < 0 ||
		value.SourceExpandedBytes > devopsv1.MaximumSourceExpandedBytes ||
		value.SourcePathCount > devopsv1.MaximumSourcePathCount {
		problems = append(problems, errors.New("build source archive limits are invalid"))
	}
	if !validLowerHexID(string(value.PipelineRevisionID), "pipeline-revision-", 48) {
		problems = append(problems, errors.New("build PipelineRevision identity is invalid"))
	}
	steps, valid := value.Node.steps()
	profile := devopsv1.VerificationGo126OfflineV1
	if value.Node != (Node{}) {
		profile = devopsv1.VerificationGo126OfflineDAGV1
		valid = valid && value.RunnerSet != ""
	}
	if !valid || value.VerificationProfile != profile ||
		value.ExecutorProfile != devopsv1.ExecutorMatrixNativeIsolatedV1 ||
		value.ToolchainImageDigest != devopsv1.Go126OfflineToolchainImageDigest ||
		value.DependencyEgress != devopsv1.DependencyEgressNone ||
		value.Steps != steps || value.Limits != devopsv1.FixedVerificationLimits() {
		problems = append(problems, errors.New("build execution profile is invalid"))
	}
	if value.DeadlineAt.Sub(value.StartedAt) !=
		time.Duration(devopsv1.FixedRunTimeoutSeconds)*time.Second {
		problems = append(problems, errors.New("build execution deadline is invalid"))
	}
	if err := errors.Join(problems...); err != nil {
		return errors.Join(ErrInvalidRequest, err)
	}
	return nil
}

func ValidateReceipt(request Request, value Receipt) error {
	var problems []error
	problems = append(problems,
		ValidateRequest(request),
		validateExecutionReceipt(value),
	)
	if value.Node != request.Node || !devopsv1.PoolAllows(request.RunnerSet, value.ExecutorID) ||
		value.TenantID != request.TenantID || value.RunID != request.RunID ||
		value.CommandID != request.CommandID || value.InputDigest != request.InputDigest ||
		value.SourceArchiveDigest != request.SourceArchiveDigest ||
		value.PipelineRevisionID != request.PipelineRevisionID ||
		value.PipelineRevisionDigest != request.PipelineRevisionDigest ||
		value.ExecutorProfile != request.ExecutorProfile ||
		value.ToolchainImageDigest != request.ToolchainImageDigest {
		problems = append(problems, errors.New("build receipt does not bind its request"))
	}
	if value.RunnerProof != (RunnerProof{}) {
		digest, e := DigestRequest(request)
		if e != nil || request.RunnerSet == "" || digest != value.RunnerProof.RequestDigest {
			problems = append(problems, errors.New("runner proof submission mismatch"))
		}
	}
	for index, step := range value.Steps {
		if step.Ordinal != request.Steps[index].Ordinal || step.Kind != request.Steps[index].Kind {
			problems = append(problems, errors.New("build receipt step identity is invalid"))
			break
		}
	}
	if err := errors.Join(problems...); err != nil {
		return errors.Join(ErrInvalidReceipt, err)
	}
	return nil
}

// ValidateReceiptShape protects the whole-run reporting boundary. Even a
// correctly signed node cannot stand in for the result of both checks.
func ValidateReceiptShape(value Receipt) error {
	if value.Node != (Node{}) {
		return ErrInvalidReceipt
	}
	return validateExecutionReceipt(value)
}

func validateExecutionReceipt(value Receipt) error {
	var problems []error
	problems = append(problems,
		devopsv1.ValidateID("buildReceipt.tenantId", string(value.TenantID)),
		devopsv1.ValidatePipelineRunID("buildReceipt.runId", value.RunID),
		devopsv1.ValidateID("buildReceipt.commandId", value.CommandID),
		devopsv1.ValidateDigest("buildReceipt.inputDigest", value.InputDigest),
		devopsv1.ValidateDigest("buildReceipt.sourceArchiveDigest", value.SourceArchiveDigest),
		devopsv1.ValidateID("buildReceipt.pipelineRevisionId", string(value.PipelineRevisionID)),
		devopsv1.ValidateDigest("buildReceipt.pipelineRevisionDigest", value.PipelineRevisionDigest),
		devopsv1.ValidateID("buildReceipt.executorId", value.ExecutorID),
		devopsv1.ValidateDigest("buildReceipt.toolchainImageDigest", value.ToolchainImageDigest),
		devopsv1.ValidateDigest("buildReceipt.contentDigest", value.ContentDigest),
	)
	if !validCommandID(value.RunID, value.CommandID, value.Node) {
		problems = append(problems, errors.New("build receipt command identity is invalid"))
	}
	if !validLowerHexID(string(value.PipelineRevisionID), "pipeline-revision-", 48) {
		problems = append(problems, errors.New("build receipt PipelineRevision identity is invalid"))
	}
	steps, valid := value.Node.steps()
	if !valid {
		return ErrInvalidReceipt
	}
	for index, step := range value.Steps {
		if step.Ordinal != steps[index].Ordinal || step.Kind != steps[index].Kind {
			problems = append(problems, errors.New("build receipt step identity is invalid"))
			break
		}
	}
	if value.ExecutorProfile != devopsv1.ExecutorMatrixNativeIsolatedV1 ||
		value.ToolchainImageDigest != devopsv1.Go126OfflineToolchainImageDigest ||
		!value.validConclusions() {
		problems = append(problems, errors.New("build receipt execution evidence is invalid"))
	}
	if value.RunnerProof != (RunnerProof{}) && !value.RunnerProof.verifies(value) {
		problems = append(problems, errors.New("pooled runner signature is invalid"))
	}
	if value.ContentDigest != DigestReceipt(value) {
		problems = append(problems, errors.New("build receipt digest is invalid"))
	}
	if err := errors.Join(problems...); err != nil {
		return errors.Join(ErrInvalidReceipt, err)
	}
	return nil
}

func (value Receipt) validConclusions() bool {
	if value.Node == (Node{}) {
		return devopsv1.ValidFixedStepResults(string(value.Conclusion), string(value.Steps[0].Conclusion), string(value.Steps[1].Conclusion))
	}
	switch value.Conclusion {
	case ConclusionPassed, ConclusionFailed, ConclusionCancelled:
		return value.Steps[0].Conclusion == StepConclusion(value.Conclusion) && value.Steps[1] == (StepReceipt{})
	}
	return false
}

func DigestReceipt(value Receipt) string {
	digest := sha256.New()
	writeString(digest, "matrix-devops-build-receipt-v1")
	for _, field := range []string{
		string(value.TenantID), string(value.RunID), value.CommandID,
		value.InputDigest, value.SourceArchiveDigest,
		string(value.PipelineRevisionID), value.PipelineRevisionDigest,
		value.ExecutorID, string(value.ExecutorProfile), value.ToolchainImageDigest,
		string(value.Conclusion),
	} {
		writeString(digest, field)
	}
	if value.Node != (Node{}) {
		writeString(digest, value.Node.PlanDigest)
		writeString(digest, value.Node.Task.ID)
		writeUint64(digest, value.Node.Task.Version)
		if value.Node.NodeID != "" {
			writeString(digest, value.Node.NodeID)
			writeString(digest, value.Node.Script.ScriptDigest)
			writeString(digest, value.Node.Script.FileSet)
			writeUint64(digest, uint64(value.Node.Script.MaxFileKiB))
		}
	}
	for _, step := range value.Steps[:value.Steps.Len()] {
		writeUint64(digest, uint64(step.Ordinal))
		writeString(digest, string(step.Kind))
		writeString(digest, string(step.Conclusion))
	}
	if proof := value.RunnerProof; proof != (RunnerProof{}) {
		writeString(digest, proof.RequestDigest)
		writeUint64(digest, proof.FencingToken)
		writeString(digest, proof.PublicKey)
		writeString(digest, proof.Signature)
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil))
}

// ExecutionID is stable for every retry of one immutable VERIFY command. A
// gateway must still compare the complete Request and reject a changed replay.
func ExecutionID(value Request) (string, error) {
	if err := ValidateRequest(value); err != nil {
		return "", err
	}
	return executionIdentity(value.TenantID, value.Node, value.CommandID, value.InputDigest, value.PipelineRevisionDigest, value.SourceArchiveDigest), nil
}

func executionIdentity(tenant devopsv1.TenantID, node Node, command, input, revision, archive string) string {
	digest := sha256.New()
	if node.NodeID != "" {
		// An instance is unique only within a tenant and a run. Keep its command
		// key across retries so changing parameters conflicts at the spool.
		writeString(digest, "matrix-devops-build-instance-v1")
		writeString(digest, string(tenant))
	} else {
		writeString(digest, "matrix-devops-build-execution-v1")
	}
	for _, field := range []string{command, input, revision, archive} {
		writeString(digest, field)
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil))
}

// DigestRequest binds every field of a valid Request to the canonical v1
// Submission document. Durable adapters use it in addition to ExecutionID,
// whose deliberately smaller identity remains stable across safe retries.
func DigestRequest(value Request) (string, error) {
	document, err := EncodeSubmission(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(document)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func EncodeSubmission(request Request) ([]byte, error) {
	if err := ValidateRequest(request); err != nil {
		return nil, err
	}
	return encodeDocument(Submission{
		APIVersion: APIVersion,
		Kind:       SubmissionKind,
		Request:    request,
	})
}

func DecodeSubmission(content []byte) (Request, error) {
	var document Submission
	if err := decodeDocument(content, &document); err != nil ||
		document.APIVersion != APIVersion || document.Kind != SubmissionKind ||
		ValidateRequest(document.Request) != nil {
		return Request{}, ErrInvalidDocument
	}
	canonical, err := EncodeSubmission(document.Request)
	if err != nil || !bytes.Equal(canonical, content) {
		return Request{}, ErrInvalidDocument
	}
	return document.Request, nil
}

func EncodeReceipt(request Request, receipt Receipt) ([]byte, error) {
	if err := ValidateReceipt(request, receipt); err != nil {
		return nil, err
	}
	return encodeDocument(ReceiptDocument{
		APIVersion: APIVersion,
		Kind:       ReceiptKind,
		Receipt:    receipt,
	})
}

func DecodeReceipt(request Request, content []byte) (Receipt, error) {
	var document ReceiptDocument
	if err := decodeDocument(content, &document); err != nil ||
		document.APIVersion != APIVersion || document.Kind != ReceiptKind ||
		ValidateReceipt(request, document.Receipt) != nil {
		return Receipt{}, ErrInvalidDocument
	}
	canonical, err := EncodeReceipt(request, document.Receipt)
	if err != nil || !bytes.Equal(canonical, content) {
		return Receipt{}, ErrInvalidDocument
	}
	return document.Receipt, nil
}

// WriteSubmission writes an eight-byte big-endian metadata length, one
// canonical Submission document, and exactly the request's archive bytes.
func WriteSubmission(destination io.Writer, request Request, archive io.Reader) error {
	if destination == nil || archive == nil {
		return ErrInvalidSubmission
	}
	metadata, err := EncodeSubmission(request)
	if err != nil {
		return errors.Join(ErrInvalidSubmission, err)
	}
	var header [8]byte
	binary.BigEndian.PutUint64(header[:], uint64(len(metadata)))
	if err := writeAll(destination, header[:]); err != nil {
		return errors.Join(ErrInvalidSubmission, err)
	}
	if err := writeAll(destination, metadata); err != nil {
		return errors.Join(ErrInvalidSubmission, err)
	}
	if err := copyArchive(destination, archive, request); err != nil {
		return errors.Join(ErrInvalidSubmission, err)
	}
	return nil
}

// ReadSubmission validates the frame and archive while streaming the archive
// into caller-owned staging storage. Staging must be discarded on any error.
func ReadSubmission(source io.Reader, archiveDestination io.Writer) (Request, error) {
	if source == nil || archiveDestination == nil {
		return Request{}, ErrInvalidSubmission
	}
	var header [8]byte
	if _, err := io.ReadFull(source, header[:]); err != nil {
		return Request{}, errors.Join(ErrInvalidSubmission, err)
	}
	metadataBytes := binary.BigEndian.Uint64(header[:])
	if metadataBytes == 0 || metadataBytes > MaximumDocumentBytes {
		return Request{}, ErrInvalidSubmission
	}
	metadata := make([]byte, int(metadataBytes))
	if _, err := io.ReadFull(source, metadata); err != nil {
		return Request{}, errors.Join(ErrInvalidSubmission, err)
	}
	request, err := DecodeSubmission(metadata)
	if err != nil {
		return Request{}, errors.Join(ErrInvalidSubmission, err)
	}
	if err := copyArchive(archiveDestination, source, request); err != nil {
		return Request{}, errors.Join(ErrInvalidSubmission, err)
	}
	return request, nil
}

func encodeDocument(value any) ([]byte, error) {
	content, err := json.Marshal(value)
	if err != nil || len(content) == 0 || len(content) > MaximumDocumentBytes {
		return nil, ErrInvalidDocument
	}
	return content, nil
}

func decodeDocument(content []byte, destination any) error {
	if len(content) == 0 || len(content) > MaximumDocumentBytes {
		return ErrInvalidDocument
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return errors.Join(ErrInvalidDocument, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrInvalidDocument
	}
	return nil
}

func copyArchive(destination io.Writer, source io.Reader, request Request) error {
	digest := sha256.New()
	written, err := io.CopyN(
		io.MultiWriter(destination, digest),
		source,
		request.SourceArchiveBytes,
	)
	if err != nil || written != request.SourceArchiveBytes {
		return errors.New("build archive length is invalid")
	}
	var trailing [1]byte
	trailingBytes, trailingErr := source.Read(trailing[:])
	if trailingBytes != 0 || !errors.Is(trailingErr, io.EOF) {
		return errors.New("build archive has trailing content")
	}
	actualDigest := "sha256:" + hex.EncodeToString(digest.Sum(nil))
	if actualDigest != request.SourceArchiveDigest {
		return errors.New("build archive digest is invalid")
	}
	return nil
}

func writeAll(destination io.Writer, content []byte) error {
	for len(content) > 0 {
		written, err := destination.Write(content)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(content) {
			return io.ErrShortWrite
		}
		content = content[written:]
	}
	return nil
}

func fixedSteps() [2]devopsv1.VerificationStep {
	steps := devopsv1.FixedVerificationSteps()
	return [2]devopsv1.VerificationStep{steps[0], steps[1]}
}

func validateCanonicalTime(name string, value time.Time) error {
	if value.IsZero() || value.Location() != time.UTC || value != value.Round(0) ||
		value.Nanosecond()%1_000 != 0 {
		return errors.New(name + " is invalid")
	}
	return nil
}

func validLowerHexID(value, prefix string, digits int) bool {
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+digits {
		return false
	}
	for _, character := range value[len(prefix):] {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func writeString(destination hash.Hash, value string) {
	writeUint64(destination, uint64(len(value)))
	_, _ = destination.Write([]byte(value))
}

func writeUint64(destination hash.Hash, value uint64) {
	var framed [8]byte
	binary.BigEndian.PutUint64(framed[:], value)
	_, _ = destination.Write(framed[:])
}
