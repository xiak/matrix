package devopsbuildv1

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

const (
	ClaimKind          = "BuildClaim"
	AssignmentKind     = "BuildAssignment"
	RenewalRequestKind = "BuildRenewalRequest"
	RenewalKind        = "BuildRenewal"
	CompletionKind     = "BuildCompletion"
)

type AssignmentMode string

const (
	AssignmentExecute AssignmentMode = "EXECUTE"
	AssignmentObserve AssignmentMode = "OBSERVE"
	AssignmentCancel  AssignmentMode = "CANCEL"
)

// Assignment is returned only on the runner listener. Runner identity is
// derived from the mutually authenticated connection and is never supplied
// by this document. Only the first EXECUTE assignment carries archive bytes.
type Assignment struct {
	APIVersion     string         `json:"apiVersion"`
	Kind           string         `json:"kind"`
	Mode           AssignmentMode `json:"mode"`
	ExecutionID    string         `json:"executionId"`
	FencingToken   uint64         `json:"fencingToken"`
	LeaseExpiresAt time.Time      `json:"leaseExpiresAt"`
	Request        Request        `json:"request"`
}

// Claim carries version negotiation only. The runner identity and eligibility
// come from its mutually authenticated connection, not request data.
type Claim struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

type RenewalRequest struct {
	APIVersion   string `json:"apiVersion"`
	Kind         string `json:"kind"`
	ExecutionID  string `json:"executionId"`
	FencingToken uint64 `json:"fencingToken"`
}

type Renewal struct {
	APIVersion            string    `json:"apiVersion"`
	Kind                  string    `json:"kind"`
	ExecutionID           string    `json:"executionId"`
	FencingToken          uint64    `json:"fencingToken"`
	LeaseExpiresAt        time.Time `json:"leaseExpiresAt"`
	CancellationRequested bool      `json:"cancellationRequested"`
}

type Completion struct {
	APIVersion   string  `json:"apiVersion"`
	Kind         string  `json:"kind"`
	ExecutionID  string  `json:"executionId"`
	FencingToken uint64  `json:"fencingToken"`
	Receipt      Receipt `json:"receipt"`
}

func EncodeClaim() ([]byte, error) {
	return encodeDocument(Claim{APIVersion: APIVersion, Kind: ClaimKind})
}

func DecodeClaim(content []byte) error {
	var document Claim
	if err := decodeDocument(content, &document); err != nil ||
		document.APIVersion != APIVersion || document.Kind != ClaimKind {
		return ErrInvalidDocument
	}
	canonical, err := EncodeClaim()
	if err != nil || !bytes.Equal(canonical, content) {
		return ErrInvalidDocument
	}
	return nil
}

func EncodeRenewalRequest(executionID string, fencingToken uint64) ([]byte, error) {
	value := RenewalRequest{
		APIVersion: APIVersion, Kind: RenewalRequestKind,
		ExecutionID: executionID, FencingToken: fencingToken,
	}
	if !validRunnerFence(value.ExecutionID, value.FencingToken) {
		return nil, ErrInvalidDocument
	}
	return encodeDocument(value)
}

func DecodeRenewalRequest(content []byte) (RenewalRequest, error) {
	var document RenewalRequest
	if err := decodeDocument(content, &document); err != nil ||
		document.APIVersion != APIVersion || document.Kind != RenewalRequestKind ||
		!validRunnerFence(document.ExecutionID, document.FencingToken) {
		return RenewalRequest{}, ErrInvalidDocument
	}
	canonical, err := EncodeRenewalRequest(document.ExecutionID, document.FencingToken)
	if err != nil || !bytes.Equal(canonical, content) {
		return RenewalRequest{}, ErrInvalidDocument
	}
	return document, nil
}

func EncodeRenewal(request Request, value Renewal) ([]byte, error) {
	if err := ValidateRenewal(request, value); err != nil {
		return nil, err
	}
	return encodeDocument(value)
}

func DecodeRenewal(request Request, content []byte) (Renewal, error) {
	var document Renewal
	if err := decodeDocument(content, &document); err != nil ||
		ValidateRenewal(request, document) != nil {
		return Renewal{}, ErrInvalidDocument
	}
	canonical, err := EncodeRenewal(request, document)
	if err != nil || !bytes.Equal(canonical, content) {
		return Renewal{}, ErrInvalidDocument
	}
	return document, nil
}

func ValidateRenewal(request Request, value Renewal) error {
	executionID, err := ExecutionID(request)
	if err != nil || value.APIVersion != APIVersion || value.Kind != RenewalKind ||
		value.ExecutionID != executionID ||
		!validRunnerFence(value.ExecutionID, value.FencingToken) ||
		validateCanonicalTime("buildRenewal.leaseExpiresAt", value.LeaseExpiresAt) != nil ||
		!value.LeaseExpiresAt.After(request.StartedAt) ||
		value.LeaseExpiresAt.After(request.DeadlineAt) {
		return ErrInvalidDocument
	}
	return nil
}

func EncodeCompletion(request Request, value Completion) ([]byte, error) {
	if err := ValidateCompletion(request, value); err != nil {
		return nil, err
	}
	return encodeDocument(value)
}

func DecodeCompletion(request Request, content []byte) (Completion, error) {
	var document Completion
	if err := decodeDocument(content, &document); err != nil ||
		ValidateCompletion(request, document) != nil {
		return Completion{}, ErrInvalidDocument
	}
	canonical, err := EncodeCompletion(request, document)
	if err != nil || !bytes.Equal(canonical, content) {
		return Completion{}, ErrInvalidDocument
	}
	return document, nil
}

func ValidateCompletion(request Request, value Completion) error {
	executionID, err := ExecutionID(request)
	if err != nil || value.APIVersion != APIVersion || value.Kind != CompletionKind ||
		value.ExecutionID != executionID ||
		!validRunnerFence(value.ExecutionID, value.FencingToken) ||
		value.Receipt.RunnerProof != (RunnerProof{}) || ValidateReceipt(request, value.Receipt) != nil {
		return ErrInvalidDocument
	}
	return nil
}

// RunnerProof is attached only by the authenticated execution gateway.
// The runner signs its original completion. The gateway additionally binds
// that proof into the persisted receipt digest consumed by later stages.
type RunnerProof struct {
	FencingToken  uint64 `json:"fencingToken"`
	RequestDigest string `json:"requestDigest"`
	PublicKey     string `json:"publicKey"`
	Signature     string `json:"signature"`
}

func runnerKey(der []byte) (any, x509.SignatureAlgorithm, error) {
	if len(der) == 0 || len(der) > 2048 {
		return nil, 0, ErrInvalidDocument
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, 0, ErrInvalidDocument
	}
	switch key.(type) {
	case *ecdsa.PublicKey:
		return key, x509.ECDSAWithSHA256, nil
	case *rsa.PublicKey:
		return key, x509.SHA256WithRSAPSS, nil
	case ed25519.PublicKey:
		return key, x509.PureEd25519, nil
	}
	return nil, 0, ErrInvalidDocument
}

// ValidRunnerKey rejects unsupported public keys before releasing source.
func ValidRunnerKey(der []byte) bool { _, _, err := runnerKey(der); return err == nil }

func (proof RunnerProof) verifies(receipt Receipt) bool {
	if !devopsv1.IsPoolRunner(receipt.ExecutorID) || proof.FencingToken == 0 || proof.FencingToken > devopsv1.MaximumContractInteger ||
		devopsv1.ValidateDigest("requestDigest", proof.RequestDigest) != nil || len(proof.PublicKey) > 2731 || len(proof.Signature) > 1366 || proof.Signature == "" {
		return false
	}
	enc := base64.RawURLEncoding.Strict()
	der, e := enc.DecodeString(proof.PublicKey)
	if e != nil || enc.EncodeToString(der) != proof.PublicKey {
		return false
	}
	key, alg, e := runnerKey(der)
	if e != nil {
		return false
	}
	sig, e := enc.DecodeString(proof.Signature)
	if e != nil || enc.EncodeToString(sig) != proof.Signature {
		return false
	}
	receipt.RunnerProof = RunnerProof{}
	receipt.ContentDigest = DigestReceipt(receipt)
	id := executionIdentity(receipt.TenantID, receipt.Node, receipt.CommandID, receipt.InputDigest, receipt.PipelineRevisionDigest, receipt.SourceArchiveDigest)
	msg, e := completionBytes(proof.RequestDigest, Completion{APIVersion: APIVersion, Kind: CompletionKind, ExecutionID: id, FencingToken: proof.FencingToken, Receipt: receipt})
	if e != nil {
		return false
	}
	cert := x509.Certificate{PublicKey: key}
	return cert.CheckSignature(alg, msg, sig) == nil
}

// AttestReceipt is called with the public key pinned by the gateway when
// the slot acquired this fence. A self-asserted key is never a trust root.
func AttestReceipt(request Request, receipt Receipt, fence uint64, key, signature []byte) (Receipt, error) {
	digest, e := DigestRequest(request)
	if e != nil || request.RunnerSet == "" || receipt.RunnerProof != (RunnerProof{}) || ValidateReceipt(request, receipt) != nil || len(key) > 2048 || len(signature) > 1024 {
		return Receipt{}, ErrInvalidReceipt
	}
	receipt.RunnerProof = RunnerProof{FencingToken: fence, RequestDigest: digest, PublicKey: base64.RawURLEncoding.EncodeToString(key), Signature: base64.RawURLEncoding.EncodeToString(signature)}
	receipt.ContentDigest = DigestReceipt(receipt)
	if ValidateReceipt(request, receipt) != nil {
		return Receipt{}, ErrInvalidReceipt
	}
	return receipt, nil
}

// LogPreview is short lived and has no effect on the archived log progress.
// Like completion, its signature also binds the full original request.
type LogPreview struct {
	FencingToken uint64                          `json:"fencingToken"`
	Sample       devopsv1.VerificationLogPreview `json:"sample"`
}

func NewLogPreview(a Assignment, through int64, text string, now time.Time) (LogPreview, error) {
	q := a.Request
	if ValidateAssignment(a) != nil || a.Mode == AssignmentCancel || q.Node == (Node{}) || q.RunnerSet == "" {
		return LogPreview{}, ErrInvalidDocument
	}
	attempt, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(q.CommandID, string(q.RunID)+":verify:"), q.Node.suffix()), 10, 32)
	if err != nil {
		return LogPreview{}, ErrInvalidDocument
	}
	expires := now.Add(devopsv1.FixedLogPreviewSeconds * time.Second)
	if a.LeaseExpiresAt.Before(expires) {
		expires = a.LeaseExpiresAt
	}
	sample := devopsv1.VerificationLogPreview{Node: devopsv1.VerificationLogNode{Task: q.Steps[0].Kind, NodeID: q.Node.NodeID, Attempt: uint32(attempt)}, ThroughBytes: through, Content: text, ObservedAt: now, ExpiresAt: expires}
	if devopsv1.ValidateVerificationLogPreview(sample) != nil || now.Before(q.StartedAt) {
		return LogPreview{}, ErrInvalidDocument
	}
	return LogPreview{FencingToken: a.FencingToken, Sample: sample}, nil
}

func (p LogPreview) SigningBytes(q Request, runner string) (document, message []byte, err error) {
	digest, err := DigestRequest(q)
	sample := p.Sample
	if err != nil || q.RunnerSet == "" || q.Node == (Node{}) || !devopsv1.PoolAllows(q.RunnerSet, runner) ||
		p.FencingToken == 0 || p.FencingToken > devopsv1.MaximumContractInteger || devopsv1.ValidateVerificationLogPreview(sample) != nil ||
		q.Steps[0].Kind != sample.Node.Task || q.Node.NodeID != sample.Node.NodeID || sample.ObservedAt.Before(q.StartedAt) || sample.ExpiresAt.After(q.DeadlineAt) ||
		q.CommandID != string(q.RunID)+":verify:"+strconv.FormatUint(uint64(sample.Node.Attempt), 10)+q.Node.suffix() {
		return nil, nil, ErrInvalidDocument
	}
	doc, err := encodeDocument(p)
	if err != nil {
		return nil, nil, err
	}
	return doc, append([]byte("matrix-devops-pool-log-preview-v1\x00"+digest+"\x00"+runner+"\x00"), doc...), nil
}

// VerifyLogPreview uses the peer key that owns the current lease.
func VerifyLogPreview(q Request, runner string, key, signature, content []byte) (LogPreview, error) {
	var p LogPreview
	pub, alg, err := runnerKey(key)
	if err != nil || len(signature) == 0 || len(signature) > 1024 || decodeDocument(content, &p) != nil {
		return LogPreview{}, ErrInvalidDocument
	}
	canonical, msg, err := p.SigningBytes(q, runner)
	cert := x509.Certificate{PublicKey: pub}
	if err != nil || !bytes.Equal(canonical, content) || cert.CheckSignature(alg, msg, signature) != nil {
		return LogPreview{}, ErrInvalidDocument
	}
	return p, nil
}

// CompletionSigningBytes binds a pooled runner's terminal evidence to the
// entire immutable submission. ExecutionID alone omits e.g. tenant and slots.
func CompletionSigningBytes(request Request, value Completion) ([]byte, error) {
	digest, err := DigestRequest(request)
	if err != nil || request.RunnerSet == "" || !devopsv1.PoolAllows(request.RunnerSet, value.Receipt.ExecutorID) {
		return nil, ErrInvalidDocument
	}
	if ValidateCompletion(request, value) != nil {
		return nil, ErrInvalidDocument
	}
	return completionBytes(digest, value)
}

func completionBytes(digest string, value Completion) ([]byte, error) {
	doc, err := encodeDocument(value)
	if err != nil {
		return nil, err
	}
	return append([]byte("matrix-devops-pool-completion-v1\x00"+digest+"\x00"), doc...), nil
}

func EncodeAssignment(value Assignment) ([]byte, error) {
	if err := ValidateAssignment(value); err != nil {
		return nil, err
	}
	return encodeDocument(value)
}

func DecodeAssignment(content []byte) (Assignment, error) {
	var document Assignment
	if err := decodeDocument(content, &document); err != nil ||
		ValidateAssignment(document) != nil {
		return Assignment{}, ErrInvalidDocument
	}
	canonical, err := EncodeAssignment(document)
	if err != nil || !bytes.Equal(canonical, content) {
		return Assignment{}, ErrInvalidDocument
	}
	return document, nil
}

func ValidateAssignment(value Assignment) error {
	if value.APIVersion != APIVersion || value.Kind != AssignmentKind ||
		ValidateRequest(value.Request) != nil ||
		value.FencingToken == 0 || value.FencingToken > devopsv1.MaximumContractInteger ||
		validateCanonicalTime("buildAssignment.leaseExpiresAt", value.LeaseExpiresAt) != nil ||
		!value.LeaseExpiresAt.After(value.Request.StartedAt) ||
		value.LeaseExpiresAt.After(value.Request.DeadlineAt) {
		return ErrInvalidDocument
	}
	executionID, err := ExecutionID(value.Request)
	if err != nil || value.ExecutionID != executionID {
		return ErrInvalidDocument
	}
	switch value.Mode {
	case AssignmentExecute:
		if value.FencingToken != 1 && value.Request.RunnerSet == "" {
			return ErrInvalidDocument
		}
	case AssignmentObserve, AssignmentCancel:
		if value.FencingToken < 2 {
			return ErrInvalidDocument
		}
	default:
		return ErrInvalidDocument
	}
	return nil
}

// WriteAssignment frames canonical metadata exactly like a Submission. An
// EXECUTE assignment must provide the bound archive; recovery assignments
// must not provide one.
func WriteAssignment(destination io.Writer, value Assignment, archive io.Reader) error {
	if destination == nil || (value.Mode == AssignmentExecute) != (archive != nil) {
		return ErrInvalidSubmission
	}
	metadata, err := EncodeAssignment(value)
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
	if value.Mode == AssignmentExecute {
		if err := copyArchive(destination, archive, value.Request); err != nil {
			return errors.Join(ErrInvalidSubmission, err)
		}
	}
	return nil
}

// AssignmentDestination binds canonical metadata to caller-owned staging
// before any archive byte is consumed. It must return a writer exactly for an
// EXECUTE assignment and nil for an archive-free recovery assignment.
type AssignmentDestination func(Assignment) (io.Writer, error)

func ReadAssignment(
	source io.Reader,
	destination AssignmentDestination,
) (Assignment, error) {
	if source == nil || destination == nil {
		return Assignment{}, ErrInvalidSubmission
	}
	var header [8]byte
	if _, err := io.ReadFull(source, header[:]); err != nil {
		return Assignment{}, errors.Join(ErrInvalidSubmission, err)
	}
	metadataBytes := binary.BigEndian.Uint64(header[:])
	if metadataBytes == 0 || metadataBytes > MaximumDocumentBytes {
		return Assignment{}, ErrInvalidSubmission
	}
	metadata := make([]byte, int(metadataBytes))
	if _, err := io.ReadFull(source, metadata); err != nil {
		return Assignment{}, errors.Join(ErrInvalidSubmission, err)
	}
	assignment, err := DecodeAssignment(metadata)
	if err != nil {
		return Assignment{}, ErrInvalidSubmission
	}
	archiveDestination, destinationErr := destination(assignment)
	if destinationErr != nil {
		return Assignment{}, errors.Join(ErrInvalidSubmission, destinationErr)
	}
	if (assignment.Mode == AssignmentExecute) != (archiveDestination != nil) {
		return Assignment{}, ErrInvalidSubmission
	}
	if assignment.Mode == AssignmentExecute {
		if err := copyArchive(archiveDestination, source, assignment.Request); err != nil {
			return Assignment{}, errors.Join(ErrInvalidSubmission, err)
		}
		return assignment, nil
	}
	var trailing [1]byte
	read, readErr := source.Read(trailing[:])
	if read != 0 || !errors.Is(readErr, io.EOF) {
		return Assignment{}, ErrInvalidSubmission
	}
	return assignment, nil
}

func validRunnerFence(executionID string, fencingToken uint64) bool {
	return devopsv1.ValidateDigest("executionId", executionID) == nil &&
		fencingToken > 0 && fencingToken <= devopsv1.MaximumContractInteger
}
