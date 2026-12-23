package auditlog

import (
	"context"
	"errors"
	"sync"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
)

var (
	ErrInvalidArgument      = errors.New("Audit argument is invalid")
	ErrUnauthenticated      = errors.New("Audit authentication failed")
	ErrForbidden            = errors.New("Audit authorization denied")
	ErrConflict             = errors.New("Audit state conflicts with the request")
	ErrUnavailable          = errors.New("Audit authority is unavailable")
	ErrRetryableTransaction = errors.New("Audit transaction is retryable")
)

type Config struct {
	InstallationID         string
	CursorKey              []byte
	MaxTransactionAttempts int
	NewID                  func(prefix string) (string, error)
}

type IAM interface {
	ResolveAuditProducer(context.Context, iamv1.Secret, iamv1.ResolveAuditProducerRequest) (iamv1.AuditProducerAuthorization, error)
	Authorize(
		context.Context,
		iamv1.Secret,
		iamv1.AuthorizationRequest,
	) (iamv1.AuthorizationDecision, error)
	AuthorizeAccessKey(
		context.Context,
		iamv1.AccessKeyAuthorizationRequest,
	) (iamv1.AccessKeyAuthorization, error)
	VerifyInstallation(
		context.Context,
		iamv1.Secret,
		iamv1.AuthorizationRequest,
	) (iamv1.AuthorizationDecision, error)
}

type AccessKeyIAM interface {
	AuthorizeAccessKey(context.Context, iamv1.AccessKeyAuthorizationRequest) (iamv1.AccessKeyAuthorization, error)
}

type Repository interface {
	WithinTransaction(
		context.Context,
		func(context.Context, Transaction) error,
	) error
}

type Transaction interface {
	TransactionTime(context.Context) (time.Time, error)
	LockEvent(context.Context, auditv1.Source, auditv1.EventID) error
	LookupRecord(context.Context, auditv1.Source, auditv1.EventID) (StoredRecord, bool, error)
	LockChainHead(context.Context, authority.ChainID) (authority.Checkpoint, time.Time, error)
	AppendRecord(context.Context, AppendMutation) (auditv1.IngestionOutcome, error)
	ReadRecords(context.Context, RecordQuery) ([]RecordQueryRow, error)
	ReadCheckpoint(context.Context, authority.ChainID, uint64) (authority.Checkpoint, bool, error)
	ReadChain(context.Context, authority.ChainID, uint64, int) ([]auditv1.AuditRecord, error)
	LookupPaaSOperationRecord(
		context.Context,
		authority.ChainID,
		auditv1.OperationID,
	) (auditv1.AuditRecord, bool, error)
	Readiness(context.Context) (ReadinessSnapshot, error)
}

type StoredRecord struct {
	Record auditv1.AuditRecord
	Replay authority.ReplayState
}

type AppendMutation struct {
	Record auditv1.AuditRecord
	Fact   authority.CanonicalFact
}

type RecordQuery struct {
	Timeline       bool
	Forward        bool
	AfterSequence  uint64
	ChainID        authority.ChainID
	BeforeSequence uint64
	Limit          int
	From           *time.Time
	To             *time.Time
	Action         auditv1.Action
	Actor          *auditv1.ActorReference
}

// A directory read retains the scoped position of an unreadable payload so it
// can count it and page past it. Integrity verification reads the full chain.
type RecordQueryRow struct {
	Sequence uint64
	Record   *auditv1.AuditRecord
}

type ReadinessSnapshot struct {
	Ready         bool
	SchemaVersion uint64
	CheckedAt     time.Time
}

type Service struct {
	mu         sync.Mutex
	writers    map[authority.ChainID]*chainWriters
	repository Repository
	iam        IAM
	config     Config
	cursors    authority.CursorCodec
}
