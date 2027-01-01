package applicationlifecycle

import (
	"context"
	"errors"
	"time"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/domain"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/audit"
)

var (
	ErrDeliveryAbsent               = errors.New("no operation for the exact authorized delivery intent")
	ErrDeliveryUnconfirmed          = errors.New("delivery result requires lookup by original intent")
	ErrSalesClosed                  = errors.New("product sales closed")
	ErrNotFound                     = errors.New("application lifecycle resource not found")
	ErrInvalidArgument              = errors.New("application lifecycle request is invalid")
	ErrAlreadyExists                = errors.New("application lifecycle resource already exists")
	ErrResourceVersionConflict      = errors.New("Deployment resource version conflict")
	ErrIdempotencyConflict          = errors.New("application lifecycle idempotency conflict")
	ErrNoDesiredChange              = errors.New("requested desired state is unchanged")
	ErrOperationInProgress          = errors.New("Deployment has an operation in progress")
	ErrRetryableTransaction         = errors.New("application lifecycle transaction must be retried")
	ErrAuthorizationSnapshotChanged = errors.New("application authorization snapshot changed")
)

type SubmitCommand struct {
	Authorization           port.Authorization
	DeploymentID            paasv1.ResourceID
	Name                    string
	Spec                    paasv1.DeploymentSpec
	ExpectedResourceVersion uint64
	IdempotencyKey          string
}

type ReleaseArtifactCommand struct {
	Authorization           port.Authorization
	RevisionAuthorization   port.Authorization
	DeploymentID            paasv1.ResourceID
	ExpectedResourceVersion uint64
	IdempotencyKey          string
	Request                 paasv1.ReleaseArtifactRequest
}

type RollbackCommand struct {
	Authorization           port.Authorization
	DeploymentID            paasv1.ResourceID
	SourceGeneration        uint64
	ExpectedResourceVersion uint64
	IdempotencyKey          string
}

type CreateApplicationCommand struct {
	Authorization  port.Authorization
	Request        paasv1.CreateApplicationRequest
	IdempotencyKey string
}

type SetApplicationLabelCommand struct {
	Authorization           port.Authorization
	ApplicationID           paasv1.ResourceID
	LabelKey                string
	Value                   string
	ExpectedResourceVersion uint64
	IdempotencyKey          string
}

type DeleteApplicationLabelCommand struct {
	Authorization           port.Authorization
	ApplicationID           paasv1.ResourceID
	LabelKey                string
	ExpectedResourceVersion uint64
	IdempotencyKey          string
}

type CreateConfigurationCommand struct {
	Authorization  port.Authorization
	Request        paasv1.CreateConfigurationRequest
	IdempotencyKey string
}

type CreateConfigurationRevisionCommand struct {
	Authorization  port.Authorization
	Request        paasv1.CreateConfigurationRevisionRequest
	IdempotencyKey string
}

type CreateApplicationRevisionCommand struct {
	Authorization  port.Authorization
	Request        paasv1.CreateApplicationRevisionRequest
	IdempotencyKey string
}

type Result struct {
	Deployment paasv1.Deployment
	Generation paasv1.DeploymentGeneration
	Operation  paasv1.Operation
	Replayed   bool
}

type Submission struct {
	ExpectedResourceVersion uint64
	Deployment              paasv1.Deployment
	Generation              paasv1.DeploymentGeneration
	Operation               paasv1.Operation
	AuditEvent              audit.Event
}

type ResourceSubmission struct {
	Operation  paasv1.Operation
	AuditEvent audit.Event
}

type ApplicationLabelSubmission struct {
	Application             paasv1.Application
	Operation               paasv1.Operation
	AuditEvent              audit.Event
	ExpectedResourceVersion uint64
}

type ApplicationLabelResult struct {
	Operation       paasv1.Operation
	ResourceVersion uint64
	Replayed        bool
}

// ApplicationAuthorizationSnapshot contains only the persisted facts needed
// to authorize one read. It is never returned to a caller as the resource.
type ApplicationAuthorizationSnapshot struct {
	ID              paasv1.ResourceID
	ResourceVersion uint64
	Labels          map[string]string
}

// ApplicationDirectorySnapshot is the exact product-owned candidate window
// presented to IAM. HasMore is based on the next persisted candidate, not the
// number of candidates that IAM later allows.
type ApplicationDirectorySnapshot struct {
	Candidates []ApplicationAuthorizationSnapshot
	HasMore    bool
}

type ReadApplicationDirectoryCommand struct {
	Subject   port.AuthorizationSubjectContext
	Snapshot  ApplicationDirectorySnapshot
	Decisions port.AuthorizationBatch
}

type Transaction interface {
	TransactionTime(context.Context) (time.Time, error)
	FindOperationByFingerprint(
		context.Context,
		string,
	) (paasv1.Operation, bool, error)
	LoadDeployment(
		context.Context,
		paasv1.ResourceID,
	) (paasv1.Deployment, bool, error)
	ListDeployments(
		context.Context,
		paasv1.ResourceID,
		int,
	) ([]paasv1.Deployment, paasv1.ResourceID, error)
	LoadDeploymentWatch(context.Context, paasv1.ResourceID) (domain.DeploymentWatch, error)
	LoadDeploymentRuntime(
		context.Context,
		paasv1.ResourceID,
	) (paasv1.DeploymentRuntimeSnapshot, bool, error)
	LoadApplication(context.Context, paasv1.ResourceID) (paasv1.Application, bool, error)
	ListApplicationsAfter(context.Context, paasv1.ResourceID, int) ([]paasv1.Application, error)
	LoadApplications(context.Context, []paasv1.ResourceID) ([]paasv1.Application, error)
	LoadApplicationForUpdate(context.Context, paasv1.ResourceID) (paasv1.Application, bool, error)
	LoadConfiguration(context.Context, paasv1.ResourceID) (paasv1.Configuration, bool, error)
	LoadConfigurationRevision(
		context.Context,
		paasv1.ResourceID,
	) (paasv1.ConfigurationRevision, bool, error)
	LoadApplicationRevision(
		context.Context,
		paasv1.ResourceID,
	) (paasv1.ApplicationRevision, error)
	ValidateConfigurationBindings(
		context.Context,
		paasv1.DeploymentSpec,
		paasv1.ResourceID,
	) error
	LoadPlacementPolicy(
		context.Context,
		paasv1.ResourceID,
	) (paasv1.PlacementPolicy, error)
	LoadAcceptedGeneration(
		context.Context,
		paasv1.ResourceID,
		uint64,
	) (paasv1.DeploymentGeneration, error)
	LoadGenerationByOperation(
		context.Context,
		paasv1.OperationID,
	) (paasv1.DeploymentGeneration, error)
	LoadOperation(context.Context, paasv1.OperationID) (paasv1.Operation, bool, error)
	CreateApplication(context.Context, paasv1.Application, ResourceSubmission) error
	UpdateApplicationLabel(context.Context, ApplicationLabelSubmission) error
	CreateConfiguration(context.Context, paasv1.Configuration, ResourceSubmission) error
	CreateConfigurationRevision(
		context.Context,
		paasv1.ConfigurationRevision,
		ResourceSubmission,
	) error
	CreateApplicationRevision(
		context.Context,
		paasv1.ApplicationRevision,
		ResourceSubmission,
	) error
	SubmitDeployment(context.Context, Submission) error
}

type Repository interface {
	WithinTransaction(
		context.Context,
		paasv1.TenantID,
		func(context.Context, Transaction) error,
	) error
	WithinReadOnlyTransaction(
		context.Context,
		paasv1.TenantID,
		func(context.Context, Transaction) error,
	) error
}

type Config struct {
	SalesClosed            bool
	MaxTransactionAttempts int
}

type Usecase struct {
	repository Repository
	config     Config
}
