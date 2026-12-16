package reconcileinstallation

import (
	"context"
	"errors"
	"time"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/domain"
)

var ErrQueueUnavailable = errors.New("managed-service installation queue is unavailable")

type WorkItem struct {
	TenantID     string
	WorkerID     string
	OperationID  string
	Installation managedservicev1.ServiceInstallation
	QuotaShapeID string
	FencingToken uint64
	Attempt      uint32
	Kind         managedservicev1.InstallationOperationKind
}

type Queue interface {
	Claim(context.Context, string, time.Duration) (WorkItem, bool, error)
	CompleteProvision(context.Context, WorkItem, managedserviceadapterv1.ProvisionResult) error
	CompleteTermination(context.Context, WorkItem) error
	Retry(context.Context, WorkItem, time.Duration) error
	Fail(context.Context, WorkItem, string) error
	FailCleanup(context.Context, WorkItem, string) error
}

type Config struct {
	Catalog         domain.Catalog
	LeaseDuration   time.Duration
	EffectTimeout   time.Duration
	RetryBackoff    time.Duration
	MaximumAttempts uint32
}

type Service struct {
	queue           Queue
	provisioner     managedserviceadapterv1.Provisioner
	catalog         domain.Catalog
	leaseDuration   time.Duration
	effectTimeout   time.Duration
	retryBackoff    time.Duration
	maximumAttempts uint32
}

func NewService(queue Queue, provisioner managedserviceadapterv1.Provisioner, config Config) (*Service, error) {
	if queue == nil || provisioner == nil {
		return nil, errors.New("managed-service reconciler dependencies are required")
	}
	if !config.Catalog.Bound() {
		return nil, errors.New("an installed managed-service catalog is required")
	}
	if config.LeaseDuration == 0 {
		config.LeaseDuration = 3 * time.Minute
	}
	if config.EffectTimeout == 0 {
		config.EffectTimeout = 2 * time.Minute
	}
	if config.RetryBackoff == 0 {
		config.RetryBackoff = 2 * time.Second
	}
	if config.MaximumAttempts == 0 {
		config.MaximumAttempts = 10
	}
	if config.LeaseDuration < time.Second || config.LeaseDuration > 5*time.Minute ||
		config.EffectTimeout < time.Second || config.EffectTimeout > 5*time.Minute ||
		config.EffectTimeout > config.LeaseDuration ||
		config.RetryBackoff < time.Second || config.RetryBackoff > time.Minute ||
		config.MaximumAttempts < 1 || config.MaximumAttempts > 100 {
		return nil, errors.New("managed-service reconciler configuration is invalid")
	}
	return &Service{
		queue: queue, provisioner: provisioner, catalog: config.Catalog,
		leaseDuration: config.LeaseDuration, effectTimeout: config.EffectTimeout,
		retryBackoff: config.RetryBackoff, maximumAttempts: config.MaximumAttempts,
	}, nil
}

func (service *Service) ProcessNext(ctx context.Context, workerID string) (bool, error) {
	if ctx == nil || managedservicev1.ValidateID("workerId", workerID) != nil {
		return false, ErrQueueUnavailable
	}
	if service.catalog.Empty() {
		return false, nil
	}
	// Start before Claim so transport/lock delay consumes, rather than extends,
	// the authority's lease. Provision and compensation share this deadline;
	// a stale attempt must not acquire a new destructive-effect budget.
	ctx, cancelClaim := context.WithTimeout(ctx, service.leaseDuration)
	defer cancelClaim()
	claimDeadline, _ := ctx.Deadline()
	expired := func() bool {
		// Timer delivery can lag the absolute deadline on a busy process.
		return ctx.Err() != nil || !time.Now().Before(claimDeadline)
	}
	work, found, err := service.queue.Claim(ctx, workerID, service.leaseDuration)
	if err != nil || !found {
		return found, err
	}
	if expired() {
		return true, ErrQueueUnavailable
	}
	offering, shape, resolved := service.catalog.ResolveInstalled(
		work.Installation.OfferingID,
		work.QuotaShapeID,
	)
	if !resolved || offering.EngineVersion != work.Installation.EngineVersion ||
		work.Installation.RegionID != "local-primary" {
		if work.Kind == managedservicev1.InstallationOperationTerminate {
			return true, service.queue.Fail(ctx, work, "INSTALLATION_PROFILE_INVALID")
		}
		if failErr := service.queue.FailCleanup(ctx, work, "INSTALLATION_PROFILE_INVALID"); failErr != nil {
			return true, failErr
		}
		return true, nil
	}
	var dependency *managedserviceadapterv1.ElasticsearchDependency
	if reference := work.Installation.Elasticsearch; reference != nil {
		dependency = &managedserviceadapterv1.ElasticsearchDependency{
			InstallationID: reference.InstallationID, ResourceVersion: reference.ResourceVersion,
			EngineVersion: work.Installation.EngineVersion, RegionID: work.Installation.RegionID,
		}
	}
	effectContext, cancel := context.WithTimeout(ctx, service.effectTimeout)
	if work.Kind == managedservicev1.InstallationOperationTerminate {
		effectErr := service.provisioner.Delete(effectContext, managedserviceadapterv1.DeprovisionRequest{
			TenantID: work.TenantID, InstallationID: work.Installation.ID,
			OperationID: work.OperationID, OfferingID: offering.ID,
			EngineVersion: offering.EngineVersion, RegionID: work.Installation.RegionID,
			Elasticsearch: dependency,
		})
		cancel()
		if expired() {
			return true, ErrQueueUnavailable
		}
		if effectErr == nil {
			return true, service.queue.CompleteTermination(ctx, work)
		}
		if work.Attempt >= service.maximumAttempts {
			return true, service.queue.Fail(ctx, work, "PROVIDER_TERMINATION_FAILED")
		}
		return true, service.queue.Retry(ctx, work, service.retryBackoff)
	}
	if work.Kind != managedservicev1.InstallationOperationProvision {
		cancel()
		return true, service.queue.FailCleanup(ctx, work, "OPERATION_KIND_INVALID")
	}
	result, effectErr := service.provisioner.Ensure(effectContext, managedserviceadapterv1.ProvisionRequest{
		TenantID: work.TenantID, InstallationID: work.Installation.ID,
		OperationID: work.OperationID, OfferingID: offering.ID,
		EngineVersion: offering.EngineVersion, RegionID: work.Installation.RegionID,
		QuotaShape: shape, Elasticsearch: dependency,
	})
	cancel()
	if expired() {
		return true, ErrQueueUnavailable
	}
	if effectErr == nil {
		if err := service.queue.CompleteProvision(ctx, work, result); err != nil {
			return true, err
		}
		return true, nil
	}
	if work.Attempt >= service.maximumAttempts {
		cleanupContext, cleanupCancel := context.WithTimeout(ctx, service.effectTimeout)
		cleanupErr := service.provisioner.Delete(cleanupContext, managedserviceadapterv1.DeprovisionRequest{
			TenantID: work.TenantID, InstallationID: work.Installation.ID,
			OperationID: work.OperationID, OfferingID: offering.ID,
			EngineVersion: offering.EngineVersion, RegionID: work.Installation.RegionID,
			Elasticsearch: dependency,
		})
		cleanupCancel()
		if expired() {
			return true, ErrQueueUnavailable
		}
		if cleanupErr != nil {
			return true, service.queue.FailCleanup(ctx, work, "PROVIDER_CLEANUP_FAILED")
		}
		return true, service.queue.Fail(ctx, work, "PROVIDER_PROVISIONING_FAILED")
	}
	if err := service.queue.Retry(ctx, work, service.retryBackoff); err != nil {
		return true, err
	}
	return true, nil
}

func (service *Service) Ready(ctx context.Context) error {
	if ctx == nil {
		return errors.New("managed-service reconciler readiness context is required")
	}
	return service.provisioner.Ready(ctx)
}
