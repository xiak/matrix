package usecase

import (
	"context"
	"errors"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/audit"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/domain"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/port"
)

func TestServiceActivationAuditEventIDIsAccountScoped(t *testing.T) {
	first := serviceActivationAuditEventID("account-a", managedservicev1.PostgreSQLServiceID)
	second := serviceActivationAuditEventID("account-b", managedservicev1.PostgreSQLServiceID)
	if first == second || first != serviceActivationAuditEventID("account-a", managedservicev1.PostgreSQLServiceID) {
		t.Fatal("service activation Audit replay identity is not stable and Account-scoped")
	}
}

func TestServiceActivationRetainsRoleSessionActor(t *testing.T) {
	repository := newMemoryRepository()
	service := newTestService(t, repository)
	authorization := testAuthorization()
	authorization.Subject = paasv1.SubjectRef{Type: paasv1.SubjectRole, ID: "activation-role", RoleSession: &paasv1.RoleSessionReference{
		SessionID: "activation-session", SourceUserID: "activation-user",
	}}
	definition, err := service.GetService(context.Background(), authorization, managedservicev1.PostgreSQLServiceID)
	if err != nil {
		t.Fatal(err)
	}
	created, replayed, err := service.ActivateService(context.Background(), ActivateServiceCommand{
		Authorization: authorization, IdempotencyKey: "role-service-activation",
		Request: managedservicev1.ActivateServiceRequest{Service: serviceReference(definition)},
	})
	if err != nil || replayed || created.Service.ID != definition.ID || len(repository.events) != 1 ||
		!repository.events[0].Actor.Equal(authorization.Subject) ||
		repository.events[0].Action != audit.ServiceActivationActivated {
		t.Fatalf("role activation=%#v replayed=%v events=%#v err=%v", created, replayed, repository.events, err)
	}
}

func TestCommandResultsAreAccountAndIdentityScoped(t *testing.T) {
	repository := newMemoryRepository()
	completedAt := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	repository.commandResults = []managedservicev1.CommandResult{{
		Kind: "ManagedServiceCommandResult", IdempotencyKey: "request-quota",
		CommandType: managedservicev1.CommandQuotaActivate,
		InputDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		State:       managedservicev1.CommandSucceeded,
		Target: managedservicev1.CommandTargetReference{
			Kind: managedservicev1.CommandTargetQuotaEntitlement, ID: "quota-one",
		},
		CompletedAt: &completedAt,
	}}
	service := newTestService(t, repository)
	authorization := testAuthorization()
	result, err := service.ListCommandResults(context.Background(), ListCommandResultsQuery{
		Authorization: authorization, CommandType: managedservicev1.CommandQuotaActivate,
	})
	if err != nil || len(result.Items) != 1 || result.Items[0].Target.ID != "quota-one" ||
		len(repository.beginTenants) != 1 || repository.beginTenants[0] != authorization.TenantID {
		t.Fatalf("command results=%#v tenants=%#v err=%v", result, repository.beginTenants, err)
	}
	if _, err := service.ListCommandResults(context.Background(), ListCommandResultsQuery{
		Authorization: authorization, CommandType: managedservicev1.CommandServiceRoleBind,
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("missing command credential error=%v", err)
	}
	serviceIdentity := authorization
	serviceIdentity.Subject = paasv1.SubjectRef{Type: paasv1.SubjectServiceAccount, ID: "service-one"}
	if _, err := service.ListCommandResults(context.Background(), ListCommandResultsQuery{
		Authorization: serviceIdentity, CommandType: managedservicev1.CommandQuotaActivate,
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("service identity command query error=%v", err)
	}
}

func TestWorkloadRoleCommandResultsMapIAMHistory(t *testing.T) {
	repository := newMemoryRepository()
	completedAt := time.Date(2026, 10, 13, 12, 0, 0, 123_000, time.UTC)
	binder := &stubWorkloadRoleBinder{commandResults: iamv1.WorkloadRoleCommandResultList{
		APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleCommandResultList",
		Items: []iamv1.WorkloadRoleCommandResult{{
			APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleCommandResult",
			CommandType: iamv1.WorkloadRoleCommandBind, IdempotencyKey: "bind-command-one",
			RequestDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Workload:      iamv1.ResourceReference{Kind: iamv1.ResourceServiceInstallation, ID: "mysql-primary"},
			BindingID:     "wrb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			CompletedAt:   completedAt,
		}},
	}}
	service, err := NewService(repository, Config{
		Catalog: domain.SupportedCatalog(), Region: testRegion(), WorkloadRoleAuthority: binder,
		WorkloadRoleRuntime: binder, NewQuotaID: func() (string, error) { return "quota-unused", nil },
		NewOperationID: func() (string, error) { return "operation-unused", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.ListCommandResults(context.Background(), ListCommandResultsQuery{
		Authorization: testAuthorization(), Credential: "Bearer current-user",
		CommandType: managedservicev1.CommandServiceRoleBind,
	})
	if err != nil || len(result.Items) != 1 || result.Items[0].Target.ID != "mysql-primary" ||
		result.Items[0].BindingID == nil || string(*result.Items[0].BindingID) != string(binder.commandResults.Items[0].BindingID) ||
		binder.commandResultCalls != 1 || binder.commandResultType != iamv1.WorkloadRoleCommandBind ||
		binder.commandResultCredential != "Bearer current-user" || len(repository.beginTenants) != 0 {
		t.Fatalf("workload Role results=%#v binder=%#v tenants=%#v err=%v", result, binder, repository.beginTenants, err)
	}
}

func TestQuotaActivationEqualReplayAndChangedConflict(t *testing.T) {
	repository := newMemoryRepository()
	service := newTestService(t, repository)
	command := ActivateQuotaCommand{
		Authorization: testAuthorization(), IdempotencyKey: "quota-request-1",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 1,
		},
	}
	if _, _, err := service.ActivateQuota(context.Background(), command); !errors.Is(err, ErrServiceNotActivated) ||
		len(repository.quotas) != 0 || len(repository.events) != 0 {
		t.Fatalf("quota before service activation err=%v quotas=%#v events=%#v", err, repository.quotas, repository.events)
	}
	definition, err := service.GetService(context.Background(), testAuthorization(), managedservicev1.PostgreSQLServiceID)
	if err != nil {
		t.Fatalf("get service definition: %v", err)
	}
	activationCommand := ActivateServiceCommand{
		Authorization: testAuthorization(), IdempotencyKey: "service-request-1",
		Request: managedservicev1.ActivateServiceRequest{Service: serviceReference(definition)},
	}
	activation, replayed, err := service.ActivateService(context.Background(), activationCommand)
	if err != nil || replayed || activation.Service != activationCommand.Request.Service {
		t.Fatalf("activate service=%#v replayed=%v err=%v", activation, replayed, err)
	}
	activationReplay, replayed, err := service.ActivateService(context.Background(), activationCommand)
	if err != nil || !replayed || activationReplay != activation {
		t.Fatalf("service replay=%#v replayed=%v err=%v", activationReplay, replayed, err)
	}
	stale := activationCommand
	stale.IdempotencyKey = "service-request-stale"
	stale.Request.Service.Revision++
	if _, _, err := service.ActivateService(context.Background(), stale); !errors.Is(err, ErrServiceDefinitionConflict) {
		t.Fatalf("stale service activation error=%v", err)
	}
	created, replayed, err := service.ActivateQuota(context.Background(), command)
	if err != nil || replayed {
		t.Fatalf("activate quota = %#v replayed=%v err=%v", created, replayed, err)
	}
	replay, replayed, err := service.ActivateQuota(context.Background(), command)
	if err != nil || !replayed || replay.ID != created.ID {
		t.Fatalf("quota replay = %#v replayed=%v err=%v", replay, replayed, err)
	}
	command.Request.InstanceCount = 2
	if _, _, err := service.ActivateQuota(context.Background(), command); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed replay error=%v", err)
	}
	if len(repository.events) != 2 || repository.events[0].Action != audit.ServiceActivationActivated ||
		repository.events[0].Target.ID != audit.ResourceID(managedservicev1.PostgreSQLServiceID) ||
		repository.events[1].Action != audit.QuotaEntitlementActivated ||
		repository.events[1].Target.ID != audit.ResourceID(created.ID) {
		t.Fatalf("quota Audit events = %#v", repository.events)
	}
}

func TestRetiredServiceRetainsPriorCommitmentsAndRejectsNewOrders(t *testing.T) {
	repository := newMemoryRepository()
	if _, err := NewService(repository, Config{Region: testRegion()}); err == nil {
		t.Fatal("API enabled a catalog without explicit service bindings")
	}
	service := newTestService(t, repository)
	ctx := context.Background()
	definition, err := service.GetService(ctx, testAuthorization(), managedservicev1.PostgreSQLServiceID)
	if err != nil {
		t.Fatal(err)
	}
	activate := ActivateServiceCommand{
		Authorization: testAuthorization(), IdempotencyKey: "activate-before-closure",
		Request: managedservicev1.ActivateServiceRequest{Service: serviceReference(definition)},
	}
	if _, _, err := service.ActivateService(ctx, activate); err != nil {
		t.Fatal(err)
	}
	quota := ActivateQuotaCommand{
		Authorization: testAuthorization(), IdempotencyKey: "quota-before-closure",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 2,
		},
	}
	entitlement, _, err := service.ActivateQuota(ctx, quota)
	if err != nil {
		t.Fatal(err)
	}
	create := CreateInstallationCommand{
		Authorization: testAuthorization(), IdempotencyKey: "install-before-closure",
		Request: managedservicev1.CreateInstallationRequest{
			ID: "retained-postgres", Name: "retained-postgres", OfferingID: domain.PostgreSQLOfferingID,
			QuotaEntitlementID: entitlement.ID, RegionID: "local-primary",
		},
	}
	instance, _, err := service.CreateInstallation(ctx, create)
	if err != nil {
		t.Fatal(err)
	}
	definitions := service.catalog.ListServices()
	for i := range definitions {
		if definitions[i].ID == definition.ID {
			definitions[i].State = managedservicev1.ServiceDefinitionUnavailable
		}
	}
	service.catalog, err = domain.NewCatalog(definitions, service.catalog.List())
	if err != nil {
		t.Fatal(err)
	}
	if offering, err := service.GetOffering(ctx, testAuthorization(), domain.PostgreSQLOfferingID); err != nil ||
		offering.State != managedservicev1.OfferingUnavailable {
		t.Fatalf("retired service still listed for sale: %v %v", offering.State, err)
	}
	if _, replay, err := service.ActivateService(ctx, activate); err != nil || !replay {
		t.Fatalf("prior activation lost: %v", err)
	}
	if value, replay, err := service.ActivateQuota(ctx, quota); err != nil || !replay || value.ID != entitlement.ID {
		t.Fatalf("prior quota lost: %v", err)
	}
	if value, replay, err := service.CreateInstallation(ctx, create); err != nil || !replay || value.ID != instance.ID {
		t.Fatalf("prior installation lost: %v", err)
	}
	activate.IdempotencyKey = "activate-after-closure"
	quota.IdempotencyKey = "quota-after-closure"
	create.IdempotencyKey, create.Request.ID = "order-after-closure", "second-postgres"
	if _, _, err := service.ActivateService(ctx, activate); !errors.Is(err, ErrServiceUnavailable) {
		t.Fatalf("activation after sales closed: %v", err)
	}
	if _, _, err := service.ActivateQuota(ctx, quota); !errors.Is(err, ErrServiceUnavailable) {
		t.Fatalf("purchase after sales closed: %v", err)
	}
	if _, _, err := service.CreateInstallation(ctx, create); !errors.Is(err, ErrServiceUnavailable) {
		t.Fatalf("reservation after sales closed: %v", err)
	}
	if len(repository.events) != 3 {
		t.Fatalf("replays or rejected orders wrote new audit events: %d", len(repository.events))
	}
}

func TestInstallationReservationHonorsQuota(t *testing.T) {
	repository := newMemoryRepository()
	service := newTestService(t, repository)
	seedServiceActivation(t, repository, managedservicev1.PostgreSQLServiceID)
	entitlement, _, err := service.ActivateQuota(context.Background(), ActivateQuotaCommand{
		Authorization: testAuthorization(), IdempotencyKey: "quota-request-2",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 1,
		},
	})
	if err != nil {
		t.Fatalf("activate quota: %v", err)
	}
	create := func(id string) error {
		_, _, createErr := service.CreateInstallation(context.Background(), CreateInstallationCommand{
			Authorization: testAuthorization(), IdempotencyKey: "install-request-" + id,
			Request: managedservicev1.CreateInstallationRequest{
				ID: id, Name: id, OfferingID: domain.PostgreSQLOfferingID,
				QuotaEntitlementID: entitlement.ID, RegionID: "local-primary",
			},
		})
		return createErr
	}
	if err := create("postgres-one"); err != nil {
		t.Fatalf("reserve purchased quota: %v", err)
	}
	if err := create("postgres-two"); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("second reservation error=%v", err)
	}
	if len(repository.events) != 2 || repository.events[1].Action != audit.ServiceInstallationCreated {
		t.Fatalf("transactional Audit events = %#v", repository.events)
	}
}

func TestKibanaDependencyUsesCurrentCredentialAlsoOnEqualReplay(t *testing.T) {
	repository, service, command := kibanaDependencyFixture(t)
	authorizer := &dependencyAuthorizer{authorization: command.Authorization}
	service.authorizer = authorizer
	created, replayed, err := service.CreateInstallation(t.Context(), command)
	if err != nil || replayed || created.Elasticsearch == nil || *created.Elasticsearch != *command.Request.Elasticsearch {
		t.Fatalf("dependency reservation replay=%v err=%v", replayed, err)
	}
	request := authorizer.request
	if request.Credential != command.Credential || request.Action != port.AuthorizeInstallationUse ||
		request.Resource != (port.ResourceReference{Kind: port.ResourceServiceInstallation, ID: "search-one"}) ||
		request.ResourceMode != iamv1.AuthorizationResourceInstance || request.CollectionUsage != "" ||
		request.CorrelationID != command.Authorization.RequestID || !authorizer.bounded {
		t.Fatal("dependency permission was not bound to the current credential and exact instance")
	}
	_, replayed, err = service.CreateInstallation(t.Context(), command)
	if err != nil || !replayed || authorizer.calls != 2 {
		t.Fatal("equal replay skipped current use permission", err)
	}
	beforeEvents, beforeQuota := len(repository.events), repository.quotas["quota-kibana"]
	authorizer.err = port.ErrPermissionDenied
	if _, _, err := service.CreateInstallation(t.Context(), command); !errors.Is(err, port.ErrPermissionDenied) {
		t.Fatal("revoked dependency use permitted replay", err)
	}
	if len(repository.events) != beforeEvents || repository.quotas["quota-kibana"] != beforeQuota {
		t.Fatal("replay changed quota or Audit")
	}
	changed := command
	changed.Request.Elasticsearch = &managedservicev1.ElasticsearchReference{InstallationID: "search-other", ResourceVersion: 3}
	if _, _, err := service.CreateInstallation(t.Context(), changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatal("dependency binding changed under an existing command", err)
	}
}

func TestKibanaDependencyRejectionsHaveNoPartialEffects(t *testing.T) {
	for _, name := range []string{"read only", "wrong account decision", "wrong subject decision", "no authorizer", "no credential", "missing", "stale", "wrong engine", "wrong region", "wrong offering", "terminating"} {
		t.Run(name, func(t *testing.T) {
			repository, service, command := kibanaDependencyFixture(t)
			authorizer := &dependencyAuthorizer{authorization: command.Authorization}
			service.authorizer = authorizer
			dependency := repository.installations["search-one"]
			want := ErrDependencyUnavailable
			switch name {
			case "read only":
				authorizer.err, want = port.ErrPermissionDenied, port.ErrPermissionDenied
			case "wrong account decision":
				authorizer.authorization.TenantID, want = "other-account", port.ErrAuthorizationUnavailable
			case "wrong subject decision":
				authorizer.authorization.Subject.ID, want = "other-user", port.ErrAuthorizationUnavailable
			case "no authorizer":
				service.authorizer, want = nil, port.ErrAuthorizationUnavailable
			case "no credential":
				command.Credential, want = "", port.ErrUnauthenticated
			case "missing":
				delete(repository.installations, "search-one")
			case "stale":
				dependency.ResourceVersion++
			case "wrong engine":
				dependency.EngineVersion = "8.20.0"
			case "wrong region":
				dependency.RegionID = "other-region"
			case "wrong offering":
				dependency.OfferingID = managedservicev1.LogstashOfferingID
			case "terminating":
				dependency.Phase = managedservicev1.InstallationTerminating
			}
			if name != "missing" {
				repository.installations[dependency.ID] = dependency
			}
			beforeQuota, beforeCount := repository.quotas["quota-kibana"], len(repository.installations)
			if _, _, err := service.CreateInstallation(t.Context(), command); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if len(repository.events) != 0 || len(repository.installKeys) != 0 || len(repository.installations) != beforeCount || repository.quotas["quota-kibana"] != beforeQuota {
				t.Fatal("rejected dependency left quota, instance, command or Audit effects")
			}
			for _, tenant := range repository.beginTenants {
				if tenant != command.Authorization.TenantID {
					t.Fatal("dependency read selected another account")
				}
			}
		})
	}
}

func kibanaDependencyFixture(t *testing.T) (*memoryRepository, *Service, CreateInstallationCommand) {
	t.Helper()
	repository := newMemoryRepository()
	service := newTestService(t, repository)
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	endpoint, credential := "http://127.0.0.1:27123", "credential-search-one"
	repository.installations["search-one"] = managedservicev1.ServiceInstallation{
		ID: "search-one", Name: "Search", OfferingID: managedservicev1.ElasticsearchOfferingID,
		EngineVersion: "8.19.23", RegionID: "local-primary", QuotaEntitlementID: "quota-search",
		Phase: managedservicev1.InstallationReady, ResourceVersion: 3, CreatedAt: now, Endpoint: &endpoint, CredentialReference: &credential,
		Operation: managedservicev1.InstallationOperation{ID: "operation-search", Kind: managedservicev1.InstallationOperationProvision, Phase: managedservicev1.InstallationReady, ObservedAt: now},
	}
	repository.quotas["quota-kibana"] = managedservicev1.QuotaEntitlement{ID: "quota-kibana", OfferingID: managedservicev1.KibanaOfferingID,
		QuotaShapeID: "kibana-small", PurchasedCount: 1, ResourceVersion: 1, ActivatedAt: now}
	command := CreateInstallationCommand{Authorization: testAuthorization(), Credential: "Bearer current-user", IdempotencyKey: "create-kibana-one",
		Request: managedservicev1.CreateInstallationRequest{ID: "kibana-one", Name: "Kibana", OfferingID: managedservicev1.KibanaOfferingID,
			QuotaEntitlementID: "quota-kibana", RegionID: "local-primary",
			Elasticsearch: &managedservicev1.ElasticsearchReference{InstallationID: "search-one", ResourceVersion: 3}}}
	return repository, service, command
}

type dependencyAuthorizer struct {
	port.Authorizer
	authorization port.Authorization
	err           error
	request       port.AuthorizationRequest
	calls         int
	bounded       bool
}

func (a *dependencyAuthorizer) Authorize(ctx context.Context, request port.AuthorizationRequest) (port.Authorization, error) {
	a.calls++
	a.request = request
	deadline, ok := ctx.Deadline()
	a.bounded = ok && time.Until(deadline) <= 5*time.Second
	result := a.authorization
	result.RequestID = request.RequestID
	return result, a.err
}

func TestTerminationIsAtomicIdempotentAndBoundToOneInstallation(t *testing.T) {
	repository := newMemoryRepository()
	service := newTestService(t, repository)
	seedServiceActivation(t, repository, managedservicev1.PostgreSQLServiceID)
	authorization := testAuthorization()
	quota, _, err := service.ActivateQuota(context.Background(), ActivateQuotaCommand{
		Authorization: authorization, IdempotencyKey: "quota-termination",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 1,
		},
	})
	if err != nil {
		t.Fatalf("activate quota: %v", err)
	}
	installation, _, err := service.CreateInstallation(context.Background(), CreateInstallationCommand{
		Authorization: authorization, IdempotencyKey: "installation-termination",
		Request: managedservicev1.CreateInstallationRequest{
			ID: "postgres-termination", Name: "Postgres termination",
			OfferingID: domain.PostgreSQLOfferingID, QuotaEntitlementID: quota.ID, RegionID: "local-primary",
		},
	})
	if err != nil {
		t.Fatalf("create installation: %v", err)
	}
	beforeEvents := len(repository.events)
	invalid := TerminateInstallationCommand{
		Authorization: authorization, InstallationID: installation.ID,
		IdempotencyKey: "termination-request",
	}
	if _, _, err := service.TerminateInstallation(context.Background(), invalid); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("pending installation termination error=%v", err)
	}
	if len(repository.events) != beforeEvents || repository.installations[installation.ID].Phase != managedservicev1.InstallationPending {
		t.Fatal("rejected termination partially changed state")
	}

	endpoint, credential := "127.0.0.1:25432", "credential-postgres-termination"
	installation.Phase = managedservicev1.InstallationReady
	installation.Endpoint, installation.CredentialReference = &endpoint, &credential
	installation.ResourceVersion++
	installation.Operation.Phase = managedservicev1.InstallationReady
	repository.installations[installation.ID] = installation

	terminated, replayed, err := service.TerminateInstallation(context.Background(), invalid)
	if err != nil || replayed || terminated.Phase != managedservicev1.InstallationTerminationPending ||
		terminated.Operation.Kind != managedservicev1.InstallationOperationTerminate ||
		terminated.Operation.ID != "operation-two" || terminated.Endpoint == nil || terminated.CredentialReference == nil {
		t.Fatalf("termination=%#v replayed=%v err=%v", terminated, replayed, err)
	}
	if len(repository.events) != beforeEvents+1 ||
		repository.events[len(repository.events)-1].Action != audit.ServiceInstallationTerminationRequested ||
		repository.events[len(repository.events)-1].OperationID != audit.OperationID(terminated.Operation.ID) {
		t.Fatalf("termination Audit events=%#v", repository.events)
	}
	replay, replayed, err := service.TerminateInstallation(context.Background(), invalid)
	if err != nil || !replayed || replay != terminated || len(repository.events) != beforeEvents+1 {
		t.Fatalf("termination replay=%#v replayed=%v err=%v", replay, replayed, err)
	}
	changed := invalid
	changed.InstallationID = "postgres-other"
	if _, _, err := service.TerminateInstallation(context.Background(), changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed termination replay error=%v", err)
	}
	changed = invalid
	changed.IdempotencyKey = "installation-termination"
	if _, _, err := service.TerminateInstallation(context.Background(), changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("cross-operation idempotency reuse error=%v", err)
	}
}

func TestInstallationRejectsUnavailableRegionBeforePersistence(t *testing.T) {
	repository := newMemoryRepository()
	region := testRegion()
	region.State = managedservicev1.RegionStale
	authority := &stubWorkloadRoleBinder{}
	service, err := NewService(repository, Config{
		Catalog: domain.SupportedCatalog(), Region: region,
		WorkloadRoleAuthority: authority, WorkloadRoleRuntime: authority,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	_, _, err = service.CreateInstallation(context.Background(), CreateInstallationCommand{
		Authorization: testAuthorization(), IdempotencyKey: "install-stale-region",
		Request: managedservicev1.CreateInstallationRequest{
			ID: "postgres-stale", Name: "Postgres stale",
			OfferingID:         domain.PostgreSQLOfferingID,
			QuotaEntitlementID: "quota-stale", RegionID: "local-primary",
		},
	})
	if !errors.Is(err, ErrRegionUnavailable) {
		t.Fatalf("stale region error=%v", err)
	}
}

func TestSingleResourceReadsReturnCurrentStateAndNotFound(t *testing.T) {
	repository := newMemoryRepository()
	service := newTestService(t, repository)
	seedServiceActivation(t, repository, managedservicev1.PostgreSQLServiceID)
	authorization := testAuthorization()
	offering, err := service.GetOffering(context.Background(), authorization, domain.PostgreSQLOfferingID)
	if err != nil || offering.ID != domain.PostgreSQLOfferingID {
		t.Fatalf("get offering=%#v err=%v", offering, err)
	}
	region, err := service.GetRegion(context.Background(), authorization, "local-primary")
	if err != nil || region.Profile != managedservicev1.RegionLocalMachine {
		t.Fatalf("get region=%#v err=%v", region, err)
	}
	quota, _, err := service.ActivateQuota(context.Background(), ActivateQuotaCommand{
		Authorization: authorization, IdempotencyKey: "quota-single-read",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 1,
		},
	})
	if err != nil {
		t.Fatalf("activate quota: %v", err)
	}
	readQuota, err := service.GetQuotaEntitlement(context.Background(), authorization, quota.ID)
	if err != nil || readQuota != quota {
		t.Fatalf("get quota=%#v want=%#v err=%v", readQuota, quota, err)
	}
	installation, _, err := service.CreateInstallation(context.Background(), CreateInstallationCommand{
		Authorization: authorization, IdempotencyKey: "installation-single-read",
		Request: managedservicev1.CreateInstallationRequest{
			ID: "postgres-single", Name: "Postgres single",
			OfferingID: domain.PostgreSQLOfferingID, QuotaEntitlementID: quota.ID,
			RegionID: "local-primary",
		},
	})
	if err != nil {
		t.Fatalf("create installation: %v", err)
	}
	readInstallation, err := service.GetServiceInstallation(context.Background(), authorization, installation.ID)
	if err != nil || readInstallation.ID != installation.ID {
		t.Fatalf("get installation=%#v err=%v", readInstallation, err)
	}
	operation, err := service.GetInstallationOperation(context.Background(), authorization, installation.ID)
	if err != nil || operation.ID != installation.Operation.ID {
		t.Fatalf("get operation=%#v err=%v", operation, err)
	}
	if _, err := service.GetQuotaEntitlement(context.Background(), authorization, "quota-absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent quota error=%v", err)
	}
	if _, err := service.GetServiceInstallation(context.Background(), authorization, "postgres-absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent installation error=%v", err)
	}
}

func TestBindServiceRoleUsesVerifiedInstallationAndStableCommandIdentity(t *testing.T) {
	repository := newMemoryRepository()
	binder := &stubWorkloadRoleBinder{}
	service := newTestService(t, repository)
	seedServiceActivation(t, repository, managedservicev1.PostgreSQLServiceID)
	service.workloadRoleAuthority = binder
	service.workloadRoleRuntime = binder
	authorization := testAuthorization()
	quota, _, err := service.ActivateQuota(context.Background(), ActivateQuotaCommand{
		Authorization: authorization, IdempotencyKey: "quota-role-binding",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 1,
		},
	})
	if err != nil {
		t.Fatalf("activate quota: %v", err)
	}
	installation, _, err := service.CreateInstallation(context.Background(), CreateInstallationCommand{
		Authorization: authorization, IdempotencyKey: "installation-role-binding",
		Request: managedservicev1.CreateInstallationRequest{
			ID: "postgres-role-binding", Name: "Postgres role binding",
			OfferingID: domain.PostgreSQLOfferingID, QuotaEntitlementID: quota.ID, RegionID: "local-primary",
		},
	})
	if err != nil {
		t.Fatalf("create installation: %v", err)
	}
	endpoint, credential := "127.0.0.1:25432", "credential-role-binding"
	installation.Phase = managedservicev1.InstallationReady
	installation.Endpoint, installation.CredentialReference = &endpoint, &credential
	installation.ResourceVersion++
	installation.Operation.Phase = managedservicev1.InstallationReady
	repository.installations[installation.ID] = installation
	template := testServiceRoleTemplateReference()
	binder.result = testServiceLinkedRoleAccess(t, authorization.TenantID, installation.ID, template)
	command := BindServiceRoleCommand{
		Authorization: authorization, Credential: "Bearer user-session",
		InstallationID: installation.ID, Request: managedservicev1.BindServiceRoleRequest{Template: template},
		IdempotencyKey: "bind-role-request",
	}
	beginCount := len(repository.beginTenants)
	receipt, err := service.BindServiceRole(context.Background(), command)
	if err != nil || receipt.ServiceInstallationID != installation.ID || receipt.Template != template ||
		receipt.BindingID != binder.result.Bindings[0].ID {
		t.Fatalf("binding receipt=%#v err=%v", receipt, err)
	}
	wantRequestID, requestIDErr := iamv1.WorkloadRoleCommandRequestID(iamv1.WorkloadRoleCommandBind, command.IdempotencyKey)
	if requestIDErr != nil || binder.calls != 1 || binder.idempotencyKey != command.IdempotencyKey ||
		binder.request.Action != port.AuthorizeInstallationRoleBind ||
		binder.request.Resource != (port.ResourceReference{Kind: port.ResourceServiceInstallation, ID: installation.ID}) ||
		binder.request.RequestID != wantRequestID || binder.request.Credential != command.Credential {
		t.Fatalf("binding request=%#v calls=%d", binder.request, binder.calls)
	}
	wantAssumeRequestID := serviceRoleSessionRequestID(binder.result.Bindings[0].ID, command.Authorization.RequestID)
	wantReadRequestID := serviceRoleBusinessReadRequestID(binder.result.Bindings[0].ID, command.Authorization.RequestID)
	if binder.runtimeCalls != 1 || binder.runtimeBindingID != binder.result.Bindings[0].ID ||
		binder.runtimeAssumeRequestID != wantAssumeRequestID || binder.runtimeRequest.RequestID != wantReadRequestID ||
		binder.runtimeRequest.Action != port.AuthorizeInstallationRead || binder.releaseCalls != 1 {
		t.Fatalf("runtime binding=%s assume=%s request=%#v calls=%d releases=%d", binder.runtimeBindingID,
			binder.runtimeAssumeRequestID, binder.runtimeRequest, binder.runtimeCalls, binder.releaseCalls)
	}
	if len(repository.beginTenants) != beginCount+2 || repository.beginTenants[beginCount] != authorization.TenantID ||
		repository.beginTenants[beginCount+1] != authorization.TenantID {
		t.Fatalf("service Role verification reads=%v", repository.beginTenants[beginCount:])
	}
	command.Authorization.RequestID = "request-bind-role-replay"
	if _, err := service.BindServiceRole(context.Background(), command); err != nil ||
		binder.request.RequestID != wantRequestID || binder.idempotencyKey != command.IdempotencyKey ||
		binder.runtimeAssumeRequestID == wantAssumeRequestID {
		t.Fatalf("equal replay did not keep command identity: request=%#v err=%v", binder.request, err)
	}
	binding := binder.result.Bindings[0]
	binder.runtimeAuthorization = port.WorkloadRoleAuthorization{
		TenantID: "organization-other", BindingID: binding.ID, RoleID: binding.RoleID,
		RoleSessionID: "role-session-forged-account", SourceServicePrincipalID: binder.result.Relation.ServicePrincipal.PrincipalID,
		DecisionID: "decision-forged-account", RequestID: "placeholder",
	}
	command.Authorization.RequestID = "request-bind-role-forged-runtime"
	binder.runtimeAuthorization.RequestID = serviceRoleBusinessReadRequestID(binding.ID, command.Authorization.RequestID)
	previousReleases := binder.releaseCalls
	if _, err := service.BindServiceRole(context.Background(), command); !errors.Is(err, port.ErrAuthorizationUnavailable) ||
		binder.releaseCalls != previousReleases+1 {
		t.Fatalf("forged runtime Account was accepted or not released: releases=%d err=%v", binder.releaseCalls, err)
	}
	binder.runtimeAuthorization = port.WorkloadRoleAuthorization{}
	binder.releaseErr = port.ErrAuthorizationUnavailable
	command.Authorization.RequestID = "request-bind-role-release-unavailable"
	previousReleases = binder.releaseCalls
	if _, err := service.BindServiceRole(context.Background(), command); !errors.Is(err, port.ErrAuthorizationUnavailable) ||
		binder.releaseCalls != previousReleases+1 {
		t.Fatalf("failed RoleSession exit was hidden: releases=%d err=%v", binder.releaseCalls, err)
	}
	binder.releaseErr = nil
	before := binder.calls
	command.InstallationID = "postgres-absent"
	if _, err := service.BindServiceRole(context.Background(), command); !errors.Is(err, ErrNotFound) || binder.calls != before {
		t.Fatalf("absent resource reached IAM: calls=%d before=%d err=%v", binder.calls, before, err)
	}
	command.InstallationID = installation.ID
	command.Authorization.Subject.Type = port.SubjectServiceAccount
	if _, err := service.BindServiceRole(context.Background(), command); !errors.Is(err, ErrInvalidArgument) || binder.calls != before {
		t.Fatalf("service subject reached USER consent: calls=%d before=%d err=%v", binder.calls, before, err)
	}
}

func TestUnbindServiceRoleUsesVerifiedInstallationAndStableCommandIdentity(t *testing.T) {
	repository := newMemoryRepository()
	authority := &stubWorkloadRoleBinder{}
	service := newTestService(t, repository)
	seedServiceActivation(t, repository, managedservicev1.PostgreSQLServiceID)
	service.workloadRoleAuthority = authority
	authorization := testAuthorization()
	quota, _, err := service.ActivateQuota(context.Background(), ActivateQuotaCommand{
		Authorization: authorization, IdempotencyKey: "quota-role-unbinding",
		Request: managedservicev1.ActivateQuotaRequest{
			OfferingID: domain.PostgreSQLOfferingID, QuotaShapeID: "pg-small", InstanceCount: 1,
		},
	})
	if err != nil {
		t.Fatalf("activate quota: %v", err)
	}
	installation, _, err := service.CreateInstallation(context.Background(), CreateInstallationCommand{
		Authorization: authorization, IdempotencyKey: "installation-role-unbinding",
		Request: managedservicev1.CreateInstallationRequest{
			ID: "postgres-role-unbinding", Name: "Postgres role unbinding",
			OfferingID: domain.PostgreSQLOfferingID, QuotaEntitlementID: quota.ID, RegionID: "local-primary",
		},
	})
	if err != nil {
		t.Fatalf("create installation: %v", err)
	}
	template := testServiceRoleTemplateReference()
	access := testServiceLinkedRoleAccess(t, authorization.TenantID, installation.ID, template)
	revoked := access.Bindings[0]
	revokedAt := revoked.CreatedAt.Add(time.Second)
	revoked.Status, revoked.ResourceVersion, revoked.UpdatedAt, revoked.RevokedAt =
		iamv1.WorkloadRoleBindingRevoked, 2, revokedAt, &revokedAt
	authority.revokeResult = revoked
	command := UnbindServiceRoleCommand{
		Authorization: authorization, Credential: "Bearer user-session",
		InstallationID: installation.ID, BindingID: revoked.ID,
		Request:        managedservicev1.UnbindServiceRoleRequest{ResourceVersion: 1},
		IdempotencyKey: "unbind-role-request",
	}
	receipt, err := service.UnbindServiceRole(context.Background(), command)
	if err != nil || receipt.ServiceInstallationID != installation.ID || receipt.Template != template ||
		receipt.BindingID != revoked.ID || receipt.RoleID != revoked.RoleID || receipt.Status != iamv1.WorkloadRoleBindingRevoked ||
		receipt.ResourceVersion != 2 || !receipt.RevokedAt.Equal(revokedAt) {
		t.Fatalf("unbinding receipt=%#v err=%v", receipt, err)
	}
	wantRequestID, requestIDErr := iamv1.WorkloadRoleCommandRequestID(iamv1.WorkloadRoleCommandUnbind, command.IdempotencyKey)
	if requestIDErr != nil || authority.revokeCalls != 1 || authority.revokeBindingID != revoked.ID ||
		authority.revokeVersion != 1 || authority.revokeIdempotencyKey != command.IdempotencyKey ||
		authority.revokeRequest.Action != port.AuthorizeInstallationRoleUnbind ||
		authority.revokeRequest.Resource != (port.ResourceReference{Kind: port.ResourceServiceInstallation, ID: installation.ID}) ||
		authority.revokeRequest.RequestID != wantRequestID || authority.revokeRequest.Credential != command.Credential {
		t.Fatalf("unbinding request=%#v calls=%d", authority.revokeRequest, authority.revokeCalls)
	}
	if _, err := service.UnbindServiceRole(context.Background(), command); err != nil ||
		authority.revokeRequest.RequestID != wantRequestID || authority.revokeIdempotencyKey != command.IdempotencyKey {
		t.Fatalf("equal unbinding replay did not keep command identity: request=%#v err=%v", authority.revokeRequest, err)
	}
	before := authority.revokeCalls
	command.InstallationID = "postgres-absent"
	if _, err := service.UnbindServiceRole(context.Background(), command); !errors.Is(err, ErrNotFound) || authority.revokeCalls != before {
		t.Fatalf("absent unbinding resource reached IAM: calls=%d before=%d err=%v", authority.revokeCalls, before, err)
	}
	command.InstallationID = installation.ID
	command.Authorization.Subject.Type = port.SubjectServiceAccount
	if _, err := service.UnbindServiceRole(context.Background(), command); !errors.Is(err, ErrInvalidArgument) || authority.revokeCalls != before {
		t.Fatalf("service subject reached USER unbinding: calls=%d before=%d err=%v", authority.revokeCalls, before, err)
	}
}

func newTestService(t *testing.T, repository Repository) *Service {
	t.Helper()
	var operationSequence atomic.Uint32
	authority := &stubWorkloadRoleBinder{}
	service, err := NewService(repository, Config{
		Catalog: domain.SupportedCatalog(), Region: testRegion(),
		WorkloadRoleAuthority: authority, WorkloadRoleRuntime: authority,
		NewQuotaID: func() (string, error) { return "quota-test", nil },
		NewOperationID: func() (string, error) {
			if operationSequence.Add(1) == 1 {
				return "operation-one", nil
			}
			return "operation-two", nil
		},
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return service
}

func serviceReference(value managedservicev1.ServiceDefinition) managedservicev1.ServiceDefinitionReference {
	return managedservicev1.ServiceDefinitionReference{
		ID: value.ID, Revision: value.Revision, ContentDigest: value.ContentDigest,
	}
}

func seedServiceActivation(t *testing.T, repository *memoryRepository, serviceID string) {
	t.Helper()
	definition, found := domain.SupportedCatalog().ResolveService(serviceID)
	if !found {
		t.Fatalf("test service definition %q is absent", serviceID)
	}
	repository.activations[serviceID] = managedservicev1.ServiceActivation{
		Service: serviceReference(definition), ResourceVersion: 1,
		ActivatedAt: time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
	}
}

type stubWorkloadRoleBinder struct {
	calls                   int
	template                iamv1.ServiceRoleTemplateReference
	idempotencyKey          string
	request                 port.AuthorizationRequest
	result                  iamv1.ServiceLinkedRoleAccess
	revokeCalls             int
	revokeBindingID         iamv1.WorkloadRoleBindingID
	revokeVersion           uint64
	revokeIdempotencyKey    string
	revokeRequest           port.AuthorizationRequest
	revokeResult            iamv1.WorkloadRoleBinding
	commandResultCalls      int
	commandResultType       iamv1.WorkloadRoleCommandType
	commandResultCredential string
	commandResults          iamv1.WorkloadRoleCommandResultList
	commandResultErr        error
	err                     error
	runtimeCalls            int
	runtimeBindingID        iamv1.WorkloadRoleBindingID
	runtimeAssumeRequestID  string
	runtimeRequest          port.WorkloadRoleAuthorizationRequest
	runtimeAuthorization    port.WorkloadRoleAuthorization
	runtimeErr              error
	releaseCalls            int
	releaseErr              error
}

func (binder *stubWorkloadRoleBinder) AssumeWorkloadRole(
	_ context.Context,
	bindingID iamv1.WorkloadRoleBindingID,
	assumeRequestID string,
	request port.WorkloadRoleAuthorizationRequest,
) (port.WorkloadRoleLease, error) {
	binder.runtimeCalls++
	binder.runtimeBindingID, binder.runtimeAssumeRequestID, binder.runtimeRequest = bindingID, assumeRequestID, request
	if binder.runtimeErr != nil {
		return nil, binder.runtimeErr
	}
	authorization := binder.runtimeAuthorization
	if authorization.TenantID == "" && len(binder.result.Bindings) == 1 {
		binding := binder.result.Bindings[0]
		authorization = port.WorkloadRoleAuthorization{
			TenantID: string(binding.AccountID), BindingID: binding.ID, RoleID: binding.RoleID,
			RoleSessionID: "role-session-managedservice", SourceServicePrincipalID: binder.result.Relation.ServicePrincipal.PrincipalID,
			DecisionID: "decision-managedservice-read", RequestID: request.RequestID,
		}
	}
	return &stubWorkloadRoleLease{binder: binder, authorization: authorization}, nil
}

type stubWorkloadRoleLease struct {
	binder        *stubWorkloadRoleBinder
	authorization port.WorkloadRoleAuthorization
}

func (lease *stubWorkloadRoleLease) Authorization() port.WorkloadRoleAuthorization {
	return lease.authorization
}

func (lease *stubWorkloadRoleLease) Release(context.Context) error {
	lease.binder.releaseCalls++
	return lease.binder.releaseErr
}

func (binder *stubWorkloadRoleBinder) BindWorkloadRole(
	_ context.Context,
	template iamv1.ServiceRoleTemplateReference,
	idempotencyKey string,
	request port.AuthorizationRequest,
) (iamv1.ServiceLinkedRoleAccess, error) {
	binder.calls++
	binder.template = template
	binder.idempotencyKey = idempotencyKey
	binder.request = request
	return binder.result, binder.err
}

func (binder *stubWorkloadRoleBinder) RevokeWorkloadRole(
	_ context.Context,
	bindingID iamv1.WorkloadRoleBindingID,
	resourceVersion uint64,
	idempotencyKey string,
	request port.AuthorizationRequest,
) (iamv1.WorkloadRoleBinding, error) {
	binder.revokeCalls++
	binder.revokeBindingID, binder.revokeVersion = bindingID, resourceVersion
	binder.revokeIdempotencyKey, binder.revokeRequest = idempotencyKey, request
	return binder.revokeResult, binder.err
}

func (binder *stubWorkloadRoleBinder) ListWorkloadRoleCommandResults(
	_ context.Context,
	commandType iamv1.WorkloadRoleCommandType,
	credential string,
) (iamv1.WorkloadRoleCommandResultList, error) {
	binder.commandResultCalls++
	binder.commandResultType, binder.commandResultCredential = commandType, credential
	return binder.commandResults, binder.commandResultErr
}

func testServiceRoleTemplateReference() iamv1.ServiceRoleTemplateReference {
	return iamv1.ServiceRoleTemplateReference{
		ID: "managedservice.installation-reader", Version: 1,
		ContentDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
}

func testServiceLinkedRoleAccess(
	t *testing.T,
	accountID string,
	installationID string,
	template iamv1.ServiceRoleTemplateReference,
) iamv1.ServiceLinkedRoleAccess {
	t.Helper()
	createdAt := time.Date(2026, 9, 30, 8, 0, 0, 0, time.UTC)
	policyVersion := iamv1.PolicyVersionReference{
		PolicyID:      "policy-managedservice-reader",
		VersionID:     "version-managedservice-reader",
		ContentDigest: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
	}
	relation := iamv1.ServiceLinkedRole{
		APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRole",
		Role: iamv1.Role{
			APIVersion: iamv1.APIVersion, Kind: "Role", ID: "role-managedservice-reader",
			AccountID: iamv1.AccountID(accountID), Name: "ManagedServiceInstallationReader",
			Description: "Managed service installation reader", Tags: []iamv1.RoleTag{},
			Management: iamv1.RoleServiceLinked, Status: iamv1.RoleActive,
			MaxSessionDurationSeconds: 900, ResourceVersion: 1,
			CurrentTrustVersionID: "trust-managedservice-reader", CreatedAt: createdAt, UpdatedAt: createdAt,
		},
		Template: template,
		ServicePrincipal: iamv1.ServicePrincipalReference{
			InstallationID: "installation-platform", PrincipalID: "service-paas", Purpose: iamv1.ServicePaaS,
		},
		PermissionCeiling: policyVersion,
	}
	binding := iamv1.WorkloadRoleBinding{
		APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleBinding", ID: "binding-managedservice-reader",
		AccountID: relation.Role.AccountID, RoleID: relation.Role.ID, Template: template,
		Workload: iamv1.ResourceReference{Kind: iamv1.ResourceServiceInstallation, ID: installationID},
		Status:   iamv1.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: createdAt, UpdatedAt: createdAt,
	}
	result := iamv1.ServiceLinkedRoleAccess{
		APIVersion: iamv1.APIVersion, Kind: "ServiceLinkedRoleAccess", Relation: relation,
		Bindings: []iamv1.WorkloadRoleBinding{binding},
	}
	if iamv1.ValidateServiceLinkedRoleAccess(result) != nil {
		t.Fatal("test service-linked Role access is invalid")
	}
	return result
}

func testAuthorization() port.Authorization {
	return port.Authorization{
		TenantID: "organization-test", Subject: paasv1.SubjectRef{Type: port.SubjectUser, ID: "principal-test"},
		DecisionID: "decision-test", RequestID: "request-test",
	}
}

func testRegion() managedservicev1.Region {
	inspectedAt := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	return managedservicev1.Region{
		ID: "local-primary", DisplayName: "本机主区域",
		Profile: managedservicev1.RegionLocalMachine,
		State:   managedservicev1.RegionReady, InspectedAt: &inspectedAt,
		Capacity: managedservicev1.RegionCapacity{
			CPUMillicores: 4000, MemoryMiB: 8192, StorageGiB: 100,
		},
	}
}

type memoryRepository struct {
	mu             sync.Mutex
	activations    map[string]managedservicev1.ServiceActivation
	activationKeys map[string]memoryReplay
	quotas         map[string]managedservicev1.QuotaEntitlement
	quotaKeys      map[string]memoryReplay
	installations  map[string]managedservicev1.ServiceInstallation
	installKeys    map[string]memoryReplay
	events         []audit.Event
	commandResults []managedservicev1.CommandResult
	beginTenants   []string
}

type memoryReplay struct {
	id     string
	digest string
	kind   managedservicev1.InstallationOperationKind
}

func newMemoryRepository() *memoryRepository {
	return &memoryRepository{
		activations: map[string]managedservicev1.ServiceActivation{}, activationKeys: map[string]memoryReplay{},
		quotas: map[string]managedservicev1.QuotaEntitlement{}, quotaKeys: map[string]memoryReplay{},
		installations: map[string]managedservicev1.ServiceInstallation{}, installKeys: map[string]memoryReplay{},
	}
}

func (repository *memoryRepository) Begin(
	_ context.Context,
	tenantID string,
	_ TransactionMode,
) (Transaction, error) {
	repository.mu.Lock()
	repository.beginTenants = append(repository.beginTenants, tenantID)
	return &memoryTransaction{
		repository:  repository,
		activations: maps.Clone(repository.activations), activationKeys: maps.Clone(repository.activationKeys),
		quotas: maps.Clone(repository.quotas), quotaKeys: maps.Clone(repository.quotaKeys),
		installations: maps.Clone(repository.installations), installKeys: maps.Clone(repository.installKeys),
		events:         append([]audit.Event(nil), repository.events...),
		commandResults: append([]managedservicev1.CommandResult(nil), repository.commandResults...),
	}, nil
}

type memoryTransaction struct {
	repository     *memoryRepository
	activations    map[string]managedservicev1.ServiceActivation
	activationKeys map[string]memoryReplay
	quotas         map[string]managedservicev1.QuotaEntitlement
	quotaKeys      map[string]memoryReplay
	installations  map[string]managedservicev1.ServiceInstallation
	installKeys    map[string]memoryReplay
	events         []audit.Event
	commandResults []managedservicev1.CommandResult
	closed         bool
}

func (transaction *memoryTransaction) ListCommandResults(
	_ context.Context,
	read CommandResultRead,
) ([]managedservicev1.CommandResult, error) {
	result := make([]managedservicev1.CommandResult, 0)
	for _, item := range transaction.commandResults {
		if item.CommandType == read.CommandType {
			result = append(result, item)
		}
	}
	return result, nil
}

func (transaction *memoryTransaction) ListServiceActivations(context.Context) ([]managedservicev1.ServiceActivation, error) {
	result := make([]managedservicev1.ServiceActivation, 0, len(transaction.activations))
	for _, item := range transaction.activations {
		result = append(result, item)
	}
	return result, nil
}

func (transaction *memoryTransaction) GetServiceActivation(
	_ context.Context,
	serviceID string,
) (managedservicev1.ServiceActivation, error) {
	item, found := transaction.activations[serviceID]
	if !found {
		return managedservicev1.ServiceActivation{}, ErrNotFound
	}
	return item, nil
}

func (transaction *memoryTransaction) FindServiceActivationReplay(
	_ context.Context,
	key string,
) (managedservicev1.ServiceActivation, string, bool, error) {
	replay, found := transaction.activationKeys[key]
	return transaction.activations[replay.id], replay.digest, found, nil
}

func (transaction *memoryTransaction) InsertServiceActivation(
	_ context.Context,
	draft ServiceActivationDraft,
) (managedservicev1.ServiceActivation, error) {
	if _, found := transaction.activations[draft.Service.ID]; found {
		return managedservicev1.ServiceActivation{}, ErrAlreadyExists
	}
	item := managedservicev1.ServiceActivation{
		Service: draft.Service, ResourceVersion: 1,
		ActivatedAt: time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
	}
	transaction.activations[item.Service.ID] = item
	transaction.activationKeys[draft.IdempotencyKey] = memoryReplay{id: item.Service.ID, digest: draft.RequestDigest}
	return item, nil
}

func (transaction *memoryTransaction) ListQuotaEntitlements(context.Context) ([]managedservicev1.QuotaEntitlement, error) {
	result := make([]managedservicev1.QuotaEntitlement, 0, len(transaction.quotas))
	for _, item := range transaction.quotas {
		result = append(result, item)
	}
	return result, nil
}

func (transaction *memoryTransaction) GetQuotaEntitlement(
	_ context.Context,
	id string,
) (managedservicev1.QuotaEntitlement, error) {
	item, found := transaction.quotas[id]
	if !found {
		return managedservicev1.QuotaEntitlement{}, ErrNotFound
	}
	return item, nil
}

func (transaction *memoryTransaction) ListServiceInstallations(context.Context) ([]managedservicev1.ServiceInstallation, error) {
	result := make([]managedservicev1.ServiceInstallation, 0, len(transaction.installations))
	for _, item := range transaction.installations {
		result = append(result, item)
	}
	return result, nil
}

func (transaction *memoryTransaction) GetServiceInstallation(
	_ context.Context,
	id string,
) (managedservicev1.ServiceInstallation, error) {
	item, found := transaction.installations[id]
	if !found {
		return managedservicev1.ServiceInstallation{}, ErrNotFound
	}
	return item, nil
}

func (transaction *memoryTransaction) FindQuotaReplay(
	_ context.Context,
	key string,
) (managedservicev1.QuotaEntitlement, string, bool, error) {
	replay, found := transaction.quotaKeys[key]
	return transaction.quotas[replay.id], replay.digest, found, nil
}

func (transaction *memoryTransaction) InsertQuotaEntitlement(
	_ context.Context,
	draft QuotaDraft,
) (managedservicev1.QuotaEntitlement, error) {
	item := managedservicev1.QuotaEntitlement{
		ID: draft.ID, OfferingID: draft.OfferingID, QuotaShapeID: draft.QuotaShapeID,
		PurchasedCount: draft.PurchasedCount, ResourceVersion: 1,
		ActivatedAt: time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
	}
	transaction.quotas[item.ID] = item
	transaction.quotaKeys[draft.IdempotencyKey] = memoryReplay{id: item.ID, digest: draft.RequestDigest}
	return item, nil
}

func (transaction *memoryTransaction) FindInstallationReplay(
	_ context.Context,
	key string,
) (managedservicev1.ServiceInstallation, string, bool, error) {
	replay, found := transaction.installKeys[key]
	if replay.kind != managedservicev1.InstallationOperationProvision {
		return transaction.installations[replay.id], "", found, nil
	}
	return transaction.installations[replay.id], replay.digest, found, nil
}

func (transaction *memoryTransaction) FindTerminationReplay(
	_ context.Context,
	key string,
) (managedservicev1.ServiceInstallation, string, bool, error) {
	replay, found := transaction.installKeys[key]
	if replay.kind != managedservicev1.InstallationOperationTerminate {
		return transaction.installations[replay.id], "", found, nil
	}
	return transaction.installations[replay.id], replay.digest, found, nil
}

func (transaction *memoryTransaction) GetQuotaEntitlementForUpdate(
	_ context.Context,
	id string,
) (managedservicev1.QuotaEntitlement, error) {
	item, found := transaction.quotas[id]
	if !found {
		return managedservicev1.QuotaEntitlement{}, ErrNotFound
	}
	return item, nil
}

func (transaction *memoryTransaction) ReserveInstallation(
	_ context.Context,
	draft InstallationDraft,
	expectedQuotaVersion uint64,
) (managedservicev1.ServiceInstallation, error) {
	if _, found := transaction.installations[draft.ID]; found {
		return managedservicev1.ServiceInstallation{}, ErrAlreadyExists
	}
	quota := transaction.quotas[draft.QuotaEntitlementID]
	if quota.ResourceVersion != expectedQuotaVersion ||
		quota.PurchasedCount <= quota.ReservedCount+quota.ConsumedCount {
		return managedservicev1.ServiceInstallation{}, ErrQuotaExhausted
	}
	quota.ReservedCount++
	quota.ResourceVersion++
	transaction.quotas[quota.ID] = quota
	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	item := managedservicev1.ServiceInstallation{
		ID: draft.ID, Name: draft.Name, OfferingID: draft.OfferingID,
		EngineVersion: draft.EngineVersion, QuotaEntitlementID: draft.QuotaEntitlementID,
		RegionID: draft.RegionID, Phase: managedservicev1.InstallationPending,
		Elasticsearch:   draft.Elasticsearch,
		ResourceVersion: 1, CreatedAt: now,
		Operation: managedservicev1.InstallationOperation{
			ID: draft.OperationID, Kind: managedservicev1.InstallationOperationProvision,
			Phase: managedservicev1.InstallationPending, ObservedAt: now,
		},
	}
	transaction.installations[item.ID] = item
	transaction.installKeys[draft.IdempotencyKey] = memoryReplay{
		id: item.ID, digest: draft.RequestDigest, kind: managedservicev1.InstallationOperationProvision,
	}
	return item, nil
}

func (transaction *memoryTransaction) StartTermination(
	_ context.Context,
	draft TerminationDraft,
) (managedservicev1.ServiceInstallation, error) {
	item, found := transaction.installations[draft.InstallationID]
	if !found {
		return managedservicev1.ServiceInstallation{}, ErrNotFound
	}
	if item.Phase != managedservicev1.InstallationReady &&
		item.Phase != managedservicev1.InstallationTerminationFailed &&
		item.Phase != managedservicev1.InstallationRollbackFailed {
		return managedservicev1.ServiceInstallation{}, ErrInvalidState
	}
	item.Phase = managedservicev1.InstallationTerminationPending
	item.ResourceVersion++
	item.Operation = managedservicev1.InstallationOperation{
		ID: draft.OperationID, Kind: managedservicev1.InstallationOperationTerminate,
		Phase:      managedservicev1.InstallationPending,
		ObservedAt: time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
	}
	transaction.installations[item.ID] = item
	transaction.installKeys[draft.IdempotencyKey] = memoryReplay{
		id: item.ID, digest: draft.RequestDigest, kind: managedservicev1.InstallationOperationTerminate,
	}
	return item, nil
}

func (transaction *memoryTransaction) AppendAuditEvent(_ context.Context, event audit.Event) error {
	if err := audit.ValidateEvent(event); err != nil {
		return err
	}
	transaction.events = append(transaction.events, event)
	return nil
}

func (transaction *memoryTransaction) Commit(context.Context) error {
	if transaction.closed {
		return errors.New("transaction already closed")
	}
	transaction.repository.activations = transaction.activations
	transaction.repository.activationKeys = transaction.activationKeys
	transaction.repository.quotas = transaction.quotas
	transaction.repository.quotaKeys = transaction.quotaKeys
	transaction.repository.installations = transaction.installations
	transaction.repository.installKeys = transaction.installKeys
	transaction.repository.events = transaction.events
	transaction.closed = true
	transaction.repository.mu.Unlock()
	return nil
}

func (transaction *memoryTransaction) Rollback(context.Context) error {
	if transaction.closed {
		return nil
	}
	transaction.closed = true
	transaction.repository.mu.Unlock()
	return nil
}
