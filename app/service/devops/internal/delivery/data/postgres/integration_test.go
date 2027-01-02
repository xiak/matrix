package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
	devopspostgres "github.com/xiak/matrix/app/service/devops/internal/delivery/data/postgres"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcecredentialfile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/auditdispatch"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/buildexecution"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/checkreporting"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceingress"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceobservation"
	devopsmigration "github.com/xiak/matrix/app/service/devops/migration"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

const integrationDSNEnvironment = "MATRIX_DEVOPS_POSTGRES_TEST_DSN"

func TestPostgresConfigurationJourneyAndAuthority(t *testing.T) {
	adminDSN := os.Getenv(integrationDSNEnvironment)
	if adminDSN == "" {
		t.Skipf("set %s to a clean disposable PostgreSQL 18 database", integrationDSNEnvironment)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	adminConfig, err := pgx.ParseConfig(adminDSN)
	if err != nil || !strings.HasPrefix(adminConfig.Database, "matrix_devops_") {
		t.Fatal("DevOps integration database configuration is unsafe")
	}
	admin, err := pgx.ConnectConfig(ctx, adminConfig)
	if err != nil {
		t.Fatal("connect DevOps integration database")
	}
	defer admin.Close(context.Background())
	var clean bool
	if err := admin.QueryRow(ctx, `SELECT to_regnamespace('delivery') IS NULL AND NOT EXISTS (
		SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN (
			'matrix_devops_api_login', 'matrix_devops_check_reporter_login',
			'matrix_devops_worker_login',
			'matrix_devops_source_fetcher_login',
			'matrix_devops_source_observer_login'
		)
	)`).Scan(&clean); err != nil || !clean {
		t.Fatal("DevOps integration database is not clean")
	}

	apiDSN := runtimeDSN(t, adminDSN, "matrix_devops_api_login", "mxp1.devops-api-000000000000000000000000000000")
	checkReporterDSN := runtimeDSN(t, adminDSN, "matrix_devops_check_reporter_login", "mxp1.devops-check-reporter-000000000000000000000")
	workerDSN := runtimeDSN(t, adminDSN, "matrix_devops_worker_login", "mxp1.devops-worker-0000000000000000000000000000")
	sourceFetcherDSN := runtimeDSN(t, adminDSN, "matrix_devops_source_fetcher_login", "mxp1.devops-source-fetcher-000000000000000000000")
	sourceObserverDSN := runtimeDSN(t, adminDSN, "matrix_devops_source_observer_login", "mxp1.devops-source-observer-0000000000000000000")
	for attempt := 1; attempt <= 2; attempt++ {
		if err := devopsmigration.Apply(ctx, adminDSN, apiDSN, checkReporterDSN, sourceFetcherDSN, sourceObserverDSN, workerDSN); err != nil {
			t.Fatalf("apply DevOps migration attempt %d: %v", attempt, err)
		}
	}
	if err := devopsmigration.VerifyInstalled(ctx, adminDSN, apiDSN, checkReporterDSN, sourceFetcherDSN, sourceObserverDSN, workerDSN); err != nil {
		t.Fatalf("verify DevOps migration: %v", err)
	}
	// Background logins may not grant themselves build or publication rights. Test the installed
	// verifier against real permission drift in a rollback-only transaction.
	for _, change := range []string{
		"GRANT EXECUTE ON FUNCTION delivery.verification_turn(jsonb,jsonb,jsonb,text) TO matrix_devops_api",
		"GRANT EXECUTE ON FUNCTION delivery.approve_verification_node(jsonb,bigint,bigint,bigint,jsonb) TO matrix_devops_worker",
		"GRANT UPDATE (verification_nodes) ON delivery.pipeline_run_tasks TO matrix_devops_worker",
		"GRANT SELECT (proof) ON delivery.hosting_observations TO matrix_devops_worker",
		"GRANT UPDATE (document) ON delivery.plan_policy_revisions TO matrix_devops_api",
		"GRANT UPDATE (document) ON delivery.team_task_revisions TO matrix_devops_api",
		"GRANT SELECT (document) ON delivery.team_task_revisions TO matrix_devops_worker",
		"GRANT UPDATE (document) ON delivery.workflow_definitions TO matrix_devops_api",
		"GRANT UPDATE (document) ON delivery.development_tasks TO matrix_devops_api",
		"GRANT SELECT (document) ON delivery.development_tasks TO matrix_devops_worker",
		"ALTER TABLE delivery.development_tasks NO FORCE ROW LEVEL SECURITY",
		"ALTER TABLE delivery.development_plans NO FORCE ROW LEVEL SECURITY",
		"GRANT UPDATE (command) ON delivery.development_plans TO matrix_devops_api",
		"GRANT SELECT (evidence) ON delivery.development_merges TO matrix_devops_worker",
		"GRANT DELETE ON delivery.development_merges TO matrix_devops_api",
		"GRANT UPDATE (document) ON delivery.development_tests TO matrix_devops_api",
		"GRANT SELECT ON delivery.development_tests TO matrix_devops_worker",
		"GRANT SELECT (document) ON delivery.workflow_definitions TO matrix_devops_worker",
		"GRANT DELETE ON delivery.workflow_node_events TO matrix_devops_api",
		"GRANT SELECT (document) ON delivery.workflow_instances TO matrix_devops_worker",
		"ALTER TABLE delivery.workflow_instances NO FORCE ROW LEVEL SECURITY",
		"ALTER POLICY tenant_isolation ON delivery.workflow_node_events WITH CHECK (true)",
		"ALTER TABLE delivery.workflow_definitions DISABLE TRIGGER workflow_definition",
		"ALTER TABLE delivery.workflow_definitions NO FORCE ROW LEVEL SECURITY",
		"ALTER POLICY tenant_isolation ON delivery.workflow_definitions WITH CHECK (true)",
		"GRANT UPDATE (document) ON delivery.release_template_revisions TO matrix_devops_api",
		"GRANT SELECT (document) ON delivery.release_template_revisions TO matrix_devops_worker",
		"GRANT UPDATE (proof) ON delivery.hosting_observations TO matrix_devops_api",
		"GRANT UPDATE (hosting_binding) ON delivery.delivery_executors TO matrix_devops_source_fetcher",
		"REVOKE UPDATE (hosting_target) ON delivery.delivery_executors FROM matrix_devops_api",
		"REVOKE INSERT ON delivery.hosting_observations FROM matrix_devops_api",
		"CREATE POLICY accidental_access ON delivery.hosting_observations USING (true)",
		"ALTER POLICY tenant_isolation ON delivery.hosting_observations WITH CHECK (true)",
		"GRANT UPDATE (build_claim) ON delivery.delivery_executors TO matrix_devops_worker",
		"GRANT UPDATE (build_receipt) ON delivery.delivery_executors TO matrix_devops_check_reporter",
		"REVOKE UPDATE (build_receipt) ON delivery.delivery_executors FROM matrix_devops_api",
		"GRANT UPDATE (publication_write) ON delivery.delivery_executors TO matrix_devops_source_observer",
		"GRANT UPDATE (publication_read) ON delivery.delivery_executors TO matrix_devops_source_fetcher",
		"REVOKE UPDATE (publication_write) ON delivery.delivery_executors FROM matrix_devops_api",
		"REVOKE UPDATE (publication_read) ON delivery.delivery_executors FROM matrix_devops_api",
	} {
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, change); err != nil {
			t.Fatal(err)
		}
		verifyErr := devopsmigration.Verify(ctx, tx)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if verifyErr == nil {
			t.Fatal("accepted invalid delivery authority", change)
		}
	}
	if err := devopsmigration.Verify(ctx, admin); err != nil {
		t.Fatal("authority drift test must leave the original permissions in place", err)
	}
	pool, err := pgxpool.New(ctx, apiDSN)
	if err != nil {
		t.Fatal("open DevOps API pool")
	}
	defer pool.Close()
	repository, err := devopspostgres.NewControlPlaneRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	sourceFetcherPool, err := pgxpool.New(ctx, sourceFetcherDSN)
	if err != nil {
		t.Fatal("connect DevOps source fetcher pool")
	}
	defer sourceFetcherPool.Close()
	sourceFetcher, err := devopspostgres.NewSourceAcquisitionRepository(sourceFetcherPool)
	if err != nil {
		t.Fatal(err)
	}
	workerPool, err := pgxpool.New(ctx, workerDSN)
	if err != nil {
		t.Fatal("connect DevOps worker pool")
	}
	defer workerPool.Close()
	checkReporterPool, err := pgxpool.New(ctx, checkReporterDSN)
	if err != nil {
		t.Fatal("connect DevOps check reporter pool")
	}
	defer checkReporterPool.Close()
	checkRepository, err := devopspostgres.NewCheckReportingRepository(checkReporterPool)
	if err != nil {
		t.Fatal(err)
	}
	assertCheckReporterAuthorityAndHeartbeat(t, ctx, checkReporterPool, checkRepository)
	assertSourceFetcherAuthorityAndHeartbeat(
		t, ctx, sourceFetcherPool, sourceFetcher, repository,
	)
	usecase, err := pipelineconfiguration.NewUsecase(repository, pipelineconfiguration.Config{MaxTransactionAttempts: 5})
	if err != nil {
		t.Fatal(err)
	}
	runController, err := runcontrol.NewService(repository, runcontrol.Config{MaxTransactionAttempts: 5})
	if err != nil {
		t.Fatal(err)
	}

	projectID := devopsv1.ResourceID("project-integration")
	projectRequest := devopsv1.CreateDevOpsProjectRequest{ID: projectID, Name: "project-integration"}
	project, err := usecase.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{
		Authorization: auth(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectID),
		Request:       projectRequest, IdempotencyKey: "create-project-integration",
	})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}

	connectionID := devopsv1.ResourceID("connection-integration")
	connectionSpec := devopsv1.SourceConnectionSpec{
		AdapterID: "source-adapter-gitea-v1", EndpointOrigin: "https://gitea.example.com",
		WebhookSecretRef: "secret-webhook-v1", FetchCredentialRef: "secret-fetch-v1", ReportCredentialRef: "secret-report-v1",
	}
	connection, err := usecase.CreateSourceConnection(ctx, pipelineconfiguration.CreateSourceConnectionCommand{
		Authorization:  auth(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, connectionID),
		Request:        devopsv1.CreateSourceConnectionRequest{ID: connectionID, Name: "connection-integration", Spec: connectionSpec},
		IdempotencyKey: "create-connection-integration",
	})
	if err != nil {
		t.Fatalf("create source connection: %v", err)
	}
	rotated := connectionSpec
	rotated.WebhookSecretRef, rotated.FetchCredentialRef, rotated.ReportCredentialRef = "secret-webhook-v2", "secret-fetch-v2", "secret-report-v2"
	if _, err := usecase.UpdateSourceConnection(ctx, pipelineconfiguration.UpdateSourceConnectionCommand{
		Authorization:      auth(iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, connectionID),
		SourceConnectionID: connectionID, ExpectedResourceVersion: connection.Value.Metadata.ResourceVersion,
		Request: devopsv1.UpdateSourceConnectionRequest{Spec: rotated}, IdempotencyKey: "rotate-connection-integration",
	}); err != nil {
		t.Fatalf("update source connection: %v", err)
	}

	bindingOne := bindingRequest("binding-integration-one", projectID, connectionID, "matrix/service")
	bindingOne.Spec.ExternalRepositoryID = "42"
	bindingOneResult, err := usecase.CreateRepositoryBinding(ctx, pipelineconfiguration.CreateRepositoryBindingCommand{
		Authorization: auth(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, bindingOne.ID),
		Request:       bindingOne, IdempotencyKey: "create-binding-integration-one",
	})
	if err != nil {
		t.Fatalf("create first repository binding: %v", err)
	}
	bindingTwo := bindingRequest("binding-integration-two", projectID, connectionID, "matrix/other")
	if _, err := usecase.CreateRepositoryBinding(ctx, pipelineconfiguration.CreateRepositoryBindingCommand{
		Authorization: auth(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, bindingTwo.ID),
		Request:       bindingTwo, IdempotencyKey: "create-binding-integration-two",
	}); err != nil {
		t.Fatalf("create second repository binding: %v", err)
	}

	pipelineID := devopsv1.ResourceID("pipeline-integration")
	pipelineRequest := devopsv1.CreatePipelineRequest{ID: pipelineID, Name: "pipeline-integration", ProjectID: projectID, Draft: draft(bindingOne.ID)}
	pipeline, err := usecase.CreatePipeline(ctx, pipelineconfiguration.CreatePipelineCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineCreate, iamv1.ResourcePipeline, pipelineID),
		Request:       pipelineRequest, IdempotencyKey: "create-pipeline-integration",
	})
	if err != nil {
		t.Fatalf("create Pipeline: %v", err)
	}
	firstActivation, err := usecase.ActivatePipeline(ctx, pipelineconfiguration.ActivatePipelineCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID, ExpectedResourceVersion: pipeline.Value.Metadata.ResourceVersion,
		IdempotencyKey: "activate-pipeline-integration-one",
	})
	if err != nil {
		t.Fatalf("activate first Pipeline revision: %v", err)
	}

	updatedBindingSpec := bindingOne.Spec
	updatedBindingSpec.TrustedDefaultBranch = "release"
	updatedBinding, err := usecase.UpdateRepositoryBinding(ctx, pipelineconfiguration.UpdateRepositoryBindingCommand{
		Authorization:       auth(iamv1.ActionDevOpsRepositoryBindingUpdate, iamv1.ResourceRepositoryBinding, bindingOne.ID),
		RepositoryBindingID: bindingOne.ID, ExpectedResourceVersion: bindingOneResult.Value.Metadata.ResourceVersion,
		Request: devopsv1.UpdateRepositoryBindingRequest{Spec: updatedBindingSpec}, IdempotencyKey: "update-binding-integration",
	})
	if err != nil {
		t.Fatalf("update repository binding: %v", err)
	}
	secondActivation, err := usecase.ActivatePipeline(ctx, pipelineconfiguration.ActivatePipelineCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID, ExpectedResourceVersion: firstActivation.Value.Pipeline.Metadata.ResourceVersion,
		IdempotencyKey: "activate-pipeline-integration-two",
	})
	if err != nil {
		t.Fatalf("activate changed binding snapshot: %v", err)
	}
	if firstActivation.Value.Revision.Spec.RepositoryBindingDigest == secondActivation.Value.Revision.Spec.RepositoryBindingDigest {
		t.Fatal("binding update retargeted instead of creating a new snapshot")
	}

	duplicateBinding := bindingRequest("binding-integration-duplicate", projectID, connectionID, "matrix/duplicate")
	duplicateBinding.Spec.ExternalRepositoryID = updatedBinding.Value.Spec.ExternalRepositoryID
	if _, err := usecase.CreateRepositoryBinding(ctx, pipelineconfiguration.CreateRepositoryBindingCommand{
		Authorization: auth(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, duplicateBinding.ID),
		Request:       duplicateBinding, IdempotencyKey: "create-binding-integration-duplicate",
	}); !errors.Is(err, pipelineconfiguration.ErrAlreadyExists) {
		t.Fatalf("duplicate source repository mapping error=%v", err)
	}

	secondaryPipelineID := devopsv1.ResourceID("pipeline-integration-secondary")
	secondaryPipeline, err := usecase.CreatePipeline(ctx, pipelineconfiguration.CreatePipelineCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineCreate, iamv1.ResourcePipeline, secondaryPipelineID),
		Request: devopsv1.CreatePipelineRequest{
			ID: secondaryPipelineID, Name: "pipeline-integration-secondary",
			ProjectID: projectID, Draft: draft(bindingOne.ID),
		},
		IdempotencyKey: "create-pipeline-integration-secondary",
	})
	if err != nil {
		t.Fatalf("create secondary Pipeline: %v", err)
	}
	if _, err := usecase.ActivatePipeline(ctx, pipelineconfiguration.ActivatePipelineCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, secondaryPipelineID),
		PipelineID:    secondaryPipelineID, ExpectedResourceVersion: secondaryPipeline.Value.Metadata.ResourceVersion,
		IdempotencyKey: "activate-pipeline-integration-secondary",
	}); err != nil {
		t.Fatalf("activate secondary Pipeline: %v", err)
	}

	observedConnectionVersion := assertSourceObservationPersistenceAndFencing(
		t, ctx, admin, sourceObserverDSN, pool, repository, usecase,
		connectionID, []devopsv1.ResourceID{bindingOne.ID, bindingTwo.ID}, connectionSpec,
	)
	ingressConnection, found, err := repository.ReadSourceConnection(
		ctx, devopsv1.ResourceScope{TenantID: "tenant-one"}, connectionID,
	)
	if err != nil || !found ||
		ingressConnection.Metadata.ResourceVersion != observedConnectionVersion ||
		ingressConnection.Spec.WebhookSecretRef != rotated.WebhookSecretRef ||
		ingressConnection.Status.Health != devopsv1.SourceConnectionReady {
		t.Fatalf("read endpoint-bound SourceConnection=%#v found=%t err=%v", ingressConnection, found, err)
	}
	if _, found, err := repository.ReadSourceConnection(
		ctx, devopsv1.ResourceScope{TenantID: "tenant-other"}, connectionID,
	); err != nil || found {
		t.Fatalf("cross-tenant source ingress read found=%t err=%v", found, err)
	}
	admissionUsecase, err := runadmission.NewUsecase(
		repository,
		runadmission.Config{MaxTransactionAttempts: 5},
	)
	if err != nil {
		t.Fatal(err)
	}
	secretRoot := t.TempDir()
	if err := os.Chmod(secretRoot, 0700); err != nil {
		t.Fatal(err)
	}
	secretDirectory, err := sourcecredential.DirectoryName(
		sourcecredential.PurposeWebhook,
		devopsv1.ResourceScope{TenantID: "tenant-one"}, rotated.WebhookSecretRef,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(secretRoot, secretDirectory), 0o700); err != nil {
		t.Fatal(err)
	}
	webhookSecret := []byte("integration-webhook-secret-000000001")
	material, err := sourcecredential.NewMaterial(
		sourcecredential.PurposeWebhook, webhookSecret, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	materialBytes, err := sourcecredential.Encode(sourcecredential.PurposeWebhook, material)
	material.Clear()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(materialBytes)
	if err := os.WriteFile(
		filepath.Join(secretRoot, secretDirectory, sourcecredential.MaterialFilename),
		materialBytes, 0o600,
	); err != nil {
		t.Fatal(err)
	}
	secretResolver, err := sourcecredentialfile.NewResolver(
		sourcecredential.PurposeWebhook, secretRoot,
	)
	if err != nil {
		t.Fatal(err)
	}
	ingressUsecase, err := sourceingress.NewUsecase(
		repository, secretResolver, admissionUsecase, gitea.NewAdapter(),
	)
	if err != nil {
		t.Fatal(err)
	}
	firstAdmissionCommand := signedGiteaIngressCommand(webhookSecret, false)
	firstAdmission, err := ingressUsecase.Receive(ctx, firstAdmissionCommand)
	if err != nil || firstAdmission.Replayed || len(firstAdmission.Admission.Runs) != 2 {
		t.Fatalf("admit first source event=%#v err=%v", firstAdmission, err)
	}
	if firstAdmission.Admission.Runs[0].PipelineID != pipelineID ||
		firstAdmission.Admission.Runs[1].PipelineID != secondaryPipelineID {
		t.Fatalf("persisted run fan-out=%#v", firstAdmission.Admission.Runs)
	}
	equalReplay, err := ingressUsecase.Receive(ctx, firstAdmissionCommand)
	if err != nil || !equalReplay.Replayed ||
		equalReplay.Admission.Event != firstAdmission.Admission.Event ||
		len(equalReplay.Admission.Runs) != len(firstAdmission.Admission.Runs) {
		t.Fatalf("equal source replay=%#v err=%v", equalReplay, err)
	}
	changedReplay := signedGiteaIngressCommand(webhookSecret, true)
	if _, err := ingressUsecase.Receive(ctx, changedReplay); !errors.Is(err, runadmission.ErrReplayConflict) {
		t.Fatalf("changed source replay error=%v", err)
	}

	push := sourceingress.MainlineEvent{Scope: ingressConnection.Metadata.Scope, ConnectionID: connectionID, Version: observedConnectionVersion,
		RepositoryID: updatedBinding.Value.Spec.ExternalRepositoryID, DeliveryID: "523e4567-e89b-42d3-a456-426614174000",
		PayloadDigest: domain.ContentDigest([]byte("push")), Signal: domain.MainlineSignal{Commit: strings.Repeat("c", 40), Base: strings.Repeat("f", 40), Branch: updatedBinding.Value.Spec.TrustedDefaultBranch}}
	for range 2 {
		if err := repository.RecordMainline(ctx, push); err != nil {
			t.Fatalf("idempotent push %v", err)
		}
	}
	wrong := push
	wrong.PayloadDigest = domain.ContentDigest([]byte("different"))
	if err := repository.RecordMainline(ctx, wrong); !errors.Is(err, runadmission.ErrReplayConflict) {
		t.Fatalf("changed push %v", err)
	}
	wrong = push
	wrong.Scope.TenantID = "tenant-other"
	if err := repository.RecordMainline(ctx, wrong); !errors.Is(err, sourceingress.ErrPrecondition) {
		t.Fatalf("cross-tenant push %v", err)
	}
	ledger := mainline.Ledger{Store: repository}
	primaryPublic, primaryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, secondaryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("console executor assignment lifecycle", func(t *testing.T) {
		key := secondaryKey
		h := domain.ExecutorHeartbeat{Profile: domain.ExecutorProfile{ID: "slot-one", Scope: push.Scope, PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Source: ingressConnection.Spec, Binding: updatedBinding.Value.Spec, RegistryPin: domain.ContentDigest([]byte("registry")), Repository: "team/orders", Target: domain.DeliveryTarget{Application: "orders", Deployment: "live", Component: "api", Generation: 1, Version: 3}}}
		observe := auth(iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, connectionID)
		discover := auth(iamv1.ActionDevOpsSourceConnectionRead, iamv1.ResourceSourceConnection, connectionID)
		access := auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, secondaryPipelineID)
		offer := domain.CapacityObservation{Capacity: domain.Capacity{Scope: push.Scope, Connection: connectionID, PublicKey: h.Profile.PublicKey,
			Source: h.Profile.Source, RegistryPin: h.Profile.RegistryPin, ArtifactRepositories: []string{"team/orders", "team/dispatch"}, Repositories: []devopsv1.RepositoryBindingSpec{h.Profile.Binding}, Hosting: true},
			ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
		offer.Signature = hex.EncodeToString(ed25519.Sign(key, offer.SigningBytes()))
		catalog, err := ledger.Capacities(ctx, observe, connectionID, &offer)
		if err != nil || !catalog.Online || len(catalog.Members) != 0 || catalog.Digest != offer.Capacity.Digest() {
			t.Fatalf("unregistered capacity: %v", err)
		}
		if _, err = ledger.Capacities(ctx, observe, connectionID, &offer); !errors.Is(err, mainline.ErrStale) {
			t.Fatalf("replayed catalog: %v", err)
		}
		if _, err = ledger.Capacities(ctx, discover, connectionID, &offer); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatalf("reader signed: %v", err)
		}
		policy := domain.PoolPolicy{ID: "commerce", Parallelism: 1, Version: 1}
		for _, invalid := range []port.Authorization{discover, authForTenant("other-tenant", observe.Action, observe.Resource.Kind, connectionID)} {
			if ledger.ConfigurePool(ctx, invalid, connectionID, policy) == nil {
				t.Fatal("unauthorized pool configuration")
			}
		}
		for range 2 {
			if err = ledger.ConfigurePool(ctx, observe, connectionID, policy); err != nil {
				t.Fatalf("pool setup %v", err)
			}
		}
		list := func(a port.Authorization, expected devopsv1.ResourceID) {
			t.Helper()
			a.Resource.ID = "collection"
			a.List = true
			if port.ValidateAuthorizationForRequest(a, a.Action, a.Resource.Kind, "collection") == nil {
				t.Fatal("list decision authorized instance")
			}
			page, err := ledger.Workspace(ctx, a, "", func(id devopsv1.ResourceID) (bool, error) { return expected == "" || id == expected, nil })
			if err != nil || page.Scope.TenantID != a.TenantID || (expected == "" && len(page.Items) > 0) || (expected != "" && (len(page.Items) != 1 || page.Items[0].ID != expected)) {
				t.Fatalf("workspace %s %v %v", a.Action, page, err)
			}
			if expected != "" {
				next, err := ledger.Workspace(ctx, a, expected, func(id devopsv1.ResourceID) (bool, error) { return id <= expected, nil })
				if err != nil || len(next.Items) > 0 {
					t.Fatal("workspace cursor repeated a prior resource")
				}
			}
		}
		list(discover, connectionID)
		list(auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID), projectID)
		list(auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineID), pipelineID)
		outsidePrincipal := discover
		outsidePrincipal.Subject.ID = "another-user"
		list(outsidePrincipal, "")
		list(authForTenant("other-tenant", discover.Action, discover.Resource.Kind, connectionID), "")
		grant := domain.Registration{PoolID: policy.ID, PoolVersion: policy.Version, CapacityDigest: catalog.Digest, Executor: h.Profile.ID, RepositoryID: h.Profile.Binding.ExternalRepositoryID,
			Authorized: true, Repository: h.Profile.Repository, Target: h.Profile.Target}
		for _, mutate := range []func(*domain.Registration){
			func(c *domain.Registration) { c.Authorized = false }, func(c *domain.Registration) { c.RepositoryID = "777777" },
			func(c *domain.Registration) { c.Repository = "team/forbidden" },
			func(c *domain.Registration) { c.Repository = "team/../foreign" }, func(c *domain.Registration) { c.CapacityDigest = domain.ContentDigest([]byte("stale")) },
		} {
			denied := grant
			mutate(&denied)
			if _, err := ledger.Register(ctx, observe, connectionID, denied); err == nil {
				t.Fatal("unsafe grant accepted")
			}
		}
		other := observe
		other.Subject.ID = "other-user"
		if _, err := ledger.Register(ctx, other, connectionID, grant); err == nil {
			t.Fatal("foreign subject claimed capacity")
		}
		if _, err := ledger.Register(ctx, discover, connectionID, grant); err == nil {
			t.Fatal("read-only subject registered")
		}
		if rows, err := ledger.Pool(ctx, discover, connectionID); err != nil || len(rows) != 0 {
			t.Fatal("registration leaked before approval")
		}
		for range 2 {
			profile, err := ledger.Register(ctx, observe, connectionID, grant)
			if err != nil || profile != h.Profile {
				t.Fatalf("registration idempotency: %v", err)
			}
		}
		changed := grant
		changed.Target.Version++
		if _, err = ledger.Register(ctx, observe, connectionID, changed); !errors.Is(err, mainline.ErrStale) {
			t.Fatalf("changed grant: %v", err)
		}
		if rows, err := ledger.Pool(ctx, discover, connectionID); err != nil || len(rows) != 0 {
			t.Fatal("unacknowledged node visible")
		}
		another := grant
		another.Executor = "second-route"
		if _, err = ledger.Register(ctx, observe, connectionID, another); !errors.Is(err, mainline.ErrStale) {
			t.Fatal("two routes publishing to one repository")
		}
		another.Repository = "team/dispatch"
		if _, err = ledger.Register(ctx, observe, connectionID, another); !errors.Is(err, mainline.ErrStale) {
			t.Fatal("two routes overwrote one deployment")
		}
		another.Target = domain.DeliveryTarget{}
		if _, err = ledger.Register(ctx, observe, connectionID, another); err != nil {
			t.Fatalf("second route in same pool: %v", err)
		}
		if c, err := ledger.Capacities(ctx, discover, connectionID, nil); err != nil || len(c.Members) != 2 || c.Policy != policy {
			t.Fatalf("registered routes %v %v", len(c.Members), err)
		}
		for _, foreign := range []port.Authorization{other, authForTenant("other-tenant", observe.Action, observe.Resource.Kind, connectionID)} {
			if _, err = ledger.Register(ctx, foreign, connectionID, another); err == nil {
				t.Fatal("other principal replayed a grant")
			}
			if err = ledger.ConfigurePool(ctx, foreign, connectionID, policy); err == nil {
				t.Fatal("other principal wrote a policy")
			}
		}
		wrong := h
		wrong.Profile.Repository = "team/other"
		wrong.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
		wrong.Signature = hex.EncodeToString(ed25519.Sign(key, wrong.SigningBytes()))
		if _, err := ledger.Observe(ctx, observe, connectionID, wrong); !errors.Is(err, mainline.ErrStale) {
			t.Fatalf("grant bypass: %v", err)
		}
		beat := func(ready string) mainline.Executor {
			h.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
			h.ReadyFor = ready
			h.Signature = hex.EncodeToString(ed25519.Sign(key, h.SigningBytes()))
			x, err := ledger.Observe(ctx, observe, connectionID, h)
			if err != nil || !x.Online || x.Digest != h.Profile.Digest() {
				t.Fatalf("signed observation: %v", err)
			}
			return x
		}
		x := beat("")
		if x.Ready || x.Assignment != nil {
			t.Fatal("unbound executor is not ready")
		}
		if _, err := ledger.Observe(ctx, observe, connectionID, h); !errors.Is(err, mainline.ErrStale) {
			t.Fatalf("heartbeat replay %v", err)
		}
		h.Profile.Repository = "team/other"
		if _, err := ledger.Observe(ctx, observe, connectionID, h); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatalf("changed profile %v", err)
		}
		h.Profile = x.Profile
		foreign := discover
		foreign.Subject.ID = "other-user"
		for _, other := range []port.Authorization{foreign, authForTenant("other-tenant", discover.Action, discover.Resource.Kind, connectionID)} {
			if rows, err := ledger.Pool(ctx, other, connectionID); err != nil || len(rows) != 0 {
				t.Fatal("foreign pool disclosure")
			}
		}
		// A second real tenant reuses every public ID and the repository name.
		// Neither its signed heartbeat nor its pause can retarget the first.
		t.Run("same identifiers in two isolated tenants", func(t *testing.T) {
			actor := authForTenant("other-tenant", observe.Action, observe.Resource.Kind, connectionID)
			view := authForTenant("other-tenant", discover.Action, discover.Resource.Kind, connectionID)
			secret := ed25519.NewKeyFromSeed([]byte(strings.Repeat("n", ed25519.SeedSize)))
			capacity := offer
			capacity.Capacity.Scope.TenantID = actor.TenantID
			capacity.Capacity.PublicKey = hex.EncodeToString(secret.Public().(ed25519.PublicKey))
			var allowed []string
			for _, label := range []string{"a", "b", "c"} {
				id := devopsv1.PoolRunnerPrefix(actor.TenantID) + strings.Repeat(label, 64)
				capacity.Capacity.Nodes = append(capacity.Capacity.Nodes, domain.PoolNode{ID: id, Name: "node-" + label, State: "OFFLINE", Power: "COLD"})
				allowed = append(allowed, id)
			}
			capacity.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
			capacity.Signature = hex.EncodeToString(ed25519.Sign(secret, capacity.SigningBytes()))
			if _, err := ledger.Capacities(ctx, observe, connectionID, &capacity); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("foreign advertisement")
			}
			if _, err := ledger.Capacities(ctx, actor, connectionID, &capacity); err != nil {
				t.Fatal(err)
			}
			separate := policy
			separate.MinNodes = 0
			separate.RecycleSeconds = 30
			separate.Parallelism = 3
			separate.Nodes = strings.Join(allowed, ",")
			for _, id := range []string{devopsv1.PoolRunnerPrefix(observe.TenantID) + strings.Repeat("a", 64), devopsv1.PoolRunnerPrefix(actor.TenantID) + strings.Repeat("d", 64)} {
				bad := separate
				bad.Nodes, bad.Parallelism = id, 1
				if ledger.ConfigurePool(ctx, actor, connectionID, bad) == nil {
					t.Fatal("accepted a foreign or unadvertised node")
				}
			}
			injected := separate
			injected.Version = policy.Version + 1
			if ledger.ConfigurePool(ctx, observe, connectionID, injected) == nil {
				t.Fatal("sibling tenant borrowed signed nodes")
			}
			separate.Paused = true
			if err := ledger.ConfigurePool(ctx, actor, connectionID, separate); err != nil {
				t.Fatal(err)
			}
			if _, err := ledger.Register(ctx, actor, connectionID, grant); err == nil {
				t.Fatal("foreign digest replay")
			}
			local := grant
			local.CapacityDigest = capacity.Capacity.Digest()
			profile, err := ledger.Register(ctx, actor, connectionID, local)
			if err != nil {
				t.Fatal(err)
			}
			heartbeat := domain.ExecutorHeartbeat{Profile: profile, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
			heartbeat.Signature = hex.EncodeToString(ed25519.Sign(secret, heartbeat.SigningBytes()))
			if _, err := ledger.Observe(ctx, observe, connectionID, heartbeat); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("cross-tenant heartbeat")
			}
			if _, err := ledger.Observe(ctx, actor, connectionID, heartbeat); err != nil {
				t.Fatal(err)
			}
			for _, reader := range []port.Authorization{view, discover} {
				c, err := ledger.Capacities(ctx, reader, connectionID, nil)
				if err != nil || c.Policy.Paused != (reader.TenantID == actor.TenantID) || c.Members[0].Scope.TenantID != reader.TenantID {
					t.Fatal("foreign policy or member")
				}
				if reader.TenantID == actor.TenantID {
					if c.Policy != separate || len(c.Capacity.Nodes) != 3 || !c.Capacity.Supports(c.Policy) {
						t.Fatal("tenant lost its selected execution nodes")
					}
				} else if c.Policy != policy || len(c.Capacity.Nodes) != 0 {
					t.Fatal("tenant saw nodes from another scope")
				}
				items, err := ledger.Pool(ctx, reader, connectionID)
				if err != nil || len(items) != 1 || items[0].Profile.Scope.TenantID != reader.TenantID {
					t.Fatal("pool membership crossed tenants")
				}
			}
		})
		cmd := domain.ExecutorCommand{ExecutorID: x.Profile.ID, ProfileDigest: x.Digest, Revision: secondActivation.Value.Revision.ContentDigest, Package: "./cmd/api", Deploy: true}
		for _, invalid := range []string{"../../home", "./cmd/", "-exec", "./cmd/app;echo", "./cmd/../../", "./cmd/api\n"} {
			bad := cmd
			bad.Package = invalid
			if _, err := ledger.Assign(ctx, access, secondaryPipelineID, bad); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatalf("unsafe package %q: %v", invalid, err)
			}
		}
		for range 2 {
			receipt, err := ledger.Assign(ctx, access, secondaryPipelineID, cmd)
			if err != nil || receipt.Version != 1 || receipt.Ready {
				t.Fatalf("assign/replay: %v", err)
			}
		}
		x = beat("")
		if x.Assignment == nil || x.Assignment.Enrollment.Target != x.Profile.Target {
			t.Fatal("missing assignment")
		}
		if !beat(x.Assignment.Digest()).Ready {
			t.Fatal("missing acknowledged readiness")
		}
		t.Run("same executor in a different tenant cannot read or invalidate path consent", func(t *testing.T) {
			// The two tenants above deliberately use the same owner, pool,
			// connection and executor identifiers. Exercise the actual API
			// database role with a binding fixture, without a user session.
			var route domain.DeliveryRoute
			read := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, secondaryPipelineID)
			if e := repository.WithinMainline(ctx, read, func(tx mainline.Transaction, _ time.Time) error {
				var e error
				route, e = tx.DeliveryRoute(ctx)
				return e
			}); e != nil {
				t.Fatal(e)
			}
			id, e := route.ID()
			if e != nil {
				t.Fatal(e)
			}
			stamp := time.Now().UTC().Truncate(time.Microsecond)
			routeTemplate := func(action iamv1.Action, seed string) iamv1.ServiceRoleTemplateReference {
				t.Helper()
				role, ok := port.WorkloadRole(action)
				if !ok || role.ResourceKind() != iamv1.ResourceDevOpsDeliveryRoute {
					t.Fatalf("missing delivery route role for %s", action)
				}
				return iamv1.ServiceRoleTemplateReference{ID: role.Template, Version: role.CurrentVersion(), ContentDigest: domain.ContentDigest([]byte(seed))}
			}
			b := iamv1.WorkloadRoleBinding{APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleBinding", ID: iamv1.WorkloadRoleBindingID("wrb-" + strings.Repeat("1", 64)), AccountID: iamv1.AccountID(read.TenantID), RoleID: "ready",
				Workload: iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsDeliveryRoute, ID: id},
				Template: routeTemplate(iamv1.ActionDevOpsRouteHeartbeat, "consent"),
				Status:   iamv1.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: stamp, UpdatedAt: stamp}
			intent := domain.ContentDigest([]byte("authorize path"))
			initial, e := repository.RouteStatus(ctx, route)
			if e != nil || initial.Binding != "" {
				t.Fatal("unexpected consent", e)
			}
			if e = repository.ConfigureReadiness(ctx, route, b, initial, intent); e != nil {
				t.Fatal(e)
			}
			active, e := repository.RouteStatus(ctx, route)
			if e != nil || active.Binding != b.ID || active.Blocked || !active.WaitingPool {
				t.Fatal("lost consent", e)
			}
			foreign := route
			foreign.Pool.Tenant = "other-tenant"
			foreign.Assignment.Enrollment.Destination.Scope.TenantID = foreign.Pool.Tenant
			if v, e := repository.RouteStatus(ctx, foreign); e == nil || v.Binding != "" || !v.ObservedAt.IsZero() {
				t.Fatal("path disclosed to a second tenant", e)
			}
			if e = repository.ConfigureReadiness(ctx, foreign, b, initial, intent); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("reused consent in another tenant", e)
			}
			if e = repository.BlockReadiness(ctx, mainline.RouteRenewal{Route: foreign, Binding: b, Generation: active.Generation}); e != nil {
				t.Fatal(e)
			}
			if after, e := repository.RouteStatus(ctx, route); e != nil || after != active {
				t.Fatal("foreign denial affected the owner", e)
			}

			t.Run("release pairing cannot follow another target, grant, tenant or revision", func(t *testing.T) {
				const action = iamv1.ActionDevOpsRouteHostingRelease
				e := route.Assignment.Enrollment
				s := paas.DeliveryPermitScope{ApplicationID: paas.ResourceID(e.Target.Application), ProjectID: string(e.Destination.ProjectID), PipelineID: string(e.Destination.PipelineID),
					Repository: e.Destination.Repository, RegistryPin: e.Destination.RegistryPin, Generation: e.Target.Generation, ResourceVersion: e.Target.Version, RevisionID: "current",
					Component: e.Target.Component, ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
				permission := b
				permission.ID = "wrb-" + iamv1.WorkloadRoleBindingID(strings.Repeat("d", 64))
				permission.RoleID = "hosting-release"
				permission.Template = routeTemplate(action, "release")
				pair := mainline.HostingPermit{Binding: permission, Target: "wrb-" + strings.Repeat("e", 64), Scope: &s}
				for range 2 {
					if e := repository.PairEffect(ctx, route, action, pair); e != nil {
						t.Fatal(e)
					}
				}
				if got, e := repository.EffectPair(ctx, route, action, permission); e != nil || got.Scope == nil || *got.Scope != s || got.Target != pair.Target {
					t.Fatal("lost scope", e)
				}
				if e := repository.PairEffect(ctx, foreign, action, pair); !errors.Is(e, domain.ErrPublicationDenied) {
					t.Fatal("another tenant", e)
				}
				if e := repository.PairEffect(ctx, route, iamv1.ActionDevOpsRouteHostingRollback, pair); !errors.Is(e, domain.ErrPublicationDenied) {
					t.Fatal("purpose changed", e)
				}
				changed, v := pair, s
				v.RevisionID = "other"
				changed.Scope = &v
				if e := repository.PairEffect(ctx, route, action, changed); !errors.Is(e, mainline.ErrStale) {
					t.Fatal("retargeted consent", e)
				}
				v.ProjectID = "other"
				if e := repository.PairEffect(ctx, route, action, changed); !errors.Is(e, domain.ErrPublicationDenied) {
					t.Fatal("other project", e)
				}
				closed := mainline.HostingPermit{Binding: permission}
				closed.Binding.Status = iamv1.WorkloadRoleBindingRevoked
				closed.Binding.ResourceVersion++
				closed.Binding.UpdatedAt = closed.Binding.CreatedAt.Add(time.Microsecond)
				closed.Binding.RevokedAt = &closed.Binding.UpdatedAt
				if e := repository.PairEffect(ctx, route, action, closed); e != nil {
					t.Fatal(e)
				}
				if e := repository.PairEffect(ctx, route, action, pair); !errors.Is(e, mainline.ErrStale) {
					t.Fatal("old permit revived after revoke", e)
				}
				if got, e := repository.EffectPair(ctx, route, action, permission); e != nil || got.Target != "" || got.Scope != nil {
					t.Fatal("revocation left write scope", e)
				}
			})
			// PaaS has a different authority. The local pairing is just a pointer
			// to an immutable grant, not permission to substitute a later one.
			h := b
			h.RoleID = "hosting-observer"
			h.ID = "wrb-" + iamv1.WorkloadRoleBindingID(strings.Repeat("a", 64))
			h.Template = routeTemplate(iamv1.ActionDevOpsRouteHostingObserve, "hosting")
			target := "wrb-" + strings.Repeat("b", 64)
			other := "wrb-" + strings.Repeat("c", 64)
			for range 2 {
				if e := repository.PairHosting(ctx, route, h, target); e != nil {
					t.Fatal("bind/replay", e)
				}
			}
			if e := repository.PairHosting(ctx, route, h, other); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("relabelled approval", e)
			}
			if e := repository.PairHosting(ctx, foreign, h, target); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("copied consent", e)
			}
			if got, e := repository.HostingPair(ctx, foreign, h); e == nil || got != "" {
				t.Fatal("leaked across accounts", e)
			}
			if got, e := repository.HostingPair(ctx, route, h); e != nil || got != target {
				t.Fatal("lost initial pair", e)
			}
			revoked := h
			revoked.Status, revoked.ResourceVersion, revoked.RevokedAt = iamv1.WorkloadRoleBindingRevoked, 2, &stamp
			if e := repository.PairHosting(ctx, route, revoked, ""); e != nil {
				t.Fatal("revoke", e)
			}
			if e := repository.PairHosting(ctx, route, h, target); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("resurrected consent", e)
			}
			if got, e := repository.HostingPair(ctx, route, h); e != nil || got != "" {
				t.Fatal("old consent still active", e)
			}
			h.ID = "wrb-" + iamv1.WorkloadRoleBindingID(strings.Repeat("d", 64))
			h.CreatedAt = stamp.Add(time.Microsecond)
			h.UpdatedAt = h.CreatedAt
			if e := repository.PairHosting(ctx, route, h, other); e != nil {
				t.Fatal("separate approval", e)
			}
			if e := repository.PairHosting(ctx, route, revoked, ""); e != nil {
				t.Fatal("late revocation response", e)
			}
			if got, e := repository.HostingPair(ctx, route, h); e != nil || got != other {
				t.Fatal("revoked different grant", e)
			}
			h.Status, h.ResourceVersion, h.RevokedAt = iamv1.WorkloadRoleBindingRevoked, 2, &h.UpdatedAt
			if e := repository.PairHosting(ctx, route, h, ""); e != nil {
				t.Fatal(e)
			}
			b.Status, b.ResourceVersion, b.RevokedAt = iamv1.WorkloadRoleBindingRevoked, 2, &stamp
			if e = repository.ConfigureReadiness(ctx, route, b, active, domain.ContentDigest([]byte("revoke path"))); e != nil {
				t.Fatal(e)
			}
			if s, e := repository.RouteStatus(ctx, route); e != nil || s.Binding != "" || s.Blocked {
				t.Fatal("revoked consent retained", e)
			}
		})
		t.Run("mainline lease consumes the last verification slot until expiry", func(t *testing.T) {
			// Exercise the signed history path as the API and the MR capacity
			// check as the worker function owner in one rolled-back transaction.
			tx, err := admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, `SELECT set_config('matrix.devops_tenant_id',$1,true)`, access.TenantID); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SET LOCAL ROLE matrix_devops_api`); err != nil {
				t.Fatal(err)
			}
			var run devopsv1.ResourceID
			if err = tx.QueryRow(ctx, `SELECT id FROM delivery.pipeline_runs WHERE pipeline_id=$1`, secondaryPipelineID).Scan(&run); err != nil {
				t.Fatal(err)
			}
			d := domain.Delivery{Candidate: domain.Candidate{Revision: cmd.Revision, RunID: run, Commit: push.Signal.Commit}, Phase: domain.Pending}
			change := domain.Transition{Phase: domain.Building, RunID: run, Commit: push.Signal.Commit}
			enrolled := x.Assignment.Enrollment
			d, err = d.Advance(enrolled, change, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			signed := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(enrolled)))}
			if _, err = tx.Exec(ctx, `INSERT INTO delivery.mainline_history(tenant_id,pipeline_id,revision_digest,run_id,version,phase,document,receipt,decision_id,request_id)
 VALUES($1,$2,$3,$4,1,'BUILDING',$5,$6,$7,$8)`, access.TenantID, secondaryPipelineID, cmd.Revision, run, d, signed, access.DecisionID, access.RequestID); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SET LOCAL ROLE matrix_devops_owner`); err != nil {
				t.Fatal(err)
			}
			available := func(want bool) {
				t.Helper()
				var got bool
				if err := tx.QueryRow(ctx, `SELECT delivery.executor_room($1,$2,$3,true)`, access.TenantID, secondaryPipelineID, cmd.Revision).Scan(&got); err != nil || got != want {
					t.Fatalf("capacity=%v want=%v err=%v", got, want, err)
				}
			}
			available(false)
			if _, err = tx.Exec(ctx, `RESET ROLE`); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `UPDATE delivery.mainline_history SET document=jsonb_set(document,'{leaseUntil}',to_jsonb(transaction_timestamp()-interval '1 second')) WHERE tenant_id=$1 AND run_id=$2`, access.TenantID, run); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SET LOCAL ROLE matrix_devops_owner`); err != nil {
				t.Fatal(err)
			}
			available(true)
		})
		next := domain.PoolPolicy{ID: policy.ID, Parallelism: 2, Version: 2, Paused: true}
		if err = ledger.ConfigurePool(ctx, observe, connectionID, next); err != nil {
			t.Fatal(err)
		}
		var room bool
		if err = admin.QueryRow(ctx, `SELECT delivery.executor_room($1,$2,$3,true)`, access.TenantID, secondaryPipelineID, cmd.Revision).Scan(&room); err != nil || room {
			t.Fatalf("paused pool issued a slot %v", err)
		}
		if err = ledger.ConfigurePool(ctx, observe, connectionID, policy); !errors.Is(err, mainline.ErrStale) {
			t.Fatal("stale pool update")
		}
		next.Version++
		next.Paused = false
		if err = ledger.ConfigurePool(ctx, observe, connectionID, next); err != nil {
			t.Fatal(err)
		}
		if err = admin.QueryRow(ctx, `SELECT delivery.executor_room($1,$2,$3,true)`, access.TenantID, secondaryPipelineID, cmd.Revision).Scan(&room); err != nil || !room {
			t.Fatalf("resumed pool unavailable %v", err)
		}
		assertDenied(t, func() error {
			_, err := pool.Exec(ctx, `UPDATE delivery.executor_pools SET last_claim_at=now() WHERE false`)
			return err
		})
		// A graph is only a draft. It cannot disable pausing or resuming the
		// fixed revision whose immutable digest the assigned executor still holds.
		original, e := usecase.GetPipeline(ctx, pipelineconfiguration.GetPipelineQuery{Authorization: auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, secondaryPipelineID), PipelineID: secondaryPipelineID})
		if e != nil {
			t.Fatal(e)
		}
		parallel := original.Draft.Spec
		parallel.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
		required := devopsv1.SourceTaskVersions()
		parallel.VerificationGraph = &devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{{Task: required[0], Needs: []string{}}, {Task: required[1], Needs: []string{}}}}
		if _, e = usecase.UpdatePipelineDraft(ctx, pipelineconfiguration.UpdatePipelineDraftCommand{Authorization: auth(iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, secondaryPipelineID),
			PipelineID: secondaryPipelineID, ExpectedResourceVersion: original.Metadata.ResourceVersion, IdempotencyKey: "draft-while-active", Request: devopsv1.UpdatePipelineDraftRequest{Draft: parallel}}); e != nil {
			t.Fatal(e)
		}
		paused := cmd
		paused.Expected = 1
		paused.Paused = true
		if _, err := ledger.Assign(ctx, access, secondaryPipelineID, paused); err != nil {
			t.Fatalf("pause: %v", err)
		}
		// Dispatch runs as the function owner before selecting a tenant. A pause
		// which is visible only to the API is not an effective scheduling fence.
		func() {
			tx, err := admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, "SET LOCAL ROLE matrix_devops_owner"); err != nil {
				t.Fatal(err)
			}
			var stopped bool
			if err := tx.QueryRow(ctx, `SELECT paused FROM delivery.executor_assignments
    WHERE tenant_id=$1 AND pipeline_id=$2 AND revision_digest=$3 ORDER BY version DESC LIMIT 1`, access.TenantID, secondaryPipelineID, cmd.Revision).Scan(&stopped); err != nil || !stopped {
				t.Fatalf("dispatch cannot observe pause: %v", err)
			}
		}()
		if _, err := ledger.Assign(ctx, access, secondaryPipelineID, cmd); !errors.Is(err, mainline.ErrStale) {
			t.Fatal("stale assignment accepted")
		}
		cmd.Expected = 2
		if _, err := ledger.Assign(ctx, access, secondaryPipelineID, cmd); err != nil {
			t.Fatalf("resume: %v", err)
		}
		x = beat(x.Assignment.Digest())
		if x.Ready || x.Assignment.Version != 3 || !beat(x.Assignment.Digest()).Ready {
			t.Fatal("readiness must bind current version")
		}
		state, err := ledger.Read(ctx, auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, secondaryPipelineID), secondaryPipelineID)
		if err != nil || state.Executor == nil || !state.Executor.Ready || state.Enrollment.Destination.Package != "./cmd/api" {
			t.Fatal("unconfirmed timeline")
		}
		assertDenied(t, func() error {
			_, err := pool.Exec(ctx, `UPDATE delivery.executor_assignments SET paused=true WHERE false`)
			return err
		})
	})
	read := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineID)
	t.Run("workbench binds the run to the exact tenant and pipeline", func(t *testing.T) {
		work, err := ledger.Workbench(ctx, read, pipelineID)
		if err != nil || len(work.Flows) != 1 || len(work.Checks) != 1 || work.Flows[0].RunID != work.Checks[0].RunID || work.Flows[0].CheckState != devopsv1.PipelineRunQueued || len(work.Flows[0].History) != 0 {
			t.Fatalf("workbench does not match admitted MR: %v (%d flows)", err, len(work.Flows))
		}
		cross := authForTenant("tenant-invisible", read.Action, read.Resource.Kind, pipelineID)
		if page, e := ledger.Workbench(ctx, cross, pipelineID); !errors.Is(e, domain.ErrPublicationDenied) || len(page.Flows) != 0 {
			t.Fatal("foreign tenant received workflow", e)
		}
		if page, e := ledger.Workbench(ctx, read, secondaryPipelineID); !errors.Is(e, domain.ErrPublicationDenied) || len(page.Flows) != 0 {
			t.Fatal("used wrong resource decision", e)
		}
	})
	activate := auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID)
	state, err := ledger.Read(ctx, read, pipelineID)
	if err != nil || len(state.Checks) != 1 || len(state.Deliveries) != 0 || state.Enrollment != nil {
		t.Fatalf("pre-enrollment snapshot checks=%d err=%v", len(state.Checks), err)
	}
	e := domain.Enrollment{PublicKey: hex.EncodeToString(primaryPublic), Target: domain.DeliveryTarget{Application: "sum", Deployment: "live-sum", Component: "api", Generation: 1, Version: 3}, Destination: domain.Destination{Scope: push.Scope, PipelineID: pipelineID, ProjectID: state.ProjectID, RevisionDigest: state.Revision, RegistryPin: domain.ContentDigest([]byte("zot")), Repository: "team/sum"}}
	if err := ledger.Activate(ctx, read, pipelineID, e); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Errorf("read-only activation=%v", err)
	}
	for range 2 {
		if err := ledger.Activate(ctx, activate, pipelineID, e); err != nil {
			t.Fatalf("idempotent activation: %v", err)
		}
	}
	other := e
	other.Destination.Repository = "team/other"
	if err := ledger.Activate(ctx, activate, pipelineID, other); !errors.Is(err, mainline.ErrStale) {
		t.Errorf("redirected enrollment=%v", err)
	}
	state, err = ledger.Read(ctx, read, pipelineID)
	if err != nil || state.Enrollment == nil || *state.Enrollment != e || len(state.Deliveries) != 0 {
		t.Fatalf("ineligible delivery: %v", err)
	}
	if _, err := ledger.Report(ctx, activate, pipelineID, domain.SignedTransition{}); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Errorf("unsigned receipt=%v", err)
	}
	assertDenied(t, func() error {
		_, err := pool.Exec(ctx, `DELETE FROM delivery.mainline_enrollments WHERE false`)
		return err
	})

	permit := func(who port.Authorization) mainline.ProjectAuthorization {
		return func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			d := authForTenant(who.TenantID, action, kind, id)
			d.Subject = who.Subject
			d.DecisionID = "allow-" + string(action) + "-" + string(id)
			return d, nil
		}
	}
	save := func(expected uint64) domain.RequirementCommand {
		return domain.RequirementCommand{Action: "SAVE", Expected: &expected, Title: "Freight", Release: "march", PlannedAt: time.Date(2027, 3, 1, 8, 0, 0, 0, time.UTC), Risk: "MEDIUM", Design: "billing tiers", Criteria: "confirm quote", Changes: []domain.RequirementChange{}}
	}
	recordRequirement := func(actor port.Authorization, id, key string, c domain.RequirementCommand) (mainline.RequirementView, error) {
		return ledger.Requirement(ctx, "", projectID, id, 0, actor, &c, key, permit(actor))
	}
	act := func(action string, v uint64) domain.RequirementCommand {
		return domain.RequirementCommand{Action: action, Expected: &v, Reason: "weighed the basket"}
	}
	// Both the configuration and scheduling tests share same-named projects.
	if _, e := usecase.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{
		Authorization: authForTenant("other-tenant", iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectID),
		Request:       projectRequest, IdempotencyKey: "create-project-integration",
	}); e != nil {
		t.Fatal(e)
	}
	t.Run("team task approval serializes per project and never revives withdrawn definitions", func(t *testing.T) {
		a := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		b := a
		b.Subject.ID = "user-task-reviewer"
		foreign := authForTenant("other-tenant", a.Action, a.Resource.Kind, projectID)
		zero := uint64(0)
		c := domain.TeamTaskCommand{Action: "SUBMIT", Name: "cross-team", MinimumPipelines: 2, Expected: &zero, Reason: "paired builds"}
		commit := func(x port.Authorization, cmd domain.TeamTaskCommand, key string) (domain.TeamTask, error) {
			return ledger.DecideTeamTask(ctx, projectID, x, cmd, key, permit(x))
		}
		first, e := commit(a, c, "first")
		if e != nil || first.Latest.Version != 1 {
			t.Fatal("initial", e)
		}
		if _, e := commit(a, c, "duplicate"); !errors.Is(e, mainline.ErrStale) {
			t.Fatal("name", e)
		}
		c.MinimumPipelines++
		if _, e := commit(a, c, "first"); !errors.Is(e, domain.ErrTeamTaskConflict) {
			t.Fatal("reused key", e)
		}
		c.MinimumPipelines--
		if _, e := ledger.TeamTasks(ctx, projectID, foreign, first.ID, 1); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("other tenant", e)
		}
		d := domain.TeamTaskCommand{Action: "APPROVE", ID: first.ID, Expected: &first.Revision, Digest: first.Latest.DefinitionDigest, Reason: "reviewed"}
		if _, e := commit(a, d, "self"); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("self", e)
		}
		replies := make(chan error, 2)
		for _, key := range []string{"approval-a", "approval-b"} {
			go func() { _, e := commit(b, d, key); replies <- e }()
		}
		e, f := <-replies, <-replies
		if e != nil {
			e, f = f, e
		}
		if e != nil || !errors.Is(f, mainline.ErrStale) && !errors.Is(f, domain.ErrTeamTaskConflict) {
			t.Fatal("concurrent decisions", e, f)
		}
		rows, e := ledger.TeamTasks(ctx, projectID, a, "", 0)
		if e != nil || len(rows) != 1 || rows[0].Active == nil || rows[0].Revision != 2 {
			t.Fatal("active", e)
		}
		t.Run("frozen task receipts survive database replay and reject incomplete writers", func(t *testing.T) {
			task := rows[0]
			done := errors.New("discard release probe")
			for _, probe := range []string{"pass", "blocked", "omit", "wrong-node", "wrong-definition", "fail-open", "drop-on-review", "blocked-review", "change-on-repin", "invent-publications", "drop-inventory-gate"} {
				err := ledger.Store.WithinMainline(ctx, a, func(tx mainline.Transaction, now time.Time) error {
					g := domain.ReleaseGraph{PlanRequired: true,
						Nodes: []domain.ReleaseNode{{ID: "one", Kind: "VERIFY", Pipeline: pipelineID}, {ID: "two", Kind: "VERIFY", Pipeline: secondaryPipelineID},
							{ID: "plan", Kind: "PLAN_CHECK", Task: &task.Active.TeamTaskRef}, {ID: "review", Kind: "APPROVAL"}, {ID: "ship", Kind: "RELEASE"}},
						Edges: []domain.ReleaseEdge{{From: "one", To: "review"}, {From: "two", To: "review"}, {From: "plan", To: "review"}, {From: "review", To: "ship"}}}
					inventory := probe == "invent-publications" || probe == "drop-inventory-gate"
					if inventory {
						g.Nodes = append(g.Nodes, domain.ReleaseNode{ID: "inventory", Kind: "INVENTORY_CHECK", InventoryPolicy: "REQUIRE_INVENTORY_V1"})
						g.Edges = append(g.Edges, domain.ReleaseEdge{From: "inventory", To: "review"})
					}
					f := domain.ReleaseFlow{Project: projectID, Version: 1, Graph: &g, State: "DRAFT", Author: a.Subject.ID}
					record := func(action string) error {
						return tx.SaveRelease(ctx, f, action, domain.ContentDigest([]byte(action)), domain.ContentDigest([]byte(probe)), []string{a.DecisionID, "activate", "edit", "primary", "other"})
					}
					if err := record("SAVE"); err != nil {
						return err
					}
					f.Version, f.State, f.ActivatedBy = 2, "ARMED", a.Subject.ID
					if err := record("ACTIVATE"); err != nil {
						return err
					}
					if probe == "change-on-repin" {
						f.Version, f.Reason = 3, "switch targets"
						g.Nodes[0].Pipeline = "another"
						if err := record("REPIN"); err != nil {
							return err
						}
						return done
					}
					p, err := tx.PlanPolicy(ctx, projectID, nil, "")
					if err != nil {
						return err
					}
					f.PlanPolicy = &p.Revision.PlanPolicy
					opens := now.UTC().Truncate(time.Second)
					plan := domain.ReleasePlan{Release: "statements", OpensAt: opens, ClosesAt: opens.Add(time.Hour)}
					cmd := domain.ReleaseCommand{Expected: &f.Version, Action: "START", Plan: &plan}
					var members []domain.ReleaseMember
					var heads []domain.Requirement
					for i, id := range g.Pipelines() {
						run := "run-" + id
						key := domain.ContentDigest([]byte(id))
						members = append(members, domain.ReleaseMember{Pipeline: id, Repository: "team/" + string(id), SourceID: string(id), Run: run, Input: key, Revision: key, ArtifactID: string(id), Manifest: key, Commit: strings.Repeat("a", 40), Phase: "PUBLISHED", Attempt: 1,
							Target: domain.DeliveryTarget{Application: "shop", Deployment: id, Version: 1, Generation: 1}})
						cmd.Inputs = append(cmd.Inputs, domain.ReleaseInput{Pipeline: id, Run: run})
						name := []string{"billing", "payment"}[i]
						heads = append(heads, domain.Requirement{Scope: task.Scope, Project: projectID, RequirementSummary: domain.RequirementSummary{ID: name, Version: 1, Release: plan.Release, State: "REVIEWED", PlannedAt: opens}, Changes: []domain.RequirementChange{{Pipeline: id, Run: run, InputDigest: key}}})
						plan.Requirements = append(plan.Requirements, domain.PlannedRequirement{ID: name, Version: 1})
					}
					if inventory {
						for i := range members {
							members[i].SignatureDigest = domain.ContentDigest([]byte(members[i].Run))
							members[i].InventoryPresent = true
						}
					}
					blocked := probe == "blocked" || probe == "blocked-review" || probe == "fail-open"
					if !blocked {
						links := append(heads[0].Changes, heads[1].Changes...)
						heads[0].Changes, heads[1].Changes = links, links
					}
					f, err = f.Apply(a.TenantID, a.Subject, cmd, now, members, heads, nil, task)
					if err != nil || len(f.PlanChecks) != 1 || (f.State == "BLOCKED") != blocked {
						t.Fatal("batch decision", probe, err)
					}
					switch probe {
					case "omit":
						f.PlanChecks = nil
					case "drop-inventory-gate":
						f.Graph.Nodes = f.Graph.Nodes[:len(f.Graph.Nodes)-1]
						f.Graph.Edges = f.Graph.Edges[:len(f.Graph.Edges)-1]
					case "wrong-node":
						f.PlanChecks[0].NodeID = "other"
					case "wrong-definition":
						f.PlanChecks[0].Version++
					case "fail-open":
						f.State = "WAITING_APPROVAL"
					}
					if err := record("START"); err != nil {
						return err
					}
					got, _, err := tx.ReleaseFlow(ctx, projectID, "")
					if err != nil || !reflect.DeepEqual(got.PlanChecks, f.PlanChecks) || got.FrozenBatchMatches(a.TenantID) == blocked {
						t.Fatal("frozen gate", probe, err)
					}
					if probe == "drop-on-review" || probe == "blocked-review" {
						f.Version, f.State, f.ApprovedBy = 4, "APPROVED", "reviewer"
						if probe == "drop-on-review" {
							f.PlanChecks = nil
						}
						if err := record("APPROVE"); err != nil {
							return err
						}
					}
					return done
				})
				want := mainline.ErrStale
				if probe == "pass" || probe == "blocked" {
					want = done
				}
				if !errors.Is(err, want) {
					t.Fatal("database release gate", probe, err)
				}
			}
		})
		rev := rows[0].Revision
		pending, e := commit(a, domain.TeamTaskCommand{Action: "SUBMIT", Expected: &rev, ID: first.ID, MinimumPipelines: 3, Reason: "third service"}, "next")
		if e != nil || pending.Active == nil || pending.Latest.Version != 2 {
			t.Fatal("propose", e)
		}
		d.Action, d.Expected = "REVOKE", &pending.Revision
		closed := ledger
		closed.SalesClosed = true
		stopped, e := closed.DecideTeamTask(ctx, projectID, b, d, "stop", permit(b))
		if e != nil || stopped.Active != nil || stopped.Latest.State != "PENDING" {
			t.Fatal("closed retirement", e)
		}
		if _, e := closed.DecideTeamTask(ctx, projectID, a, c, "first", permit(a)); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("sales closed", e)
		}
		d.Action, d.Expected, d.Digest = "REJECT", &stopped.Revision, stopped.Latest.DefinitionDigest
		last, e := commit(b, d, "reject")
		if e != nil || last.Active != nil || last.Latest.State != "REJECTED" {
			t.Fatal("reject", e)
		}
		if again, e := commit(a, c, "first"); e != nil || !reflect.DeepEqual(again, first) {
			t.Fatal("idempotent proposal", e)
		}
		for i := 1; i <= domain.MaximumTeamTasks; i++ {
			c.Name = fmt.Sprintf("team-task-%d", i)
			_, e = commit(a, c, c.Name)
			if i < domain.MaximumTeamTasks && e != nil || i == domain.MaximumTeamTasks && !errors.Is(e, mainline.ErrStale) {
				t.Fatal("catalog bound", e)
			}
		}
	})
	t.Run("planned release limits isolate revisions and require a second decision", func(t *testing.T) {
		project := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		foreign := authForTenant("other-tenant", project.Action, project.Resource.Kind, projectID)
		read := func(a port.Authorization, v *uint64) mainline.PlanPolicyRevision {
			t.Helper()
			out, err := ledger.PlanPolicy(ctx, projectID, a, v, nil, "", nil)
			if err != nil || out.Scope.TenantID != a.TenantID || out.Project != projectID || !out.ValidFor(a.TenantID, projectID) {
				t.Fatal("read policy", err)
			}
			return out
		}
		base := read(project, nil)
		if base.Version != 0 || base.Source != "PLATFORM" || base.Limits != domain.PlatformPlanLimits() || base.Digest == read(foreign, nil).Digest {
			t.Fatal("invalid platform policy")
		}
		absent := uint64(1)
		if _, err := ledger.PlanPolicy(ctx, projectID, project, &absent, nil, "", nil); !errors.Is(err, domain.ErrPlanPolicyMissing) {
			t.Fatal("absent revision", err)
		}
		act := domain.PlanPolicyCommand{Action: "ACTIVATE", Expected: &base.Version, ExpectedDigest: base.Digest, Limits: &domain.PlanLimits{MaxRequirements: 3, MaxWindowMinutes: 90}, Reason: "Three reviewed requirements"}
		for _, grant := range []mainline.ProjectAuthorization{nil, permit(foreign), func(_ iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			return permit(project)(iamv1.ActionDevOpsPipelineActivate, k, id)
		}} {
			if _, e := ledger.PlanPolicy(ctx, projectID, project, nil, &act, "activate", grant); e == nil {
				t.Fatal("wrong activation accepted")
			}
		}
		closed := ledger
		closed.SalesClosed = true
		if _, e := closed.PlanPolicy(ctx, projectID, project, nil, &act, "activate", permit(project)); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("sales closed", e)
		}
		type result struct {
			writer port.Authorization
			value  mainline.PlanPolicyRevision
			err    error
		}
		ch := make(chan result, 2)
		other := project
		other.Subject.ID = "second-editor"
		for _, a := range []port.Authorization{project, other} {
			go func() {
				v, e := ledger.PlanPolicy(ctx, projectID, a, nil, &act, "activate", permit(a))
				ch <- result{a, v, e}
			}()
		}
		won, lost := <-ch, <-ch
		if won.err != nil {
			won, lost = lost, won
		}
		if won.err != nil || !errors.Is(lost.err, mainline.ErrStale) && !errors.Is(lost.err, domain.ErrPlanPolicyConflict) {
			t.Fatal("concurrent activation", won.err, lost.err)
		}
		v1 := read(project, nil)
		if v1.Version != 1 || v1.Source != "PROJECT" || v1.Digest != won.value.Digest || v1.Limits != *act.Limits || v1.ActivatedAt.IsZero() || v1.Reason != act.Reason {
			t.Fatal("wrong persisted limits")
		}
		if read(foreign, nil).Version != 0 || read(project, &base.Version).Digest != base.Digest {
			t.Fatal("project or platform state leak")
		}
		write := func(c domain.PlanPolicyCommand, key string, want error) mainline.PlanPolicyRevision {
			t.Helper()
			v, e := ledger.PlanPolicy(ctx, projectID, won.writer, nil, &c, key, permit(won.writer))
			if !errors.Is(e, want) {
				t.Fatalf("write %s: %v want %v", key, e, want)
			}
			return v
		}
		bad := act
		bad.Reason = "Unrelated edit"
		write(bad, "activate", domain.ErrPlanPolicyConflict)
		bad.Expected = &v1.Version
		write(bad, "stale-digest", domain.ErrPlanPolicyConflict)
		bad.ExpectedDigest = v1.Digest
		write(bad, "unchanged", domain.ErrPlanPolicyConflict)
		restore := domain.PlanPolicyCommand{Action: "RESTORE", Expected: &v1.Version, ExpectedDigest: v1.Digest, Restore: &base.Version, Reason: "Resume default window"}
		v2 := write(restore, "restore", nil)
		if v2.Version != 2 || v2.RestoredFrom == nil || *v2.RestoredFrom != 0 || v2.Limits != base.Limits || v2.Digest == base.Digest {
			t.Fatal("restore failed")
		}
		if write(act, "activate", nil).Digest != v1.Digest || read(project, &v1.Version).Digest != v1.Digest || read(project, nil).Digest != v2.Digest {
			t.Fatal("retry overwrote current policy")
		}
		if _, e := ledger.PlanPolicy(ctx, projectID, won.writer, nil, &act, "activate", nil); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("retry after revocation", e)
		}
		restore.Expected, restore.ExpectedDigest, restore.Restore = &v2.Version, v2.Digest, &v1.Version
		v3 := write(restore, "old-revision", nil)
		if v3.Version != 3 || v3.Limits != v1.Limits || v3.Digest == v1.Digest {
			t.Fatal("restoring project settings rewrote history")
		}
		restore.Expected, restore.ExpectedDigest, restore.Restore = &v3.Version, v3.Digest, &base.Version
		write(restore, "restore-again", nil)
		assertDenied(t, func() error {
			_, e := pool.Exec(ctx, "UPDATE delivery.plan_policy_revisions SET version=1 WHERE false")
			return e
		})
		assertDenied(t, func() error { _, e := workerPool.Exec(ctx, "SELECT * FROM delivery.plan_policy_revisions"); return e })
	})
	t.Run("requirement revisions isolate tenants and conflicting decisions", func(t *testing.T) {
		project := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		foreign := authForTenant("other-tenant", project.Action, project.Resource.Kind, projectID)
		assertDenied(t, func() error {
			_, err := workerPool.Exec(ctx, "SELECT * FROM delivery.requirement_revisions")
			return err
		})

		find := func(a port.Authorization, filter mainline.RequirementFilter) (mainline.RequirementPage, error) {
			return ledger.Requirements(ctx, projectID, a, filter, permit(a))
		}
		start := time.Now()
		for n := 0; n < 22; n++ {
			id := fmt.Sprintf("rate-%02d", n)
			if v, e := recordRequirement(project, id, "init", save(0)); e != nil || v.State != "DRAFT" || v.Version != 1 || v.Changes == nil {
				t.Fatalf("new requirement %d %v", n, e)
			}
		}
		initial, e := find(project, mainline.RequirementFilter{})
		if e != nil || len(initial.Items) != 20 || initial.Next == "" {
			t.Fatal("list", e)
		}
		filter := mainline.RequirementFilter{After: initial.Next}
		calendar, e := find(project, mainline.RequirementFilter{Release: "march"})
		if e != nil || len(calendar.Items) != 20 || calendar.Next == "" || calendar.Next == initial.Next {
			t.Fatal("release page", e)
		}
		if _, e := find(project, mainline.RequirementFilter{Release: "april", After: calendar.Next}); !errors.Is(e, domain.ErrInvalidRequirement) {
			t.Fatal("calendar cursor escaped release", e)
		}
		if p, e := find(project, mainline.RequirementFilter{Release: "march", After: calendar.Next}); e != nil || len(p.Items) != 2 || p.Next != "" {
			t.Fatal("release tail", e)
		}
		if p, e := find(project, mainline.RequirementFilter{Release: "March"}); e != nil || len(p.Items) != 0 {
			t.Fatal("imprecise version", e)
		}
		checkHeads := func(a port.Authorization, release string, want int, first string) {
			t.Helper()
			if e := ledger.Store.WithinMainline(ctx, a, func(tx mainline.Transaction, _ time.Time) error {
				rows, e := tx.ReleaseRequirements(ctx, projectID, release)
				if e != nil {
					return e
				}
				if len(rows) != want || want > 0 && rows[0].ID != first {
					t.Fatalf("release %s returned %d requirements", release, len(rows))
				}
				for _, r := range rows {
					if r.Project != projectID || r.Scope.TenantID != a.TenantID || r.Release != release {
						t.Fatal("mixed tenant/project/release")
					}
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		}
		checkHeads(project, "march", 21, "rate-00")
		checkHeads(foreign, "march", 0, "")
		page, err := ledger.ReleaseSchedules(ctx, projectID, project, "", permit(project))
		if err != nil || len(page.Items) != 1 || page.Items[0].Total != 22 || page.Items[0].Release != "march" {
			t.Fatal("incomplete release scope", page, err)
		}
		if out, e := ledger.ReleaseProgress(ctx, projectID, "march", project, permit(project)); e != nil || out.Status != "LIMIT" || len(out.Members) != 0 || out.AcceptanceDigest != "" {
			t.Fatal("oversized group exposed a prefix", e, out.Status)
		}
		if out, e := ledger.ReleaseProgress(ctx, projectID, "march", foreign, permit(foreign)); e != nil || out.Status != "EMPTY" || len(out.Members) != 0 {
			t.Fatal("another tenant's version", e, out.Status)
		}
		preview := domain.PlanCheckRequest{Release: "march", OpensAt: save(0).PlannedAt, ClosesAt: save(0).PlannedAt.Add(time.Hour), Tasks: domain.PlanTaskVersions()}
		if got, err := ledger.CheckPlan(ctx, projectID, project, preview, permit(project)); err != nil || got.Status != "LIMIT" || len(got.Checks) != 0 || len(got.Requirements) != 0 {
			t.Fatal("checked a truncated release", err)
		}
		if got, err := ledger.CheckPlan(ctx, projectID, foreign, preview, permit(foreign)); err != nil || got.Status != "EMPTY" {
			t.Fatal("cross-tenant plan", err)
		}
		next, e := find(project, filter)
		if e != nil || len(next.Items) != 2 || next.Next != "" || next.Items[0].ID != "rate-20" {
			t.Fatal("unstable page", e)
		}
		if _, e := find(foreign, filter); !errors.Is(e, domain.ErrInvalidRequirement) {
			t.Fatal("foreign cursor", e)
		}
		if p, e := find(foreign, mainline.RequirementFilter{}); e != nil || len(p.Items) != 0 {
			t.Fatal("foreign list", e)
		}
		const id = "rate-00"
		other := save(0)
		other.Title = "Other"
		if v, e := recordRequirement(foreign, id, "init", other); e != nil || v.Title != "Other" {
			t.Fatal("foreign isolated key", e)
		}
		if got, err := ledger.CheckPlan(ctx, projectID, foreign, preview, permit(foreign)); err != nil || got.Status != "BLOCKED" || got.Policy.Version != 0 || len(got.Requirements) != 1 || got.Requirements[0].ID != id || len(got.Checks) != 3 || got.Checks[1].Status != "PASSED" {
			t.Fatal("tenant-specific checks on the same project and release", err)
		}
		if _, err := ledger.CheckPlan(ctx, projectID, foreign, preview, permit(project)); !errors.Is(err, port.ErrAuthorizationUnavailable) {
			t.Fatal("combined decisions from different tenants", err)
		}
		if _, e := recordRequirement(project, id, "init", other); !errors.Is(e, mainline.ErrStale) {
			t.Fatal("reused key for other command", e)
		}
		count := 0
		both := make(chan error, 2)
		barrier := make(chan struct{})
		for _, title := range []string{"regular", "priority"} {
			go func() {
				c := save(1)
				c.Title = title
				<-barrier
				_, e := recordRequirement(project, id, title, c)
				both <- e
			}()
		}
		close(barrier)
		for range 2 {
			if e := <-both; e == nil {
				count++
			} else if !errors.Is(e, mainline.ErrStale) && !errors.Is(e, domain.ErrRequirementConflict) {
				t.Fatal(e)
			}
		}
		if count != 1 {
			t.Fatal("concurrent plans silently overwrote one another")
		}
		if v, e := recordRequirement(project, id, "init", save(0)); e != nil || v.Version != 1 || v.Title != "Freight" {
			t.Fatal("lost idempotent reply", e)
		}
		active, e := ledger.Requirement(ctx, "", projectID, id, 0, project, nil, "", permit(project))
		if e != nil || active.Version != 2 || active.Title == "Other" {
			t.Fatal("scope or version", e)
		}
		who := project
		who.Subject.ID = "reviewer"
		if _, e := recordRequirement(project, id, "self", act("APPROVE", 2)); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("editing user reviewed their plan", e)
		}
		if v, e := recordRequirement(who, id, "approve", act("APPROVE", 2)); e != nil || v.Version != 3 || v.State != "REVIEWED" {
			t.Fatal("design", e)
		}
		early := act("ACCEPT", 3)
		early.DeliveryDigest = domain.ContentDigest([]byte("not-deployed"))
		if _, e := recordRequirement(who, id, "accept", early); !errors.Is(e, domain.ErrRequirementConflict) {
			t.Fatal("no deployment", e)
		}
		if v, e := recordRequirement(project, id, "defer", act("DEFER", 3)); e != nil || v.State != "DEFERRED" {
			t.Fatal("delay", e)
		}
		wb, e := ledger.Workbench(ctx, read, pipelineID)
		if e != nil || len(wb.Flows) != 1 {
			t.Fatal("expected exact run", e)
		}
		r := wb.Flows[0].RunID
		var digest string
		if e := admin.QueryRow(ctx, "SELECT input_digest FROM delivery.pipeline_runs WHERE tenant_id=$1 AND id=$2", project.TenantID, r).Scan(&digest); e != nil {
			t.Fatal(e)
		}
		linked := save(4)
		linked.Release = "联运 4.0"
		linked.PlannedAt = linked.PlannedAt.Add(-time.Nanosecond)
		linked.Changes = []domain.RequirementChange{{Pipeline: pipelineID, Run: r, InputDigest: digest}}
		if v, e := recordRequirement(project, id, "revise", linked); e != nil || v.State != "DRAFT" {
			t.Fatal("revised input retained old approval", e)
		}
		preview.Release = linked.Release
		preview.OpensAt, preview.ClosesAt = preview.OpensAt.Add(-time.Hour), preview.OpensAt
		if got, err := ledger.CheckPlan(ctx, projectID, project, preview, permit(project)); err != nil || got.Status != "BLOCKED" || len(got.Requirements) != 1 || got.Requirements[0].Version != 5 || len(got.Checks) != 3 || got.Checks[0].Status != "BLOCKED" || got.Checks[1].Status != "PASSED" || got.Checks[2].Status != "PASSED" {
			t.Fatal("lost current draft or nanosecond precision", err)
		}
		if got, e := ledger.Integration(ctx, projectID, id, 5, project, permit(project)); e != nil || got.Status != "BLOCKED" || len(got.Items) != 1 || got.Items[0].Run != r {
			t.Fatal("integration must assess the selected run only", got, e)
		}
		if _, e := ledger.Integration(ctx, projectID, id, 4, project, permit(project)); !errors.Is(e, domain.ErrRequirementConflict) {
			t.Fatal("superseded inputs", e)
		}
		if _, e := ledger.Integration(ctx, projectID, id, 5, foreign, permit(foreign)); !errors.Is(e, domain.ErrRequirementConflict) {
			t.Fatal("foreign requirement version", e)
		}
		for _, blocked := range []iamv1.Action{iamv1.ActionDevOpsRequirementRead, iamv1.ActionDevOpsPipelineRead, iamv1.ActionDevOpsRunRead, iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ActionDevOpsSourceConnectionRead} {
			deny := func(action iamv1.Action, kind iamv1.ResourceKind, target devopsv1.ResourceID) (port.Authorization, error) {
				if action == blocked {
					return port.Authorization{}, port.ErrActionDenied
				}
				return permit(project)(action, kind, target)
			}
			if got, e := ledger.Integration(ctx, projectID, id, 5, project, deny); !errors.Is(e, domain.ErrPublicationDenied) ||
				len(got.Items) > 0 || len(got.Workflow.Nodes) > 0 || got.Workflow.DefinitionDigest != "" {
				t.Fatal("missing read exposed assessment", blocked, e)
			}
		}
		checkHeads(project, "march", 21, "rate-01")
		moved, e := ledger.ReleaseSchedules(ctx, projectID, project, "", permit(project))
		if e != nil || len(moved.Items) != 2 || moved.Items[0].Release != "march" || moved.Items[0].Total != 21 || moved.Items[1].Release != linked.Release || moved.Items[1].Total != 1 {
			t.Fatal("moved requirement counted twice", moved, e)
		}
		checkHeads(project, linked.Release, 1, id)
		checkHeads(foreign, "march", 1, id)
		if p, e := find(project, mainline.RequirementFilter{Release: "march"}); e != nil || len(p.Items) != 20 || p.Items[0].ID != "rate-01" {
			t.Fatal("previous release resurfaced", e)
		}
		if p, e := find(project, mainline.RequirementFilter{Pipeline: pipelineID, Run: r, Release: "march"}); e != nil || len(p.Items) != 0 {
			t.Fatal("earlier or unrelated version", e)
		}
		byRun := mainline.RequirementFilter{Pipeline: pipelineID, Run: r}
		if p, e := find(project, byRun); e != nil || len(p.Items) != 1 || p.Items[0].ID != id || !p.Items[0].PlannedAt.Equal(linked.PlannedAt) {
			t.Fatal("missing reverse link or inexact calendar time", e)
		}
		if _, e := find(foreign, byRun); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatal("foreign run", e)
		}
		linked.Changes[0].InputDigest = domain.ContentDigest([]byte("new head"))
		linked.Expected = new(uint64)
		*linked.Expected = 5
		if _, e := recordRequirement(project, id, "replace", linked); !errors.Is(e, domain.ErrRequirementConflict) {
			t.Fatal("lost digest check", e)
		}
		if _, e := recordRequirement(project, id, "unlink", save(5)); e != nil {
			t.Fatal(e)
		}
		if p, e := find(project, byRun); e != nil || len(p.Items) != 0 {
			t.Fatal("unlinked revision resurfaces", e)
		}
		if v, e := ledger.Requirement(ctx, "", projectID, id, 5, project, nil, "", permit(project)); e != nil || len(v.Changes) != 1 || v.Changes[0].InputDigest != digest {
			t.Fatal("wrong historical link", e)
		}
		for _, sql := range []string{"DELETE FROM delivery.requirement_revisions WHERE false", "UPDATE delivery.requirement_revisions SET version=5 WHERE false"} {
			assertDenied(t, func() error { _, err := pool.Exec(ctx, sql); return err })
		}
		t.Logf("requirements: 20+2 rows, two tenants and concurrent saves in %s", time.Since(start))
	})

	t.Run("project release fences edits and reauthorizes retries", func(t *testing.T) {
		project := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		permit := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			d := auth(action, kind, id)
			d.RequestID = project.RequestID
			return d, nil
		}
		readProject := func() (mainline.ReleaseView, error) {
			return ledger.Release(ctx, "", projectID, project, nil, "", permit)
		}
		initial, err := readProject()
		if err != nil || initial.State != "EMPTY" || initial.Candidates == nil || initial.Steps == nil {
			t.Fatalf("empty project: %v", err)
		}
		graph := domain.ReleaseGraph{
			PlanRequired: true,
			Nodes:        []domain.ReleaseNode{{ID: "a", Kind: "VERIFY", Pipeline: pipelineID}, {ID: "b", Kind: "VERIFY", Pipeline: secondaryPipelineID}, {ID: "approval", Kind: "APPROVAL"}, {ID: "release", Kind: "RELEASE"}},
			Edges:        []domain.ReleaseEdge{{From: "a", To: "approval"}, {From: "b", To: "approval"}, {From: "approval", To: "release"}},
		}
		allow := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			d := auth(action, kind, id)
			d.DecisionID = string(action) + "-" + string(id)
			return d, nil
		}
		denySecond := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if id == secondaryPipelineID {
				return port.Authorization{}, port.ErrActionDenied
			}
			return allow(action, kind, id)
		}
		t.Run("workflow drafts and activations are independent versioned project assets", func(t *testing.T) {
			zero := uint64(0)
			command := domain.WorkflowCommand{Action: "SAVE", Name: "Daily change", Subject: "CHANGE", Expected: &zero, Graph: &domain.WorkflowGraph{
				Stages: []domain.WorkflowStage{{ID: "start", Name: "CI"}, {ID: "gate", Name: "Decision"}},
				Nodes: []domain.WorkflowNode{
					{ID: "ci", Stage: "start", Name: "Build", Kind: "PIPELINE", KindVersion: 1, Mode: "INVOKE", Pipeline: secondaryPipelineID, Needs: []string{}},
					{ID: "gate", Stage: "gate", Name: "Approve", Kind: "APPROVAL", KindVersion: 1, TimeoutHours: 3, Needs: []string{"ci"}},
				},
			}}
			save := func(c domain.WorkflowCommand, key string) (domain.WorkflowDefinition, error) {
				return ledger.ReviseWorkflow(ctx, projectID, project, c, key, allow)
			}
			if rows, err := ledger.WorkflowDefinitions(ctx, projectID, project, "", 0, allow); err != nil || len(rows) != 0 {
				t.Fatal("initial model catalog", err)
			}
			command.Graph.Nodes[0].Pipeline = "not-in-project"
			if _, err := save(command, "unbound"); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("out of project reference", err)
			}
			command.Graph.Nodes[0].Pipeline = secondaryPipelineID
			command.Graph.Stages[0].Layout = &domain.WorkflowLayout{Position: &domain.WorkflowPoint{X: -60, Y: 0}, Width: 420}
			command.Graph.Nodes[0].Layout = &domain.WorkflowLayout{Position: &domain.WorkflowPoint{X: 8, Y: 48}, Height: 170}
			first, err := save(command, "workflow-create")
			if err != nil || first.Revision != 1 || !first.ValidFor(project.TenantID, projectID) {
				t.Fatal("save workflow", err)
			}
			if _, err := save(command, "other-create"); !errors.Is(err, mainline.ErrStale) {
				t.Fatal("duplicate model", err)
			}
			activation := domain.WorkflowCommand{Action: "ACTIVATE", Expected: &first.Revision, ID: first.ID, Digest: first.Digest}
			if _, err := save(activation, "workflow-create"); !errors.Is(err, domain.ErrFlowConflict) {
				t.Fatal("changed retry", err)
			}
			if _, err := ledger.ReviseWorkflow(ctx, projectID, project, activation, "workflow-activate", denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("activation after pipeline denial", err)
			}
			// A caller with INSERT alone cannot replace content during activation.
			err = ledger.Store.WithinMainline(ctx, project, func(tx mainline.Transaction, now time.Time) error {
				wrong := first
				wrong.Revision, wrong.Action, wrong.RecordedAt, wrong.Active = 2, "ACTIVATE", now, &first.WorkflowVersion
				wrong.Graph.Nodes = append([]domain.WorkflowNode(nil), first.Graph.Nodes...)
				wrong.Graph.Nodes[1].TimeoutHours++
				return tx.AppendWorkflow(ctx, wrong, domain.ContentDigest([]byte("tamper")), first.Digest, []string{"one", "two"})
			})
			if !errors.Is(err, mainline.ErrStale) {
				t.Fatal("tampered activation", err)
			}
			activated, err := save(activation, "workflow-activate")
			if err != nil || activated.Active == nil || *activated.Active != first.WorkflowVersion || activated.Revision != 2 {
				t.Fatal("activate workflow", err)
			}
			updated := command
			updated.ID, updated.Expected = first.ID, &activated.Revision
			graph := first.Graph
			graph.Nodes = append([]domain.WorkflowNode(nil), first.Graph.Nodes...)
			graph.Nodes[0].Pipeline = pipelineID
			updated.Graph = &graph
			if _, err := ledger.ReviseWorkflow(ctx, projectID, project, updated, "change", denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("prior pipeline not reauthorized", err)
			}
			result := make(chan error, 2)
			for _, key := range []string{"model-a", "model-b"} {
				go func() { _, err := save(updated, key); result <- err }()
			}
			a, b := <-result, <-result
			if !(a == nil && errors.Is(b, mainline.ErrStale) || b == nil && errors.Is(a, mainline.ErrStale)) {
				t.Fatal("concurrent edit", a, b)
			}
			if old, err := save(command, "workflow-create"); err != nil || !reflect.DeepEqual(old, first) {
				t.Fatal("lost immutable receipt", err)
			}
			if _, err := ledger.ReviseWorkflow(ctx, projectID, project, command, "workflow-create", denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("replayed without permission", err)
			}
			if _, err := ledger.WorkflowDefinitions(ctx, projectID, project, first.ID, 1, denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("history leaked", err)
			}
			if rows, err := ledger.WorkflowDefinitions(ctx, projectID, project, "", 0, denySecond); err != nil || len(rows) != 1 || rows[0].Revision != 3 || rows[0].Version != 2 || rows[0].Active == nil || *rows[0].Active != first.WorkflowVersion {
				t.Fatal("live version was moved by edit", err)
			}
			if rows, err := ledger.WorkflowDefinitions(ctx, projectID, project, first.ID, 2, allow); err != nil || len(rows) != 1 || !reflect.DeepEqual(rows[0], activated) {
				t.Fatal("immutable activation", err)
			}
			latest, err := ledger.WorkflowDefinitions(ctx, projectID, project, first.ID, 3, allow)
			if err != nil || len(latest) != 1 {
				t.Fatal("read layout", err)
			}
			moved := latest[0].Graph
			moved.Stages = slices.Clone(moved.Stages)
			moved.Stages[0].Layout = &domain.WorkflowLayout{Position: &domain.WorkflowPoint{X: 260}, Width: 420}
			updated.Expected, updated.Graph = &latest[0].Revision, &moved
			next, err := save(updated, "move-stage")
			if err != nil || next.Version != 3 || next.Active == nil || *next.Active != activated.WorkflowVersion {
				t.Fatal("move stage", err)
			}
			reader := project
			reader.Subject.ID = "workflow-reader"
			readOnly := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if action != iamv1.ActionDevOpsPipelineRead {
					return port.Authorization{}, port.ErrActionDenied
				}
				grant, err := allow(action, kind, id)
				grant.Subject = reader.Subject
				return grant, err
			}
			if rows, err := ledger.WorkflowDefinitions(ctx, projectID, reader, first.ID, next.Revision, readOnly); err != nil || len(rows) != 1 || !reflect.DeepEqual(rows[0].Graph, moved) {
				t.Fatal("saved coordinates", err)
			}
			if rows, err := ledger.WorkflowDefinitions(ctx, projectID, reader, first.ID, 2, readOnly); err != nil || len(rows) != 1 || rows[0].Graph.Stages[0].Layout.Position.X != -60 {
				t.Fatal("moved historical stage", err)
			}
			for basis, expected := range map[string]domain.WorkflowDefinition{"active": activated, "previous": latest[0]} {
				comparison, err := ledger.CompareWorkflow(ctx, projectID, reader, first.ID, next.Revision, basis, readOnly)
				if err != nil || comparison.Scope != next.Scope || comparison.Project != projectID || comparison.Basis != basis ||
					!reflect.DeepEqual(comparison.Selected, next.WorkflowSummary) || !reflect.DeepEqual(comparison.Baseline, expected) {
					t.Fatal("comparison of immutable revisions", basis, err)
				}
			}
			if _, err := ledger.CompareWorkflow(ctx, projectID, project, first.ID, next.Revision, "previous", denySecond); err != nil {
				t.Fatal("unrelated historical pipeline prevented comparison", err)
			}
			denyCurrent := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if id == pipelineID {
					return port.Authorization{}, port.ErrActionDenied
				}
				return allow(action, kind, id)
			}
			for _, auth := range []mainline.ProjectAuthorization{denySecond, denyCurrent} {
				comparison, err := ledger.CompareWorkflow(ctx, projectID, project, first.ID, next.Revision, "active", auth)
				if !errors.Is(err, domain.ErrPublicationDenied) || !reflect.DeepEqual(comparison, mainline.WorkflowComparison{}) {
					t.Fatal("partial disclosure when either side lost read access", err)
				}
			}
			if _, err := ledger.CompareWorkflow(ctx, projectID, reader, first.ID, first.Revision, "previous", readOnly); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("invented baseline", err)
			}
			if view, err := readProject(); err != nil || view.State != "EMPTY" {
				t.Fatal("definition changed a running release", err)
			}
			for i := 1; i <= domain.MaximumWorkflowDefinitions; i++ {
				copy := command
				copy.Name = fmt.Sprintf("model-%02d", i)
				_, err = save(copy, copy.Name)
				if i < domain.MaximumWorkflowDefinitions && err != nil || i == domain.MaximumWorkflowDefinitions && !errors.Is(err, mainline.ErrStale) {
					t.Fatal("project model limit", i, err)
				}
			}
		})
		t.Run("template revisions are authorized append-only assets outside the running flow", func(t *testing.T) {
			none := uint64(0)
			create := domain.SaveTemplate{Name: "正式发布", Expected: &none, Graph: graph}
			save := func(c domain.SaveTemplate, key string) (domain.ReleaseTemplate, error) {
				return ledger.SaveTemplate(ctx, projectID, project, c, key, allow)
			}
			if _, err := ledger.SaveTemplate(ctx, projectID, project, create, "create", denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("hidden pipeline authorized", err)
			}
			missing := create
			missing.Graph.Nodes = append([]domain.ReleaseNode(nil), graph.Nodes...)
			missing.Graph.Nodes[1].Pipeline = "not-in-project"
			if _, err := save(missing, "other-project"); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("foreign pipeline", err)
			}
			first, err := save(create, "create")
			if err != nil || first.Version != 1 || !first.ValidFor(project.TenantID, projectID) {
				t.Fatal("create", err)
			}
			if _, err := save(create, "same-name"); !errors.Is(err, mainline.ErrStale) {
				t.Fatal("accepted duplicate name", err)
			}
			edit := domain.SaveTemplate{ID: first.ID, Name: create.Name, Expected: &first.Version, Graph: graph}
			edit.Graph.PlanRequired = false
			if _, err := save(edit, "create"); !errors.Is(err, domain.ErrFlowConflict) {
				t.Fatal("same key, different request", err)
			}
			changed := make(chan error, 2)
			for _, key := range []string{"write-a", "write-b"} {
				go func() { _, err := save(edit, key); changed <- err }()
			}
			a, b := <-changed, <-changed
			if (a != nil || !errors.Is(b, mainline.ErrStale)) && (b != nil || !errors.Is(a, mainline.ErrStale)) {
				t.Fatal("concurrent revisions", a, b)
			}
			if r, err := save(create, "create"); err != nil || !reflect.DeepEqual(r, first) {
				t.Fatal("original receipt", err)
			}
			if _, err := ledger.SaveTemplate(ctx, projectID, project, create, "create", denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("unauthorized retry", err)
			}
			read := func(a port.Authorization, id devopsv1.ResourceID, n uint64, check mainline.ProjectAuthorization) ([]domain.ReleaseTemplate, error) {
				return ledger.ReleaseTemplates(ctx, projectID, a, id, n, check)
			}
			if rows, err := read(project, first.ID, 1, allow); err != nil || len(rows) != 1 || !reflect.DeepEqual(rows[0], first) {
				t.Fatal("history", err)
			}
			// Exercise the database guard directly, without the domain's revision check.
			rollback := errors.New("discard template adoption probe")
			for _, probe := range []string{"exact", "name", "digest", "graph", "drop", "replace", "overwrite"} {
				err := ledger.Store.WithinMainline(ctx, project, func(tx mainline.Transaction, _ time.Time) error {
					g := graph
					origin := &domain.ReleaseTemplateOrigin{ReleaseTemplateRef: first.Reference(), Name: first.Name}
					f := domain.ReleaseFlow{Project: projectID, State: "DRAFT", Version: 1, Graph: &g, Template: origin}
					write := func(action string) error {
						return tx.SaveRelease(ctx, f, action, domain.ContentDigest([]byte(action)), domain.ContentDigest([]byte(probe)), []string{project.DecisionID, "activate"})
					}
					switch probe {
					case "name":
						origin.Name = "forged"
					case "digest":
						origin.Digest = domain.ContentDigest([]byte("wrong"))
					case "graph":
						g.PlanRequired = false
					}
					if err := write("SAVE"); err != nil {
						return err
					}
					f.Version, f.State = 2, "ARMED"
					switch probe {
					case "drop":
						f.Template = nil
					case "replace":
						origin.Version++
					}
					if err := write("ACTIVATE"); err != nil {
						return err
					}
					if probe == "overwrite" {
						f.Version, f.State, f.Template = 3, "DRAFT", nil
						if err := tx.SaveRelease(ctx, f, "SAVE", domain.ContentDigest([]byte("overwrite")), domain.ContentDigest([]byte(probe)), []string{project.DecisionID, "edit"}); err != nil {
							return err
						}
					}
					return rollback
				})
				want := mainline.ErrStale
				if probe == "exact" {
					want = rollback
				}
				if !errors.Is(err, want) {
					t.Fatal("template storage boundary", probe, err)
				}
			}
			if rows, err := read(project, "", 0, allow); err != nil || len(rows) != 1 || rows[0].Version != 2 || rows[0].Graph.PlanRequired || rows[0].Digest == first.Digest {
				t.Fatal("head", err)
			}
			if rows, err := read(project, "", 0, denySecond); err != nil || len(rows) != 0 {
				t.Fatal("metadata leaked", err)
			}
			if _, err := read(project, first.ID, 1, denySecond); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("history leaked", err)
			}
			foreign := project
			foreign.TenantID = "tenant-invisible"
			if _, err := read(foreign, first.ID, 1, allow); !errors.Is(err, domain.ErrPublicationDenied) {
				t.Fatal("tenant leaked", err)
			}
			for i := 1; i <= domain.MaximumReleaseTemplates; i++ {
				extra := create
				extra.Name = fmt.Sprintf("team %d", i)
				_, err := save(extra, extra.Name)
				if i < domain.MaximumReleaseTemplates && err != nil || i == domain.MaximumReleaseTemplates && !errors.Is(err, mainline.ErrStale) {
					t.Fatal("limit", i, err)
				}
			}
			if latest, err := readProject(); err != nil || latest.State != "EMPTY" || latest.Version != 0 {
				t.Fatal("template save changed flow", err)
			}
			assertDenied(t, func() error {
				_, e := pool.Exec(ctx, "DELETE FROM delivery.release_template_revisions WHERE false")
				return e
			})
		})
		cmd := &domain.ReleaseCommand{Action: "SAVE", Expected: &initial.Version, Graph: &graph}
		for range 2 {
			view, err := ledger.Release(ctx, "", projectID, project, cmd, "save", permit)
			if err != nil || view.Version != 1 || view.State != "DRAFT" || view.Graph == nil || !view.Graph.PlanRequired || len(view.Candidates) != 2 || view.Candidates[0].Repository == "" {
				t.Fatalf("save/retry %v, state %s", err, view.State)
			}
		}
		graph.Nodes[0].X++
		if _, err := ledger.Release(ctx, "", projectID, project, cmd, "save", permit); !errors.Is(err, mainline.ErrStale) {
			t.Fatalf("rebound key %v", err)
		}
		if _, err := ledger.Release(ctx, "", projectID, project, cmd, "stale", permit); !errors.Is(err, domain.ErrFlowConflict) {
			t.Fatalf("overwrote latest %v", err)
		}
		graph.Nodes[0].X--
		denied := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			d, _ := permit(action, kind, id)
			if id == secondaryPipelineID && action == iamv1.ActionDevOpsPipelineActivate {
				d.Subject.ID = "someone-else"
			}
			return d, nil
		}
		if v, err := ledger.Release(ctx, "", projectID, project, cmd, "save", denied); !errors.Is(err, domain.ErrPublicationDenied) || v.Graph != nil {
			t.Fatal("retry escaped exact identity check", err)
		}
		cross := authForTenant("tenant-invisible", project.Action, project.Resource.Kind, projectID)
		if v, err := ledger.Release(ctx, "", projectID, cross, nil, "", permit); !errors.Is(err, domain.ErrPublicationDenied) || v.Graph != nil {
			t.Fatal("read a different tenant", err)
		}
		latest, err := readProject()
		if err != nil || latest.Version != 1 || latest.Graph.Nodes[0].X != 0 {
			t.Fatal("stale edit was visible", err)
		}
		for _, scope := range []port.Authorization{project, cross} {
			if err := ledger.Store.WithinMainline(ctx, scope, func(tx mainline.Transaction, _ time.Time) error {
				refs, err := tx.ReleaseActorDecisions(ctx, latest)
				if err != nil {
					return err
				}
				if scope == project && (len(refs) != 1 || refs[latest.Author] != project.DecisionID) || scope == cross && len(refs) != 0 {
					t.Fatal("release actor escaped the authorized tenant or lost the original save decision")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ledger.Release(ctx, "", projectID, project, &domain.ReleaseCommand{Action: "ACTIVATE", Expected: &latest.Version}, "activate", permit); !errors.Is(err, domain.ErrInvalidFlow) {
			t.Fatal("armed a duplicate source or an unbound target", err)
		}
		split := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			d, _ := permit(action, kind, id)
			d.DecisionID = "permit-" + string(action)
			return d, nil
		}
		adopt := mainline.EnforceReleasePermissions{Action: "ENFORCE", Expected: &latest.Version, Confirm: projectID}
		for range 2 {
			if r, err := ledger.EnforcePermissions(ctx, projectID, project, adopt, "cutover", split); err != nil || r.Version != latest.Version || r.Mode != "ENFORCED" {
				t.Fatal("adopt/retry", r, err)
			}
		}
		if _, err := ledger.EnforcePermissions(ctx, projectID, project, adopt, "other", split); !errors.Is(err, mainline.ErrStale) {
			t.Fatal("another cutover", err)
		}
		// An old writer may still be serving traffic during a rolling upgrade.
		err = ledger.Store.WithinMainline(ctx, project, func(tx mainline.Transaction, _ time.Time) error {
			f, _, err := tx.ReleaseFlow(ctx, projectID, "")
			if err != nil {
				return err
			}
			if !f.Enforced || f.Version != latest.Version {
				t.Fatal("lost policy or changed graph")
			}
			f.Enforced = false
			f.Version++
			return tx.SaveRelease(ctx, f, "SAVE", domain.ContentDigest([]byte("old")), domain.ContentDigest([]byte("edit")), []string{project.DecisionID, "old-activation"})
		})
		if !errors.Is(err, mainline.ErrStale) {
			t.Fatal("accepted unsigned downgrade", err)
		}
		recovery := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, secondaryPipelineID)
		recovery.Subject.ID = "on-call"
		// Exercise both insert guards in transactions that intentionally abort.
		rolledBack := errors.New("end rollback probe")
		for _, decision := range []string{"", "project-rollback"} {
			err := ledger.Store.WithinMainline(ctx, recovery, func(tx mainline.Transaction, _ time.Time) error {
				p, mode, e := tx.RollbackAuthority(ctx, secondaryPipelineID)
				if e != nil || !mode || p != projectID {
					t.Fatal("wrong recovery policy", e)
				}
				if e = tx.RequestRollback(ctx, domain.RollbackRequest{RunID: "recovery-run", Version: 3}, decision); e != nil {
					return e
				}
				return rolledBack
			})
			if decision == "" && !errors.Is(err, domain.ErrPublicationDenied) || decision != "" && !errors.Is(err, rolledBack) {
				t.Fatal("recovery actor", decision, err)
			}
		}
		cmd.Expected = &latest.Version
		if v, err := ledger.Release(ctx, "", projectID, project, cmd, "new-edit", split); err != nil || v.Version != latest.Version+1 {
			t.Fatal("enforced edit", err)
		}
		// Probe the storage boundary with the API role and abort even the
		// successful sequence. No synthetic batch may survive in this project.
		for _, probe := range []string{"valid", "downgrade", "omit", "shift", "expire", "early", "noPolicy", "differentPolicy", "shiftPolicy", "overWindow"} {
			var attempted string
			e := ledger.Store.WithinMainline(ctx, project, func(tx mainline.Transaction, now time.Time) error {
				f, _, e := tx.ReleaseFlow(ctx, projectID, "")
				if e != nil {
					return e
				}
				write := func(action, state string) error {
					attempted = action
					f.Version++
					f.State = state
					return tx.SaveRelease(ctx, f, action, domain.ContentDigest([]byte(action)), domain.ContentDigest([]byte(probe)), []string{project.DecisionID, "release-" + action})
				}
				if probe == "downgrade" {
					f.Graph.PlanRequired = false
				}
				if e = write("ACTIVATE", "ARMED"); e != nil {
					return e
				}
				opens := now.UTC().Truncate(time.Second).Add(-time.Minute)
				if probe == "early" {
					opens = opens.Add(10 * time.Minute)
				}
				if probe == "expire" {
					opens = opens.Add(-2 * time.Hour)
				}
				f.Expires = opens.Add(time.Hour)
				if probe != "omit" {
					f.Plan = &domain.ReleasePlan{Release: "checkout-1", OpensAt: opens, ClosesAt: f.Expires, Requirements: []domain.PlannedRequirement{{ID: "pricing", Version: 2}}}
				}
				if f.Plan != nil && probe != "noPolicy" {
					record, err := tx.PlanPolicy(ctx, projectID, nil, "")
					if err != nil {
						return err
					}
					f.PlanPolicy = &record.Revision.PlanPolicy
					if probe == "differentPolicy" {
						f.PlanPolicy.Version++
					}
					if probe == "overWindow" {
						f.Plan.ClosesAt = opens.Add(24*time.Hour + time.Second)
					}
				}
				if e = write("START", "WAITING_APPROVAL"); e != nil {
					return e
				}
				if probe == "valid" {
					// Even a template change in the same transaction must not
					// rewrite the plan, graph or evidence awaiting approval.
					before, _, err := tx.ReleaseFlow(ctx, projectID, "")
					if err != nil || before.State != "WAITING_APPROVAL" {
						t.Fatal("batch before template write", err)
					}
					rows, err := tx.ReleaseTemplates(ctx, "", 0)
					if err != nil {
						return err
					}
					version := uint64(0)
					update := domain.SaveTemplate{Name: "滚动发布", Expected: &version, Graph: graph}
					if len(rows) > 0 {
						update.ID, update.Name, version = rows[0].ID, rows[0].Name, rows[0].Version
					}
					update.Graph.PlanRequired = !before.Graph.PlanRequired
					revision, err := update.Revision(project.TenantID, projectID, now)
					if err != nil {
						return err
					}
					if _, err = tx.RecordTemplate(ctx, revision, domain.ContentDigest([]byte("batch-key")), domain.ContentDigest([]byte("batch-edit")),
						[]string{project.DecisionID, "edit", "read-a", "read-b"}); err != nil {
						return err
					}
					after, _, err := tx.ReleaseFlow(ctx, projectID, "")
					if err != nil || !reflect.DeepEqual(before, after) {
						t.Fatal("in-flight batch changed during template edit", err)
					}
				}
				if probe == "shiftPolicy" {
					f.PlanPolicy = nil
				}
				if probe == "shift" {
					f.Plan.Requirements[0].Version++
				}
				if e = write("APPROVE", "APPROVED"); e != nil {
					return e
				}
				if e = write("RELEASE", "RELEASING"); e != nil {
					return e
				}
				last, e := tx.LastPlannedBatch(ctx, "checkout-1")
				if e != nil || last.Flow.Version != f.Version || last.At.IsZero() || last.Archived || last.Flow.State != "RELEASING" {
					t.Fatal("missing planned release", e)
				}
				if other, e := tx.LastPlannedBatch(ctx, "Checkout-1"); e != nil || other.Flow.Version != 0 {
					t.Fatal("ambiguous batch name", e)
				}
				f.Plan, f.PlanPolicy = nil, nil
				f.Expires = time.Time{}
				if e = write("RESET", "ARMED"); e != nil {
					return e
				}
				after, e := tx.LastPlannedBatch(ctx, "checkout-1")
				if e != nil || !after.Archived || after.Flow.Version != last.Flow.Version || after.At != last.At {
					t.Fatal("reset erased previous decision", e)
				}
				return rolledBack
			})
			want := mainline.ErrStale
			if probe == "valid" {
				want = rolledBack
			}
			expectedStep := map[string]string{"valid": "RESET", "downgrade": "ACTIVATE", "omit": "START", "shift": "APPROVE", "expire": "START", "early": "RELEASE", "noPolicy": "START", "differentPolicy": "START", "shiftPolicy": "APPROVE", "overWindow": "START"}
			if attempted != expectedStep[probe] || !errors.Is(e, want) {
				t.Fatalf("release storage %s at %s: %v, want %v", probe, attempted, e, want)
			}
		}
		for _, statement := range []string{"DELETE FROM delivery.release_permission_policies WHERE false", "UPDATE delivery.release_permission_policies SET version=1 WHERE false"} {
			assertDenied(t, func() error { _, err := pool.Exec(ctx, statement); return err })
		}
		assertDenied(t, func() error {
			_, err := pool.Exec(ctx, "DELETE FROM delivery.release_flow_versions WHERE false")
			return err
		})
		assertDenied(t, func() error {
			_, err := pool.Exec(ctx, "UPDATE delivery.release_flow_versions SET version=10 WHERE false")
			return err
		})
	})

	for index := 2; index <= 15; index++ {
		command := sourceAdmissionCommand(
			connectionID,
			observedConnectionVersion,
			updatedBinding.Value.Spec.ExternalRepositoryID,
			fmt.Sprintf("123e4567-e89b-42d3-a456-%012d", index),
		)
		admitted, err := admissionUsecase.Admit(ctx, command)
		if err != nil || len(admitted.Admission.Runs) != 2 {
			t.Fatalf("fill queued run capacity at %d=%#v err=%v", index, admitted, err)
		}
	}
	type concurrentAdmissionOutcome struct {
		index  int
		result runadmission.Result
		err    error
	}
	startAdmissions := make(chan struct{})
	admissionOutcomes := make(chan concurrentAdmissionOutcome, 2)
	for _, index := range []int{16, 17} {
		index := index
		go func() {
			<-startAdmissions
			command := sourceAdmissionCommand(
				connectionID,
				observedConnectionVersion,
				updatedBinding.Value.Spec.ExternalRepositoryID,
				fmt.Sprintf("123e4567-e89b-42d3-a456-%012d", index),
			)
			result, err := admissionUsecase.Admit(ctx, command)
			admissionOutcomes <- concurrentAdmissionOutcome{index: index, result: result, err: err}
		}()
	}
	close(startAdmissions)
	succeededAdmissions, capacityRejectedAdmissions := 0, 0
	for range 2 {
		outcome := <-admissionOutcomes
		switch {
		case outcome.err == nil:
			if outcome.result.Replayed || len(outcome.result.Admission.Runs) != 2 {
				t.Fatalf("concurrent capacity admission %d=%#v", outcome.index, outcome.result)
			}
			succeededAdmissions++
		case errors.Is(outcome.err, runadmission.ErrQueueCapacityExceeded):
			capacityRejectedAdmissions++
		default:
			t.Fatalf("concurrent capacity admission %d error=%v", outcome.index, outcome.err)
		}
	}
	if succeededAdmissions != 1 || capacityRejectedAdmissions != 1 {
		t.Fatalf(
			"concurrent capacity outcomes succeeded=%d rejected=%d",
			succeededAdmissions, capacityRejectedAdmissions,
		)
	}

	t.Run("project change search applies grants before pagination", func(t *testing.T) {
		project := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		collection := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, "collection")
		collection.List = true
		checks := 0
		var hide devopsv1.ResourceID
		permit := func(id devopsv1.ResourceID) (port.Authorization, error) {
			checks++
			if id == hide {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, id), nil
		}
		lookup := func(filter mainline.ChangeFilter) (mainline.ChangePage, error) {
			return ledger.Changes(ctx, projectID, project, collection, filter, permit)
		}
		started := time.Now()
		first, err := lookup(mainline.ChangeFilter{})
		if err != nil || len(first.Items) != 20 || first.NextAfter == "" || checks != 2 || first.ProjectID != projectID || first.Scope.TenantID != project.TenantID {
			t.Fatalf("first page rows=%d IAM checks=%d: %v", len(first.Items), checks, err)
		}
		next := mainline.ChangeFilter{After: first.NextAfter}
		second, err := lookup(next)
		if err != nil || len(second.Items) != 12 || second.NextAfter != "" || checks != 4 {
			t.Fatalf("second page rows=%d checks=%d: %v", len(second.Items), checks, err)
		}
		t.Logf("project change pages: %d+%d runs, %d distinct per-page pipeline decisions, %s excluding IAM transport", len(first.Items), len(second.Items), checks, time.Since(started))
		seen := map[devopsv1.ResourceID]bool{}
		var previous mainline.ProjectChange
		for _, row := range append(first.Items, second.Items...) {
			if seen[row.RunID] || previous.RunID != "" && (row.StartedAt.After(previous.StartedAt) ||
				row.StartedAt.Equal(previous.StartedAt) && row.RunID >= previous.RunID) {
				t.Fatal("duplicated or unordered run", row.RunID)
			}
			seen[row.RunID] = true
			previous = row
		}
		t.Run("exact repository scope and scoped cursors", func(t *testing.T) {
			q := mainline.ChangeFilter{Binding: first.Items[0].BindingID}
			page, e := lookup(q)
			if e != nil || q.Binding == "" || len(page.Items) == 0 || page.Items[0].RunID != first.Items[0].RunID {
				t.Fatal("missing repository runs", e)
			}
			for _, item := range page.Items {
				if item.BindingID != q.Binding {
					t.Fatal("foreign binding")
				}
			}
			if page.NextAfter != "" {
				q.After = page.NextAfter
				if more, e := lookup(q); e != nil || len(more.Items) == 0 {
					t.Fatal("scoped continuation", e)
				}
			}
			q.After = first.NextAfter
			if _, e := lookup(q); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("reused an unfiltered cursor", e)
			}
			if none, e := lookup(mainline.ChangeFilter{Binding: "unrelated-repository"}); e != nil || len(none.Items) != 0 {
				t.Fatal("empty scope", e)
			}
		})
		t.Run("recompute authorized checks across pages", func(t *testing.T) {
			window := domain.CheckWindow{From: previous.StartedAt.Truncate(time.Second), Until: first.Items[0].StartedAt.Truncate(time.Second).Add(time.Second)}
			var excluded devopsv1.ResourceID
			read := func(w domain.CheckWindow) domain.CheckMetrics {
				t.Helper()
				view, e := ledger.CheckMetrics(ctx, projectID, project, collection, w, func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					if id == hide || id == excluded {
						return port.Authorization{}, port.ErrPermissionDenied
					}
					return auth(action, kind, id), nil
				})
				if e != nil || view.Status != "READY" || view.Digest == "" || view.Summary == nil || view.ProjectID != projectID || view.Scope != first.Scope || view.Window != w {
					t.Fatalf("metrics read failed: %v %s", e, view.Status)
				}
				return view
			}
			start := time.Now()
			full := read(window)
			if len(full.Items) != 32 || full.Digest != read(window).Digest || full.Summary.Open < 30 {
				t.Fatalf("all authorized checks: %d %+v", len(full.Items), full.Summary)
			}
			for _, item := range full.Items {
				if !seen[item.RunID] {
					t.Fatal("unknown admission")
				}
			}
			t.Logf("recomputed 32 authorized checks twice in %s (database, excluding IAM transport)", time.Since(start))
			hide = first.Items[0].PipelineID
			part := read(window)
			if len(part.Items) != 16 || part.Digest == full.Digest {
				t.Fatal("pipeline grants")
			}
			excluded = part.Items[0].RunID
			part = read(window)
			if len(part.Items) != 15 || part.Items[0].RunID == excluded {
				t.Fatal("run grant")
			}
			window.PipelineID = hide
			if denied := read(window); len(denied.Items) != 0 || denied.Summary.Elapsed.Samples != 0 || denied.Summary.Elapsed.P50 != nil {
				t.Fatal("denied data in report")
			}
			hide, excluded = "", ""
			if len(read(window).Items) != 16 {
				t.Fatal("pipeline filter")
			}
			window.Until = window.From
			window.From = window.Until.Add(-time.Second)
			if len(read(window).Items) != 0 {
				t.Fatal("end must be exclusive")
			}
		})
		hide = first.Items[19].PipelineID
		if page, e := lookup(next); !errors.Is(e, mainline.ErrStale) || len(page.Items) > 0 {
			t.Fatalf("cursor survived revoked pipeline: %v", e)
		}
		visible, e := lookup(mainline.ChangeFilter{})
		if e != nil || len(visible.Items) != 16 || visible.NextAfter != "" {
			t.Fatalf("pipeline isolation: %v %d", e, len(visible.Items))
		}
		for _, row := range visible.Items {
			if row.PipelineID == hide {
				t.Fatal("unauthorized run disclosed")
			}
		}
		hide = ""
		next.Query = "MR #42"
		if _, e := lookup(next); !errors.Is(e, mainline.ErrStale) {
			t.Fatalf("cross-filter cursor: %v", e)
		}
		specific, e := lookup(mainline.ChangeFilter{Pipeline: pipelineID, Query: "MR #42", Status: devopsv1.PipelineRunQueued})
		if e != nil || len(specific.Items) < 15 || len(specific.Items) > 16 {
			t.Fatalf("MR search results %d: %v", len(specific.Items), e)
		}
		for _, q := range []string{"%", "_no_match", "MR #99999999"} {
			if page, e := lookup(mainline.ChangeFilter{Query: q}); e != nil || len(page.Items) > 0 {
				t.Fatalf("literal search %q matched %d: %v", q, len(page.Items), e)
			}
		}
		r := firstAdmission.Admission.Runs[0]
		t.Run("exact MR and frozen GitLab binding", func(t *testing.T) {
			filter := mainline.ChangeFilter{Number: r.Input.Change.Number, Binding: r.Input.RepositoryBindingID, BindingDigest: r.Input.RepositoryBindingDigest}
			if filter.Number < 10 || filter.BindingDigest == "" {
				t.Fatal("need multi-digit MR with frozen input")
			}
			matches, err := lookup(filter)
			if err != nil || matches.Number != filter.Number || matches.BindingDigest != filter.BindingDigest || len(matches.Items) == 0 {
				t.Fatal("missing exact matches", err)
			}
			for _, item := range matches.Items {
				if item.Number != filter.Number || item.BindingID != filter.Binding || item.BindingDigest != filter.BindingDigest {
					t.Fatal("unrelated run")
				}
			}
			for _, modify := range []func(*mainline.ChangeFilter){
				func(q *mainline.ChangeFilter) { q.Number /= 10 },
				func(q *mainline.ChangeFilter) { q.BindingDigest = domain.ContentDigest([]byte("rotated")) },
				func(q *mainline.ChangeFilter) { q.Binding = "foreign" },
			} {
				q := filter
				modify(&q)
				if other, err := lookup(q); err != nil || len(other.Items) != 0 {
					t.Fatal("matched another repository or MR", err)
				}
			}
			filter.After = first.NextAfter
			if _, err := lookup(filter); !errors.Is(err, mainline.ErrStale) {
				t.Fatal("accepted unscoped cursor", err)
			}
		})
		match, e := lookup(mainline.ChangeFilter{Query: string(r.ID)})
		if e != nil || len(match.Items) != 1 || match.Items[0].RunID != r.ID {
			t.Fatalf("run lookup %d: %v", len(match.Items), e)
		}
		run := auth(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, r.ID)
		if e := repository.WithinMainline(ctx, read, func(tx mainline.Transaction, _ time.Time) error {
			scoped, err := tx.ChangeSnapshot(ctx, r.ID)
			if err != nil {
				return err
			}
			if scoped.PipelineID != pipelineID || scoped.ProjectID != projectID || len(scoped.Checks) != 0 || len(scoped.Artifacts) != 0 || len(scoped.Deliveries) != 0 {
				return errors.New("queued change inherited unrelated deliveries")
			}
			_, err = tx.HistoricalEnrollment(ctx, r, domain.Candidate{Number: r.Input.Change.Number})
			if !errors.Is(err, domain.ErrPublicationDenied) {
				if err == nil {
					return errors.New("queued check acquired historical approval")
				}
				return err
			}
			return nil
		}); e != nil {
			t.Fatalf("isolated change snapshot: %v", e)
		}
		detail, e := ledger.Change(ctx, projectID, pipelineID, r.ID, project, read, run)
		if e != nil || detail.Flow.RunID != r.ID || detail.InputDigest != r.InputDigest || detail.BindingID != r.Input.RepositoryBindingID ||
			detail.Delivery != nil || detail.Target != nil || detail.Flow.CheckState != r.Status.State {
			t.Fatalf("queued check detail: %v", e)
		}
		wrong := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, secondaryPipelineID)
		if _, e := ledger.Change(ctx, projectID, secondaryPipelineID, r.ID, project, wrong, run); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatalf("sibling pipeline: %v", e)
		}
		run.Subject.ID = "different-user"
		if _, e := ledger.Change(ctx, projectID, pipelineID, r.ID, project, read, run); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatalf("mixed principals: %v", e)
		}
		project.TenantID = "tenant-invisible"
		if _, e := lookup(mainline.ChangeFilter{}); !errors.Is(e, domain.ErrPublicationDenied) {
			t.Fatalf("mixed tenancy %v", e)
		}
		collection.TenantID = project.TenantID
		if page, e := lookup(mainline.ChangeFilter{}); e != nil || len(page.Items) != 0 {
			t.Fatalf("cross-tenant search returned %d: %v", len(page.Items), e)
		}
	})
	draftUpdate := devopsv1.UpdatePipelineDraftRequest{Draft: draft(bindingTwo.ID)}
	draftResult, err := usecase.UpdatePipelineDraft(ctx, pipelineconfiguration.UpdatePipelineDraftCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID, ExpectedResourceVersion: secondActivation.Value.Pipeline.Metadata.ResourceVersion,
		Request: draftUpdate, IdempotencyKey: "update-pipeline-integration",
	})
	if err != nil {
		t.Fatalf("update Pipeline draft: %v", err)
	}
	thirdActivation, err := usecase.ActivatePipeline(ctx, pipelineconfiguration.ActivatePipelineCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID, ExpectedResourceVersion: draftResult.Value.Metadata.ResourceVersion,
		IdempotencyKey: "activate-pipeline-integration-three",
	})
	if err != nil || thirdActivation.Value.Revision.Revision != 3 {
		t.Fatalf("activate third revision=%#v err=%v", thirdActivation, err)
	}
	if _, err := admin.Exec(ctx, `UPDATE delivery.source_connections
		SET document = jsonb_set(
			jsonb_set(document, '{status,health}', '"PENDING"'),
			'{status,reason}', '"CONFIGURATION_CHANGED"'
		)
		WHERE tenant_id = 'tenant-one' AND id = $1`, connectionID); err != nil {
		t.Fatalf("make current source connection unavailable: %v", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE delivery.repository_bindings
		SET document = jsonb_set(
			jsonb_set(document, '{status,health}', '"PENDING"'),
			'{status,reason}', '"CONFIGURATION_CHANGED"'
		)
		WHERE tenant_id = 'tenant-one' AND id = $1`, bindingOne.ID); err != nil {
		t.Fatalf("make admitted repository binding unavailable: %v", err)
	}
	replayAfterDraftReplacement, err := ingressUsecase.Receive(ctx, firstAdmissionCommand)
	if err != nil || !replayAfterDraftReplacement.Replayed ||
		len(replayAfterDraftReplacement.Admission.Runs) != 2 {
		t.Fatalf("replay after mutable draft replacement=%#v err=%v", replayAfterDraftReplacement, err)
	}
	readPipeline, err := usecase.GetPipeline(ctx, pipelineconfiguration.GetPipelineQuery{
		Authorization: auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID,
	})
	if err != nil || readPipeline.Metadata.ResourceVersion != thirdActivation.Value.Pipeline.Metadata.ResourceVersion {
		t.Fatalf("read current Pipeline=%#v err=%v", readPipeline, err)
	}
	readRevision, err := usecase.GetPipelineRevision(ctx, pipelineconfiguration.GetPipelineRevisionQuery{
		Authorization: auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID, PipelineRevisionID: firstActivation.Value.Revision.ID,
	})
	if err != nil || readRevision.ID != firstActivation.Value.Revision.ID ||
		readRevision.ContentDigest != firstActivation.Value.Revision.ContentDigest {
		t.Fatalf("read immutable PipelineRevision=%#v err=%v", readRevision, err)
	}
	_, err = usecase.GetPipelineRevision(ctx, pipelineconfiguration.GetPipelineRevisionQuery{
		Authorization: auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, "pipeline-other"),
		PipelineID:    "pipeline-other", PipelineRevisionID: firstActivation.Value.Revision.ID,
	})
	if !errors.Is(err, pipelineconfiguration.ErrNotFound) {
		t.Fatalf("cross-parent PipelineRevision error=%v", err)
	}

	replayedDraft, err := usecase.UpdatePipelineDraft(ctx, pipelineconfiguration.UpdatePipelineDraftCommand{
		Authorization: auth(iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, pipelineID),
		PipelineID:    pipelineID, ExpectedResourceVersion: secondActivation.Value.Pipeline.Metadata.ResourceVersion,
		Request: draftUpdate, IdempotencyKey: "update-pipeline-integration",
	})
	if err != nil || !replayedDraft.Replayed || replayedDraft.Value.Metadata.ResourceVersion != draftResult.Value.Metadata.ResourceVersion ||
		replayedDraft.Value.Metadata.ResourceVersion == thirdActivation.Value.Pipeline.Metadata.ResourceVersion {
		t.Fatalf("stored replay snapshot=%#v err=%v", replayedDraft, err)
	}
	projectReplay, err := usecase.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{
		Authorization: auth(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectID),
		Request:       projectRequest, IdempotencyKey: "create-project-integration",
	})
	if err != nil || !projectReplay.Replayed || projectReplay.Value != project.Value {
		t.Fatalf("project replay=%#v err=%v", projectReplay, err)
	}
	if updatedBinding.Value.ContentDigest == firstActivation.Value.Revision.Spec.RepositoryBindingDigest {
		t.Fatal("updated binding digest did not change")
	}

	err = repository.WithinTransaction(ctx, "tenant-other", func(ctx context.Context, tx pipelineconfiguration.Transaction) error {
		_, found, err := tx.LoadProject(ctx, projectID)
		if err != nil {
			return err
		}
		if found {
			return errors.New("cross-tenant Project was visible")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("forced RLS cross-tenant read: %v", err)
	}
	err = repository.WithinAdmissionTransaction(ctx, "tenant-other", func(
		ctx context.Context,
		tx runadmission.Transaction,
	) error {
		_, found, err := tx.LoadAdmission(ctx, firstAdmission.Admission.Event.ID)
		if err != nil {
			return err
		}
		if found {
			return errors.New("cross-tenant SourceEvent was visible")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("forced RLS cross-tenant admission read: %v", err)
	}
	queuedRun := firstAdmission.Admission.Runs[0]
	if readRun, err := runController.Get(ctx, runcontrol.GetQuery{
		Authorization: auth(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, queuedRun.ID),
		RunID:         queuedRun.ID,
	}); err != nil || readRun != queuedRun {
		t.Fatalf("read authorized PipelineRun=%#v err=%v", readRun, err)
	}
	otherTenantRead := auth(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, queuedRun.ID)
	otherTenantRead.TenantID = "tenant-other"
	if _, err := runController.Get(ctx, runcontrol.GetQuery{
		Authorization: otherTenantRead, RunID: queuedRun.ID,
	}); !errors.Is(err, runcontrol.ErrNotFound) {
		t.Fatalf("cross-tenant PipelineRun read error=%v", err)
	}
	pendingTiming := readCheckTiming(t, ctx, ledger, queuedRun)
	if pendingTiming.Coverage != "OPEN" || pendingTiming.ElapsedUs != nil || pendingTiming.FirstClaimUs != nil || len(pendingTiming.Tasks) != 0 {
		t.Fatal("unclaimed run was assigned time")
	}
	queuedCancellation := runcontrol.CancelCommand{
		Authorization: auth(iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, queuedRun.ID),
		RunID:         queuedRun.ID, ExpectedResourceVersion: queuedRun.Status.ResourceVersion,
		IdempotencyKey: "cancel-queued-integration",
	}
	cancelledQueued, err := runController.Cancel(ctx, queuedCancellation)
	if err != nil || cancelledQueued.Replayed ||
		cancelledQueued.Value.Status.State != devopsv1.PipelineRunCancelled ||
		cancelledQueued.Value.Status.CancellationRequestedAt == nil ||
		cancelledQueued.Value.Status.CompletedAt == nil {
		t.Fatalf("cancel queued PipelineRun=%#v err=%v", cancelledQueued, err)
	}
	cancelledTiming := readCheckTiming(t, ctx, ledger, cancelledQueued.Value)
	if cancelledTiming.Coverage != "MISSING" || cancelledTiming.ElapsedUs == nil || cancelledTiming.TaskUs != nil ||
		cancelledTiming.GapUs != nil || cancelledTiming.FirstClaimUs != nil || len(cancelledTiming.Tasks) != 0 {
		t.Fatal("cancelled queue entry counted as zero-cost execution")
	}
	replayedQueued, err := runController.Cancel(ctx, queuedCancellation)
	if err != nil || !replayedQueued.Replayed || !reflect.DeepEqual(replayedQueued.Value, cancelledQueued.Value) {
		t.Fatalf("replay queued PipelineRun cancellation=%#v err=%v", replayedQueued, err)
	}
	changedQueued := queuedCancellation
	changedQueued.ExpectedResourceVersion++
	if _, err := runController.Cancel(ctx, changedQueued); !errors.Is(err, runcontrol.ErrIdempotencyConflict) {
		t.Fatalf("changed PipelineRun cancellation replay error=%v", err)
	}

	runReplay := runcontrol.ReplayCommand{
		Authorization: auth(
			iamv1.ActionDevOpsRunReplay, iamv1.ResourcePipelineRun,
			cancelledQueued.Value.ID,
		),
		SourceRunID:             cancelledQueued.Value.ID,
		ExpectedResourceVersion: cancelledQueued.Value.Status.ResourceVersion,
		IdempotencyKey:          "replay-terminal-integration",
	}
	replayedRun, err := runController.Replay(ctx, runReplay)
	if err != nil || replayedRun.Replayed || replayedRun.Value.Replay == nil ||
		replayedRun.Value.Replay.SourceRunID != cancelledQueued.Value.ID ||
		replayedRun.Value.Replay.RequestedBy != runReplay.Authorization.Subject ||
		!reflect.DeepEqual(replayedRun.Value.Input, cancelledQueued.Value.Input) ||
		replayedRun.Value.InputDigest != cancelledQueued.Value.InputDigest ||
		replayedRun.Value.Status.State != devopsv1.PipelineRunQueued ||
		replayedRun.Value.Status.ResourceVersion != 1 {
		t.Fatalf("replay terminal PipelineRun=%#v err=%v", replayedRun, err)
	}
	readReplayedRun, err := runController.Get(ctx, runcontrol.GetQuery{
		Authorization: auth(
			iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, replayedRun.Value.ID,
		),
		RunID: replayedRun.Value.ID,
	})
	if err != nil || !reflect.DeepEqual(readReplayedRun, replayedRun.Value) {
		t.Fatalf("read replayed PipelineRun=%#v err=%v", readReplayedRun, err)
	}
	exactRunReplay, err := runController.Replay(ctx, runReplay)
	if err != nil || !exactRunReplay.Replayed ||
		!reflect.DeepEqual(exactRunReplay.Value, replayedRun.Value) {
		t.Fatalf("equal manual replay=%#v err=%v", exactRunReplay, err)
	}
	changedRunReplay := runReplay
	changedRunReplay.ExpectedResourceVersion++
	if _, err := runController.Replay(ctx, changedRunReplay); !errors.Is(err, runcontrol.ErrIdempotencyConflict) {
		t.Fatalf("changed manual replay error=%v", err)
	}
	capacityRunReplay := runReplay
	capacityRunReplay.IdempotencyKey = "replay-terminal-at-capacity"
	if _, err := runController.Replay(ctx, capacityRunReplay); !errors.Is(err, runcontrol.ErrQueueCapacityExceeded) {
		t.Fatalf("manual replay queue-capacity error=%v", err)
	}
	nonterminalRun := firstAdmission.Admission.Runs[1]
	if _, err := runController.Replay(ctx, runcontrol.ReplayCommand{
		Authorization: auth(
			iamv1.ActionDevOpsRunReplay, iamv1.ResourcePipelineRun, nonterminalRun.ID,
		),
		SourceRunID:             nonterminalRun.ID,
		ExpectedResourceVersion: nonterminalRun.Status.ResourceVersion,
		IdempotencyKey:          "replay-nonterminal-integration",
	}); !errors.Is(err, runcontrol.ErrNotTerminal) {
		t.Fatalf("nonterminal manual replay error=%v", err)
	}
	staleRunReplay := runReplay
	staleRunReplay.ExpectedResourceVersion--
	staleRunReplay.IdempotencyKey = "replay-stale-integration"
	if _, err := runController.Replay(ctx, staleRunReplay); !errors.Is(err, runcontrol.ErrResourceVersionConflict) {
		t.Fatalf("stale manual replay error=%v", err)
	}
	otherTenantReplay := runReplay
	otherTenantReplay.Authorization.TenantID = "tenant-other"
	otherTenantReplay.IdempotencyKey = "replay-other-tenant-integration"
	if _, err := runController.Replay(ctx, otherTenantReplay); !errors.Is(err, runcontrol.ErrNotFound) {
		t.Fatalf("cross-tenant manual replay error=%v", err)
	}
	cancelledReplay, err := runController.Cancel(ctx, runcontrol.CancelCommand{
		Authorization: auth(
			iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, replayedRun.Value.ID,
		),
		RunID:                   replayedRun.Value.ID,
		ExpectedResourceVersion: replayedRun.Value.Status.ResourceVersion,
		IdempotencyKey:          "cancel-replayed-run-integration",
	})
	if err != nil || cancelledReplay.Value.Replay == nil ||
		cancelledReplay.Value.Replay.SourceRunID != cancelledQueued.Value.ID ||
		cancelledReplay.Value.Status.State != devopsv1.PipelineRunCancelled {
		t.Fatalf("cancel replayed PipelineRun=%#v err=%v", cancelledReplay, err)
	}
	exactReplayAfterTransition, err := runController.Replay(ctx, runReplay)
	if err != nil || !exactReplayAfterTransition.Replayed ||
		!reflect.DeepEqual(exactReplayAfterTransition.Value, replayedRun.Value) {
		t.Fatalf("equal replay after result transition=%#v err=%v", exactReplayAfterTransition, err)
	}
	descendantReplay, err := runController.Replay(ctx, runcontrol.ReplayCommand{
		Authorization: auth(
			iamv1.ActionDevOpsRunReplay, iamv1.ResourcePipelineRun,
			cancelledReplay.Value.ID,
		),
		SourceRunID:             cancelledReplay.Value.ID,
		ExpectedResourceVersion: cancelledReplay.Value.Status.ResourceVersion,
		IdempotencyKey:          "replay-replayed-run-integration",
	})
	if err != nil || descendantReplay.Value.Replay == nil ||
		descendantReplay.Value.Replay.SourceRunID != replayedRun.Value.ID ||
		descendantReplay.Value.Replay.SourceRunID == cancelledQueued.Value.ID ||
		!reflect.DeepEqual(descendantReplay.Value.Input, cancelledQueued.Value.Input) ||
		descendantReplay.Value.InputDigest != cancelledQueued.Value.InputDigest {
		t.Fatalf("replay descendant=%#v err=%v", descendantReplay, err)
	}
	var prematureTaskCount int
	if err := admin.QueryRow(ctx, `SELECT count(*)
		FROM delivery.pipeline_run_tasks
		WHERE run_id IN ($1, $2)`, replayedRun.Value.ID, descendantReplay.Value.ID).Scan(
		&prematureTaskCount,
	); err != nil || prematureTaskCount != 0 {
		t.Fatalf("manual replay created executor intent count=%d err=%v", prematureTaskCount, err)
	}
	admissionAfterManualReplay, err := ingressUsecase.Receive(ctx, firstAdmissionCommand)
	if err != nil || !admissionAfterManualReplay.Replayed ||
		len(admissionAfterManualReplay.Admission.Runs) != 2 ||
		admissionAfterManualReplay.Admission.Runs[0].Replay != nil ||
		admissionAfterManualReplay.Admission.Runs[1].Replay != nil {
		t.Fatalf("source replay included manual descendants=%#v err=%v", admissionAfterManualReplay, err)
	}
	forgedReplayTransaction, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forgedReplayTransaction.Exec(
		ctx, `SELECT set_config('matrix.devops_tenant_id', 'tenant-one', true)`,
	); err != nil {
		t.Fatal(err)
	}
	_, err = forgedReplayTransaction.Exec(
		ctx, `SELECT delivery.commit_pipeline_run_replay(1, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb)`,
	)
	assertPostgresCode(t, err, "22023")
	if err := forgedReplayTransaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	assertDenied(t, func() error {
		_, err := pool.Exec(ctx, `INSERT INTO delivery.projects (tenant_id,id,resource_version,document) VALUES ('tenant-one','forbidden',1,'{}')`)
		return err
	})
	assertDenied(t, func() error {
		_, err := pool.Exec(ctx, `INSERT INTO delivery.source_events DEFAULT VALUES`)
		return err
	})
	assertDenied(t, func() error { _, err := pool.Exec(ctx, `SELECT count(*) FROM delivery.audit_operations`); return err })
	assertDenied(t, func() error { _, err := pool.Exec(ctx, `SELECT count(*) FROM delivery.audit_outbox`); return err })
	readiness, err := repository.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessReady {
		t.Fatalf("DevOps API readiness=%#v err=%v", readiness, err)
	}
	buildRepository, err := devopspostgres.NewBuildExecutionRepository(workerPool)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("a second binding cannot turn one repository into a joint execution", func(t *testing.T) {
		// These real runs are a fan-out of one event. Supply a different,
		// existing binding for the second run and plausible archive digests.
		// A well-shaped plan cannot authorize unverified inputs.
		runs := firstAdmission.Admission.Runs
		report := domain.ReleaseIntegration{Scope: runs[0].Scope, Project: projectID, Release: "march", Status: "READY", Digest: domain.ContentDigest([]byte("march"))}
		plan := domain.JointPlan{Scope: report.Scope, Project: projectID, Release: report.Release, Digest: report.Digest, Attempt: 1}
		for i, id := range []devopsv1.ResourceID{bindingOne.ID, bindingTwo.ID} {
			run := runs[i]
			plan.Sources = append(plan.Sources, domain.JointSource{
				RequirementChange: domain.RequirementChange{Pipeline: run.PipelineID, Run: run.ID, InputDigest: run.InputDigest},
				Binding:           id, Digest: domain.ContentDigest([]byte(run.ID)),
			})
		}
		if !plan.Valid() {
			t.Fatal("fixture is not a valid candidate")
		}
		ids := make([]string, 24)
		for i := range ids {
			ids[i] = fmt.Sprintf("decision-%d", i)
		}
		a := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		err := repository.WithinMainline(ctx, a, func(tx mainline.Transaction, _ time.Time) error {
			_, err := tx.JointCheck(ctx, report, &plan, domain.ContentDigest([]byte("test-march")), ids)
			return err
		})
		if !errors.Is(err, mainline.ErrStale) {
			t.Fatalf("unverified inputs: %v", err)
		}
		if _, ok, err := buildRepository.ClaimJoint(ctx, "verification-worker"); err != nil || ok {
			t.Fatalf("claimed invalid input: %v, %v", ok, err)
		}
		assertDenied(t, func() error { _, err := workerPool.Exec(ctx, `SELECT count(*) FROM delivery.joint_checks`); return err })
		assertDenied(t, func() error { _, err := pool.Exec(ctx, `DELETE FROM delivery.joint_checks WHERE false`); return err })
	})
	assertBuildWorkerAuthorityAndHeartbeat(t, ctx, workerPool, buildRepository)
	assertDenied(t, func() error { _, err := workerPool.Exec(ctx, `SELECT count(*) FROM delivery.projects`); return err })
	assertDenied(t, func() error {
		_, err := workerPool.Exec(ctx, `SELECT count(*) FROM delivery.source_events`)
		return err
	})
	assertDenied(t, func() error {
		_, err := workerPool.Exec(ctx, `SELECT count(*) FROM delivery.pipeline_run_tasks`)
		return err
	})
	assertDenied(t, func() error {
		_, err := workerPool.Exec(
			ctx, `SELECT * FROM delivery.lock_pipeline_run_for_replay($1, $2)`,
			queuedRun.ID, queuedRun.Status.ResourceVersion,
		)
		return err
	})
	assertDenied(t, func() error {
		_, err := workerPool.Exec(
			ctx, `SELECT delivery.commit_pipeline_run_replay(1, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb)`,
		)
		return err
	})
	assertDenied(t, func() error {
		_, err := pool.Exec(ctx, `SELECT count(*) FROM delivery.pipeline_run_tasks`)
		return err
	})
	for _, other := range []*pgxpool.Pool{workerPool, checkReporterPool} {
		assertDenied(t, func() error {
			_, err := other.Exec(ctx, `SELECT * FROM delivery.read_check_windows($1,$2,$3,true)`, queuedRun.ProjectID, queuedRun.PipelineID, queuedRun.ID)
			return err
		})
	}
	assertRunLifecyclePersistenceAndFencing(
		t, ctx, admin, pool, workerPool, checkReporterPool, sourceFetcher, buildRepository,
		checkRepository, runController, ledger,
	)
	assertTerminalAuditFacts(t, ctx, admin)
	assertCancellationAuditFacts(t, ctx, admin)
	assertReplayAuditFacts(t, ctx, admin)
	outbox, err := devopspostgres.NewAuditOutboxRepository(workerPool)
	if err != nil {
		t.Fatal(err)
	}
	workerReadiness, err := outbox.Readiness(ctx)
	if err != nil || workerReadiness.State != devopsv1.ReadinessReady {
		t.Fatalf("DevOps Audit worker readiness=%#v err=%v", workerReadiness, err)
	}
	// The independently provisioned tenant contributes one project event.
	// The graph saved while the other pipeline was live adds one draft
	// mutation and one audit event. It must not create a new revision.
	const activeDraftWrites = 1
	const initialFacts = 92 + activeDraftWrites
	var isolated int
	if e := admin.QueryRow(ctx, "SELECT count(*) FROM delivery.audit_outbox WHERE tenant_id='other-tenant'").Scan(&isolated); e != nil || isolated != 1 {
		t.Fatal("other tenant project audit", isolated, e)
	}
	snapshot, err := outbox.Snapshot(ctx)
	if err != nil || snapshot.Pending != initialFacts || snapshot.Delivered != 0 {
		t.Fatalf("initial Audit outbox snapshot=%#v err=%v", snapshot, err)
	}
	for index := 0; index < initialFacts; index++ {
		claim, found, err := outbox.Claim(ctx, "audit-worker-integration", 30*time.Second)
		if err != nil || !found {
			t.Fatalf("claim Audit event %d=%#v found=%t err=%v", index, claim, found, err)
		}
		if err := auditv1.ValidateEventForSource(auditv1.SourceDevOps, claim.Event); err != nil {
			t.Fatalf("claimed Audit event %d: %v", index, err)
		}
		if index == 0 {
			err = outbox.Complete(ctx, auditdispatch.Completion{
				TenantID: claim.TenantID, EventID: claim.EventID, WorkerID: "audit-worker-integration",
				FencingToken: claim.FencingToken + 1, Outcome: auditdispatch.OutcomeDelivered,
			})
			if !errors.Is(err, auditdispatch.ErrStaleLease) {
				t.Fatalf("stale Audit fence error=%v", err)
			}
		}
		if err := outbox.Complete(ctx, auditdispatch.Completion{
			TenantID: claim.TenantID, EventID: claim.EventID, WorkerID: "audit-worker-integration",
			FencingToken: claim.FencingToken, Outcome: auditdispatch.OutcomeDelivered,
		}); err != nil {
			t.Fatalf("complete Audit event %d: %v", index, err)
		}
	}
	if claim, found, err := outbox.Claim(ctx, "audit-worker-integration", 30*time.Second); err != nil || found {
		t.Fatalf("empty Audit claim=%#v found=%t err=%v", claim, found, err)
	}
	snapshot, err = outbox.Snapshot(ctx)
	if err != nil || snapshot.Delivered != initialFacts || snapshot.Pending != 0 || snapshot.Leased != 0 ||
		snapshot.Retry != 0 || snapshot.DeadLetter != 0 || snapshot.ExpiredLease != 0 {
		t.Fatalf("delivered Audit outbox snapshot=%#v err=%v", snapshot, err)
	}
	// Use the real FETCH role and queue, including the earlier capacity
	// admissions. No administrative updates to task order or replay documents.
	failedEarlierFetches := 0
	for {
		command := claimExpectedSourceFetch(t, ctx, sourceFetcher, "")
		run := command.Lease.Run
		if run.ID == descendantReplay.Value.ID {
			if run.Replay == nil || run.Replay.SourceRunID != replayedRun.Value.ID ||
				command.Event.ID != cancelledQueued.Value.Input.SourceEventID ||
				command.Event.ReceivedAt != cancelledQueued.Value.CreatedAt ||
				run.InputDigest != cancelledQueued.Value.InputDigest ||
				!run.CreatedAt.After(replayedRun.Value.CreatedAt) {
				t.Fatal("manual replay lost its direct parent or original event")
			}
			next, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
				Command: command, State: devopsv1.PipelineRunVerifying, Receipt: sourceArchiveReceipt(command),
			})
			if err != nil || next.Status.State != devopsv1.PipelineRunVerifying || next.ID != run.ID {
				t.Fatalf("complete replayed source fetch: %v", err)
			}
			started := claimExpectedBuild(t, ctx, buildRepository, run.ID, runlifecycle.ClaimExecute)
			cancelled, err := runController.Cancel(ctx, runcontrol.CancelCommand{
				Authorization: auth(iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, run.ID),
				RunID:         run.ID, ExpectedResourceVersion: started.Lease.Run.Status.ResourceVersion,
				IdempotencyKey: "cancel-replayed-verification",
			})
			if err != nil || cancelled.Value.Status.CancellationRequestedAt == nil ||
				!cancelled.Value.UpdatedAt.After(started.StartedAt) {
				t.Fatalf("cancel active replay: %v", err)
			}
			recovered := claimExpectedBuild(t, ctx, buildRepository, run.ID, runlifecycle.ClaimObserve)
			if recovered.StartedAt != started.StartedAt || recovered.DeadlineAt != started.DeadlineAt ||
				recovered.Lease.Intent != started.Lease.Intent || recovered.Lease.FencingToken <= started.Lease.FencingToken {
				t.Fatal("cancellation changed the build request or failed to fence its old owner")
			}
			result, err := buildRepository.Complete(ctx, buildexecution.Completion{
				Command: recovered, State: devopsv1.PipelineRunCancelled, Reason: devopsv1.PipelineRunReasonCancelled,
				Receipt: buildReceipt(recovered, devopsbuildv1.ConclusionCancelled),
			})
			if err != nil || result.Status.State != devopsv1.PipelineRunCancelled {
				t.Fatalf("settle replay cancellation: %v", err)
			}
			if _, err := buildRepository.Heartbeat(ctx, "build-worker-current"); err != nil {
				t.Fatal(err)
			}
			resumed := readCheckTiming(t, ctx, ledger, result)
			assertVerificationResult(t, resumed, "CANCELLED", "CANCELLED", "NOT_RUN")
			if resumed.Coverage != "PARTIAL" || len(resumed.Tasks) != 2 || !resumed.Tasks[1].Reclaimed ||
				resumed.TaskUs != nil || resumed.GapUs != nil || resumed.ElapsedUs == nil ||
				!reflect.DeepEqual(readCheckTiming(t, ctx, ledger, cancelledQueued.Value), cancelledTiming) {
				t.Fatal("replay with identical input reused the cancelled parent or counted reclaimed time")
			}
			ready, err := buildRepository.Readiness(ctx)
			if err != nil || ready.State != devopsv1.ReadinessReady {
				t.Fatalf("cancelled execution receipt poisoned build readiness: %s %v", ready.State, err)
			}
			break
		}
		if _, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
			Command: command, State: devopsv1.PipelineRunFailed, Reason: devopsv1.PipelineRunReasonSourceUnavailable,
		}); err != nil {
			t.Fatal(err)
		}
		if failedEarlierFetches == 0 {
			timing := readCheckTiming(t, ctx, ledger, run)
			if timing.Coverage != "COMPLETE" || timing.CheckState != devopsv1.PipelineRunFailed ||
				len(timing.Tasks) != 1 || *timing.FirstClaimUs+*timing.TaskUs != *timing.ElapsedUs || *timing.GapUs != 0 {
				t.Fatal("failed fetch lost its measured duration")
			}
		}
		failedEarlierFetches++
	}
	legacySourceStatements := []struct {
		query string
		args  []any
	}{
		{query: `UPDATE delivery.source_connections
		   SET document = jsonb_set(
				document #- '{spec,endpointOrigin}' #- '{status,reason}',
				'{spec,allowedEndpointOrigins}',
				jsonb_build_array(document#>'{spec,endpointOrigin}'),
				true
		   )
		 WHERE tenant_id = 'tenant-one' AND id = $1`, args: []any{connectionID}},
		{query: `UPDATE delivery.repository_bindings
		   SET document = document #- '{status,reason}'
		 WHERE tenant_id = 'tenant-one' AND id = $1`, args: []any{bindingOne.ID}},
		{query: `UPDATE delivery.repository_binding_revisions
		   SET document = document #- '{status,reason}'
		 WHERE tenant_id = 'tenant-one' AND binding_id = $1`, args: []any{bindingOne.ID}},
		{query: `UPDATE delivery.mutations
		   SET result_document = jsonb_set(
				result_document #- '{sourceConnection,spec,endpointOrigin}' #- '{sourceConnection,status,reason}',
				'{sourceConnection,spec,allowedEndpointOrigins}',
				jsonb_build_array(result_document#>'{sourceConnection,spec,endpointOrigin}'),
				true
		   )
		 WHERE tenant_id = 'tenant-one'
		   AND mutation_kind = 'CREATE_SOURCE_CONNECTION'`},
		{query: `UPDATE delivery.mutations
		   SET result_document = result_document #- '{repositoryBinding,status,reason}'
		 WHERE tenant_id = 'tenant-one'
		   AND mutation_kind = 'CREATE_REPOSITORY_BINDING'`},
	}
	for index, statement := range legacySourceStatements {
		if _, err := admin.Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatalf("stage legacy source contract fixture %d: %v", index, err)
		}
	}
	if err := devopsmigration.Apply(ctx, adminDSN, apiDSN, checkReporterDSN, sourceFetcherDSN, sourceObserverDSN, workerDSN); err != nil {
		t.Fatalf("reapply DevOps migration with durable admission data: %v", err)
	}
	if err := devopsmigration.VerifyInstalled(ctx, adminDSN, apiDSN, checkReporterDSN, sourceFetcherDSN, sourceObserverDSN, workerDSN); err != nil {
		t.Fatalf("verify reapplied DevOps migration with durable admission data: %v", err)
	}
	var migratedOrigin, connectionReason, bindingReason, revisionReason string
	var mutationOrigin, mutationConnectionReason, mutationBindingReason string
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT document#>>'{spec,endpointOrigin}'
		   FROM delivery.source_connections
		  WHERE tenant_id = 'tenant-one' AND id = $1),
		(SELECT document#>>'{status,reason}'
		   FROM delivery.source_connections
		  WHERE tenant_id = 'tenant-one' AND id = $1),
		(SELECT document#>>'{status,reason}'
		   FROM delivery.repository_bindings
		  WHERE tenant_id = 'tenant-one' AND id = $2),
		(SELECT document#>>'{status,reason}'
		   FROM delivery.repository_binding_revisions
		  WHERE tenant_id = 'tenant-one' AND binding_id = $2
		  ORDER BY resource_version LIMIT 1),
		(SELECT result_document#>>'{sourceConnection,spec,endpointOrigin}'
		   FROM delivery.mutations
		  WHERE tenant_id = 'tenant-one' AND mutation_kind = 'CREATE_SOURCE_CONNECTION'),
		(SELECT result_document#>>'{sourceConnection,status,reason}'
		   FROM delivery.mutations
		  WHERE tenant_id = 'tenant-one' AND mutation_kind = 'CREATE_SOURCE_CONNECTION'),
		(SELECT result_document#>>'{repositoryBinding,status,reason}'
		   FROM delivery.mutations
		  WHERE tenant_id = 'tenant-one' AND mutation_kind = 'CREATE_REPOSITORY_BINDING'
		  ORDER BY created_at LIMIT 1)
	`, connectionID, bindingOne.ID).Scan(
		&migratedOrigin, &connectionReason, &bindingReason, &revisionReason,
		&mutationOrigin, &mutationConnectionReason, &mutationBindingReason,
	); err != nil {
		t.Fatalf("read migrated source contract: %v", err)
	}
	if migratedOrigin != connectionSpec.EndpointOrigin || mutationOrigin != connectionSpec.EndpointOrigin ||
		connectionReason != string(devopsv1.SourceConnectionReasonConfigurationChanged) ||
		bindingReason != string(devopsv1.RepositoryBindingReasonConfigurationChanged) ||
		revisionReason != string(devopsv1.RepositoryBindingReasonConfigurationChanged) ||
		mutationConnectionReason != string(devopsv1.SourceConnectionReasonConfigurationChanged) ||
		mutationBindingReason != string(devopsv1.RepositoryBindingReasonConfigurationChanged) {
		t.Fatalf(
			"migrated source contract origin=%q/%q reason=%q/%q/%q/%q/%q",
			migratedOrigin, mutationOrigin, connectionReason, bindingReason,
			revisionReason, mutationConnectionReason, mutationBindingReason,
		)
	}

	var mutationCount, sourceEventCount, runCount, runTaskCount, operationCount int
	var buildReceiptCount int
	var auditCount, bindingRevisionCount, pipelineRevisionCount int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM delivery.mutations),
		(SELECT count(*) FROM delivery.source_events),
		(SELECT count(*) FROM delivery.pipeline_runs),
		(SELECT count(*) FROM delivery.pipeline_run_tasks),
		(SELECT count(*) FROM delivery.audit_operations),
		(SELECT count(*) FROM delivery.audit_outbox),
		(SELECT count(*) FROM delivery.build_receipts),
		(SELECT count(*) FROM delivery.repository_binding_revisions WHERE binding_id = 'binding-integration-one'),
		(SELECT count(*) FROM delivery.pipeline_revisions WHERE pipeline_id = 'pipeline-integration')`).Scan(
		&mutationCount, &sourceEventCount, &runCount, &runTaskCount, &operationCount,
		&auditCount, &buildReceiptCount, &bindingRevisionCount, &pipelineRevisionCount,
	); err != nil {
		t.Fatalf("read delivery evidence: %v", err)
	}
	// Each preceding failure produces one terminal fact. The replay has two
	// tasks, one cancellation request and exactly one terminal audit fact.
	expectedFacts := initialFacts + failedEarlierFetches + 2
	if mutationCount != 28+activeDraftWrites || sourceEventCount != 16 || runCount != 34 || runTaskCount != 10+failedEarlierFetches+2 ||
		operationCount != expectedFacts || auditCount != expectedFacts || buildReceiptCount != 3 ||
		bindingRevisionCount != 2 || pipelineRevisionCount != 3 {
		t.Fatalf(
			"evidence counts mutation=%d event=%d run=%d task=%d operation=%d audit=%d build=%d binding=%d pipeline=%d",
			mutationCount, sourceEventCount, runCount, runTaskCount, operationCount,
			auditCount, buildReceiptCount, bindingRevisionCount, pipelineRevisionCount,
		)
	}
	rows, err := admin.Query(ctx, `SELECT document FROM delivery.audit_outbox ORDER BY event_id`)
	if err != nil {
		t.Fatalf("read Audit outbox: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var document []byte
		if err := rows.Scan(&document); err != nil {
			t.Fatal(err)
		}
		var event auditv1.Event
		if err := json.Unmarshal(document, &event); err != nil {
			t.Fatalf("decode Audit event: %v", err)
		}
		if err := auditv1.ValidateEventForSource(auditv1.SourceDevOps, event); err != nil {
			t.Fatalf("validate Audit event: %v", err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE delivery.source_connections
		SET document = jsonb_set(
			document #- '{spec,endpointOrigin}',
			'{spec,allowedEndpointOrigins}',
			jsonb_build_array('"https://gitea.example.com"'::jsonb, '"https://mirror.example.com"'::jsonb),
			true
		)
		WHERE tenant_id = 'tenant-one' AND id = $1`, connectionID); err != nil {
		t.Fatalf("stage ambiguous legacy source contract: %v", err)
	}
	if err := devopsmigration.Apply(ctx, adminDSN, apiDSN, checkReporterDSN, sourceFetcherDSN, sourceObserverDSN, workerDSN); err == nil {
		t.Fatal("ambiguous legacy source endpoint migration succeeded")
	}
	if _, err := admin.Exec(ctx, `UPDATE delivery.source_connections
		SET document = jsonb_set(
			document #- '{spec,allowedEndpointOrigins}',
			'{spec,endpointOrigin}',
			'"https://gitea.example.com"'::jsonb,
			true
		)
		WHERE tenant_id = 'tenant-one' AND id = $1`, connectionID); err != nil {
		t.Fatalf("restore exact source endpoint after negative gate: %v", err)
	}
	assertConcurrentProjectAdmission(t, ctx, admin, repository)
	t.Run("signed historical change remains bound to both source events", func(t *testing.T) {
		// The fixture has completed a check while the live binding is no
		// longer available. Use the actual winning run, independent of which
		// of the two pipelines acquired the worker lease first.
		var raw []byte
		if err := admin.QueryRow(ctx, `SELECT document FROM delivery.pipeline_runs
      WHERE tenant_id=$1 AND project_id=$2 AND state='SUCCEEDED' AND replay_of_run_id IS NULL
      ORDER BY completed_at,id LIMIT 1`, read.TenantID, projectID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var r devopsv1.PipelineRun
		if json.Unmarshal(raw, &r) != nil || devopsv1.ValidatePipelineRun(r) != nil {
			t.Fatal("invalid terminal check")
		}
		during := time.Now()
		measured := readCheckTiming(t, ctx, ledger, r)
		if len(measured.Tasks) == 0 || measured.Tasks[0].Checkout == nil || *measured.Tasks[0].Checkout != devopsv1.ResolveCheckout(false) || measured.Tasks[0].Snapshot == nil || measured.Tasks[0].Snapshot.HeadCommit != r.Input.Change.HeadCommit {
			t.Fatal("lost settled checkout on reclaim")
		}
		assertExecutionOrigin(t, ctx, ledger, r, "NO_SIGNATURE", 0)
		assertVerificationResult(t, measured, "PASSED", "PASSED", "PASSED")
		if measured.Coverage != "PARTIAL" || len(measured.Tasks) != 3 || measured.TaskUs != nil || measured.GapUs != nil ||
			measured.ElapsedUs == nil || *measured.ElapsedUs != r.Status.CompletedAt.Sub(r.CreatedAt).Microseconds() ||
			measured.FirstClaimUs == nil || *measured.FirstClaimUs != measured.Tasks[0].StartedAt.Sub(r.CreatedAt).Microseconds() {
			t.Fatalf("reclaimed check timing: %+v", measured)
		}
		for i, stage := range []devopsv1.PipelineRunStage{"FETCH", "VERIFY", "REPORT"} {
			v := measured.Tasks[i]
			if v.Stage != stage || !v.Reclaimed || v.Attempt != 1 || v.CompletedAt == nil ||
				v.ElapsedUs == nil || *v.ElapsedUs != v.CompletedAt.Sub(v.StartedAt).Microseconds() {
				t.Fatal("reclaim inflated the number of attempts or reported the last lease", i)
			}
		}
		t.Logf("check timing: three reclaimed commands, single read %v excluding IAM", time.Since(during))
		projectAuth := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		pipelineList := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, "collection")
		pipelineList.List = true
		window := domain.CheckWindow{From: r.CreatedAt.Truncate(time.Second), Until: r.CreatedAt.Truncate(time.Second).Add(time.Second), PipelineID: r.PipelineID}
		reader := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if kind == iamv1.ResourcePipelineRun && id != r.ID {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return auth(action, kind, id), nil
		}
		report, e := ledger.CheckMetrics(ctx, projectID, projectAuth, pipelineList, window, reader)
		if e != nil || len(report.Items) != 1 || report.Items[0].RunID != r.ID || report.Summary == nil || report.Summary.Partial != 1 ||
			report.Summary.Reclaimed != 3 || report.Summary.Attempts != 3 || report.Summary.Retried != 0 ||
			report.Summary.Elapsed.Samples != 1 || *report.Summary.Elapsed.P95 != *measured.ElapsedUs ||
			report.Summary.Tasks.Samples != 0 || report.Summary.Tasks.P50 != nil {
			t.Fatalf("report lost the original receipt or estimated missing spans: %+v %v", report.Summary, e)
		}
		assertTimingIsolation(t, ctx, ledger, r)
		key := map[devopsv1.ResourceID]ed25519.PrivateKey{pipelineID: primaryKey, secondaryPipelineID: secondaryKey}[r.PipelineID]
		if len(key) == 0 {
			t.Fatal("unexpected winning pipeline")
		}
		candidate := domain.Candidate{RunID: r.ID, Commit: strings.Repeat("d", 40), Head: r.Input.Change.HeadCommit,
			Base: r.Input.Change.TrustedBaseCommit, Number: r.Input.Change.Number, Revision: r.Input.PipelineRevisionDigest,
			Input: r.InputDigest, Binding: r.Input.RepositoryBindingDigest, PushID: "623e4567-e89b-42d3-a456-426614174000",
			MergeID: "723e4567-e89b-42d3-a456-426614174000"}
		// Seed only the provider's two historical notifications. The API
		// role must still find the actual binding revision and enrollment.
		if _, err := admin.Exec(ctx, `INSERT INTO delivery.mainline_events
     (tenant_id,connection_id,repository_id,branch,commit_id,is_push,prior_commit,change_number,delivery_id,payload_digest)
     VALUES ($1,$2,$3,$4,$5,true,$6,0,$7,$8), ($1,$2,$3,$4,$5,false,$9,$10,$11,$12)`,
			r.Scope.TenantID, connectionID, push.RepositoryID, push.Signal.Branch, candidate.Commit, candidate.Base, candidate.PushID,
			domain.ContentDigest([]byte("push-input")), candidate.Head, candidate.Number, candidate.MergeID, domain.ContentDigest([]byte("merge-input"))); err != nil {
			t.Fatal(err)
		}
		view := auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, r.PipelineID)
		write := auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, r.PipelineID)
		if err := repository.WithinMainline(ctx, write, func(tx mainline.Transaction, now time.Time) error {
			enrollment, err := tx.HistoricalEnrollment(ctx, r, candidate)
			if err != nil {
				return err
			}
			delivery := domain.Delivery{Candidate: candidate, Phase: domain.Pending, ObservedAt: *r.Status.CompletedAt}
			change := domain.Transition{RunID: r.ID, Phase: domain.Building, Commit: candidate.Commit}
			delivery, err = delivery.Advance(enrollment, change, now)
			if err != nil {
				return err
			}
			signature := ed25519.Sign(key, change.SigningBytes(enrollment))
			return tx.Append(ctx, delivery, domain.SignedTransition{Change: change, Signature: hex.EncodeToString(signature)})
		}); err != nil {
			t.Fatal(err)
		}
		load := func() (mainline.ChangeDetail, error) {
			return ledger.Change(ctx, projectID, r.PipelineID, r.ID, auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID),
				view, auth(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, r.ID))
		}
		detail, err := load()
		if err != nil || detail.Delivery == nil || detail.Delivery.Candidate != candidate || len(detail.Flow.History) != 1 ||
			detail.Flow.History[0].Phase != domain.Building || detail.Flow.Stages[1].State != "SUCCEEDED" {
			t.Fatalf("missing signed historical change: %v", err)
		}
		t.Run("business acceptance pins a signed deployment and stops at rollback", func(t *testing.T) {
			// Drive real history and requirement persistence with a test signer.
			// No PaaS call or production key is involved.
			stage := *detail.Delivery
			var target domain.DeliveryTarget
			editor := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
			advance := func(deploy bool) {
				t.Helper()
				if err := repository.WithinMainline(ctx, write, func(tx mainline.Transaction, now time.Time) error {
					enrollment, err := tx.HistoricalEnrollment(ctx, r, candidate)
					if err != nil {
						return err
					}
					target = enrollment.Target
					artifact := domain.ArtifactVersion{MainlineInput: domain.MainlineInput{
						Destination: enrollment.Destination, RunID: r.ID, InputDigest: r.InputDigest,
						BindingDigest: candidate.Binding, MergeCommit: candidate.Commit, SourceDigest: domain.ContentDigest([]byte("source")),
						Toolchain: devopsv1.Go126OfflineToolchainImageDigest}, ManifestDigest: domain.ContentDigest([]byte("manifest"))}
					artifact.ID, err = artifact.CommandID()
					if err != nil {
						return err
					}
					h := domain.Handoff{SourceGeneration: target.Generation, Previous: "old", Expected: target.Version, Generation: target.Generation + 1}
					deployed := h
					deployed.Operation, deployed.Revision, deployed.Observed = "deploy-cart", "new", target.Version+1
					inventory := &domain.GoInventory{
						Module: "shop/cart", GoVersion: "go1.26.8", BinaryDigest: domain.ContentDigest([]byte("cart")),
						Modules: []domain.LinkedModule{{Path: "example.org/tax", Version: "v1.2.0", Local: true}},
					}
					changes := []domain.Transition{{Phase: domain.Publishing}, {Phase: domain.Published, Artifact: &artifact, Inventory: inventory}}
					if deploy {
						changes = []domain.Transition{{Phase: domain.Deploying, Handoff: h}, {Phase: domain.Deployed, Handoff: deployed}}
					}
					for _, change := range changes {
						change.RunID, change.Commit, change.Expected = r.ID, candidate.Commit, stage.Version
						stage, err = stage.Advance(enrollment, change, now)
						if err != nil {
							return err
						}
						sig := ed25519.Sign(key, change.SigningBytes(enrollment))
						if err = tx.Append(ctx, stage, domain.SignedTransition{Change: change, Signature: hex.EncodeToString(sig)}); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal("stage signed deployment", err)
				}
			}

			historyAt := func(source mainline.Ledger, grant mainline.ProjectAuthorization) mainline.CheckHistory {
				t.Helper()
				a := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "collection")
				a.List = true
				result, e := source.CheckHistory(ctx, a, pipelineList, []devopsv1.ResourceID{projectID},
					domain.CheckWindow{From: window.From, Until: window.Until}, grant)
				if e != nil || result.Progress == nil {
					t.Fatal("delivery history", e)
				}
				return result
			}
			history := func(grant mainline.ProjectAuthorization) mainline.CheckHistory { return historyAt(ledger, grant) }
			consume := func() {
				t.Helper()
				for range 64 {
					n, e := devopspostgres.ProjectCheckHistory(ctx, workerPool)
					if e != nil || n > 32 {
						t.Fatal("history batch", n, e)
					}
					if n == 0 {
						return
					}
				}
				t.Fatal("history failed to catch up")
			}
			assertGap := func(missing, conflicts int) {
				t.Helper()
				report := history(reader)
				p := report.Progress
				if report.Status != "GAP" || p.Through != nil || p.LastProcessedAt != nil || p.Expected != 1 || p.Indexed != 0 ||
					p.DeliveryExpected != int(stage.Version) || p.DeliveryConflicts != conflicts || p.DeliveryIndexed+missing+conflicts != int(stage.Version) ||
					len(report.Items) != 0 || report.Summary != nil || report.DeliverySummary != nil || report.Risks != nil || report.Trend != nil || report.Digest != "" {
					t.Fatalf("incomplete delivery leaked into metrics: %s %+v", report.Status, p)
				}
			}
			assertGap(1, 0)
			consume()
			initial := history(reader)
			if initial.Status != "READY" || initial.DeliverySummary == nil || initial.DeliverySummary.Tracked != 1 || initial.DeliverySummary.MergeWait.Samples != 1 ||
				initial.DeliverySummary.TimeToPublish.Samples != 0 || initial.DeliverySummary.TimeToDeploy.P50 != nil ||
				len(initial.Items) != 1 || initial.Items[0].Delivery == nil || initial.Items[0].Delivery.ArtifactID != "" || initial.Items[0].Delivery.MergeCommit != candidate.Commit {
				t.Fatalf("expected original pair and build only: %+v", initial)
			}
			assertUnsettled := func(want bool) {
				t.Helper()
				if err := repository.WithinMainline(ctx, editor, func(tx mainline.Transaction, _ time.Time) error {
					keys, err := tx.UnsettledDeliveries(ctx, r.CreatedAt.Add(90*24*time.Hour), domain.MaxCheckSamples+1)
					if err != nil {
						return err
					}
					found := false
					for _, k := range keys {
						if k.ProjectID != projectID {
							return errors.New("cross-project admission")
						}
						if k.RunID == r.ID {
							if found || k.PipelineID != r.PipelineID || !k.StartedAt.Equal(r.CreatedAt) {
								return errors.New("ambiguous admission")
							}
							found = true
						}
					}
					if found != want {
						return fmt.Errorf("eligibility for %s = %t", stage.Phase, found)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			assertUnsettled(true)
			t.Run("risk review ages authorized receipts without changing the ledger", func(t *testing.T) {
				later := ledger
				later.Store = historyClock{ledger.Store, initial.Items[0].Delivery.Steps[0].ReceivedAt.Add(30 * time.Minute)}
				late := historyAt(later, reader)
				if initial.Risks == nil || len(initial.Risks.Items) != 0 || late.Digest != initial.Digest || late.Risks == nil || len(late.Risks.Items) != 1 {
					t.Fatal("risk clock changed the evidence or skipped the silence threshold")
				}
				signal := late.Risks.Items[0]
				if signal.Kind != "STALLED" || signal.State != "ACTIVE" || signal.StepVersion != 1 || len(signal.RunIDs) != 1 || signal.RunIDs[0] != r.ID {
					t.Fatal("waiting stage lost its exact original run", signal)
				}
				t.Run("project risk assignment survives retries without closing an open signal", func(t *testing.T) {
					fullReader := func(op iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
						return auth(op, kind, id), nil
					}
					full := historyAt(later, fullReader)
					if full.Status != "READY" {
						t.Fatal("incomplete full window", full.Status, full.Progress)
					}
					s := mainline.RiskSelection{Project: projectID, Window: full.Window, Digest: full.Digest, Kind: signal.Kind, RunID: r.ID, StepVersion: 1}
					readerFor := func(actor string) (port.Authorization, port.Authorization, mainline.ProjectAuthorization) {
						a := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "collection")
						a.List, a.Subject.ID = true, actor
						p := pipelineList
						p.Subject.ID = actor
						return a, p, func(op iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
							if actor == "user-no-risk" && op == iamv1.ActionDevOpsRiskRead || actor == "user-revoked" && (op == iamv1.ActionDevOpsRiskHandle || op == iamv1.ActionDevOpsRiskReview) ||
								actor == "user-hidden" && kind == iamv1.ResourcePipelineRun || actor == "user-reader" && op == iamv1.ActionDevOpsRiskHandle {
								return port.Authorization{}, port.ErrActionDenied
							}
							b, err := fullReader(op, kind, id)
							b.Subject.ID = actor
							b.DecisionID = "grant-" + strings.ReplaceAll(string(op), ".", "-")
							return b, err
						}
					}
					follow := func(actor string, expected uint64, action, key string) (mainline.RiskView, error) {
						a, p, permit := readerFor(actor)
						var command *domain.RiskCommand
						if action != "" {
							command = &domain.RiskCommand{Expected: &expected, Action: action, Reason: "Checked the execution receipt"}
						}
						return later.FollowRisk(ctx, a, p, s, command, key, permit)
					}
					inbox := func(actor, readID string) (mainline.RiskInbox, error) {
						a, p, permit := readerFor(actor)
						return later.RiskInbox(ctx, a, p, projectID, full.Window, readID, permit)
					}
					notice := func(actor, readID, task string, read bool) string {
						t.Helper()
						list, e := inbox(actor, readID)
						if e != nil || list.Viewer != actor || list.Project != projectID || list.Window != full.Window {
							t.Fatal("inbox", list, e)
						}
						for _, item := range list.Items {
							if item.Risk.Episode() != signal.Episode() {
								continue
							}
							if item.Task != task || item.Read != read || item.ID == "" || item.Pipeline != r.PipelineID {
								t.Fatal("wrong personal reminder", item, actor, task, read)
							}
							return item.ID
						}
						if task != "" {
							t.Fatal("missing reminder", actor, task, list)
						}
						return ""
					}
					const me, other = "user-one", "user-two"
					t.Run("personal subscriptions authorize each project independently", func(t *testing.T) {
						var zero, one, two uint64 = 0, 1, 2
						target := projectID
						add := domain.RiskSubscriptionChange{Expected: &zero, Subscribe: &target}
						stop := domain.RiskSubscriptionChange{Expected: &one, Unsubscribe: &one}
						list := func(actor string, c *domain.RiskSubscriptionChange, key string, hidden bool) (mainline.RiskSubscriptionList, error) {
							a, p, permit := readerFor(actor)
							if hidden {
								permit = func(iamv1.Action, iamv1.ResourceKind, devopsv1.ResourceID) (port.Authorization, error) {
									return port.Authorization{}, port.ErrActionDenied
								}
							}
							return later.RiskSubscriptions(ctx, a, p, c, key, permit)
						}
						for _, actor := range []string{"user-revoked", me} {
							if _, e := list(actor, &add, "attempt", actor == me); !errors.Is(e, domain.ErrPublicationDenied) {
								t.Fatal("unapproved", e)
							}
						}
						for range 2 {
							got, e := list(me, &add, "add", false)
							if e != nil || got.Revision != 1 || got.Viewer != me || len(got.Items) != 1 || got.Items[0].Project != target {
								t.Fatal(got, e)
							}
						}
						if got, e := list(other, nil, "", false); e != nil || got.Revision != 0 || len(got.Items) != 0 {
							t.Fatal("foreign viewer", got, e)
						}
						foreign, _, permit := readerFor(me)
						foreign.TenantID = "tenant-two"
						if got, e := later.RiskSubscriptions(ctx, foreign, port.Authorization{}, nil, "", permit); e != nil || got.Revision != 0 || len(got.Items) != 0 {
							t.Fatal("cross-tenant subscription", got, e)
						}
						start, outcomes := make(chan struct{}), make(chan error, 2)
						for _, key := range []string{"first-console", "second-console"} {
							go func() {
								<-start
								_, e := list("concurrent-user", &add, key, false)
								outcomes <- e
							}()
						}
						close(start)
						won, stale := <-outcomes, <-outcomes
						if won != nil {
							won, stale = stale, won
						}
						if won != nil || !errors.Is(stale, mainline.ErrStale) {
							t.Fatal("expected a single committed change", won, stale)
						}
						if got, e := list(me, nil, "", true); e != nil || len(got.Items) != 1 || got.Items[0].Number != 1 || got.Items[0].Project != "" {
							t.Fatal("hidden project leaked", got, e)
						}
						if _, e := list(me, &stop, "add", false); !errors.Is(e, domain.ErrRiskConflict) {
							t.Fatal("key reuse", e)
						}
						if _, e := list(me, &add, "concurrent", false); !errors.Is(e, mainline.ErrStale) {
							t.Fatal("stale edit", e)
						}
						if got, e := list(me, &stop, "stop", true); e != nil || got.Revision != 2 || len(got.Items) != 0 {
							t.Fatal("cannot retire while hidden", got, e)
						}
						if _, e := list(me, &add, "add", false); !errors.Is(e, mainline.ErrStale) {
							t.Fatal("replayed old subscription", e)
						}
						add.Expected = &two
						if got, e := list(me, &add, "again", false); e != nil || got.Revision != 3 || got.Items[0].Number != 3 {
							t.Fatal(got, e)
						}
						if got, e := list(other, &add, "again", false); !errors.Is(e, mainline.ErrStale) || len(got.Items) != 0 {
							t.Fatal("revision not personal", got, e)
						}
					})
					// A risk reader with neither processing nor review permissions has
					// a project view independent of any member's personal queue.
					register := func(actor string, w domain.CheckWindow) (mainline.RiskRegister, error) {
						a, p, permit := readerFor(actor)
						return later.RiskRegister(ctx, a, p, projectID, w, permit)
					}
					remoteEnd := r.CreatedAt.UTC().Truncate(time.Second).Add(365 * 24 * time.Hour)
					remote := domain.CheckWindow{From: remoteEnd.Add(-7 * 24 * time.Hour), Until: remoteEnd}
					checkWork := func(task, owner string, version int) {
						t.Helper()
						for _, w := range []domain.CheckWindow{full.Window, remote} {
							view, err := register("user-revoked", w)
							if err != nil || view.PriorIncomplete || len(view.Items) != 1 || view.Viewer != "user-revoked" || view.Project != projectID || view.Window != w {
								t.Fatal("register", view, err)
							}
							row := view.Items[0]
							if row.Owner != owner || row.Version != version || row.Task != task || row.Risk.Episode() != signal.Episode() || row.Pipeline != r.PipelineID || row.Binding == "" || row.Urgency == "" {
								t.Fatal("team work", row)
							}
							if w == full.Window {
								if row.EvidenceWindow != nil || row.Digest != full.Digest {
									t.Fatal("current source", row)
								}
							} else {
								source := full.Window
								if version == 0 {
									source = remote.EarlierDelivery(r.CreatedAt)
								}
								if row.EvidenceWindow == nil || *row.EvidenceWindow != source {
									t.Fatal("prior source", row)
								}
								a, p, permit := readerFor("user-revoked")
								check, e := later.CheckHistory(ctx, a, p, []devopsv1.ResourceID{projectID}, source, permit)
								if e != nil || check.Digest != row.Digest || check.Digest == "" {
									t.Fatal("not the selected digest", e)
								}
							}
						}
					}
					checkWork("CLAIM", "", 0)
					if hidden, e := register("user-no-risk", remote); !errors.Is(e, domain.ErrPublicationDenied) || len(hidden.Items) != 0 {
						t.Fatal("missing read permission", hidden, e)
					}
					if hidden, e := register("user-hidden", remote); e != nil || !hidden.PriorIncomplete || len(hidden.Items) != 0 {
						t.Fatal("unreadable historical run", hidden, e)
					}
					if hidden, e := register("user-hidden", full.Window); !errors.Is(e, mainline.ErrStale) || len(hidden.Items) != 0 {
						t.Fatal("partial current project", hidden, e)
					}
					id := notice(me, "", "CLAIM", false)
					// No actor has touched the signal. Simulate callers whose current
					// reporting window no longer includes the failed admission.
					roll := func(actor, read string, days int) (mainline.RiskInbox, error) {
						a, p, grant := readerFor(actor)
						end := r.CreatedAt.UTC().Truncate(time.Second).Add(time.Duration(days) * 24 * time.Hour)
						return later.RiskInbox(ctx, a, p, projectID, domain.CheckWindow{From: end.Add(-7 * 24 * time.Hour), Until: end}, read, grant)
					}
					one := func(res mainline.RiskInbox) mainline.RiskReminder {
						t.Helper()
						var item mainline.RiskReminder
						for _, x := range res.Items {
							if x.Risk.Episode() != signal.Episode() {
								if x.Read {
									t.Fatal("receipt applied to unrelated risk")
								}
								continue
							}
							if item.ID != "" {
								t.Fatal("duplicate after rollover")
							}
							item = x
						}
						if item.ID == "" {
							t.Fatal("missing exact risk", res)
						}
						return item
					}
					for _, days := range []int{9, 31, 32, 365} {
						res, e := roll(me, "", days)
						if e != nil || res.PriorIncomplete {
							t.Fatal("missed unclaimed trigger", days, res, e)
						}
						x := one(res)
						if x.ID != id || x.Version != 0 || x.Task != "CLAIM" || x.Read || x.EvidenceWindow == nil ||
							days <= 31 && x.EvidenceWindow.Until != res.Window.Until ||
							days > 31 && *x.EvidenceWindow != res.Window.EarlierDelivery(r.CreatedAt) || x.EvidenceWindow.From.After(r.CreatedAt) ||
							!x.DueAt.Equal(x.Since.Add(30*time.Minute)) {
							t.Fatal("first claim clock or evidence changed", x)
						}
						a, p, grant := readerFor(me)
						h, e := later.CheckHistory(ctx, a, p, []devopsv1.ResourceID{projectID}, *x.EvidenceWindow, grant)
						if e != nil || h.Risks == nil || h.Status != "READY" {
							t.Fatal("cannot reopen source", e)
						}
						found := false
						for _, candidate := range h.Risks.Items {
							if candidate.Episode() == signal.Episode() {
								found = true
							}
						}
						if !found {
							t.Fatal("lost original episode on reopening")
						}
					}
					for _, days := range []int{9, 365} {
						for _, actor := range []string{"user-reader", "user-hidden"} {
							if res, e := roll(actor, "", days); e != nil || len(res.Items) != 0 || res.PriorIncomplete != (actor == "user-hidden") {
								t.Fatal("revealed historical claim", actor, res, e)
							}
							if _, e := roll(actor, id, days); !errors.Is(e, mainline.ErrStale) {
								t.Fatal("invisible source accepted a receipt", actor, e)
							}
						}
					}
					if res, e := roll(me, id, 365); e != nil || !one(res).Read {
						t.Fatal("failed to acknowledge the original claim", res, e)
					}
					if res, e := roll(me, "", 9); e != nil || !one(res).Read {
						t.Fatal("read receipt lost across admission boundary", e)
					}
					notice(me, id, "CLAIM", true)
					notice(me, id, "CLAIM", true)
					notice(me, "", "CLAIM", true)
					notice(other, "", "CLAIM", false)
					notice("user-reader", "", "", false)
					if got, e := inbox("user-revoked", ""); !errors.Is(e, domain.ErrPublicationDenied) || len(got.Items) > 0 {
						t.Fatal("lost both duties", got, e)
					}
					for _, user := range []string{other, "user-hidden", "user-reader"} {
						if got, e := inbox(user, id); !errors.Is(e, mainline.ErrStale) || len(got.Items) != 0 {
							t.Fatal("accepted foreign or concealed read", user, got, e)
						}
					}
					v, err := follow(me, 0, "CLAIM", "a")
					if err != nil || v.Applied != 1 || v.Owner != me || v.State != "OWNED" {
						t.Fatal("claim", v, err)
					}
					if _, e := inbox(me, id); !errors.Is(e, mainline.ErrStale) {
						t.Fatal("accepted stale receipt", e)
					}
					if res, e := roll(me, id, 365); !errors.Is(e, mainline.ErrStale) || len(res.Items) != 0 {
						t.Fatal("claim was already taken", res, e)
					}
					if res, e := roll(me, "", 9); e != nil || res.PriorIncomplete || one(res).Task != "HANDLE" || one(res).Version != 1 {
						t.Fatal("duplicate after first assignment", res, e)
					}
					// Query a rolling window after the original checks have all aged out.
					earlier := func(actor, readID string) (mainline.RiskInbox, error) {
						a, p, permit := readerFor(actor)
						from := full.Window.Until.Add(37 * 24 * time.Hour)
						return later.RiskInbox(ctx, a, p, projectID, domain.CheckWindow{From: from, Until: from.Add(7 * 24 * time.Hour)}, readID, permit)
					}
					expectEarlier := func(actor, readID, task string, version int, read bool) mainline.RiskReminder {
						t.Helper()
						got, e := earlier(actor, readID)
						if e != nil || got.PriorIncomplete || len(got.Items) != 1 {
							t.Fatal("older open follow-up", got, e)
						}
						item := got.Items[0]
						if item.EvidenceWindow == nil || *item.EvidenceWindow != full.Window || item.Risk.Episode() != signal.Episode() || item.Task != task || item.Version != version || item.Read != read {
							t.Fatal("lost origin or personal state", item)
						}
						return item
					}
					checkWork("HANDLE", me, 1)
					duty := notice(me, "", "HANDLE", false)
					origin := expectEarlier(me, "", "HANDLE", 1, false)
					if origin.ID != duty || !origin.Since.Equal(v.ObservedAt) {
						t.Fatal("window rollover restarted duty")
					}
					expectEarlier(me, duty, "HANDLE", 1, true)
					notice(me, "", "HANDLE", true)
					if otherView, e := earlier(other, ""); e != nil || len(otherView.Items) != 0 {
						t.Fatal("foreign assignment", otherView, e)
					}
					if hidden, e := earlier("user-hidden", ""); e != nil || !hidden.PriorIncomplete || len(hidden.Items) != 0 {
						t.Fatal("concealed origin", hidden, e)
					}
					if hidden, e := earlier("user-hidden", duty); !errors.Is(e, mainline.ErrStale) || len(hidden.Items) > 0 {
						t.Fatal("concealed receipt", e)
					}
					if hidden, e := earlier("user-revoked", ""); !errors.Is(e, domain.ErrPublicationDenied) || len(hidden.Items) > 0 {
						t.Fatal("revoked duties", e)
					}
					notice(other, "", "", false)
					t.Run("only expiry renews a read duty and notifies a different reviewer", func(t *testing.T) {
						original := later.Store
						defer func() { later.Store = original }()
						clock := func(offset time.Duration) {
							later.Store = historyClock{ledger.Store, v.ObservedAt.Add(offset)}
						}
						before := notice(me, "", "HANDLE", true)
						notice(me, before, "HANDLE", true)
						clock(4*time.Hour - time.Microsecond)
						if before != notice(me, "", "HANDLE", true) {
							t.Fatal("warning lost read state")
						}
						notice(other, "", "", false)
						clock(4 * time.Hour)
						if _, e := inbox(me, before); !errors.Is(e, mainline.ErrStale) {
							t.Fatal("old click silenced escalation", e)
						}
						lateID := notice(me, "", "HANDLE", false)
						intervention := notice(other, "", "INTERVENE", false)
						notice("user-reader", "", "INTERVENE", false)
						if lateID == before || lateID == intervention {
							t.Fatal("receipt collision")
						}
						expectEarlier(other, intervention, "INTERVENE", 1, true)
						notice(other, intervention, "INTERVENE", true)
						notice(me, lateID, "HANDLE", true)
						clock(5 * time.Hour)
						notice(other, "", "INTERVENE", true)
						notice(me, "", "HANDLE", true)
						if got, e := follow(other, 0, "", ""); e != nil || got.Owner != me || len(got.Events) != 1 || len(got.Actions) != 1 || got.Actions[0] != "REASSIGN" {
							t.Fatal("alert changed assignment", got, e)
						}
					})
					if v, e := follow(other, 0, "CLAIM", "another"); !errors.Is(e, mainline.ErrStale) || len(v.Events) != 0 {
						t.Fatal("overrode owner", e)
					}
					if _, e := follow("user-reader", 1, "REPORT", "read"); !errors.Is(e, domain.ErrPublicationDenied) {
						t.Fatal("missing project authority", e)
					}
					if _, e := follow(other, 1, "REPORT", "b"); !errors.Is(e, domain.ErrPublicationDenied) {
						t.Fatal("impersonation", e)
					}
					if _, e := follow(me, 1, "REPORT", "a"); !errors.Is(e, domain.ErrRiskConflict) {
						t.Fatal("changed replay", e)
					}
					if v, e := follow(me, 1, "REPORT", "b"); e != nil || v.State != "SUBMITTED" || v.Applied != 2 {
						t.Fatal("submit", v, e)
					}
					if v, e := follow(me, 0, "CLAIM", "a"); e != nil || v.Applied != 1 || len(v.Events) != 2 {
						t.Fatal("retry", v, e)
					}
					notice(me, "", "", false)
					notice(other, "", "REVIEW", false)
					expectEarlier(other, "", "REVIEW", 2, false)
					checkWork("REVIEW", me, 2)
					if stale, e := earlier(me, duty); !errors.Is(e, mainline.ErrStale) || len(stale.Items) != 0 {
						t.Fatal("old duty after submission", e)
					}
					if _, e := follow(other, 2, "VERIFY", "c"); !errors.Is(e, domain.ErrPublicationDenied) {
						t.Fatal("closed without recovery", e)
					}
					if _, e := follow(me, 2, "RETURN", "d"); !errors.Is(e, domain.ErrPublicationDenied) {
						t.Fatal("self review", e)
					}
					if v, e := follow(other, 2, "RETURN", "c"); e != nil || v.State != "OWNED" || v.Owner != me {
						t.Fatal("return", v, e)
					}
					notice(me, "", "RETURNED", false)
					expectEarlier(me, "", "RETURNED", 3, false)
					checkWork("RETURNED", me, 3)
					notice(other, "", "", false)
					if v, e := follow("user-hidden", 0, "", ""); !errors.Is(e, mainline.ErrStale) || len(v.Events) != 0 {
						t.Fatal("leaked hidden follow-up", e)
					}
					if v, e := follow(other, 3, "REASSIGN", "release"); e != nil || v.Owner != "" || v.State != "UNCLAIMED" {
						t.Fatal("release stale assignment", e)
					}
					notice(me, "", "CLAIM", false)
					expectEarlier(me, "", "CLAIM", 4, false)
					checkWork("CLAIM", "", 4)
					if v, e := follow(other, 0, "", ""); e != nil || len(v.Events) != 4 || v.Events[1].Digest != s.Digest || v.Events[3].Actor != other {
						t.Fatal("read back", v, e)
					}
					s.Digest = domain.ContentDigest([]byte("another snapshot"))
					if v, e := follow(other, 4, "CLAIM", "stale"); !errors.Is(e, mainline.ErrStale) || len(v.Events) != 0 {
						t.Fatal("stale snapshot", e)
					}
				})
				hidden := historyAt(later, func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					if kind == iamv1.ResourcePipelineRun {
						return port.Authorization{}, port.ErrPermissionDenied
					}
					return reader(action, kind, id)
				})
				if hidden.Risks == nil || len(hidden.Risks.Items) != 0 || len(hidden.Items) != 0 {
					t.Fatal("concealed stage produced a warning")
				}
			})
			advance(false)
			assertUnsettled(false)
			assertGap(2, 0)
			consume()
			published := history(reader)
			if published.Status != "READY" || published.Risks == nil || len(published.Risks.Items) != 0 || published.Digest == initial.Digest || published.Items[0].Delivery.ArtifactID != stage.Artifact.ID ||
				published.DeliverySummary.Published != 1 || published.DeliverySummary.TimeToPublish.Samples != 1 || published.DeliverySummary.Deployed != 0 {
				t.Fatal("subsequent publication was lost or counted as deployment")
			}
			const tag = "v1.4.0-rc.1"
			t.Run("distribute the verified package without advancing the host", func(t *testing.T) {
				assertDistribution(t, ctx, ledger, editor, r, *stage.Artifact, tag, permit)
				current, e := load()
				if e != nil || current.Delivery == nil || current.Delivery.Phase != domain.Published ||
					current.Delivery.Version != stage.Version || current.Delivery.Handoff.Operation != "" || current.Target == nil || *current.Target != target {
					t.Fatal("publishing release notes advanced delivery", e)
				}
			})
			advance(true)
			assertUnsettled(false)
			assertGap(2, 0)
			consume()
			t.Run("authorized stage observations reconcile gaps independently of check completion", func(t *testing.T) {
				ready := history(reader)
				if ready.Status != "READY" || ready.Digest == published.Digest || ready.DeliverySummary == nil || ready.DeliverySummary.Deployed != 1 ||
					ready.Trend == nil || len(ready.Trend.Days) != 1 || ready.Trend.Overall.Deployed != 1 || ready.Trend.Overall.CheckToDeploy.Samples != 1 ||
					ready.DeliverySummary.TimeToDeploy.Samples != 1 || ready.DeliverySummary.TimeToRollback.Samples != 0 || ready.Progress.DeliveryIndexed != 5 {
					t.Fatalf("deployment facts missing: %+v", ready)
				}
				d := ready.Items[0].Delivery
				if len(d.Steps) != 5 || d.Steps[4].Phase != domain.Deployed || d.Steps[2].Phase != domain.Published ||
					*ready.Trend.Overall.CheckToDeploy.P50 != d.Steps[4].ObservedAt.Sub(ready.Items[0].Check.StartedAt).Microseconds() ||
					*ready.DeliverySummary.TimeToDeploy.P95 != d.Steps[4].ObservedAt.Sub(d.Steps[2].ObservedAt).Microseconds() {
					t.Fatal("used processing time instead of receipt observations")
				}
				remove := func() {
					graphFixtureExec(t, ctx, admin, "DELETE FROM delivery.stage_history WHERE tenant_id=$1 AND run_id=$2 AND version=2", r.Scope.TenantID, r.ID)
				}
				remove()
				assertGap(1, 0)
				hidden := history(func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					if kind == iamv1.ResourcePipelineRun {
						return port.Authorization{}, port.ErrPermissionDenied
					}
					return reader(action, kind, id)
				})
				if hidden.Status != "READY" || hidden.Progress.DeliveryExpected != 0 || hidden.DeliverySummary == nil || hidden.DeliverySummary.Tracked != 0 || hidden.Trend == nil || len(hidden.Trend.Days) != 0 || hidden.Trend.Overall.Passed != 0 ||
					hidden.Progress.LastProcessedAt != nil || len(hidden.Items) != 0 {
					t.Fatal("invisible delivery leaked progress")
				}
				consume()
				replayed := history(reader)
				if replayed.Digest != ready.Digest || !replayed.Progress.LastProcessedAt.After(*ready.Progress.LastProcessedAt) {
					t.Fatal("rebuild lost stable identity or did not expose delayed receipt")
				}
				graphFixtureExec(t, ctx, admin, "UPDATE delivery.stage_history SET source_digest=sha256('unrelated') WHERE tenant_id=$1 AND run_id=$2 AND version=2", r.Scope.TenantID, r.ID)
				consume()
				assertGap(0, 1)
				remove()
				consume()
				if history(reader).Digest != ready.Digest {
					t.Fatal("failed to rebuild from original ledger")
				}
			})
			proof, err := ledger.SupplyChain(ctx, projectID, r.PipelineID, r.ID, auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID), view, auth(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, r.ID))
			if err != nil || proof.ArtifactID != stage.Artifact.ID || proof.InventoryStatus != "VERIFIED" || proof.Inventory == nil || len(proof.Inventory.Modules) != 1 || !proof.Inventory.Modules[0].Local || proof.Inventory.Modules[0].Path != "example.org/tax" {
				t.Fatal("lost signed inventory", err)
			}
			t.Run("rebuild module usage with instance grants", func(t *testing.T) {
				page, e := ledger.ModuleUsage(ctx, projectID, projectAuth, pipelineList, "", reader)
				if e != nil || page.ProjectID != projectID || page.Scope != proof.Scope || page.ObservedAt.IsZero() || len(page.Items) != 1 || page.NextAfter != "" {
					t.Fatal("signed publication page", e)
				}
				got := page.Items[0]
				if got.ArtifactID != proof.ArtifactID || got.RunID != r.ID || got.Target == nil || *got.Target != target || got.InventoryStatus != "VERIFIED" || got.Inventory == nil || !got.Inventory.Modules[0].Local {
					t.Fatal("lost target or local replacement")
				}
				tail, e := ledger.ModuleUsage(ctx, projectID, projectAuth, pipelineList, got.ArtifactID, reader)
				if e != nil || tail.Items == nil || len(tail.Items) != 0 {
					t.Fatal("end of publication history", e)
				}
				denied := func(iamv1.Action, iamv1.ResourceKind, devopsv1.ResourceID) (port.Authorization, error) {
					return port.Authorization{}, port.ErrPermissionDenied
				}
				if got, e := ledger.ModuleUsage(ctx, projectID, projectAuth, pipelineList, "", denied); e != nil || len(got.Items) != 0 || got.NextAfter != "" {
					t.Fatal("hidden pipeline disclosed", e)
				}
				if got, e := ledger.ModuleUsage(ctx, projectID, projectAuth, pipelineList, proof.ArtifactID, denied); !errors.Is(e, mainline.ErrStale) || got.Items != nil {
					t.Fatal("accepted hidden anchor", e)
				}
			})
			reviewer := editor
			reviewer.Subject.ID = "reviewer"
			draft := save(0)
			draft.Changes = []domain.RequirementChange{{Pipeline: r.PipelineID, Run: r.ID, InputDigest: r.InputDigest}}
			seen := make(map[string]string)
			for _, id := range []string{"quote", "quote-after"} {
				if _, e := recordRequirement(editor, id, "create", draft); e != nil {
					t.Fatal(e)
				}
				review, e := recordRequirement(reviewer, id, "review", act("APPROVE", 1))
				if e != nil || review.DeliveryCheck == nil || review.DeliveryCheck.Status != "READY" || review.DeliveryCheck.Revision != 2 {
					t.Fatal("approval preview", review.DeliveryCheck, e)
				}
				seen[id] = review.DeliveryCheck.Digest
				if history, e := ledger.Requirement(ctx, "", projectID, id, 2, reviewer, nil, "", permit(reviewer)); e != nil || history.DeliveryCheck != nil {
					t.Fatal("live check attached to a historical review", e)
				}
			}
			if got, e := ledger.Integration(ctx, projectID, "quote", 2, reviewer, permit(reviewer)); e != nil || got.Status != "MERGED" || len(got.Items) != 1 || got.Items[0].Commit != candidate.Commit {
				t.Fatal("paired merge and push must confirm the reviewed input", got, e)
			}
			accept := func(id string) (mainline.RequirementView, error) {
				cmd := act("ACCEPT", 2)
				cmd.DeliveryDigest = seen[id]
				return recordRequirement(reviewer, id, "confirm", cmd)
			}
			wrong := act("ACCEPT", 2)
			wrong.DeliveryDigest = seen["quote-after"]
			if _, err := recordRequirement(reviewer, "quote", "confirm", wrong); !errors.Is(err, domain.ErrRequirementConflict) {
				t.Fatal("different requirement shared a receipt", err)
			}
			if result, e := accept("quote"); e != nil || result.State != "ACCEPTED" || result.Version != 3 || result.DeliveryCheck == nil || result.DeliveryCheck.Status != "ACCEPTED" || result.DeliveryCheck.Digest != seen["quote"] {
				t.Fatal("signed approval", e)
			}

			t.Run("tracked work pins task tests and still requires the signed deployment", func(t *testing.T) {
				const id = "quote-tested"
				empty := draft
				empty.Changes = []domain.RequirementChange{}
				if _, e := recordRequirement(editor, id, "create", empty); e != nil {
					t.Fatal(e)
				}
				// Persist a test fixture at the admission boundary before design approval.
				add := func(owner string) {
					t.Helper()
					err := repository.WithinAdmissionTransaction(ctx, r.Scope.TenantID, func(ctx context.Context, tx runadmission.Transaction) error {
						events := tx.(interface {
							runadmission.WorkflowTransaction
							AppendDevelopment(context.Context, runadmission.DevelopmentRecord, string) error
							AppendTaskMerge(context.Context, domain.DevelopmentTask, domain.TaskMerge) error
							AppendTaskTest(context.Context, domain.DevelopmentTask, domain.TaskTestEvent, string, string) error
						})
						now, e := events.TransactionTime(ctx)
						if e != nil {
							return e
						}
						hash := func(label string) string { return domain.ContentDigest([]byte(owner + "-quote-" + label)) }
						taskID := "task-" + hash("task")[7:39]
						task := domain.DevelopmentTask{DevelopmentRoute: domain.DevelopmentRoute{Tenant: r.Scope.TenantID, Project: projectID, Owner: owner, Source: "external", Repository: "151", Workflow: "flow-" + hash("flow")[7:39], Digest: hash("flow")},
							ID: taskID, Title: "Validate quote", Requirement: id, RequirementVersion: 1, Binding: r.Input.RepositoryBindingID, BindingDigest: r.Input.RepositoryBindingDigest, SourceDigest: hash("source"),
							Path: "shop/repo", Target: "main", Branch: "feat/devops-candidates/" + taskID, Version: 1, State: domain.TaskTodo, Updated: now}
						save := func() error {
							key := hash(task.State)
							return events.AppendDevelopment(ctx, runadmission.DevelopmentRecord{Task: task, Key: key, Request: key}, "fixture")
						}
						if e = save(); e != nil {
							return e
						}
						base, head := hash("base")[7:47], hash("head")[7:47]
						for i, tip := range []string{base, base, head, head} {
							var mr uint64
							if i == 3 {
								mr = 23
							}
							if task, e = task.Advance(tip, base, mr, now); e != nil {
								return e
							}
							if e = save(); e != nil {
								return e
							}
						}
						m := domain.TaskMerge{MR: task.MR, Head: head, Commit: hash("commit")[7:47], MergedAt: now}
						if e = events.AppendTaskMerge(ctx, task, m); e != nil {
							return e
						}
						for i, who := range []string{owner, "quote-qa"} {
							action := []string{"REQUEST", "PASS"}[i]
							event := domain.TaskTestEvent{TaskTestCommand: domain.TaskTestCommand{Action: action, ID: task.ID, Requirement: id, Revision: 1, Expected: uint64(i), Reviewer: "quote-qa", Commit: m.Commit, Note: "quote criteria"}, Actor: who, At: now}
							if e = events.AppendTaskTest(ctx, task, event, hash(action), "fixture"); e != nil {
								return e
							}
						}
						return nil
					})
					if err != nil {
						t.Fatal(err)
					}
				}
				add("quote-dev")
				review, e := recordRequirement(reviewer, id, "review", act("APPROVE", 1))
				if e != nil || review.TaskGate == nil || !review.TaskGate.Allows(2) || review.TaskGate.Total != 1 {
					t.Fatal("lost tasks on approval", review.TaskGate, e)
				}
				link := draft
				link.Expected = &review.Version
				linked, e := recordRequirement(editor, id, "attach", link)
				if e != nil || linked.State != "DRAFT" || linked.TaskStartVersion != 1 || linked.TaskGate == nil || !linked.TaskGate.Allows(3) {
					t.Fatal("first link lost original work", linked.TaskGate, e)
				}
				review, e = recordRequirement(reviewer, id, "rereview", act("APPROVE", 3))
				if e != nil || review.TaskGate == nil || !review.TaskGate.Allows(4) {
					t.Fatal("missing linked work", review.TaskGate, e)
				}
				sign := act("ACCEPT", 4)
				if review.DeliveryCheck == nil || review.DeliveryCheck.Status != "READY" {
					t.Fatal("delivery missing", review.DeliveryCheck)
				}
				sign.DeliveryDigest = review.DeliveryCheck.Digest
				if _, e := recordRequirement(reviewer, id, "accept-empty", sign); !errors.Is(e, domain.ErrRequirementConflict) {
					t.Fatal("unsigned tasks", e)
				}
				sign.TaskDigest = review.TaskGate.Digest
				add("quote-second")
				if _, e := recordRequirement(reviewer, id, "accept-old", sign); !errors.Is(e, domain.ErrRequirementConflict) {
					t.Fatal("ignored a second owner", e)
				}
				current, e := ledger.Requirement(ctx, "", projectID, id, 0, reviewer, nil, "", permit(reviewer))
				if e != nil || current.TaskGate == nil || current.TaskGate.Total != 2 || !current.TaskGate.Allows(4) {
					t.Fatal(current.TaskGate, e)
				}
				sign.TaskDigest = current.TaskGate.Digest
				for range 2 {
					signed, e := recordRequirement(reviewer, id, "confirm", sign)
					if e != nil || signed.State != "ACCEPTED" || signed.TaskGate == nil || *signed.TaskGate != *current.TaskGate || signed.DeliveryCheck == nil || signed.DeliveryCheck.Digest != sign.DeliveryDigest || signed.DeliveryCheck.Status != "ACCEPTED" {
						t.Fatal("acceptance replay", signed.TaskGate, e)
					}
				}
			})
			plan := draft
			plan.Release = "Checkout + 两项"
			planProgress := func() domain.ReleaseProgress {
				t.Helper()
				got, e := ledger.ReleaseProgress(ctx, projectID, plan.Release, reviewer, permit(reviewer))
				if e != nil || len(got.Members) != 2 || got.Batch != nil {
					t.Fatal("shared deployment", e, got.Status)
				}
				return got
			}
			for _, id := range []string{"ship-one", "ship-two"} {
				plan.Title = id
				if _, e := recordRequirement(editor, id, "create", plan); e != nil {
					t.Fatal(e)
				}
				if _, e := recordRequirement(reviewer, id, "review", act("APPROVE", 1)); e != nil {
					t.Fatal(e)
				}
			}
			denyRun := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if a == iamv1.ActionDevOpsRunRead {
					return port.Authorization{}, port.ErrPermissionDenied
				}
				return permit(reviewer)(a, k, id)
			}
			if denied, e := ledger.ReleaseProgress(ctx, projectID, plan.Release, reviewer, denyRun); e == nil || denied.Members != nil {
				t.Fatal("missing run access", e)
			}
			for i := range 2 {
				current := planProgress()
				if current.Status != "READY" || current.AcceptanceDigest != "" || current.Members[i].Delivery == nil || i == 1 && current.Members[0].State != "ACCEPTED" {
					t.Fatal("premature acceptance", current)
				}
				cmd := act("ACCEPT", 2)
				cmd.DeliveryDigest = current.Members[i].Delivery.Digest
				if _, e := recordRequirement(reviewer, current.Members[i].ID, "confirm", cmd); e != nil {
					t.Fatal(e)
				}
			}
			signedPlan := planProgress()
			if signedPlan.Status != "ACCEPTED" || signedPlan.AcceptanceDigest == "" || signedPlan.Members[0].Delivery.Digest == signedPlan.Members[1].Delivery.Digest {
				t.Fatal("lost independent signatures", signedPlan)
			}
			var raw []byte
			if err := admin.QueryRow(ctx, `SELECT acceptance FROM delivery.requirement_revisions WHERE tenant_id=$1 AND project_id=$2 AND requirement_id='quote' AND version=3`, editor.TenantID, projectID).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var receipts []domain.DeploymentReceipt
			want := domain.DeploymentReceipt{Run: r.ID, Version: stage.Version, Operation: stage.Handoff.Operation, Manifest: stage.Artifact.ManifestDigest}
			if json.Unmarshal(raw, &receipts) != nil || len(receipts) != 1 || receipts[0] != want {
				t.Fatal("lost immutable deployment receipt")
			}
			request := domain.RollbackRequest{RunID: r.ID, Version: stage.Version, Deployment: target.Deployment, ArtifactID: devopsv1.ResourceID(stage.Artifact.ID), Generation: stage.Handoff.Generation, Previous: stage.Handoff.Previous}
			stale := request
			stale.Generation++
			if e := ledger.RequestRollback(ctx, view, r.PipelineID, stale, permit(view)); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("rollback of changed generation", e)
			}
			for range 2 {
				if e := ledger.RequestRollback(ctx, view, r.PipelineID, request, permit(view)); e != nil {
					t.Fatal("rollback", e)
				}
			}
			if waiting, e := ledger.Requirement(ctx, "", projectID, "quote-after", 0, reviewer, nil, "", permit(reviewer)); e != nil || waiting.DeliveryCheck == nil || waiting.DeliveryCheck.Digest != "" || waiting.DeliveryCheck.Status != "BLOCKED" || waiting.DeliveryCheck.Items[0].Status != "ROLLBACK_PENDING" || waiting.DeliveryCheck.Items[0].Receipt != nil {
				t.Fatal("rollback preview", waiting.DeliveryCheck, e)
			}
			if after := planProgress(); after.AcceptanceDigest != signedPlan.AcceptanceDigest || after.Status != "ACCEPTED" {
				t.Fatal("rollback rewrote the accepted release")
			}
			if _, e := accept("quote-after"); !errors.Is(e, domain.ErrRequirementConflict) {
				t.Fatal("pending rollback", e)
			}
			if old, e := accept("quote"); e != nil || old.Version != 3 || old.State != "ACCEPTED" || old.DeliveryCheck == nil || old.DeliveryCheck.Digest != seen["quote"] {
				t.Fatal("lost original receipt after rollback request", e)
			}
			for _, version := range []uint64{0, 3} {
				old, e := ledger.Requirement(ctx, "", projectID, "quote", version, reviewer, nil, "", permit(reviewer))
				if e != nil || old.DeliveryCheck == nil || old.DeliveryCheck.Status != "ACCEPTED" || old.DeliveryCheck.Revision != 2 || old.DeliveryCheck.Digest != seen["quote"] || old.DeliveryCheck.Items[0].Receipt == nil || *old.DeliveryCheck.Items[0].Receipt != want {
					t.Fatal("historical decision lost its signed deployment", e)
				}
			}
			// The request remains as immutable authority after the executor finishes.
			// Replay the same signed head the monitoring page will read.
			queued, e := ledger.Workbench(ctx, view, r.PipelineID)
			if e != nil || queued.Rollback == nil || *queued.Rollback != request || queued.Enrollment == nil {
				t.Fatal("rollback request not bound to the deployment", e)
			}
			h := domain.Handoff{SourceGeneration: stage.Handoff.SourceGeneration, Previous: request.Previous, Expected: stage.Handoff.Observed, Generation: request.Generation + 1}
			for _, phase := range []domain.DeliveryPhase{domain.RollingBack, domain.RolledBack} {
				if phase == domain.RolledBack {
					h.Operation, h.Revision, h.Observed = "restore-cart", request.Previous, h.Expected+1
				}
				change := domain.Transition{RunID: r.ID, Commit: candidate.Commit, Phase: phase, Expected: stage.Version, Handoff: h}
				sig := ed25519.Sign(key, change.SigningBytes(*queued.Enrollment))
				stage, e = ledger.Report(ctx, write, r.PipelineID, domain.SignedTransition{Change: change, Signature: hex.EncodeToString(sig)})
				if e != nil || stage.Phase != phase {
					t.Fatalf("signed %s: %v", phase, e)
				}
				assertUnsettled(phase == domain.RollingBack)
			}
			restored, e := ledger.Workbench(ctx, view, r.PipelineID)
			if e != nil || restored.Rollback == nil || *restored.Rollback != request || len(restored.Deliveries) == 0 ||
				restored.Deliveries[0].Phase != domain.RolledBack || restored.Deliveries[0].Handoff != h {
				t.Fatal("lost signed rollback receipt", e)
			}
			consume()
			outcomes := history(reader)
			if outcomes.Status != "READY" || outcomes.Trend == nil || len(outcomes.Trend.Days) != 1 ||
				outcomes.Trend.Overall.Deployed != 1 || outcomes.Trend.Overall.RolledBack != 1 || outcomes.Trend.Days[0].Outcomes.RolledBack != 1 ||
				outcomes.Trend.Overall.CheckToDeploy.Samples != 1 || outcomes.DeliverySummary.TimeToRollback.Samples != 1 {
				t.Fatal("rollback erased the preceding deployment or escaped the admission day", outcomes.Trend)
			}
			if after := planProgress(); after.AcceptanceDigest != signedPlan.AcceptanceDigest || after.Status != "ACCEPTED" {
				t.Fatal("rollback altered past release acceptance")
			}
			if _, e := recordRequirement(reviewer, "quote", "confirm", wrong); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("reused key for a different delivery", e)
			}
			edition, e := ledger.SoftwareRelease(ctx, "", projectID, r.PipelineID, tag, editor, nil, "", permit(editor))
			if e != nil || edition.State != "PUBLISHED" || edition.Version != 3 || edition.ManifestDigest != proof.ManifestDigest {
				t.Fatal("a hosting rollback changed a published edition", e)
			}
		})
		t.Run("a later push invalidates comparison without erasing the original merge", func(t *testing.T) {
			read := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
			lookup := func() domain.IntegrationInput {
				t.Helper()
				var v domain.IntegrationInput
				err := repository.WithinMainline(ctx, read, func(tx mainline.Transaction, _ time.Time) error {
					rows, e := tx.IntegrationInputs(ctx, []domain.RequirementChange{{Pipeline: r.PipelineID, Run: r.ID, InputDigest: r.InputDigest}})
					if e != nil {
						return e
					}
					if len(rows) != 1 {
						return errors.New("missing historical merge")
					}
					v = rows[0]
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			before := lookup()
			if before.Commit != candidate.Commit || before.FirstMergeEvent.IsZero() || before.Diverged {
				t.Fatal("did not identify the original merge")
			}
			if _, err := admin.Exec(ctx, `INSERT INTO delivery.mainline_events
				(tenant_id,connection_id,repository_id,branch,commit_id,is_push,prior_commit,change_number,delivery_id,payload_digest)
				VALUES ($1,$2,$3,$4,$5,true,$6,0,'823e4567-e89b-42d3-a456-426614174000',$7)`,
				r.Scope.TenantID, connectionID, push.RepositoryID, push.Signal.Branch, strings.Repeat("e", 40), candidate.Commit,
				domain.ContentDigest([]byte("later push"))); err != nil {
				t.Fatal(err)
			}
			after := lookup()
			if !after.Diverged || after.Commit != before.Commit || !after.FirstMergeEvent.Equal(before.FirstMergeEvent) {
				t.Fatal("a push obscured the target's history")
			}
		})
		if _, err = admin.Exec(ctx, `UPDATE delivery.mainline_events SET change_number=change_number+1 WHERE tenant_id=$1 AND delivery_id=$2`, r.Scope.TenantID, candidate.MergeID); err != nil {
			t.Fatal(err)
		}
		if detail, err := load(); !errors.Is(err, domain.ErrPublicationDenied) || detail.Delivery != nil || detail.Target != nil {
			t.Fatalf("accepted different MR with same commit: %v", err)
		}
		a := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
		if v, e := ledger.SoftwareRelease(ctx, "", projectID, r.PipelineID, "v1.4.0-rc.1", a, nil, "", permit(a)); !errors.Is(e, domain.ErrPublicationDenied) || v.Notes != "" {
			t.Fatal("disclosed distribution after a source event changed", e)
		}
	})
	t.Run("one project isolates repositories by connection before any pipeline is attached", func(t *testing.T) {
		otherID := devopsv1.ResourceID("second-gitea")
		spec := connectionSpec
		spec.EndpointOrigin = "https://git-b.example.com"
		if _, err := usecase.CreateSourceConnection(ctx, pipelineconfiguration.CreateSourceConnectionCommand{
			Authorization:  auth(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, otherID),
			Request:        devopsv1.CreateSourceConnectionRequest{ID: otherID, Name: string(otherID), Spec: spec},
			IdempotencyKey: "create-second-gitea",
		}); err != nil {
			t.Fatal(err)
		}
		query := pipelineconfiguration.RepositoryDirectoryQuery{
			ProjectID:   projectID,
			ProjectRead: auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID),
			Directory:   auth(iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, projectID),
			Authorize: func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if kind == iamv1.ResourceDevOpsProject && id == projectID || kind == iamv1.ResourceSourceConnection && id == otherID {
					return auth(action, kind, id), nil
				}
				if id != "freight-a" && id != "packing-a" && id != "freight-b" {
					return port.Authorization{}, port.ErrPermissionDenied
				}
				return auth(iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, id), nil
			},
		}
		choices, err := usecase.ListRepositorySources(ctx, query)
		if err != nil || choices.NextAfter != "" || choices.ProjectID != projectID || len(choices.Items) != 1 || choices.Items[0] != (devopsv1.RepositorySource{ID: otherID, Name: string(otherID), Provider: "GIT"}) {
			t.Fatalf("new source missing before first binding: %v %+v", err, choices.Items)
		}
		filtered := query
		for origin, want := range map[string]int{"https://git-b.example.com": 1, "https://git-b.example.com:443": 1, "https://git-b.example.com:123": 0, "https://no-match.example": 0} {
			filtered.Origin = origin
			if visible, err := usecase.ListRepositorySources(ctx, filtered); err != nil || len(visible.Items) != want || want == 1 && visible.Items[0] != choices.Items[0] {
				t.Fatalf("origin %s: %v %+v", origin, err, visible)
			}
		}
		bind := func(id, source, external devopsv1.ResourceID, path string) (devopsv1.RepositoryBinding, error) {
			req := bindingRequest(id, projectID, source, path)
			req.Spec.ExternalRepositoryID = external
			created, err := usecase.CreateRepositoryBinding(ctx, pipelineconfiguration.CreateRepositoryBindingCommand{
				Authorization: auth(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, id),
				Request:       req, IdempotencyKey: "register-" + string(id),
			})
			return created.Value, err
		}
		var records []devopsv1.RepositoryBinding
		for _, item := range []struct {
			id, source, external devopsv1.ResourceID
			path                 string
		}{
			{"freight-a", connectionID, "8001", "shop/freight"},
			{"packing-a", connectionID, "8002", "shop/packing"},
			{"freight-b", otherID, "8001", "shop/freight"},
		} {
			record, err := bind(item.id, item.source, item.external, item.path)
			if err != nil {
				t.Fatalf("bind %s: %v", item.id, err)
			}
			records = append(records, record)
		}
		page, err := usecase.ListRepositoryBindings(ctx, query)
		if err != nil || page.NextAfter != "" || len(page.Items) != 3 || page.Items[0].Spec != records[0].Spec || page.Items[1].Spec != records[2].Spec || page.Items[2].Spec != records[1].Spec {
			t.Fatalf("independent repository directory did not preserve both sources: %v (items=%d)", err, len(page.Items))
		}
		usage, err := usecase.ListRepositoryConnections(ctx, query)
		if err != nil || len(usage.Items) != 2 {
			t.Fatalf("visible sources: %+v %v", usage, err)
		}
		for _, row := range usage.Items {
			switch row.ID {
			case connectionID:
				if row.Repositories != 2 || row.Source != nil {
					t.Fatal("restricted source", row)
				}
			case otherID:
				if row.Repositories != 1 || row.Source == nil || *row.Source != choices.Items[0] {
					t.Fatal("discoverable source", row)
				}
			default:
				t.Fatal("invisible source", row)
			}
		}
		scoped := query
		scoped.SourceID = otherID
		if p, err := usecase.ListRepositoryBindings(ctx, scoped); err != nil || p.SourceConnectionID != otherID || len(p.Items) != 1 || p.Items[0].Metadata.ID != "freight-b" {
			t.Fatal("cross-source repository", err)
		}
		scoped.After = "freight-a"
		if p, err := usecase.ListRepositoryBindings(ctx, scoped); !errors.Is(err, pipelineconfiguration.ErrRepositoryCursor) || len(p.Items) > 0 {
			t.Fatal("foreign source cursor", err)
		}
		scoped.After = ""
		scoped.SourceID = "not-visible"
		if p, err := usecase.ListRepositoryBindings(ctx, scoped); err != nil || p.Items == nil || len(p.Items) > 0 {
			t.Fatal("source existence leak", err)
		}
		query.After = "freight-a"
		tail, err := usecase.ListRepositoryBindings(ctx, query)
		if err != nil || len(tail.Items) != 2 || tail.Items[0].Metadata.ID != "freight-b" {
			t.Fatalf("resume between two sources: %v", err)
		}
		query.ProjectRead.TenantID = "tenant-unrelated"
		query.Directory.TenantID = query.ProjectRead.TenantID
		if other, err := usecase.ListRepositoryBindings(ctx, query); !errors.Is(err, pipelineconfiguration.ErrNotFound) || len(other.Items) != 0 {
			t.Fatalf("foreign tenant directory: %v", err)
		}
		if sources, err := usecase.ListRepositorySources(ctx, query); !errors.Is(err, pipelineconfiguration.ErrNotFound) || len(sources.Items) != 0 {
			t.Fatal("foreign tenant saw available sources", err)
		}
		if rows, err := usecase.ListRepositoryConnections(ctx, query); !errors.Is(err, pipelineconfiguration.ErrNotFound) || len(rows.Items) != 0 {
			t.Fatal("foreign tenant saw usage", err)
		}
		if records[0].ContentDigest == records[2].ContentDigest {
			t.Fatal("colliding source identity")
		}
		if _, err := bind("renamed-b", otherID, "8001", "shop/renamed"); !errors.Is(err, pipelineconfiguration.ErrAlreadyExists) {
			t.Fatalf("same source ID under a new path: %v", err)
		}
		original := records[0]
		update := func(key string, spec devopsv1.RepositoryBindingSpec) (devopsv1.RepositoryBinding, error) {
			updated, err := usecase.UpdateRepositoryBinding(ctx, pipelineconfiguration.UpdateRepositoryBindingCommand{
				Authorization:       auth(iamv1.ActionDevOpsRepositoryBindingUpdate, iamv1.ResourceRepositoryBinding, original.Metadata.ID),
				RepositoryBindingID: original.Metadata.ID, ExpectedResourceVersion: original.Metadata.ResourceVersion,
				Request: devopsv1.UpdateRepositoryBindingRequest{Spec: spec}, IdempotencyKey: key,
			})
			return updated.Value, err
		}
		moved := original.Spec
		moved.SourceConnectionID = otherID
		if _, err := update("replace-source", moved); !errors.Is(err, pipelineconfiguration.ErrPreconditionFailed) {
			t.Fatalf("substituted another connection: %v", err)
		}
		moved.SourceConnectionID = "unrelated-connection"
		if _, err := update("absent-source", moved); !errors.Is(err, pipelineconfiguration.ErrPreconditionFailed) {
			t.Fatalf("disclosed an unrelated connection: %v", err)
		}
		replacement := original.Spec
		replacement.ExternalRepositoryID = "9900"
		if _, err := update("replace-remote", replacement); !errors.Is(err, pipelineconfiguration.ErrPreconditionFailed) {
			t.Fatalf("substituted another repository: %v", err)
		}
		renamed := original.Spec
		renamed.RepositoryPath = "shop/freight-renamed"
		next, err := update("rename-freight", renamed)
		if err != nil || next.Spec != renamed || next.Status.Health != devopsv1.RepositoryBindingPending || next.ContentDigest == original.ContentDigest || next.Metadata.ResourceVersion != original.Metadata.ResourceVersion+1 {
			t.Fatalf("rename should require a new verification: %v", err)
		}
		records[0] = next
		for _, record := range records {
			id := record.Metadata.ID
			q := pipelineconfiguration.GetRepositoryBindingQuery{
				Authorization: auth(iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, id), RepositoryBindingID: id,
			}
			got, err := usecase.GetRepositoryBinding(ctx, q)
			if err != nil || got.ProjectID != projectID || got.Spec != record.Spec || got.ContentDigest != record.ContentDigest || got.Metadata.ID != id {
				t.Fatalf("different repository returned for %s: %v", id, err)
			}
			q.Authorization = authForTenant("tenant-unrelated", iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, id)
			if _, err = usecase.GetRepositoryBinding(ctx, q); !errors.Is(err, pipelineconfiguration.ErrNotFound) {
				t.Fatalf("cross tenant read for %s: %v", id, err)
			}
		}
	})
	t.Run("verification graph activation freezes the winning draft without changing admitted runs", func(t *testing.T) {
		load := func() devopsv1.Pipeline {
			t.Helper()
			got, e := usecase.GetPipeline(ctx, pipelineconfiguration.GetPipelineQuery{Authorization: auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineID), PipelineID: pipelineID})
			if e != nil || got.ActiveRevision == nil || *got.ActiveRevision != *thirdActivation.Value.Pipeline.ActiveRevision {
				t.Fatal("lost active revision", e)
			}
			return got
		}
		current := load()
		req := devopsv1.UpdatePipelineDraftRequest{Draft: current.Draft.Spec}
		tasks := devopsv1.SourceTaskVersions()
		req.Draft.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
		req.Draft.VerificationGraph = &devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{{Task: tasks[1], Needs: []string{}}, {Task: tasks[0], Needs: []string{}}}}
		save := func(q devopsv1.UpdatePipelineDraftRequest, version uint64, key string) (pipelineconfiguration.Result[devopsv1.Pipeline], error) {
			return usecase.UpdatePipelineDraft(ctx, pipelineconfiguration.UpdatePipelineDraftCommand{
				Authorization: auth(iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, pipelineID), PipelineID: pipelineID, ExpectedResourceVersion: version, Request: q, IdempotencyKey: key,
			})
		}
		version := current.Metadata.ResourceVersion
		const key = "graph-save-parallel"
		stored, e := save(req, version, key)
		if e != nil || stored.Replayed {
			t.Fatal("save graph", e)
		}
		got := load()
		if got.Metadata.ResourceVersion != version+1 || got.Draft.ContentDigest != devopsv1.PipelineDraftSpecDigest(req.Draft) || got.Draft.Spec.VerificationGraph.Nodes[0].Task != tasks[0] {
			t.Fatal("lost canonical graph")
		}
		if retry, e := save(req, version, key); e != nil || !retry.Replayed || retry.Value.Draft.ContentDigest != got.Draft.ContentDigest {
			t.Fatal("graph save replay", e)
		}
		if _, e := save(req, version+1, "same-graph"); !errors.Is(e, pipelineconfiguration.ErrNoDesiredChange) {
			t.Fatal("identical plan", e)
		}
		req.Draft.VerificationGraph.Nodes[0].Needs = []string{tasks[0].ID}
		if _, e := save(req, version, key); !errors.Is(e, pipelineconfiguration.ErrIdempotencyConflict) {
			t.Fatal("reused key for different graph", e)
		}
		if _, e := save(req, version, "concurrent-graph"); !errors.Is(e, pipelineconfiguration.ErrResourceVersionConflict) {
			t.Fatal("stale graph update", e)
		}
		if _, e := usecase.ActivatePipeline(ctx, pipelineconfiguration.ActivatePipelineCommand{
			Authorization: auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID), PipelineID: pipelineID, ExpectedResourceVersion: version, IdempotencyKey: "activate-stale-graph",
		}); !errors.Is(e, pipelineconfiguration.ErrResourceVersionConflict) {
			t.Fatal("stale activation", e)
		}
		if now := load(); now.Metadata.ResourceVersion != version+1 || now.Draft.ContentDigest != got.Draft.ContentDigest {
			t.Fatal("failed activation wrote a revision")
		}
		if _, e := save(devopsv1.UpdatePipelineDraftRequest{Draft: current.Draft.Spec}, version+1, "restore-fixed"); e != nil {
			t.Fatal(e)
		}
		if now := load(); now.Metadata.ResourceVersion != version+2 || now.Draft.Spec.VerificationGraph != nil || now.Draft.ContentDigest != current.Draft.ContentDigest {
			t.Fatal("fixed draft did not round trip")
		}
		// Two valid dependency edits compete against one base. Only one
		// representation may become visible; never combine their edges.
		results := make(chan error, 2)
		start := make(chan struct{})
		for i := range 2 {
			go func() {
				candidate := req
				nodes := []devopsv1.VerificationNode{{Task: tasks[0], Needs: []string{}}, {Task: tasks[1], Needs: []string{}}}
				nodes[i].Needs = []string{tasks[1-i].ID}
				candidate.Draft.VerificationGraph = &devopsv1.VerificationGraph{Nodes: nodes}
				<-start
				_, e := save(candidate, version+2, "graph-race-"+tasks[i].ID)
				results <- e
			}()
		}
		close(start)
		first, second := <-results, <-results
		if first != nil {
			first, second = second, first
		}
		if first != nil || !errors.Is(second, pipelineconfiguration.ErrResourceVersionConflict) {
			t.Fatalf("concurrent saves %v / %v", first, second)
		}
		winner := load()
		graph := winner.Draft.Spec.VerificationGraph
		if winner.Metadata.ResourceVersion != version+3 || graph == nil || len(graph.Nodes[0].Needs)+len(graph.Nodes[1].Needs) != 1 {
			t.Fatal("concurrent edit was lost or combined")
		}
		command := pipelineconfiguration.ActivatePipelineCommand{
			Authorization: auth(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID), PipelineID: pipelineID, ExpectedResourceVersion: winner.Metadata.ResourceVersion, IdempotencyKey: "activate-winning-graph",
		}
		result, err := usecase.ActivatePipeline(ctx, command)
		if err != nil || result.Replayed || devopsv1.ValidatePipelineActivation(result.Value) != nil ||
			result.Value.Pipeline.Metadata.ResourceVersion != version+4 || result.Value.Pipeline.Draft.ContentDigest != winner.Draft.ContentDigest ||
			result.Value.Revision.Spec.RepositoryBindingDigest != thirdActivation.Value.Revision.Spec.RepositoryBindingDigest ||
			result.Value.Revision.Revision != 4 || result.Value.Revision.Spec.VerificationGraph == nil {
			t.Fatal("activation did not freeze the winning graph and binding", err)
		}
		if retry, e := usecase.ActivatePipeline(ctx, command); e != nil || !retry.Replayed || retry.Value.Revision.ID != result.Value.Revision.ID {
			t.Fatal("replayed activation changed the revision", e)
		}
		command.ExpectedResourceVersion++
		command.IdempotencyKey = "activate-unchanged-graph"
		if _, e := usecase.ActivatePipeline(ctx, command); !errors.Is(e, pipelineconfiguration.ErrNoDesiredChange) {
			t.Fatal("reactivated the same graph", e)
		}
		old, e := ingressUsecase.Receive(ctx, firstAdmissionCommand)
		if e != nil || !old.Replayed || len(old.Admission.Runs) != len(firstAdmission.Admission.Runs) {
			t.Fatal("lost original delivery after activation", e)
		}
		for i, run := range old.Admission.Runs {
			before := firstAdmission.Admission.Runs[i]
			if run.ID != before.ID || run.Input != before.Input || run.InputDigest != before.InputDigest {
				t.Fatal("activation rewrote an admitted run")
			}
		}
	})
	t.Run("tenant rotation, durable graph reservations and authenticated join", func(t *testing.T) {
		var r devopsv1.PipelineRun
		seedSequential := func() devopsv1.PipelineRun {
			t.Helper()
			// Keep periodic health checks from earlier subtests out of the
			// source observer while enrolling a second tenant. Do not adjust
			// either tenant's run queue or worker claim timestamps.
			if _, err := admin.Exec(ctx, `UPDATE delivery.source_observation_tasks
				SET available_at=greatest(available_at,transaction_timestamp()+interval '1 hour')`); err != nil {
				t.Fatal(err)
			}
			observers, err := pgxpool.New(ctx, sourceObserverDSN)
			if err != nil {
				t.Fatal(err)
			}
			defer observers.Close()
			id := admitExecutionRun(t, ctx, usecase, repository, observers, "tenant-two")
			cmd := claimExpectedSourceFetch(t, ctx, sourceFetcher, id)
			ready, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
				Command: cmd, State: devopsv1.PipelineRunVerifying, Receipt: sourceArchiveReceipt(cmd),
			})
			if err != nil || ready.Scope.TenantID != "tenant-two" || ready.Status.State != devopsv1.PipelineRunVerifying {
				t.Fatal("second tenant did not enter verification", err)
			}
			enrollSequentialPool(t, ctx, repository, admin, ready)
			r = ready
			return ready
		}
		assertDurableVerification(t, ctx, admin, repository, buildRepository, checkRepository, secondaryPipelineID, seedSequential, sourceFetcher)
		t.Run("integration stage recovery and concurrent decision", func(t *testing.T) {
			projectID := r.ProjectID
			editor := authForTenant(r.Scope.TenantID, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
			reviewer := editor
			reviewer.Subject.ID = "reviewer"
			draft := save(0)
			draft.Changes = []domain.RequirementChange{{Pipeline: r.PipelineID, Run: r.ID, InputDigest: r.InputDigest}}
			const id = "freight-admission"
			draft.Release = "review-window"
			if _, e := ledger.Requirement(ctx, "", projectID, id, 0, editor, &draft, "create", permit(editor)); e != nil {
				t.Fatal(e)
			}
			cmd := act("APPROVE", 1)
			approved, e := ledger.Requirement(ctx, "", projectID, id, 0, reviewer, &cmd, "review", permit(reviewer))
			if e != nil {
				t.Fatal(e)
			}
			// Only the provider observation is controlled. Both reads and
			// writes go through the regular tenant role and project ledger.
			probe := integrationProbe{Head: r.Input.Change.HeadCommit, Base: r.Input.Change.TrustedBaseCommit,
				State: "OPEN", Mergeable: new(true), ReviewsSatisfied: true}
			fresh := func(who port.Authorization) mainline.ProjectAuthorization {
				serial := 0
				return func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					d, e := permit(who)(action, kind, id)
					serial++
					d.DecisionID = fmt.Sprintf("admission-%d", serial)
					return d, e
				}
			}
			initial := mainline.Ledger{Store: repository, IntegrationReader: probe}
			checked, e := initial.Integration(ctx, projectID, id, approved.Version, editor, fresh(editor))
			if e != nil || checked.Admission == nil || !checked.Admission.CanSubmit {
				t.Fatal("not eligible", checked, e)
			}
			t.Run("workflow entries return only to the reviewed requirement", func(t *testing.T) {
				query := mainline.VerificationQuery{Requirement: id, Version: approved.Version, Item: 1}
				get := func(entry uint64) domain.WorkflowVerification {
					t.Helper()
					q := query
					q.Entry = entry
					view, e := initial.WorkflowVerification(ctx, projectID, q, editor, fresh(editor))
					if e != nil || view.Run != r.ID || view.InputDigest != r.InputDigest || view.ReportTo != "WORKFLOW" || view.Revision != r.Input.PipelineRevisionID || view.Node != "verify-1" {
						t.Fatalf("read workflow %d: %v", entry, e)
					}
					return view
				}
				empty := get(0)
				if empty.Entry != 0 || empty.Child != nil || !empty.Eligible {
					t.Fatal("missing initial invocation")
				}
				foreign := authForTenant("tenant-one", iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
				if v, e := initial.WorkflowVerification(ctx, projectID, query, foreign, fresh(foreign)); e == nil || v.Run != "" {
					t.Fatal("cross-tenant read", e)
				}
				start := domain.WorkflowVerificationCommand{Version: query.Version, Item: 1, Basis: empty.Basis, Expected: new(uint64)}
				disallow := func(action iamv1.Action, denied devopsv1.ResourceID) mainline.ProjectAuthorization {
					grant := fresh(editor)
					return func(a iamv1.Action, k iamv1.ResourceKind, target devopsv1.ResourceID) (port.Authorization, error) {
						if a == action && target == denied {
							return port.Authorization{}, port.ErrPermissionDenied
						}
						return grant(a, k, target)
					}
				}
				for action, target := range map[iamv1.Action]devopsv1.ResourceID{iamv1.ActionDevOpsRunReplay: r.ID, iamv1.ActionDevOpsIntegrationTest: projectID, iamv1.ActionDevOpsRunRead: r.ID, iamv1.ActionDevOpsPipelineRead: r.PipelineID, iamv1.ActionDevOpsRepositoryBindingRead: r.Input.RepositoryBindingID} {
					if _, e := initial.StartWorkflowVerification(ctx, projectID, id, editor, disallow(action, target), start, "no"); e == nil {
						t.Fatal("missing grant", action)
					}
				}
				issue := func(c domain.WorkflowVerificationCommand, key string) (domain.WorkflowReceipt, error) {
					return initial.StartWorkflowVerification(ctx, projectID, id, editor, fresh(editor), c, key)
				}
				stale := start
				stale.Basis = domain.ContentDigest([]byte("changed"))
				if _, e := issue(stale, "changed"); !errors.Is(e, mainline.ErrStale) {
					t.Fatal("basis substituted", e)
				}
				type dispatchCounts struct{ runs, commands, events int }
				effects := func() dispatchCounts {
					t.Helper()
					var n dispatchCounts
					err := admin.QueryRow(ctx, `SELECT
    (SELECT count(*) FROM delivery.pipeline_runs WHERE tenant_id=$1 AND replay_of_run_id=$2),
    (SELECT count(*) FROM delivery.mutations WHERE tenant_id=$1 AND mutation_kind='REPLAY_PIPELINE_RUN' AND command_target_id=$2),
    (SELECT count(*) FROM delivery.audit_outbox a JOIN delivery.audit_operations o
        ON o.tenant_id=a.tenant_id AND o.id=a.operation_id
        WHERE o.tenant_id=$1 AND o.operation_kind='PIPELINE_RUN_REPLAY')`,
						editor.TenantID, r.ID).Scan(&n.runs, &n.commands, &n.events)
					if err != nil {
						t.Fatal(err)
					}
					return n
				}
				// Reject only new return addresses in the disposable database.
				// No part of the replay may survive that failed write.
				baseline := effects()
				if _, e := admin.Exec(ctx, `ALTER TABLE delivery.workflow_verifications
    ADD CONSTRAINT reject_test_dispatch CHECK (false) NOT VALID`); e != nil {
					t.Fatal(e)
				}
				lost, dispatchErr := issue(start, "first-a")
				if _, e := admin.Exec(ctx, `ALTER TABLE delivery.workflow_verifications DROP CONSTRAINT reject_test_dispatch`); e != nil {
					t.Fatal(e)
				}
				var cause *pgconn.PgError
				if !errors.As(dispatchErr, &cause) || cause.ConstraintName != "reject_test_dispatch" || lost != (domain.WorkflowReceipt{}) {
					t.Fatal("expected rejected workflow receipt", dispatchErr)
				}
				if v := get(0); v.Entry != 0 || v.Child != nil || v.Basis != empty.Basis || !v.Eligible || effects() != baseline {
					t.Fatal("failed workflow left an invocation, replay, command or audit event")
				}

				type answer struct {
					key     string
					receipt domain.WorkflowReceipt
					err     error
				}
				answers := make(chan answer, 2)
				for _, key := range []string{"first-a", "first-b"} {
					go func() { v, e := issue(start, key); answers <- answer{key, v, e} }()
				}
				first, second := <-answers, <-answers
				if first.err != nil {
					first, second = second, first
				}
				if first.err != nil || first.receipt.Entry != 1 || !errors.Is(second.err, mainline.ErrStale) {
					t.Fatal("one atomic dispatch", first.err, second.err)
				}
				// Lose the first response. Retry from a fresh pool while the child
				// is still waiting for source, without claiming another entry.
				freshPool, e := pgxpool.NewWithConfig(ctx, pool.Config())
				if e != nil {
					t.Fatal(e)
				}
				defer freshPool.Close()
				reopened, e := devopspostgres.NewControlPlaneRepository(freshPool)
				if e != nil {
					t.Fatal(e)
				}
				recovered := mainline.Ledger{Store: reopened, IntegrationReader: probe}
				retry, e := recovered.StartWorkflowVerification(ctx, projectID, id, editor, fresh(editor), start, first.key)
				if e != nil || retry != first.receipt {
					t.Fatal("lost receipt on retry before source acquisition", e)
				}
				want := dispatchCounts{runs: baseline.runs + 1, commands: baseline.commands + 1, events: baseline.events + 1}
				if got := effects(); got != want {
					t.Fatal("duplicate dispatch after retry", got, want)
				}
				if _, e := initial.StartWorkflowVerification(ctx, projectID, id, editor, disallow(iamv1.ActionDevOpsRunReplay, r.ID), start, first.key); e == nil {
					t.Fatal("revoked replay authority still returned receipt")
				}
				attempt := get(1)
				if attempt.Eligible || attempt.Child == nil || attempt.Child.Run == r.ID || attempt.WorkflowReceipt != first.receipt || attempt.Child.CompletedAt != nil {
					t.Fatal("unexpected child identity")
				}
				if v, e := initial.WorkflowVerification(ctx, projectID, query, editor, disallow(iamv1.ActionDevOpsRunRead, attempt.Child.Run)); e == nil || v.Child != nil {
					t.Fatal("leaked child without read authority")
				}
				next := start
				next.Expected = new(uint64(1))
				if _, e := issue(next, "next"); !errors.Is(e, mainline.ErrStale) {
					t.Fatal("overlapping child", e)
				}
				finish := func(child devopsv1.ResourceID, outcome devopsbuildv1.Conclusion, operation string) {
					t.Helper()
					fetch := claimExpectedSourceFetch(t, ctx, sourceFetcher, child)
					if fetch.Lease.Run.Input != r.Input || fetch.Lease.Run.InputDigest != r.InputDigest {
						t.Fatal("unpinned input")
					}
					if _, e := sourceFetcher.Complete(ctx, sourceacquisition.Completion{Command: fetch, State: devopsv1.PipelineRunVerifying, Receipt: sourceArchiveReceipt(fetch)}); e != nil {
						t.Fatal(e)
					}
					build := claimExpectedBuild(t, ctx, buildRepository, child, runlifecycle.ClaimExecute)
					if _, e := buildRepository.Complete(ctx, buildexecution.Completion{Command: build, State: devopsv1.PipelineRunReporting, Receipt: signedSequentialReceipt(t, build, outcome)}); e != nil {
						t.Fatal(e)
					}
					if outcome == devopsbuildv1.ConclusionFailed {
						cmd, ok, e := checkRepository.Claim(ctx, "workflow-reporter", checkreporting.LeaseDuration)
						if e != nil || !ok || cmd.WorkflowOperationID != operation || cmd.Lease.Run.ID != child || cmd.Connection.Metadata.ID != "" {
							t.Fatal("wrong return address", e)
						}
						if _, e := checkreporting.NewReceipt(cmd, 119); e == nil {
							t.Fatal("provider receipt for internal result")
						}
						bad := cmd
						bad.WorkflowOperationID = "other"
						if checkreporting.ValidateCommand(bad) == nil {
							t.Fatal("accepted different invocation")
						}
						if _, e := checkRepository.Complete(ctx, checkreporting.Completion{Command: cmd, State: "SUCCEEDED", Reason: "COMPLETED"}); e == nil {
							t.Fatal("fabricated verdict")
						}
						if _, e := checkRepository.Complete(ctx, checkreporting.Completion{Command: cmd, State: "FAILED", Reason: "VERIFICATION_FAILED"}); e != nil {
							t.Fatal(e)
						}
					} else {
						svc, e := checkreporting.NewService(checkRepository, checkreporting.Config{WorkerID: "workflow-reporter", LeaseDuration: checkreporting.LeaseDuration, Deadline: checkreporting.ProviderDeadline, RetryDelay: checkreporting.ReconciliationDelay, Now: time.Now}, unexpectedReport{t})
						if e != nil {
							t.Fatal(e)
						}
						returned, e := svc.ReportOnce(ctx)
						if e != nil || !returned.Claimed || returned.Run.ID != child || returned.Run.Status.State != "SUCCEEDED" {
							t.Fatal("return to workflow", e)
						}
					}
					timing, e := initial.ChangeTiming(ctx, projectID, r.PipelineID, child, editor,
						authForTenant(editor.TenantID, iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, r.PipelineID),
						authForTenant(editor.TenantID, iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, child))
					if e != nil || timing.RunID != child || len(timing.Tasks) != 3 || timing.Tasks[2].ReportConfirmed || timing.Tasks[2].CompletedAt == nil {
						t.Fatal("workflow report confused with external confirmation", e)
					}
				}
				finish(attempt.Child.Run, devopsbuildv1.ConclusionFailed, attempt.Operation)
				failed := get(0)
				if !failed.Eligible || failed.Child.Check != "FAILED" || failed.Child.CompletedAt == nil {
					t.Fatal("lost terminal receipt")
				}
				if _, e := issue(next, first.key); !errors.Is(e, mainline.ErrStale) {
					t.Fatal("key reused with different entry", e)
				}
				issued, e := issue(next, "next")
				if e != nil || issued.Entry != 2 || issued.Operation == first.receipt.Operation {
					t.Fatal("next entry", e)
				}
				if replay, e := issue(start, first.key); e != nil || replay != first.receipt {
					t.Fatal("original key did not resolve to the first immutable receipt", e)
				}
				active := get(0)
				if active.Entry != 2 || active.Child.Run == failed.Child.Run || active.Child.InputDigest != failed.Child.InputDigest {
					t.Fatal("wrong child selected")
				}
				finish(active.Child.Run, devopsbuildv1.ConclusionPassed, active.Operation)
				if got := get(0); got.Child.Check != "SUCCEEDED" || !got.Eligible || get(1).Child.Check != "FAILED" {
					t.Fatal("sibling entry replaced outcome")
				}
				if view, e := initial.Integration(ctx, projectID, id, approved.Version, editor, fresh(editor)); e != nil || view.Admission == nil || view.Admission.Basis != checked.Admission.Basis {
					t.Fatal("workflow changed source admission", e)
				}
				var calls, external int
				if e := admin.QueryRow(ctx, `SELECT count(*),count(cr.run_id) FROM delivery.workflow_verifications w
       LEFT JOIN delivery.check_receipts cr ON cr.tenant_id=w.tenant_id AND cr.run_id=w.run_id
       WHERE w.tenant_id=$1 AND w.requirement_id=$2`, editor.TenantID, id).Scan(&calls, &external); e != nil || calls != 2 || external != 0 {
					t.Fatal("workflow side effects", e, calls, external)
				}
				if err := repository.WithinMainline(ctx, editor, func(tx mainline.Transaction, _ time.Time) error {
					rows, e := tx.ChangeRows(ctx, mainline.ChangeFilter{Pipeline: r.PipelineID}, active.Child.Run, mainline.ProjectChange{}, 1)
					if e != nil {
						return e
					}
					if len(rows) != 0 {
						return errors.New("child appeared as a repository check")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				assertDenied(t, func() error { _, e := pool.Exec(ctx, `DELETE FROM delivery.workflow_verifications`); return e })
				if ready, e := checkRepository.Readiness(ctx); e != nil || ready.State != devopsv1.ReadinessReady {
					t.Fatal("reporter readiness", e)
				}
			})
			apply := domain.IntegrationCommand{Action: "SUBMIT", RequirementVersion: approved.Version, Expected: new(uint64),
				Basis: checked.Admission.Basis, Reason: "freight reviewed"}
			pending, e := initial.DecideIntegration(ctx, projectID, id, editor, fresh(editor), apply, "apply")
			if e != nil || pending.Version != 1 {
				t.Fatal("submit integration application", e)
			}
			reopened, e := devopspostgres.NewControlPlaneRepository(pool)
			if e != nil {
				t.Fatal(e)
			}
			restored := mainline.Ledger{Store: reopened, IntegrationReader: probe}
			current := func() domain.IntegrationStage {
				v, e := restored.Integration(ctx, projectID, id, approved.Version, reviewer, fresh(reviewer))
				if e != nil || v.Admission == nil || v.Admission.Last == nil {
					t.Fatal("lost durable application", e)
				}
				if !v.Provenance.Matches(*v.Admission.Last, approved.Changes) || v.Provenance.Status != "PASSED" || v.Provenance.Items[0].Mode != "SEQUENTIAL" || v.Provenance.Items[0].Signed != 1 {
					t.Fatal("unverified sequential origin after reconnect", v.Provenance)
				}
				if v.Workflow.DefinitionDigest == "" || v.Workflow.DefinitionDigest != checked.Workflow.DefinitionDigest ||
					len(v.Items) != 1 || v.Items[0].RequirementChange != draft.Changes[0] {
					t.Fatal("reopening changed the workflow definition or its selected run")
				}
				states := make(map[string]string)
				for _, node := range v.Workflow.Nodes {
					states[node.Kind] = node.State
				}
				if states["HUMAN_ADMISSION"] != v.Admission.Status || states["SOURCE_CHECK"] != v.Items[0].Status ||
					states["RUN_RESULT"] != string(v.Items[0].Check) || (v.Admission.Status == "CHANGED" &&
					(states["SUBMISSION_GATE"] != "BLOCKED" || states["APPROVAL_GATE"] != "BLOCKED")) {
					t.Fatal("workflow no longer reflects the exact observation and durable decision", states)
				}
				return *v.Admission
			}
			if v := current(); *v.Last != pending || v.Status != "WAITING_REVIEW" {
				t.Fatal("application not restored", v)
			}
			probe.Base = strings.Repeat("f", 40)
			restored.IntegrationReader = probe
			if v := current(); *v.Last != pending || v.Status != "CHANGED" || v.CanSubmit {
				t.Fatal("prior evidence reused", v)
			}
			do := func(a port.Authorization, action, key string) (domain.IntegrationDecision, error) {
				cmd := domain.IntegrationCommand{Action: action, RequirementVersion: approved.Version, Expected: &pending.Version, Basis: pending.Basis, Reason: "source unavailable"}
				if action == "APPROVE" {
					cmd.ProvenanceDigest = pending.ProvenanceDigest
				}
				return restored.DecideIntegration(ctx, projectID, id, a, fresh(a), cmd, key)
			}
			if _, e := do(reviewer, "APPROVE", "stale"); !errors.Is(e, domain.ErrRequirementConflict) {
				t.Fatal("accepted obsolete application", e)
			}
			if _, e := do(editor, "RETURN", "self"); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("self review", e)
			}
			restored.IntegrationReader = nil
			results := make(chan error, 2)
			go func() { _, e := do(reviewer, "RETURN", "return"); results <- e }()
			go func() { _, e := do(editor, "CANCEL", "cancel"); results <- e }()
			first, second := <-results, <-results
			if first == nil {
				first, second = second, first
			}
			if second != nil || (!errors.Is(first, mainline.ErrStale) && !errors.Is(first, domain.ErrRequirementConflict)) {
				t.Fatalf("racing decisions: %v / %v", first, second)
			}
			saved := current()
			who, key := reviewer, "return"
			if saved.Status == "CANCELLED" {
				who, key = editor, "cancel"
			} else if saved.Status != "RETURNED" {
				t.Fatal("lost decision", saved)
			}
			if d, e := do(who, saved.Last.Action, key); e != nil || d != *saved.Last || d.Version != 2 || d.Entry != 1 {
				t.Fatal("lost idempotency after reconnect", d, e)
			}
			if _, e := do(who, "SUBMIT", key); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("key accepted new intent", e)
			}
			probe.Base = r.Input.Change.TrustedBaseCommit
			restored.IntegrationReader = probe
			apply.Expected = &saved.Last.Version
			previousDigest := pending.ProvenanceDigest
			pending, e = restored.DecideIntegration(ctx, projectID, id, editor, fresh(editor), apply, "apply-again")
			if e != nil || pending.Version != 3 || pending.Entry != 3 {
				t.Fatal("reapply", pending, e)
			}
			if previousDigest == "" || pending.ProvenanceDigest == previousDigest {
				t.Fatal("old report reused")
			}
			delayed := domain.IntegrationCommand{Action: "APPROVE", RequirementVersion: approved.Version, Expected: &pending.Version, Basis: pending.Basis, Reason: "returned", ProvenanceDigest: previousDigest}
			if _, e := restored.DecideIntegration(ctx, projectID, id, reviewer, fresh(reviewer), delayed, "late-report"); !errors.Is(e, domain.ErrRequirementConflict) {
				t.Fatal("prior report accepted for fresh entry", e)
			}
			if receipt, e := do(reviewer, "APPROVE", "approve"); e != nil || receipt.Version != 4 || receipt.Entry != 3 || current().Status != "APPROVED" {
				t.Fatal("approve", e)
			}
			report, err := restored.ReleaseIntegration(ctx, projectID, draft.Release, reviewer, fresh(reviewer))
			if err != nil || report.Status != "BLOCKED" || len(report.Members) != 1 || report.Members[0].ID != id || report.Members[0].DecisionVersion != 4 || report.Members[0].Admission != "APPROVED" ||
				len(report.Items) != 1 || report.Items[0].Run != r.ID || report.Items[0].Trial != nil || report.Digest == "" {
				t.Fatal("isolated approval on head-only check misreported as a trial", report, err)
			}
			if replay, e := do(reviewer, "APPROVE", "approve"); e != nil || replay != *current().Last {
				t.Fatal("replay", e)
			}
			foreign := auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectID)
			if e := reopened.WithinMainline(ctx, foreign, func(tx mainline.Transaction, _ time.Time) error {
				other := approved.Requirement
				other.Scope.TenantID = foreign.TenantID
				record, e := tx.IntegrationRecord(ctx, other, "")
				if record.Decision.Version != 0 {
					return errors.New("foreign decision")
				}
				return e
			}); e != nil {
				t.Fatal(e)
			}
			lane := domain.DutyKey{Scope: approved.Scope, Project: projectID, Release: draft.Release, Channel: "NORMAL"}
			view, e := initial.ReleaseDuty(ctx, "", lane, editor, 0, fresh(editor))
			if e != nil || view.Coverage != "CURRENT" || view.Version != 0 || len(view.Members) != 1 {
				t.Fatal("initial duty", view, e)
			}
			req := domain.DutyCommand{Release: lane.Release, Channel: lane.Channel, Action: "REQUEST", Reason: "morning", Expected: new(uint64), Digest: view.Digest, ExpiresAt: view.ObservedAt.Add(time.Hour).Truncate(time.Second)}
			request, e := initial.DecideDuty(ctx, projectID, editor, req, "morning", fresh(editor))
			if e != nil || request.Version != 1 || request.Pending.User != editor.Subject.ID {
				t.Fatal("requested", request, e)
			}
			assign := domain.DutyCommand{Release: lane.Release, Channel: lane.Channel, Action: "ASSIGN", Reason: "handover", Expected: &request.Version, Digest: view.Digest}
			if _, e := restored.DecideDuty(ctx, projectID, editor, assign, "self", fresh(editor)); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("self assignment", e)
			}
			assigned, e := restored.DecideDuty(ctx, projectID, reviewer, assign, "handover", fresh(reviewer))
			if e != nil || assigned.Version != 2 || assigned.Pending.AssignedBy != reviewer.Subject.ID {
				t.Fatal("assigned", assigned, e)
			}
			accept := assign
			accept.Action, accept.Expected = "ACCEPT", &assigned.Version
			if _, e := restored.DecideDuty(ctx, projectID, editor, accept, "morning", fresh(editor)); !errors.Is(e, domain.ErrRequirementConflict) {
				t.Fatal("reused key", e)
			}
			accepted, e := restored.DecideDuty(ctx, projectID, editor, accept, "accept", fresh(editor))
			if e != nil || accepted.Version != 3 || accepted.Active.User != editor.Subject.ID || accepted.Pending != nil {
				t.Fatal("accepted", accepted, e)
			}
			replay, e := restored.DecideDuty(ctx, projectID, editor, req, "morning", fresh(editor))
			if e != nil || replay.Version != 1 || replay.Pending.AssignedBy != "" {
				t.Fatal("lost receipt", replay, e)
			}
			hotfix := lane
			hotfix.Channel = "HOTFIX"
			alternate, e := restored.ReleaseDuty(ctx, "", hotfix, reviewer, 0, fresh(reviewer))
			if e != nil || alternate.Version != 0 || alternate.Digest == view.Digest {
				t.Fatal("crossed lanes", e)
			}
			if b, e := restored.ReleaseBaseline(ctx, lane, editor, 0, fresh(editor)); e != nil || b.Version != 0 || b.DutyKey != lane {
				t.Fatal("empty baseline", e)
			}
			if _, e := restored.ReleaseBaseline(ctx, lane, editor, 1, fresh(editor)); !errors.Is(e, domain.ErrRequirementMissing) {
				t.Fatal("baseline revision", e)
			}
			if _, e := restored.ReleaseBaseline(ctx, lane, foreign, 0, fresh(foreign)); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("cross-tenant baseline", e)
			}
			seal := domain.SealCommand{Channel: lane.Channel, Release: lane.Release, ReportDigest: report.Digest, Expected: new(uint64), DutyVersion: accepted.Version, Reason: "checked only"}
			if _, e := restored.SealRelease(ctx, projectID, editor, fresh(editor), seal, "premature"); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("premature baseline", e)
			}
			otherLane := lane
			otherLane.Scope.TenantID = foreign.TenantID
			if e := reopened.WithinMainline(ctx, foreign, func(tx mainline.Transaction, _ time.Time) error {
				hidden, err := tx.DutyRecord(ctx, otherLane, 0, "")
				if hidden.Decision.Version != 0 || len(hidden.Evidence) != 0 {
					return errors.New("foreign duty")
				}
				return err
			}); e != nil {
				t.Fatal(e)
			}
			if _, e := restored.ReleaseDuty(ctx, "", lane, foreign, 0, fresh(foreign)); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("wrong tenant", e)
			}
			req.Expected = &accepted.Version
			pendingDuty, e := restored.DecideDuty(ctx, projectID, reviewer, req, "next", fresh(reviewer))
			if e != nil || pendingDuty.Active.User != editor.Subject.ID || pendingDuty.Pending.User != reviewer.Subject.ID {
				t.Fatal("lost duty", e)
			}
			originalQuery := mainline.VerificationQuery{Requirement: id, Version: approved.Version, Item: 1}
			beforeMove, e := restored.WorkflowVerification(ctx, projectID, originalQuery, editor, fresh(editor))
			if e != nil || !beforeMove.Eligible {
				t.Fatal("reviewed workflow before rescheduling", e)
			}
			moved := save(approved.Version)
			moved.Release = "next-window"
			moved.Changes = draft.Changes
			if _, e := restored.Requirement(ctx, "", projectID, id, 0, editor, &moved, "reschedule", permit(editor)); e != nil {
				t.Fatal("reschedule", e)
			}
			history, e := restored.WorkflowVerification(ctx, projectID, originalQuery, editor, fresh(editor))
			if e != nil || history.Eligible || history.WorkflowReceipt != beforeMove.WorkflowReceipt {
				t.Fatal("rescheduled requirement lost or reopened an earlier invocation", e)
			}
			frozen := domain.WorkflowVerificationCommand{Version: originalQuery.Version, Item: originalQuery.Item, Basis: history.Basis, Expected: &history.Entry}
			if _, e := restored.StartWorkflowVerification(ctx, projectID, id, editor, fresh(editor), frozen, "stale-workflow"); !errors.Is(e, mainline.ErrStale) {
				t.Fatal("dispatched from a superseded requirement", e)
			}
			newQuery := originalQuery
			newQuery.Version++
			updated, e := restored.WorkflowVerification(ctx, projectID, newQuery, editor, fresh(editor))
			if e != nil || updated.Eligible || updated.Basis == history.Basis || updated.Child != nil || updated.Entry != 0 {
				t.Fatal("new draft inherited the old workflow", e)
			}
			previous, e := restored.ReleaseIntegration(ctx, projectID, draft.Release, reviewer, fresh(reviewer))
			if e != nil || previous.Status != "EMPTY" || previous.Digest != "" || len(previous.Items)+len(previous.Members) != 0 {
				t.Fatal("older revision still in original release", previous, e)
			}
			currentPlan, e := restored.ReleaseIntegration(ctx, projectID, moved.Release, reviewer, fresh(reviewer))
			if e != nil || currentPlan.Status != "BLOCKED" || len(currentPlan.Members) != 1 || currentPlan.Members[0].Version != approved.Version+1 ||
				currentPlan.Members[0].Admission != "" || currentPlan.Members[0].DecisionVersion != 0 || currentPlan.Digest == report.Digest {
				t.Fatal("new release inherited an old approval", currentPlan, e)
			}
			live, e := restored.ReleaseDuty(ctx, "", lane, editor, 0, fresh(editor))
			if e != nil || live.Coverage != "EMPTY" || live.ActiveStatus != "CHANGED" || live.PendingStatus != "CHANGED" || live.Version != 4 {
				t.Fatal("stale coverage", live, e)
			}
			old, e := restored.ReleaseDuty(ctx, "", lane, editor, 2, fresh(editor))
			if e != nil || old.Digest != view.Digest || old.PendingStatus != "ASSIGNED" || old.ActiveStatus != "VACANT" || old.Members[0].Version != approved.Version {
				t.Fatal("history rewritten", old, e)
			}
			assign.Expected = &pendingDuty.Version
			if _, e := restored.DecideDuty(ctx, projectID, editor, assign, "stale", fresh(editor)); !errors.Is(e, domain.ErrRequirementConflict) {
				t.Fatal("stale assignment", e)
			}
			restricted := restored
			restricted.SalesClosed = true
			if _, e := restricted.DecideDuty(ctx, projectID, editor, assign, "stale", fresh(editor)); !errors.Is(e, domain.ErrPublicationDenied) {
				t.Fatal("new assignment while closed", e)
			}
			cleanup := func(who port.Authorization, action string) error {
				c := domain.DutyCommand{Release: lane.Release, Channel: lane.Channel, Action: action, Reason: "moved work", Expected: &pendingDuty.Version}
				_, e := restricted.DecideDuty(ctx, projectID, who, c, action, fresh(who))
				return e
			}
			go func() { results <- cleanup(editor, "CANCEL") }()
			go func() { results <- cleanup(reviewer, "WITHDRAW") }()
			one, two := <-results, <-results
			if one == nil {
				one, two = two, one
			}
			if two != nil || !errors.Is(one, mainline.ErrStale) && !errors.Is(one, domain.ErrRequirementConflict) {
				t.Fatalf("duty conflict %v / %v", one, two)
			}
			stop := domain.DutyCommand{Release: lane.Release, Channel: lane.Channel, Action: "END", Reason: "closed", Expected: new(uint64(5))}
			if ended, e := restricted.DecideDuty(ctx, projectID, reviewer, stop, "finish", fresh(reviewer)); e != nil || ended.Version != 6 || ended.Active != nil || ended.Pending != nil {
				t.Fatal("cleanup", ended, e)
			}
			for _, stmt := range []string{`DELETE FROM delivery.release_duty_decisions`, `UPDATE delivery.release_duty_decisions SET actor_id='nobody'`, `DELETE FROM delivery.integration_decisions`, `UPDATE delivery.integration_decisions SET actor_id='nobody'`} {
				assertDenied(t, func() error { _, e := pool.Exec(ctx, stmt); return e })
			}
		})
	})

	t.Run("personal work follows the requester of a terminal replay only", func(t *testing.T) {
		runReplay.IdempotencyKey = "personal-work-replay"
		follow, err := runController.Replay(ctx, runReplay)
		if err != nil || follow.Replayed {
			t.Fatal("new replay", err)
		}
		load := func(tenant devopsv1.TenantID, user string) mainline.PersonalWorkPage {
			t.Helper()
			permit := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				a := authForTenant(tenant, action, kind, id)
				a.Subject.ID = user
				return a, nil
			}
			list, _ := permit(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "collection")
			list.List = true
			got, e := ledger.PersonalWork(ctx, list, "", permit, func() (port.Authorization, error) {
				a, _ := permit(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, "collection")
				a.List = true
				return a, nil
			}, nil)
			if e != nil || got.SubjectID != user || got.Scope.TenantID != tenant || got.Items == nil {
				t.Fatal("work scope", e)
			}
			return got
		}
		if len(load("tenant-one", "user-one").Items) != 0 {
			t.Fatal("queued, cancelled or ordinary runs in inbox")
		}
		command := claimExpectedSourceFetch(t, ctx, sourceFetcher, follow.Value.ID)
		failed, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
			Command: command, State: devopsv1.PipelineRunFailed, Reason: devopsv1.PipelineRunReasonSourceUnavailable,
		})
		if err != nil {
			t.Fatal(err)
		}
		rows := load("tenant-one", "user-one").Items
		if len(rows) != 1 || rows[0].Project != failed.ProjectID || len(rows[0].Replays) != 1 ||
			rows[0].Replays[0].Run != failed.ID || rows[0].Replays[0].State != devopsv1.PipelineRunFailed ||
			rows[0].Replays[0].Number != failed.Input.Change.Number || rows[0].Replays[0].Pipeline != failed.PipelineID {
			t.Fatal("replay attribution", rows)
		}
		if len(load("tenant-one", "user-two").Items) != 0 || len(load("tenant-two", "user-one").Items) != 0 {
			t.Fatal("shared across user or tenant")
		}

		t.Run("terminal projection replays gaps without acknowledging audit", func(t *testing.T) {
			assertDenied(t, func() error { _, err := pool.Exec(ctx, "SELECT delivery.project_check_history()"); return err })
			assertDenied(t, func() error {
				_, err := workerPool.Exec(ctx, "SELECT * FROM delivery.read_check_history('{}')")
				return err
			})
			assertDenied(t, func() error {
				_, err := workerPool.Exec(ctx, "SELECT * FROM delivery.read_stage_history('{}')")
				return err
			})
			for _, p := range []*pgxpool.Pool{pool, workerPool} {
				assertDenied(t, func() error { _, err := p.Exec(ctx, "SELECT * FROM delivery.check_history"); return err })
				assertDenied(t, func() error { _, err := p.Exec(ctx, "SELECT * FROM delivery.stage_history"); return err })
			}
			// Include the latest failed replay and earlier real terminal events.
			window := domain.CheckWindow{From: failed.CreatedAt.Truncate(time.Second).Add(-time.Hour), Until: failed.CreatedAt.Truncate(time.Second).Add(time.Second)}
			keys, err := admin.Query(ctx, `SELECT r.id FROM delivery.pipeline_runs r
                JOIN delivery.audit_outbox e ON e.tenant_id=r.tenant_id AND e.operation_id=r.id||':terminal:'||r.resource_version::text
                WHERE r.tenant_id=$1 AND r.project_id=$2 AND r.completed_at IS NOT NULL AND r.created_at >= $3 AND r.created_at<$4
                ORDER BY r.created_at DESC,r.id DESC LIMIT 3`, failed.Scope.TenantID, failed.ProjectID, window.From, window.Until)
			if err != nil {
				t.Fatal(err)
			}
			var runs []devopsv1.ResourceID
			for keys.Next() {
				var id devopsv1.ResourceID
				if err := keys.Scan(&id); err != nil {
					t.Fatal(err)
				}
				runs = append(runs, id)
			}
			keys.Close()
			if keys.Err() != nil || len(runs) != 3 || runs[0] != failed.ID {
				t.Fatal("terminal fixtures", len(runs), keys.Err())
			}
			read := func(tenant devopsv1.TenantID, hide devopsv1.ResourceID) mainline.CheckHistory {
				t.Helper()
				project := authForTenant(tenant, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "collection")
				project.List = true
				pipes := authForTenant(tenant, iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, "collection")
				pipes.List = true
				report, e := ledger.CheckHistory(ctx, project, pipes, []devopsv1.ResourceID{failed.ProjectID}, window,
					func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
						if kind == iamv1.ResourcePipelineRun && (id == hide || id != runs[0] && id != runs[1] && id != runs[2]) {
							return port.Authorization{}, port.ErrPermissionDenied
						}
						return authForTenant(tenant, action, kind, id), nil
					})
				if e != nil || report.Scope.TenantID != tenant || report.Progress == nil || report.Items == nil {
					t.Fatalf("terminal history %s: %v", report.Status, e)
				}
				return report
			}
			// Earlier scenarios can already have consumed the original checks.
			if _, err := admin.Exec(ctx, "DELETE FROM delivery.check_history WHERE tenant_id=$1 AND run_id=ANY($2::text[])", failed.Scope.TenantID, runs); err != nil {
				t.Fatal(err)
			}
			checkGap := func(report mainline.CheckHistory, indexed, conflicts int) {
				t.Helper()
				if report.Status != "GAP" || report.Progress.Expected != 3 || report.Progress.Indexed != indexed || report.Progress.Conflicts != conflicts ||
					len(report.Items) > 0 || report.Summary != nil || report.Digest != "" {
					t.Fatalf("partial history %s %+v", report.Status, report.Progress)
				}
			}
			tenant := failed.Scope.TenantID
			checkGap(read(tenant, ""), 0, 0)
			audit := func() string {
				t.Helper()
				var digest string
				if err := admin.QueryRow(ctx, `SELECT encode(sha256(convert_to(string_agg(row_to_json(e)::text,',' ORDER BY tenant_id,event_id),'UTF8')),'hex') FROM delivery.audit_outbox e`).Scan(&digest); err != nil {
					t.Fatal(err)
				}
				return digest
			}
			original := audit()
			tx, err := workerPool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			var rolled int
			if err := tx.QueryRow(ctx, "SELECT delivery.project_check_history()").Scan(&rolled); err != nil || rolled < 1 || rolled > 32 {
				t.Fatal("rollback batch", rolled, err)
			}
			project := func() int {
				t.Helper()
				n, e := devopspostgres.ProjectCheckHistory(ctx, workerPool)
				if e != nil || n < 0 || n > 32 {
					t.Fatal("consume", n, e)
				}
				return n
			}
			if project() != 0 {
				t.Fatal("concurrent worker claimed a duplicate batch")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			checkGap(read(tenant, ""), 0, 0)
			total := 0
			for n := project(); n != 0; n = project() {
				total += n
				if total > 1024 {
					t.Fatal("nonterminating projection")
				}
			}
			var containsReceipts bool
			if err := admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM delivery.check_history h, jsonb_array_elements(h.task_windows) w WHERE w ? 'nodeReceipts')`).Scan(&containsReceipts); err != nil || containsReceipts {
				t.Fatal("history copied individual receipt data", err)
			}
			full := read(tenant, "")
			if total < 3 || project() != 0 || full.Status != "READY" || full.Progress.Indexed != 3 || full.Progress.Through == nil || full.Progress.Through.RunID != failed.ID ||
				full.Summary == nil || full.Summary.Failed == 0 || full.Digest == "" || len(full.Items) != 3 || full.Items[0].Check.State != devopsv1.PipelineRunFailed ||
				full.Items[0].Version != failed.Status.ResourceVersion || !full.Items[0].Check.Replay {
				t.Fatalf("terminal outcome %s %+v", full.Status, full.Progress)
			}
			if other := read("tenant-other", ""); other.Status != "READY" || other.Progress.Expected != 0 || other.Progress.Through != nil || other.Progress.LastProcessedAt != nil {
				t.Fatal("history leaked to another tenant")
			}
			graphFixtureExec(t, ctx, admin, "DELETE FROM delivery.check_history WHERE tenant_id=$1 AND run_id=$2", tenant, runs[1])
			gap := read(tenant, "")
			checkGap(gap, 2, 0)
			if gap.Progress.Through == nil || gap.Progress.Through.RunID != runs[2] {
				t.Fatal("position advanced across a missing event")
			}
			if masked := read(tenant, runs[1]); masked.Status != "READY" || masked.Progress.Expected != 2 || len(masked.Items) != 2 || masked.Digest == full.Digest {
				t.Fatal("denied run created visible gap")
			}
			if project() != 1 || read(tenant, "").Digest != full.Digest || audit() != original {
				t.Fatal("late replay changed evidence or acknowledged audit")
			}
			graphFixtureExec(t, ctx, admin, `UPDATE delivery.check_history SET source_digest=sha256('different') WHERE tenant_id=$1 AND run_id=$2`, tenant, runs[2])
			if project() != 0 {
				t.Fatal("replaced existing receipt")
			}
			conflict := read(tenant, "")
			checkGap(conflict, 2, 1)
			if conflict.Progress.Through != nil {
				t.Fatal("position crosses a conflicting receipt")
			}
			t.Logf("terminal history consumed %d events, replayed one gap; 3 visible, 2 after withdrawal, original audit intact", total)
		})
	})

	t.Run("GitLab grants follow only live tenant and member tickets", func(t *testing.T) {
		observers, err := pgxpool.New(ctx, sourceObserverDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer observers.Close()
		worker, err := devopspostgres.NewSourceObservationRepository(observers)
		if err != nil {
			t.Fatal(err)
		}
		testGitLabTicketAccess(t, ctx, usecase, pool, observers, repository, worker)
	})

	t.Run("workflow replays the activated graph and drains terminal events once", func(t *testing.T) {
		testWorkflowRuntime(t, ctx, admin, repository, usecase, admissionUsecase)
	})
}

// Keep the persisted receipts unchanged while observing a later read clock.
type historyClock struct {
	mainline.Repository
	at time.Time
}

func (c historyClock) WithinMainline(ctx context.Context, a port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return c.Repository.WithinMainline(ctx, a, func(tx mainline.Transaction, _ time.Time) error { return fn(tx, c.at) })
}

type developmentNames func(iamv1.ResolveProjectActorsRequest) iamv1.ProjectActors

func (f developmentNames) ResolveProjectActors(_ context.Context, _ string, q iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
	return f(q), nil
}

type developmentProvider struct {
	reviews  int
	head     string
	merged   *domain.TaskMerge
	fail     bool
	number   uint64
	observed domain.DevelopmentTask
}

func (p *developmentProvider) Review(_ context.Context, _ devopsv1.SourceConnection, d domain.DevelopmentTask) (domain.TaskReview, error) {
	p.reviews++
	r := domain.TaskReview{MR: d.MR, Head: d.Head, State: "DRAFT", MergeCheck: "CONFLICT", CheckedAt: time.Now().UTC()}
	if p.merged != nil {
		r.State, r.Head, r.Merge = "MERGED", p.merged.Head, p.merged
	}
	return r, nil
}
func (p *developmentProvider) Prepare(_ context.Context, _ devopsv1.SourceConnection, d domain.DevelopmentTask) (string, string, error) {
	if d.State == domain.TaskTodo {
		return strings.Repeat("1", 40), strings.Repeat("1", 40), nil
	}
	// main is allowed to advance during development. Pin it again at submission.
	if p.head != "" {
		return p.head, strings.Repeat("7", 40), nil
	}
	return strings.Repeat("8", 40), strings.Repeat("7", 40), nil
}
func (p *developmentProvider) Apply(_ context.Context, _ devopsv1.SourceConnection, d domain.DevelopmentTask) (string, uint64, error) {
	if p.fail {
		p.fail = false
		return "", 0, domain.ErrDevelopmentUnavailable
	}
	if d.State == domain.TaskBranchPending {
		return d.Base, 0, nil
	}
	return d.Head, p.number, nil
}
func (p *developmentProvider) LookupRepositories(_ context.Context, _ devopsv1.SourceConnection, q domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error) {
	if q.SourceBranch != p.observed.Branch || q.Confirm == nil || *q.Confirm != p.observed.Spec() {
		return domain.RepositoryObservation{}, time.Time{}, errors.New("unexpected task scope")
	}
	c := p.observed.Trigger().Change
	return domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{*q.Confirm}, SourceBranch: q.SourceBranch, Change: &c}, time.Now().UTC(), nil
}

type workflowSource struct{ head string }

func (p workflowSource) LookupRepositories(_ context.Context, c devopsv1.SourceConnection, q domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error) {
	if q.SourceBranch != "feature/dispatch" || q.Confirm == nil || q.Confirm.ExternalRepositoryID != "151" || q.MergeRequest != 0 || q.Actor != "" || c.Spec.AdapterID != devopsv1.GitLabAdapterID {
		return domain.RepositoryObservation{}, time.Time{}, errors.New("wrong workflow scope")
	}
	r := domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{*q.Confirm}}
	if p.head != "" {
		r.SourceBranch = q.SourceBranch
		r.Change = &devopsv1.ChangeIdentity{Number: 21, Action: devopsv1.ChangeUpdated, HeadCommit: p.head, TrustedBaseCommit: strings.Repeat("1", 40)}
	}
	return r, time.Now().UTC(), nil
}

func testWorkflowRuntime(t *testing.T, ctx context.Context, admin *pgx.Conn, repository *devopspostgres.ControlPlaneRepository, config *pipelineconfiguration.Usecase, admission *runadmission.Usecase) {
	t.Helper()
	const tenant devopsv1.TenantID = "tenant-workflow"
	const project, source, binding, pipeline devopsv1.ResourceID = "example", "source", "repository", "selected"
	authorize := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) port.Authorization {
		d := authForTenant(tenant, a, k, id)
		d.DecisionID = string(a) + "-" + string(id)
		return d
	}
	createdProject, err := config.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{Authorization: authorize(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, project),
		Request: devopsv1.CreateDevOpsProjectRequest{ID: project, Name: string(project)}, IdempotencyKey: "workflow-project-create"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.CreateSourceConnection(ctx, pipelineconfiguration.CreateSourceConnectionCommand{
		Authorization: authorize(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, source),
		Request:       devopsv1.CreateSourceConnectionRequest{ID: source, Name: string(source), Spec: devopsv1.SourceConnectionSpec{AdapterID: devopsv1.GitLabAdapterID, EndpointOrigin: "https://git.example.test", FetchCredentialRef: "project-service"}}, IdempotencyKey: "workflow-source-create"})
	if err != nil {
		t.Fatal(err)
	}
	b := bindingRequest(binding, project, source, "org/sample")
	b.Spec.ExternalRepositoryID = "151"
	bound, err := config.CreateRepositoryBinding(ctx, pipelineconfiguration.CreateRepositoryBindingCommand{Authorization: authorize(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, binding), Request: b, IdempotencyKey: "workflow-binding-create"})
	if err != nil {
		t.Fatal(err)
	}
	// Only observation and runner outputs are fixtures. Use the real API role,
	// active revisions, scoped admission, queue, serializable retries and RLS.
	at := bound.Value.Metadata.UpdatedAt.Add(time.Microsecond)
	ready, _, err := domain.ObserveSourceConnectionHealth(c.Value, 1, domain.SourceConnectionHealthObservation{Health: devopsv1.SourceConnectionReady, Reason: devopsv1.SourceConnectionReasonObserved}, at)
	if err != nil {
		t.Fatal(err)
	}
	repo, _, err := domain.ObserveRepositoryBindingHealth(bound.Value, 1, domain.RepositoryBindingHealthObservation{Health: devopsv1.RepositoryBindingReady, Reason: devopsv1.RepositoryBindingReasonObserved}, at)
	if err != nil {
		t.Fatal(err)
	}
	graphFixtureExec(t, ctx, admin, `UPDATE delivery.source_connections SET document=$2,resource_version=2 WHERE tenant_id=$1`, tenant, ready)
	graphFixtureExec(t, ctx, admin, `UPDATE delivery.repository_bindings SET document=$2,resource_version=2 WHERE tenant_id=$1`, tenant, repo)
	for _, p := range []devopsv1.ResourceID{pipeline, "unselected"} {
		draft, err := config.CreatePipeline(ctx, pipelineconfiguration.CreatePipelineCommand{Authorization: authorize(iamv1.ActionDevOpsPipelineCreate, iamv1.ResourcePipeline, p),
			Request: devopsv1.CreatePipelineRequest{ID: p, Name: string(p), ProjectID: project, Draft: draft(binding)}, IdempotencyKey: "create-" + string(p)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = config.ActivatePipeline(ctx, pipelineconfiguration.ActivatePipelineCommand{Authorization: authorize(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, p), PipelineID: p, ExpectedResourceVersion: draft.Value.Metadata.ResourceVersion, IdempotencyKey: "activate-" + string(p)}); err != nil {
			t.Fatal(err)
		}
	}
	ledger := mainline.Ledger{Store: repository}
	save := func(key string, c domain.WorkflowCommand) domain.WorkflowDefinition {
		d, err := ledger.ReviseWorkflow(ctx, project, authorize(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project), c, key, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			return authorize(a, k, id), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	actorRead := authorize(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
	allowOrigin := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		return authorize(action, kind, id), nil
	}
	catalog, err := ledger.WorkflowNodeTypes(ctx, createdProject.Value, actorRead, allowOrigin)
	if err != nil {
		t.Fatal(err)
	}
	var pinned devopsv1.PipelineRevisionReference
	for _, target := range catalog.Pipelines {
		if target.Pipeline == pipeline {
			pinned = target.Revision
		}
	}
	if pinned.ID == "" {
		t.Fatal("missing shared workflow node")
	}
	zero := uint64(0)
	g := domain.WorkflowGraph{Stages: []domain.WorkflowStage{{ID: "build", Name: "One"}, {ID: "test", Name: "Two"}}, Nodes: []domain.WorkflowNode{
		{ID: "a", Stage: "build", Kind: "PIPELINE", Mode: "INVOKE", Pipeline: pipeline, Revision: &pinned, Name: "First", KindVersion: 1, Needs: []string{}},
		{ID: "b", Stage: "test", Kind: "PIPELINE", Mode: "INVOKE", Pipeline: pipeline, Revision: &pinned, Name: "Second", KindVersion: 1, Needs: []string{"a"}},
	}}
	saved := save("create-definition", domain.WorkflowCommand{Action: "SAVE", Name: "Change", Subject: "CHANGE", Expected: &zero, Graph: &g})
	active := save("activate-definition", domain.WorkflowCommand{Action: "ACTIVATE", ID: saved.ID, Expected: &saved.Revision, Digest: saved.Digest})
	g.Nodes[0].Pipeline, g.Nodes[0].Revision = "unselected", nil
	newer := save("change-definition", domain.WorkflowCommand{Action: "SAVE", ID: saved.ID, Name: saved.Name, Subject: saved.Subject, Expected: &active.Revision, Graph: &g})
	sub := runadmission.WorkflowSubscription{Tenant: tenant, Project: project, Source: source, Repository: "151", Branch: "feature/dispatch", Workflow: active.ID, Digest: active.Digest}
	reader := workflowSource{strings.Repeat("2", 40)}
	wrong := sub
	wrong.Digest = newer.Digest
	if _, err := admission.PollGitLabWorkflow(ctx, reader, wrong); !errors.Is(err, runadmission.ErrPreconditionFailed) {
		t.Fatal("draft", err)
	}
	if changes, err := admission.PollGitLabWorkflow(ctx, workflowSource{}, sub); err != nil || len(changes) != 0 {
		t.Fatal("no MR", err)
	}
	poll := func() domain.WorkflowInstance {
		type result struct {
			i   []domain.WorkflowInstance
			err error
		}
		ch := make(chan result, 2)
		for range 2 {
			go func() {
				worker, err := runadmission.NewUsecase(repository, runadmission.Config{MaxTransactionAttempts: 5})
				if err != nil {
					ch <- result{nil, err}
					return
				}
				items, err := worker.PollGitLabWorkflow(ctx, reader, sub)
				ch <- result{items, err}
			}()
		}
		var out []domain.WorkflowInstance
		for range 2 {
			res := <-ch
			if res.err != nil {
				t.Error(res.err)
			}
			out = append(out, res.i...)
		}
		if len(out) != 1 {
			t.Fatal("concurrent consumption", len(out))
		}
		i, err := admission.WorkflowInstance(ctx, tenant, project, out[0].Start.ID)
		if err != nil || !reflect.DeepEqual(out[0], i) {
			t.Fatal("restart replay", err)
		}
		return i
	}
	first := poll()
	if len(first.Events) != 1 || first.State != "RUNNING" || first.Start.Revision != active.Revision || first.Steps["b"].State != "WAITING" {
		t.Fatal(first)
	}
	if _, err := admission.WorkflowInstance(ctx, "another", project, first.Start.ID); err == nil {
		t.Fatal("tenant crossed")
	}
	if _, err := admission.WorkflowInstance(ctx, tenant, "another", first.Start.ID); err == nil {
		t.Fatal("project crossed")
	}
	finishRun := func(id devopsv1.ResourceID, timeout bool) {
		var r devopsv1.PipelineRun
		if err := admin.QueryRow(ctx, `SELECT document FROM delivery.pipeline_runs WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&r); err != nil {
			t.Fatal(err)
		}
		states := []devopsv1.PipelineRunState{devopsv1.PipelineRunFetching, devopsv1.PipelineRunVerifying, devopsv1.PipelineRunReporting, devopsv1.PipelineRunSucceeded}
		if timeout {
			states = []devopsv1.PipelineRunState{devopsv1.PipelineRunFetching, devopsv1.PipelineRunFailed}
		}
		for _, state := range states {
			reason := devopsv1.PipelineRunReason("")
			if state == devopsv1.PipelineRunSucceeded {
				reason = devopsv1.PipelineRunReasonCompleted
			} else if state == devopsv1.PipelineRunFailed {
				reason = devopsv1.PipelineRunReasonDeadlineExceeded
			}
			r, err = domain.AdvancePipelineRun(r, state, reason, r.UpdatedAt.Add(time.Microsecond))
			if err != nil {
				t.Fatal(err)
			}
		}
		graphFixtureExec(t, ctx, admin, `UPDATE delivery.pipeline_runs SET document=$3,state=$4,stage=$5,reason=$6,resource_version=$7,updated_at=$8,completed_at=$8 WHERE tenant_id=$1 AND id=$2`, tenant, id, r, r.Status.State, r.Status.Stage, r.Status.Reason, r.Status.ResourceVersion, r.UpdatedAt)
	}
	succeed := func(id devopsv1.ResourceID) { finishRun(id, false) }
	succeed(first.Steps["a"].Run)
	if got, err := admission.PollGitLabWorkflow(ctx, reader, wrong); err == nil || len(got) != 0 {
		t.Fatal("wrong subscription acknowledged completion", err)
	}
	second := poll()
	if len(second.Events) != 3 || second.Steps["b"].Run == first.Steps["a"].Run || second.Steps["b"].State != "RUNNING" {
		t.Fatal(second)
	}
	succeed(second.Steps["b"].Run)
	final := poll()
	if len(final.Events) != 4 || final.State != "SUCCEEDED" {
		t.Fatal(final)
	}
	if out, err := admission.PollGitLabWorkflow(ctx, reader, sub); err != nil || len(out) != 0 {
		t.Fatal("duplicated facts", err)
	}
	reader.head = strings.Repeat("3", 40)
	fresh := poll()
	if fresh.Start.ID == final.Start.ID {
		t.Fatal("new tip reused old instance")
	}
	succeed(fresh.Steps["a"].Run)
	reader = workflowSource{}
	if stale := poll(); stale.Steps["b"].State != "BLOCKED" || stale.Steps["b"].Reason != "CHANGE_SUPERSEDED" || stale.State != "FAILED" {
		t.Fatal("invoked after MR closed", stale)
	}
	readHistory := func(query mainline.WorkflowSelection, denied iamv1.Action) (mainline.WorkflowHistory, error) {
		a := authorize(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
		return ledger.WorkflowHistory(ctx, project, a, query, func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if action == denied {
				return port.Authorization{}, port.ErrActionDenied
			}
			return authorize(action, kind, id), nil
		})
	}
	readCheck := func(t *testing.T, id devopsv1.ResourceID) mainline.ChangeDetail {
		t.Helper()
		d, err := ledger.Change(ctx, project, pipeline, id, actorRead,
			authorize(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipeline),
			authorize(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, id))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	sharedCalls := func(t *testing.T, deny iamv1.Action, resource devopsv1.ResourceID) map[devopsv1.ResourceID]mainline.NodeInvocation {
		t.Helper()
		calls, err := ledger.RecentInvocations(ctx, createdProject.Value, actorRead, pipeline, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if a == deny && id == resource {
				return port.Authorization{}, port.ErrActionDenied
			}
			return authorize(a, k, id), nil
		})
		if err != nil || calls.Target.Revision != pinned {
			t.Fatal("shared history", err)
		}
		rows := map[devopsv1.ResourceID]mainline.NodeInvocation{}
		for _, call := range calls.Items {
			rows[call.Run] = call
		}
		return rows
	}
	t.Run("market calls distinguish repeated nodes and separate summary from playback", func(t *testing.T) {
		rows := sharedCalls(t, "", "")
		if len(rows) != 3 {
			t.Fatalf("expected two calls plus the next MR tip, got %d", len(rows))
		}
		for node, name := range map[string]string{"a": "First", "b": "Second"} {
			run := final.Steps[node].Run
			call := rows[run]
			ref := call.Playback
			if ref == nil || call.Instance != final.Start.ID || call.Node != node || call.Workflow != active.ID ||
				ref.WorkflowName != active.Name || ref.NodeName != name || ref.Binding != binding ||
				ref.BindingDigest != final.Start.Trigger.BindingDigest || ref.Input != readCheck(t, run).InputDigest {
				t.Fatal("misattributed invocation", node)
			}
		}
		one, two := final.Steps["a"].Run, final.Steps["b"].Run
		partial := sharedCalls(t, iamv1.ActionDevOpsRunRead, two)
		if _, leaked := partial[two]; leaked || partial[one].Node != "a" || partial[one].Playback != nil || partial[fresh.Steps["a"].Run].Playback == nil {
			t.Fatal("sibling permission leaked or disabled an independent execution")
		}
		summary := sharedCalls(t, iamv1.ActionDevOpsRepositoryBindingRead, binding)
		if summary[one].Run != one || summary[one].Playback != nil {
			t.Fatal("repository permission did not scope playback")
		}
	})
	t.Run("calling workflow follows the actual node and all sibling grants", func(t *testing.T) {
		for _, node := range []string{"a", "b"} {
			d := readCheck(t, final.Steps[node].Run)
			parent := ledger.WorkflowForRun(ctx, d, actorRead, allowOrigin)
			if parent == nil || parent.Instance != final.Start.ID || parent.Node != node || parent.Input != d.InputDigest ||
				parent.Run != d.Flow.RunID || parent.BindingDigest != d.BindingDigest {
				t.Fatal("repeated pipeline lost its original caller", node, parent)
			}
			for _, deny := range []string{"sibling", "pipeline", "repository"} {
				got := ledger.WorkflowForRun(ctx, d, actorRead, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					if deny == "sibling" && a == iamv1.ActionDevOpsRunRead && id != d.Flow.RunID ||
						deny == "pipeline" && a == iamv1.ActionDevOpsPipelineRead ||
						deny == "repository" && a == iamv1.ActionDevOpsRepositoryBindingRead {
						return port.Authorization{}, port.ErrActionDenied
					}
					return authorize(a, k, id), nil
				})
				if got != nil {
					t.Fatal("disclosed partial parent", deny)
				}
			}
			for _, change := range []func(*mainline.ChangeDetail){
				func(d *mainline.ChangeDetail) { d.InputDigest = "other" },
				func(d *mainline.ChangeDetail) { d.BindingDigest = "other" },
				func(d *mainline.ChangeDetail) { d.ProjectID = "other" },
				func(d *mainline.ChangeDetail) { d.Scope.TenantID = "other" },
				func(d *mainline.ChangeDetail) { d.Flow.Head = fresh.Start.Trigger.Change.HeadCommit },
				func(d *mainline.ChangeDetail) { d.Flow.Revision = "other" },
				func(d *mainline.ChangeDetail) { d.Flow.Number++ },
				func(d *mainline.ChangeDetail) { d.PipelineID = "unselected" },
			} {
				other := d
				change(&other)
				if ledger.WorkflowForRun(ctx, other, actorRead, allowOrigin) != nil {
					t.Fatal("accepted mismatched run evidence")
				}
			}
		}
	})
	t.Run("instance directory follows starts even without task records and checks every execution", func(t *testing.T) {
		scope := mainline.WorkflowSelection{Workflow: active.ID, Revision: active.Revision}
		recent, err := readHistory(scope, "")
		if err != nil || recent.Playback != nil || len(recent.Items) != 2 || recent.Items[0].ID != fresh.Start.ID || recent.Items[0].State != "FAILED" ||
			recent.Items[1].Name != saved.Name || recent.Items[1].State != "SUCCEEDED" || recent.Items[1].ID != final.Start.ID ||
			recent.Items[1].Digest != active.Digest || recent.Items[1].Origin != "MERGE_REQUEST" {
			t.Fatal("activation history", err, recent.Items)
		}
		if draft, err := readHistory(mainline.WorkflowSelection{Workflow: newer.ID, Revision: newer.Revision}, ""); err != nil || len(draft.Items) != 0 {
			t.Fatal("draft acquired history", err)
		}
		key := mainline.WorkflowSelection{Instance: fresh.Start.ID}
		single, err := readHistory(key, "")
		if err != nil || len(single.Items) != 1 || single.Items[0] != recent.Items[0] || single.Playback == nil ||
			single.Playback.Instance != fresh.Start.ID || !reflect.DeepEqual(single.Playback.Graph, active.Graph) ||
			len(single.Playback.Events) != 3 || single.Playback.Events[2].Reason != "CHANGE_SUPERSEDED" ||
			single.Playback.Events[0].Run != fresh.Steps["a"].Run {
			t.Fatal("blocked instance", err)
		}
		for _, action := range []iamv1.Action{iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ActionDevOpsPipelineRead, iamv1.ActionDevOpsRunRead} {
			if history, err := readHistory(mainline.WorkflowSelection{}, action); err != nil || len(history.Items) != 0 || history.Playback != nil {
				t.Fatal("revealed unreadable start", action, err)
			}
			if detail, err := readHistory(key, action); !errors.Is(err, domain.ErrPublicationDenied) || !reflect.DeepEqual(detail, mainline.WorkflowHistory{}) {
				t.Fatal("partial execution", action, err)
			}
		}
		if _, err := readHistory(mainline.WorkflowSelection{Instance: "instance-" + strings.Repeat("f", 64)}, ""); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatal("absent instance", err)
		}
	})
	var selected, extra int
	if err := admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE pipeline_id=$2),count(*) FILTER(WHERE pipeline_id<>$2) FROM delivery.pipeline_runs WHERE tenant_id=$1`, tenant, pipeline).Scan(&selected, &extra); err != nil || selected != 3 || extra != 0 {
		t.Fatal("workflow scope", selected, extra, err)
	}

	t.Run("development resumes persisted intents and exposes only this task's admitted runs", func(t *testing.T) {
		actor := authorize(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
		permit := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			return authorize(a, k, id), nil
		}
		route := domain.DevelopmentRoute{Tenant: tenant, Project: project, Owner: actor.Subject.ID, Source: source, Repository: "151", Workflow: active.ID, Digest: active.Digest}
		provider := &developmentProvider{fail: true, number: 23}
		restart := func() *runadmission.Development {
			live, err := runadmission.NewDevelopment(admission, []runadmission.TaskRoute{{DevelopmentRoute: route}}, provider, provider)
			if err != nil {
				t.Fatal(err)
			}
			return live
		}
		if _, err := runadmission.NewDevelopment(admission, []runadmission.TaskRoute{{DevelopmentRoute: route}, {DevelopmentRoute: route}}, provider, provider); err == nil {
			t.Fatal("ambiguous grant")
		}
		tasks := restart()
		another := actor
		another.Subject.ID = "another-user"
		if _, err := tasks.Read(ctx, project, another, "", permit); !errors.Is(err, port.ErrPermissionDenied) {
			t.Fatal("foreign owner", err)
		}
		if ov, e := tasks.Overview(ctx, project, another, permit); e != nil || ov.Work != nil || ov.PendingTests != nil || ov.Owner != another.Subject.ID {
			t.Fatal("exposed unrelated task route", ov, e)
		}
		req := domain.RequirementCommand{Action: "SAVE", Expected: &zero, Title: "Address", Release: "march", PlannedAt: time.Date(2027, 3, 1, 8, 0, 0, 0, time.UTC), Risk: "MEDIUM", Design: "delivery", Criteria: "check address", Changes: []domain.RequirementChange{}}
		if _, err := ledger.Requirement(ctx, "", project, "address", 0, actor, &req, "task-req", permit); err != nil {
			t.Fatal("requirement", err)
		}
		create := domain.DevelopmentCommand{Action: "CREATE", Title: "Check new address", Requirement: "address", RequirementVersion: 1}
		stale := create
		stale.RequirementVersion = 2
		if _, err := tasks.Change(ctx, project, actor, stale, "stale", permit); !errors.Is(err, domain.ErrFlowConflict) {
			t.Fatal("foreign revision", err)
		}
		d, err := tasks.Change(ctx, project, actor, create, "task-new", permit)
		if err != nil || d.Version != 1 || d.Requirement != "address" {
			t.Fatal("create", d, err)
		}

		gate := func() *domain.TaskGate {
			t.Helper()
			row, e := ledger.Requirement(ctx, "", project, "address", 0, actor, nil, "", permit)
			if e != nil || row.TaskGate == nil {
				t.Fatal("missing task evidence", e)
			}
			return row.TaskGate
		}
		if g := gate(); g.Status != "BLOCKED" || g.Merged != 0 || g.Total != 1 {
			t.Fatal(g)
		}
		if duplicate, err := tasks.Change(ctx, project, actor, create, "task-new", permit); err != nil || duplicate != d {
			t.Fatal("replay", err)
		}
		create.Title = "different"
		if _, err := tasks.Change(ctx, project, actor, create, "task-new", permit); !errors.Is(err, domain.ErrFlowConflict) {
			t.Fatal("reused key", err)
		}
		start := domain.DevelopmentCommand{ID: d.ID, Expected: 1, Action: "START"}
		submit := domain.DevelopmentCommand{ID: d.ID, Expected: 3, Action: "SUBMIT"}
		if _, err := tasks.Change(ctx, project, actor, submit, "early", permit); !errors.Is(err, domain.ErrFlowConflict) {
			t.Fatal("early MR", err)
		}
		if _, err := tasks.Change(ctx, project, actor, start, "start", permit); !errors.Is(err, domain.ErrDevelopmentUnavailable) {
			t.Fatal("lost response", err)
		}
		tasks = restart()
		get := func() runadmission.DevelopmentView {
			page, err := tasks.Read(ctx, project, actor, d.ID, permit)
			if err != nil || len(page.Items) != 1 {
				t.Fatal("details", err)
			}
			return page.Items[0]
		}
		if get().State != domain.TaskBranchPending {
			t.Fatal("lost intent")
		}
		if started, err := tasks.Change(ctx, project, actor, start, "retry", permit); err != nil || started.Version != 3 {
			t.Fatal("recover", err)
		}
		provider.fail = true
		if _, err := tasks.Change(ctx, project, actor, submit, "submit", permit); !errors.Is(err, domain.ErrDevelopmentUnavailable) || get().State != domain.TaskMRPending {
			t.Fatal("lost MR", err)
		}
		tasks = restart()
		review, err := tasks.Change(ctx, project, actor, submit, "submit", permit)
		if err != nil || review.Base != strings.Repeat("7", 40) || review.MR != 23 {
			t.Fatal("submit", err)
		}
		inbox := func(service *runadmission.Development, user port.Authorization, check mainline.ProjectAuthorization, id string) domain.PersonalTask {
			t.Helper()
			list := user
			list.Resource.ID = "collection"
			list.List = true
			page, e := ledger.PersonalWork(ctx, list, "", check, func() (port.Authorization, error) {
				return port.Authorization{}, port.ErrPermissionDenied
			}, func(viewer port.Authorization, auth mainline.ProjectAuthorization) ([]domain.PersonalTask, error) {
				return service.PersonalTasks(ctx, viewer, runadmission.TaskAuthorization(auth))
			})
			if e != nil {
				t.Fatal("personal tasks", e)
			}
			for _, entry := range page.Items {
				if entry.Project != project {
					continue
				}
				for _, item := range entry.Tasks {
					if item.ID == id {
						return item
					}
				}
			}
			return domain.PersonalTask{}
		}
		assertList := func(row domain.DevelopmentTask, state string) {
			t.Helper()
			if item := inbox(tasks, actor, permit, row.ID); item.Title != row.Title || item.State != domain.TaskInReview || item.MR != row.MR || item.WorkflowState != state || (state == "FAILED") != (item.Node != "") {
				t.Fatal("wrong inbox workflow", item, state)
			}
			list, e := tasks.WorkflowStates(ctx, project, actor, []string{row.ID, "task-" + strings.Repeat("9", 32)}, permit)
			if e != nil || len(list.Items) != 1 || list.Items[0].State != state || list.Items[0].ID != row.ID || list.Items[0].MR != row.MR || list.Items[0].Head != row.Head || list.Items[0].Digest != row.Digest || list.Items[0].BindingDigest != row.BindingDigest {
				t.Fatal("incorrect directory workflow", state, list, e)
			}
			if inst := list.Items[0].Instance; state == "PENDING" && inst != "" || state != "PENDING" && inst != row.InstanceID() {
				t.Fatal("wrong workflow instance in directory", inst, state)
			}
			if state != "FAILED" && list.Items[0].Attention != nil {
				t.Fatal("predicted interruption before workflow acknowledged result", list)
			}
		}
		if ov, e := tasks.Overview(ctx, project, actor, permit); e != nil || ov.Work == nil || ov.Work.InReview != 1 || ov.PendingTests != nil || len(ov.Work.Items) == 0 || ov.Work.Items[0].ID != review.ID || ov.Work.Items[0].StateOfFlow != "" || ov.Work.Items[0].Trace != nil || ov.Work.Items[0].Runs != nil {
			t.Fatal("incorrect open review overview", ov, e)
		}
		noRepo := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if a == iamv1.ActionDevOpsRepositoryBindingRead {
				return port.Authorization{}, port.ErrActionDenied
			}
			return permit(a, k, id)
		}
		if ov, e := tasks.Overview(ctx, project, actor, noRepo); e != nil || ov.Work != nil || ov.PendingTests != nil {
			t.Fatal("overview after binding denial", ov, e)
		}
		if ov, e := tasks.Overview(ctx, project, actor, func(iamv1.Action, iamv1.ResourceKind, devopsv1.ResourceID) (port.Authorization, error) {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}); !errors.Is(e, port.ErrAuthorizationUnavailable) || ov.Work != nil {
			t.Fatal("unavailable authority reported a queue", ov, e)
		}
		if item := inbox(tasks, actor, noRepo, review.ID); item.ID != "" {
			t.Fatal("denied binding", item)
		}
		assertList(review, "PENDING")
		if pending := get(); pending.Trace != nil || pending.StateOfFlow != "PENDING" {
			t.Fatal("fabricated a trace before the MR trigger", pending)
		}
		for _, q := range [][]string{nil, {review.ID, review.ID}, {"bad-id"}, make([]string, 11)} {
			if _, e := tasks.WorkflowStates(ctx, project, actor, q, permit); !errors.Is(e, domain.ErrDevelopment) {
				t.Fatal("accepted invalid workflow selection", e)
			}
		}
		provider.observed = review
		provider.observed.Head = strings.Repeat("f", 40)
		if err := tasks.Poll(ctx); !errors.Is(err, domain.ErrFlowConflict) || get().Instance != "" {
			t.Fatal("admitted stale change", err)
		}
		provider.observed = review
		if err := tasks.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		running := get()
		if running.Instance != review.InstanceID() || len(running.Runs) != 2 || running.Runs[0].Run == "" || running.Runs[1].State != "WAITING" ||
			running.Runs[0].ReplayVersion != 0 || running.Runs[1].ReplayVersion != 0 {
			t.Fatal("running", running)
		}
		trace := running.Trace
		if trace == nil || trace.Version == 0 || trace.Start.Revision <= trace.Version || trace.Start.Digest != review.Digest ||
			trace.Start.Trigger != review.Trigger() || trace.Start.ID != running.Instance || !trace.Graph.Valid(true) ||
			len(trace.Events) != 1 || trace.Events[0].Sequence != 1 || trace.Events[0].Kind != domain.WorkflowInvoked ||
			trace.Events[0].Run != running.Runs[0].Run || trace.Events[0].Node != running.Runs[0].Node ||
			trace.Events[0].Input != running.Runs[0].Check.Input || trace.Events[0].At.Before(trace.Start.At) ||
			trace.Start.Targets[running.Runs[0].Pipeline].ContentDigest != running.Runs[0].Check.Revision {
			t.Fatal("wrong activation or invocation in workflow trace", trace)
		}
		if directory, err := tasks.Read(ctx, project, actor, "", permit); err != nil || len(directory.Items) == 0 {
			t.Fatal("missing task directory", err)
		} else {
			for _, row := range directory.Items {
				if row.Trace != nil || row.Runs != nil {
					t.Fatal("disclosed trace in directory")
				}
			}
		}
		denied := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if a == iamv1.ActionDevOpsRunRead {
				return port.Authorization{}, port.ErrActionDenied
			}
			return permit(a, k, id)
		}
		if got, err := tasks.Read(ctx, project, actor, d.ID, denied); !errors.Is(err, port.ErrPermissionDenied) || len(got.Items) > 0 {
			t.Fatal("disclosed run", err)
		}
		if summary, e := tasks.WorkflowStates(ctx, project, actor, []string{review.ID}, denied); e != nil || len(summary.Items) != 0 {
			t.Fatal("exposed flow status without run grant", summary, e)
		}
		invoked := running.Runs[0]
		link := tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, invoked.Check.Input, permit)
		if link == nil || link.ID != review.ID || link.Title != review.Title || link.Instance != running.Instance || link.Node != invoked.Node {
			t.Fatal("missing exact task", link)
		}
		if link.Requirement == nil || link.Requirement.ID != "address" || link.Requirement.Title != "Address" ||
			link.Requirement.Version != 1 || link.Requirement.LatestVersion != 1 {
			t.Fatal("run lost the task's requirement revision", link.Requirement)
		}
		if tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, invoked.Check.Input, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if a == iamv1.ActionDevOpsRequirementRead {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return permit(a, k, id)
		}) != nil {
			t.Fatal("disclosed a task without requirement access")
		}
		if tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, invoked.Check.Input, denied) != nil ||
			tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, "different", permit) != nil ||
			tasks.TaskForRun(ctx, project, actor, invoked.Run, "other-pipeline", invoked.Check.Input, permit) != nil {
			t.Fatal("disclosed unauthorized or mismatched task")
		}
		assertList(review, "RUNNING")
		succeed(running.Runs[0].Run)
		if current := get().Runs[0]; current.State != "RUNNING" || current.Check.CompletedAt == nil || current.ReplayVersion != 0 {
			t.Fatal("offered replay before workflow observed the result", current)
		}
		if err := tasks.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		next := get().Runs[1]
		if next.Run == "" || next.Run == running.Runs[0].Run {
			t.Fatal("second step", next)
		}
		if link := tasks.TaskForRun(ctx, project, actor, next.Run, next.Pipeline, next.Check.Input, permit); link == nil || link.Node != next.Node || link.ID != review.ID {
			t.Fatal("wrong subsequent node", link)
		}
		if tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, invoked.Check.Input, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if id == next.Run {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return permit(a, k, id)
		}) != nil {
			t.Fatal("disclosed task without sibling grant")
		}
		before := provider.reviews
		withoutSource := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if a == iamv1.ActionDevOpsSourceConnectionRead {
				return port.Authorization{}, port.ErrActionDenied
			}
			return permit(a, k, id)
		}
		if res, err := tasks.Review(ctx, project, actor, review.ID, withoutSource); !errors.Is(err, port.ErrPermissionDenied) || res.ID != "" || provider.reviews != before {
			t.Fatal("queried GitLab without source grant", err)
		}
		withoutSibling := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if id == next.Run {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return permit(a, k, id)
		}
		t.Run("workflow task follows exact authorized instance", func(t *testing.T) {
			dir, err := readHistory(mainline.WorkflowSelection{}, "")
			if err != nil || dir.Playback != nil {
				t.Fatal("directory included playback", err)
			}
			history, err := readHistory(mainline.WorkflowSelection{Instance: running.Instance}, "")
			if err != nil || history.Playback == nil || history.Playback.TaskCandidate != review.ID || len(history.Items) != 1 {
				t.Fatal("missing candidate", err)
			}
			raw, err := json.Marshal(history)
			if err != nil || strings.Contains(string(raw), review.ID) || strings.Contains(string(raw), "TaskCandidate") {
				t.Fatal("private lookup exposed", err)
			}
			summary := history.Items[0]
			find := func(item mainline.ExecutionSummary, auth runadmission.TaskAuthorization) *runadmission.WorkflowTask {
				return tasks.TaskForInstance(ctx, project, actor, item.ID, history.Playback.TaskCandidate, item.Digest, item.Revision, auth)
			}
			if got := find(summary, permit); got == nil || !reflect.DeepEqual(*got, link.WorkflowTask) {
				t.Fatal("task and assigned revision differ from original check", got)
			}
			withoutRequirement := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if a == iamv1.ActionDevOpsRequirementRead {
					return port.Authorization{}, port.ErrPermissionDenied
				}
				return permit(a, k, id)
			}
			wrong, moved, changed := summary, summary, summary
			wrong.ID = fresh.Start.ID
			moved.Revision++
			changed.Digest = "sha256:" + strings.Repeat("0", 64)
			if find(wrong, permit) != nil || find(moved, permit) != nil || find(changed, permit) != nil ||
				find(summary, withoutRequirement) != nil || find(summary, withoutSibling) != nil || find(summary, denied) != nil ||
				find(summary, nil) != nil || provider.reviews != before {
				t.Fatal("disclosed a mismatched task, ignored grants or contacted the source")
			}
		})
		if res, err := tasks.Review(ctx, project, actor, review.ID, withoutSibling); !errors.Is(err, port.ErrPermissionDenied) || res.ID != "" || provider.reviews != before {
			t.Fatal("queried GitLab without every run grant", err)
		}
		withdrawn := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if provider.reviews > before {
				return withoutSibling(a, k, id)
			}
			return permit(a, k, id)
		}
		if res, err := tasks.Review(ctx, project, actor, review.ID, withdrawn); !errors.Is(err, port.ErrPermissionDenied) || res.ID != "" || res.MergeCheck != "" || provider.reviews != before+1 {
			t.Fatal("observation survived revocation during GitLab read", err)
		}
		if res, err := tasks.Review(ctx, project, actor, review.ID, permit); err != nil || res.Viewer != actor.Subject.ID || res.ID != review.ID || res.State != "DRAFT" || res.MergeCheck != "CONFLICT" || res.MR != review.MR || res.Head != review.Head || res.SourceDigest != review.SourceDigest || res.BindingDigest != review.BindingDigest || res.WorkflowDigest != review.Digest || res.CheckedAt.IsZero() {
			t.Fatal("draft evidence", res, err)
		}
		succeed(next.Run)
		for range 2 {
			if err := tasks.Poll(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if done := get(); done.StateOfFlow != "SUCCEEDED" || done.Runs[1].Run != next.Run || done.Instance != running.Instance ||
			done.Trace == nil || len(done.Trace.Events) != 4 || done.Trace.Events[0] != trace.Events[0] ||
			done.Trace.Events[1].Outcome != devopsv1.PipelineRunSucceeded || done.Trace.Events[2].Run != next.Run ||
			done.Trace.Events[3].Kind != domain.WorkflowCompleted || done.Trace.Events[3].Run != next.Run {
			t.Fatal("result", done)
		}

		t.Run("direct reruns remain separate from task decisions", func(t *testing.T) {
			control, err := runcontrol.NewService(repository, runcontrol.Config{MaxTransactionAttempts: 5})
			if err != nil {
				t.Fatal(err)
			}
			replay := func(source devopsv1.ResourceID, key string, failed bool) devopsv1.ResourceID {
				t.Helper()
				var version uint64
				if e := admin.QueryRow(ctx, `SELECT resource_version FROM delivery.pipeline_runs WHERE tenant_id=$1 AND id=$2`, tenant, source).Scan(&version); e != nil {
					t.Fatal(e)
				}
				for _, run := range get().Runs {
					if run.Run == source && run.ReplayVersion != version {
						t.Fatal("replay precondition did not match the selected run", run.ReplayVersion, version)
					}
				}
				result, e := control.Replay(ctx, runcontrol.ReplayCommand{
					SourceRunID: source, ExpectedResourceVersion: version, IdempotencyKey: key,
					Authorization: authorize(iamv1.ActionDevOpsRunReplay, iamv1.ResourcePipelineRun, source),
				})
				if e != nil || result.Replayed {
					t.Fatal("task replay", key, e)
				}
				finishRun(result.Value.ID, failed)
				return result.Value.ID
			}
			before := get()
			if before.Runs[0].ReplayVersion == 0 || before.Runs[1].ReplayVersion == 0 {
				t.Fatal("missing replay versions for authorized invocations")
			}
			for _, rejection := range []error{port.ErrActionDenied, port.ErrAuthorizationUnavailable} {
				partial, err := tasks.Read(ctx, project, actor, review.ID, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					if a == iamv1.ActionDevOpsRunReplay && k == iamv1.ResourcePipelineRun && id == invoked.Run {
						return port.Authorization{}, rejection
					}
					return permit(a, k, id)
				})
				if err != nil || partial.Items[0].Runs[0].ReplayVersion != 0 ||
					partial.Items[0].Runs[1].ReplayVersion != before.Runs[1].ReplayVersion {
					t.Fatal("replay hint escaped its run authorization", err)
				}
			}
			replay(invoked.Run, "older", false)
			oldest := replay(invoked.Run, "included", false)
			private := replay(invoked.Run, "restricted", false)
			last := replay(invoked.Run, "latest", true)
			grandchild := replay(last, "grandchild", false)
			sibling := replay(next.Run, "sibling", false)
			after := get()
			recent := after.Runs[0].Replays
			if len(recent) != 3 || recent[0].Run != last || recent[0].Source != invoked.Run ||
				recent[0].Input != invoked.Check.Input || recent[0].State != devopsv1.PipelineRunFailed ||
				recent[0].Issue == nil || recent[1].Run != private || recent[2].Run != oldest ||
				len(after.Runs[1].Replays) != 1 || after.Runs[1].Replays[0].Run != sibling {
				t.Fatal("incorrectly attributed reruns", after.Runs)
			}
			if after.StateOfFlow != "SUCCEEDED" || !reflect.DeepEqual(before.Trace, after.Trace) ||
				after.Runs[0].Check.State != devopsv1.PipelineRunSucceeded || after.Merge != nil ||
				tasks.TaskForRun(ctx, project, actor, last, invoked.Pipeline, invoked.Check.Input, permit) != nil {
				t.Fatal("replay became an invocation or a decision")
			}
			t.Run("off-page source lookup follows one authorized invocation", func(t *testing.T) {
				original := func(id devopsv1.ResourceID, read mainline.ProjectAuthorization) (mainline.ChangeDetail, error) {
					return ledger.OriginalChange(ctx, project, invoked.Pipeline, id, actor,
						authorize(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, invoked.Pipeline),
						authorize(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, id), read)
				}
				detail, e := original(last, permit)
				if e != nil || detail.Flow.RunID != invoked.Run || detail.Flow.ReplayOf != "" || detail.InputDigest != invoked.Check.Input || detail.Flow.CheckState != devopsv1.PipelineRunSucceeded {
					t.Fatal("rerun replaced its original check", e)
				}
				parent := ledger.WorkflowForRun(ctx, detail, actor, permit)
				if parent == nil || parent.Instance != running.Instance || parent.Node != invoked.Node ||
					ledger.WorkflowForRun(ctx, readCheck(t, last), actor, permit) != nil {
					t.Fatal("rerun or source attributed to the wrong parent")
				}
				if task := tasks.TaskForRun(ctx, project, actor, detail.Flow.RunID, invoked.Pipeline, detail.InputDigest, permit); task == nil || task.ID != review.ID || task.Node != invoked.Node {
					t.Fatal("original did not identify the admitted task node")
				}
				if item, e := original(grandchild, permit); !errors.Is(e, domain.ErrPublicationDenied) || item.Flow.RunID != "" {
					t.Fatal("nested rerun returned as original", e)
				}
				revoked := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
					if a == iamv1.ActionDevOpsRunRead && k == iamv1.ResourcePipelineRun && id == invoked.Run {
						return port.Authorization{}, port.ErrActionDenied
					}
					return permit(a, k, id)
				}
				if item, e := original(last, revoked); !errors.Is(e, domain.ErrPublicationDenied) || item.Flow.RunID != "" {
					t.Fatal("replay access implied source access", e)
				}
			})
			var deniedRuns int
			restricted := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if a == iamv1.ActionDevOpsRunRead && k == iamv1.ResourcePipelineRun && id == private {
					deniedRuns++
					return port.Authorization{}, port.ErrActionDenied
				}
				return permit(a, k, id)
			}
			got, e := tasks.Read(ctx, project, actor, d.ID, restricted)
			if e != nil || len(got.Items) != 1 || deniedRuns != 1 {
				t.Fatal("run grants", e, deniedRuns)
			}
			visible := got.Items[0].Runs[0].Replays
			if len(visible) != 2 || visible[0].Run != last || visible[1].Run != oldest {
				t.Fatal("disclosed private rerun", visible)
			}
			if link := tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, invoked.Check.Input, restricted); link == nil || deniedRuns != 1 {
				t.Fatal("original navigation depended on a manual rerun")
			}
			if out, e := tasks.Read(ctx, project, actor, d.ID, func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if id == last {
					return port.Authorization{}, port.ErrAuthorizationUnavailable
				}
				return permit(a, k, id)
			}); !errors.Is(e, port.ErrAuthorizationUnavailable) || len(out.Items) > 0 {
				t.Fatal("partial page after authorization failure", e)
			}
		})
		if get().Merge != nil {
			t.Fatal("checks alone are not a merge")
		}
		provider.merged = &domain.TaskMerge{MR: review.MR, Head: strings.Repeat("b", 40), Commit: strings.Repeat("2", 40), MergedAt: time.Now().UTC().Truncate(time.Millisecond)}
		if e := tasks.Poll(ctx); !errors.Is(e, domain.ErrFlowConflict) || get().Merge != nil {
			t.Fatal("accepted other head", e)
		}
		if res, err := tasks.Review(ctx, project, actor, review.ID, permit); err != nil || res.State != "HEAD_CHANGED" || res.MergeCheck != "" || res.Head != review.Head || get().Merge != nil {
			t.Fatal("changed head", res, err)
		}
		provider.merged.Head = review.Head
		if res, err := tasks.Review(ctx, project, actor, review.ID, permit); err != nil || res.State != "MERGED" || res.MergeCheck != "" || get().Merge != nil {
			t.Fatal("observation must not record a merge", res, err)
		}
		if e := tasks.Poll(ctx); e != nil {
			t.Fatal("merge", e)
		}
		tasks = restart()
		if e := tasks.Poll(ctx); e != nil {
			t.Fatal("repeated merge", e)
		}
		if done := get(); done.Merge == nil || *done.Merge != *provider.merged || done.Instance != running.Instance || done.Runs[1].Run != next.Run ||
			done.Runs[0].ReplayVersion != 0 || done.Runs[1].ReplayVersion != 0 {
			t.Fatal("missing merge evidence", done)
		}
		before = provider.reviews
		if res, err := tasks.Review(ctx, project, actor, review.ID, permit); !errors.Is(err, domain.ErrFlowConflict) || res.ID != "" || provider.reviews != before {
			t.Fatal("requeried confirmed merge", err)
		}
		provider.merged = nil
		lead := route
		lead.CanPlan = true
		peer := route
		peer.Owner = another.Subject.ID
		team, e := runadmission.NewDevelopment(admission, []runadmission.TaskRoute{{DevelopmentRoute: lead}, {DevelopmentRoute: peer}}, provider, provider)
		if e != nil {
			t.Fatal(e)
		}
		asPeer := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			d := authorize(a, k, id)
			d.Subject = another.Subject
			return d, nil
		}
		t.Run("private route or live project read supplies evidence but never identity", func(t *testing.T) {
			directory := []runadmission.TaskRoute{{DevelopmentRoute: lead}, {DevelopmentRoute: peer, ProjectReadDecisionID: "private-read"}}
			if _, err := runadmission.NewDevelopment(admission, []runadmission.TaskRoute{{DevelopmentRoute: peer, ProjectReadDecisionID: "bad id"}}, provider, provider); err == nil {
				t.Fatal("accepted nonreceipt")
			}
			expected := "private-read"
			lookup := developmentNames(func(q iamv1.ResolveProjectActorsRequest) iamv1.ProjectActors {
				if q.ViewerDecisionID != actor.DecisionID || !slices.Contains(q.DecisionIDs, expected) || q.ProjectID != string(project) {
					t.Fatal(q)
				}
				return iamv1.ProjectActors{TenantID: iamv1.AccountID(tenant), ProjectID: q.ProjectID, ViewerDecisionID: q.ViewerDecisionID,
					Actors: []iamv1.ProjectActor{{ID: peer.Owner, Username: "peer-login", DecisionID: expected}}}
			})
			readNames := func(live *runadmission.Development) {
				p, e := live.Read(ctx, project, actor, "", permit)
				if e != nil || !p.CanDevelop || !slices.Contains(p.Assignees, peer.Owner) {
					t.Fatal(e)
				}
				p.Actors = live.PageActors(ctx, lookup, "Bearer viewer", actor, p)
				encoded, e := json.Marshal(p)
				if e != nil || len(p.Actors) != 1 || p.Actors[0].ID != peer.Owner || p.Actors[0].Username != "peer-login" ||
					bytes.Contains(encoded, []byte("projectReadDecisionId")) || bytes.Contains(encoded, []byte(expected)) {
					t.Fatal("unverified or leaked receipt", e)
				}
			}
			live, e := runadmission.NewDevelopment(admission, directory, provider, provider)
			if e != nil {
				t.Fatal(e)
			}
			readNames(live)
			viewer := another
			viewer.DecisionID = "peer-visit"
			if _, e := live.Read(ctx, project, viewer, "", asPeer); e != nil {
				t.Fatal(e)
			}
			expected = viewer.DecisionID
			readNames(live)
			readNamesAfterRestart, e := runadmission.NewDevelopment(admission, directory, provider, provider)
			if e != nil {
				t.Fatal(e)
			}
			expected = "private-read"
			readNames(readNamesAfterRestart)
		})
		peer.CanTest = true
		qa, e := runadmission.NewDevelopment(admission, []runadmission.TaskRoute{{DevelopmentRoute: lead}, {DevelopmentRoute: peer}}, provider, provider)
		if e != nil {
			t.Fatal(e)
		}
		handoff := domain.TaskTestCommand{Action: "REQUEST", ID: review.ID, Requirement: "address", Revision: 1, Commit: get().Merge.Commit, Reviewer: peer.Owner, Note: "Check alternate shipping address"}
		if g := gate(); g.Untested != 1 || g.Merged != 1 {
			t.Fatal(g)
		}
		if p, e := qa.Read(ctx, project, actor, review.ID, permit); e != nil || len(p.Reviewers) != 1 || p.Reviewers[0] != peer.Owner || p.Items[0].TestStatus != "AVAILABLE" || p.Items[0].Tests.Criteria != "check address" {
			t.Fatal("testing eligibility", e)
		}
		if p, e := qa.Tests(ctx, project, another, "", asPeer); e != nil || len(p.Items) != 0 {
			t.Fatal("leaked unsubmitted work", e)
		}
		if _, e := team.Test(ctx, project, actor, handoff, "test", permit); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("unconfigured QA", e)
		}
		wrong := handoff
		wrong.Commit = review.Base
		if _, e := qa.Test(ctx, project, actor, wrong, "test", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("substituted merge", e)
		}
		if item := inbox(qa, actor, permit, review.ID); item.State != "AVAILABLE" {
			t.Fatal("missing testing prompt", item)
		}
		first, e := qa.Test(ctx, project, actor, handoff, "test", permit)
		if e != nil || first.Event.Actor != lead.Owner {
			t.Fatal("handoff", e)
		}
		if _, e := team.Tests(ctx, project, another, review.ID, asPeer); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("revoked QA route", e)
		}
		refused := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if a == iamv1.ActionDevOpsRequirementReview {
				return port.Authorization{}, port.ErrActionDenied
			}
			return asPeer(a, k, id)
		}
		if _, e := qa.Tests(ctx, project, another, "", refused); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("revoked review grant", e)
		}
		if g := gate(); g.Pending != 1 || g.Passed != 0 {
			t.Fatal(g)
		}
		if item := inbox(qa, another, asPeer, review.ID); item.State != "VERIFY" || item.TestVersion != 1 || item.WorkflowState != "" {
			t.Fatal("missing test", item)
		}
		if item := inbox(qa, another, refused, review.ID); item.ID != "" {
			t.Fatal("denied reviewer", item)
		}
		if item := inbox(qa, actor, permit, review.ID); item.ID != "" {
			t.Fatal("developer got QA task", item)
		}
		if ov, e := qa.Overview(ctx, project, another, asPeer); e != nil || ov.PendingTests == nil || *ov.PendingTests != 1 || ov.Work == nil || len(ov.Work.Items) != 0 {
			t.Fatal("task data in reviewer overview or missing pending count", ov, e)
		}
		if ov, e := qa.Overview(ctx, project, another, refused); e != nil || ov.PendingTests != nil {
			t.Fatal("review count without review grant", ov, e)
		}
		if p, e := qa.Tests(ctx, project, another, "", asPeer); e != nil || len(p.Items) != 1 || p.Items[0].TestStatus != "PENDING" || p.Items[0].ID != review.ID || !p.Testing {
			t.Fatal("inbox scope", e)
		}
		decision := handoff
		decision.Action, decision.Note, decision.Expected = "RETURN", "Missing result for alternate address", 1
		if _, e := qa.Test(ctx, project, actor, decision, "return", permit); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("developer signed off", e)
		}
		if _, e := qa.Test(ctx, project, another, decision, "return", refused); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("revoked decision", e)
		}
		if _, e := qa.Test(ctx, project, another, decision, "return", asPeer); e != nil {
			t.Fatal("return", e)
		}
		if duplicate, e := qa.Test(ctx, project, actor, handoff, "test", permit); e != nil || duplicate.Event != first.Event {
			t.Fatal("lost request receipt", e)
		}
		if g := gate(); g.Returned != 1 || g.OpenDefects != 0 {
			t.Fatal(g)
		}
		if p, e := qa.Read(ctx, project, actor, review.ID, permit); e != nil || p.Items[0].TestStatus != "RETURNED" || p.Items[0].Tests.Events[1].Note != decision.Note {
			t.Fatal("return not visible", e)
		}
		if item := inbox(qa, actor, permit, review.ID); item.State != "RETURNED" || item.TestVersion != 2 {
			t.Fatal("missing return", item)
		}
		handoff.Expected, handoff.Note = 2, "Included alternate address evidence"
		if _, e := qa.Test(ctx, project, actor, handoff, "test", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("changed replay", e)
		}
		if _, e := qa.Test(ctx, project, actor, handoff, "retest", permit); e != nil {
			t.Fatal("retest", e)
		}
		if _, e := qa.Test(ctx, project, another, decision, "stale", asPeer); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("stale verdict", e)
		}
		if item := inbox(qa, another, asPeer, review.ID); item.State != "VERIFY" || item.TestVersion != 3 {
			t.Fatal("missing retest", item)
		}
		decision.Action, decision.Expected, decision.Note = "PASS", 3, "Both address cases verified"
		verdicts := make(chan error, 2)
		for _, key := range []string{"pass-one", "pass-two"} {
			go func() { _, err := qa.Test(ctx, project, another, decision, key, asPeer); verdicts <- err }()
		}
		a1, a2 := <-verdicts, <-verdicts
		if !(a1 == nil && errors.Is(a2, domain.ErrFlowConflict) || a2 == nil && errors.Is(a1, domain.ErrFlowConflict)) {
			t.Fatal("duplicate verdict", a1, a2)
		}
		if item := inbox(qa, another, asPeer, review.ID); item.ID != "" {
			t.Fatal("completed test still in inbox", item)
		}
		if ov, e := qa.Overview(ctx, project, actor, permit); e != nil || ov.Work == nil || ov.Work.Merged != 1 || ov.Work.Passed != 1 || ov.Work.InReview != 0 {
			t.Fatal("merge and independent test verdict not reconciled", ov, e)
		}
		if g := gate(); g.Passed != 1 || g.OpenDefects != 0 {
			t.Fatal(g)
		}
		if p, e := restart().Read(ctx, project, actor, review.ID, permit); e != nil || p.Items[0].TestStatus != "PASSED" || len(p.Items[0].Tests.Events) != 4 || p.Items[0].Instance != running.Instance {
			t.Fatal("verdict after restart", e)
		}

		cycle := domain.DevelopmentCommand{Action: "CREATE_ITERATION", Title: "March checkout", Start: "2027-03-01", End: "2027-03-10", PlanVersion: &zero}
		if _, e := team.Plan(ctx, project, another, cycle, "no-plan", asPeer); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("peer planned", e)
		}
		if receipt, e := team.Plan(ctx, project, actor, cycle, "march", permit); e != nil || receipt.Version != 1 {
			t.Fatal("create iteration", e)
		}
		page, e := team.Read(ctx, project, actor, "", permit)
		if e != nil || len(page.Plan.Iterations) != 1 || len(page.Assignees) != 2 || !page.CanPlan {
			t.Fatal("team planning", e)
		}
		v1 := uint64(1)
		place := domain.DevelopmentCommand{Action: "SCHEDULE", Requirement: "address", RequirementVersion: 1, Iteration: page.Plan.Iterations[0].ID, PlanVersion: &v1}
		foreign := place
		foreign.RequirementVersion++
		if _, e := team.Plan(ctx, project, actor, foreign, "old", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("scheduled different revision", e)
		}
		if receipt, e := team.Plan(ctx, project, actor, place, "schedule", permit); e != nil || receipt.Version != 2 {
			t.Fatal("schedule", e)
		}
		if _, e := team.Plan(ctx, project, actor, place, "stale", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("stale editor", e)
		}
		if receipt, e := team.Plan(ctx, project, actor, cycle, "march", permit); e != nil || receipt.Version != 1 {
			t.Fatal("iteration replay", e)
		}
		if _, e := team.Plan(ctx, project, actor, place, "march", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("reused plan intent", e)
		}
		assigned := create
		assigned.Assignee = peer.Owner
		assigned.PlanVersion = &v1
		if _, e := team.Change(ctx, project, actor, assigned, "assigned", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("stale creation", e)
		}
		v2 := uint64(2)
		assigned.PlanVersion = &v2
		assigned.Assignee = "stranger"
		if _, e := team.Change(ctx, project, actor, assigned, "assigned", permit); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatal("unrouted developer", e)
		}
		assigned.Assignee = peer.Owner
		delegated, e := team.Change(ctx, project, actor, assigned, "assigned", permit)
		if e != nil || delegated.AssignedBy != lead.Owner || delegated.Owner != peer.Owner || delegated.CanPlan {
			t.Fatal("assignment", e)
		}
		if dup, e := team.Change(ctx, project, actor, assigned, "assigned", permit); e != nil || dup != delegated {
			t.Fatal("reassigned replay", e)
		}
		forSelf := assigned
		forSelf.Assignee = ""
		if _, e := team.Change(ctx, project, actor, forSelf, "assigned", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("changed assignment with the original key", e)
		}
		if _, e := team.Change(ctx, project, actor, domain.DevelopmentCommand{Action: "START", Expected: 1, ID: delegated.ID}, "impersonate", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("acted as another member", e)
		}
		member, e := team.Read(ctx, project, another, "", asPeer)
		if e != nil || len(member.Items) != 1 || member.Items[0].ID != delegated.ID || len(member.Plan.Requirements) != 1 || member.CanPlan || len(member.Assignees) != 1 {
			t.Fatal("assignee scope", e)
		}
		if item := inbox(team, actor, permit, delegated.ID); item.ID != "" {
			t.Fatal("assigned to someone else", item)
		}
		if item := inbox(team, another, asPeer, delegated.ID); item.State != domain.TaskTodo {
			t.Fatal("assignee missing", item)
		}
		ov, oe := team.Overview(ctx, project, actor, permit)
		if oe != nil || ov.Work == nil || !ov.Work.CanPlan || len(ov.Work.Items) == 0 || ov.Work.Items[0].ID != delegated.ID || ov.Work.Items[0].Owner != another.Subject.ID {
			t.Fatal("missing assigned work", ov, oe)
		}
		if mine, e := team.Read(ctx, project, actor, delegated.ID, permit); e != nil || len(mine.Items) != 1 {
			t.Fatal("planner visibility", e)
		}
		for _, hidden := range []string{delegated.ID, "task-" + strings.Repeat("f", 32)} {
			if view, e := tasks.Read(ctx, project, actor, hidden, permit); !errors.Is(e, port.ErrPermissionDenied) || len(view.Items) != 0 {
				t.Fatal("revoked and unknown tasks must both be denied", e)
			}
		}
		backlog := place
		backlog.Iteration = ""
		backlog.PlanVersion = &v2
		if _, e := team.Plan(ctx, project, actor, backlog, "backlog", permit); e != nil {
			t.Fatal("move to backlog", e)
		}
		if mine, e := team.Read(ctx, project, another, "", asPeer); e != nil || len(mine.Plan.Requirements) != 0 || len(mine.Items) != 1 || mine.Items[0].ID != delegated.ID {
			t.Fatal("moved task lost", e)
		}
		v3 := uint64(3)
		place.PlanVersion = &v3
		outcomes := make(chan error, 2)
		for _, key := range []string{"one-editor", "other-editor"} {
			go func() { _, e := team.Plan(ctx, project, actor, place, key, permit); outcomes <- e }()
		}
		left, right := <-outcomes, <-outcomes
		if !(left == nil && errors.Is(right, domain.ErrFlowConflict) || right == nil && errors.Is(left, domain.ErrFlowConflict)) {
			t.Fatal("concurrent scheduling", left, right)
		}
		v4 := uint64(4)
		backlog.PlanVersion = &v4
		if _, e := team.Plan(ctx, project, actor, backlog, "unassign", permit); e != nil {
			t.Fatal("unschedule", e)
		}
		// A fetch timeout must terminate this task's check, not borrow a
		// previous success or dispatch its successor.
		provider.number = 24
		d, err = tasks.Change(ctx, project, actor, create, "timeout-task", permit)
		if err != nil {
			t.Fatal(err)
		}
		start.ID, submit.ID = d.ID, d.ID
		if _, err := tasks.Change(ctx, project, actor, start, "timeout-branch", permit); err != nil {
			t.Fatal(err)
		}
		provider.observed, err = tasks.Change(ctx, project, actor, submit, "timeout-mr", permit)
		if err != nil {
			t.Fatal(err)
		}
		if err := tasks.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		other := get()
		if other.Instance == running.Instance || len(other.Runs) != 2 || other.Runs[0].Run == running.Runs[0].Run {
			t.Fatal("task reused previous check", other)
		}
		if a, b := other.Runs[0], other.Runs[1]; a.Name == "" || a.Check == nil || a.Check.State != "QUEUED" || a.Check.Issue != nil || a.Check.Input == "" || a.Check.Input == running.Runs[0].Check.Input || b.Check != nil {
			t.Fatal("wrong invoked run or exposed a waiting node", a, b)
		}
		finishRun(other.Runs[0].Run, true)
		pending := get()
		assertList(pending.DevelopmentTask, "RUNNING")
		if pending.Trace == nil || len(pending.Trace.Events) != 1 || pending.Trace.Events[0].Outcome != "" {
			t.Fatal("added an unacknowledged pipeline result to the journal", pending.Trace)
		}
		if n := pending.Runs[0]; pending.StateOfFlow != "RUNNING" || n.State != "RUNNING" || n.Check == nil || n.Check.State != "FAILED" || n.Check.Issue == nil || n.Check.Issue.Stage != "FETCH" || n.Check.Issue.Reason != "DEADLINE_EXCEEDED" || n.Check.CompletedAt == nil {
			t.Fatal("pipeline settlement must not stand in for the workflow acknowledgement", pending.Runs)
		}
		if got, err := tasks.Read(ctx, project, actor, d.ID, denied); !errors.Is(err, port.ErrPermissionDenied) || len(got.Items) > 0 {
			t.Fatal("disclosed failure after run grant loss", err)
		}
		if err := restart().Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if failed := get(); failed.Trace == nil || len(failed.Trace.Events) != 2 || failed.Trace.Events[1].Outcome != devopsv1.PipelineRunFailed ||
			failed.Trace.Events[1].Run != pending.Runs[0].Run || failed.StateOfFlow != "FAILED" || failed.Runs[0].State != "FAILED" || failed.Runs[1].State != "SKIPPED" || failed.Runs[1].Run != "" ||
			failed.Runs[1].Check != nil || failed.Runs[0].Check == nil || failed.Runs[0].Check.Input != pending.Runs[0].Check.Input || failed.Runs[0].Check.Issue == nil || *failed.Runs[0].Check.Issue != *pending.Runs[0].Check.Issue {
			t.Fatal("continued after checkout timeout", failed)
		}
		assertList(pending.DevelopmentTask, "FAILED")
		t.Run("task access withdrawn before sending the personal page", func(t *testing.T) {
			list := actor
			list.Resource.ID = "collection"
			list.List = true
			read := false
			got, err := ledger.PersonalWork(ctx, list, "", func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if read && a == iamv1.ActionDevOpsRunRead && id == pending.Runs[0].Run {
					return port.Authorization{}, port.ErrPermissionDenied
				}
				return permit(a, k, id)
			}, func() (port.Authorization, error) { return port.Authorization{}, port.ErrPermissionDenied }, func(viewer port.Authorization, auth mainline.ProjectAuthorization) ([]domain.PersonalTask, error) {
				items, e := tasks.PersonalTasks(ctx, viewer, runadmission.TaskAuthorization(auth))
				read = true
				return items, e
			})
			if !errors.Is(err, port.ErrPermissionDenied) || got.Items != nil {
				t.Fatal("withdrawn grant", got, err)
			}
		})
		if item := inbox(tasks, actor, denied, pending.ID); item.ID != "" {
			t.Fatal("workflow after run denial", item)
		}
		issues, err := tasks.WorkflowStates(ctx, project, actor, []string{pending.ID}, permit)
		if err != nil || len(issues.Items) != 1 {
			t.Fatal("missing interruption", issues, err)
		}
		if a := issues.Items[0].Attention; a == nil || a.Node != pending.Runs[0].Node || a.Name != pending.Runs[0].Name || a.Count != 1 ||
			a.State != "FAILED" || a.Reason != "" || a.Issue == nil || *a.Issue != *pending.Runs[0].Check.Issue {
			t.Fatal("interruption must agree with the first failed node", a)
		}
		if hidden, e := tasks.WorkflowStates(ctx, project, actor, []string{pending.ID}, denied); e != nil || len(hidden.Items) != 0 {
			t.Fatal("exposed interruption after revocation", hidden, e)
		}
		handoff.ID, handoff.Expected = d.ID, 0
		if _, e := qa.Test(ctx, project, actor, handoff, "failed-test", permit); !errors.Is(e, domain.ErrFlowConflict) {
			t.Fatal("failed check sent to QA", e)
		}

		// A failed candidate cannot be passed by resubmitting it. Assign a
		// separate repair, run its own graph and retest the new GitLab merge.
		developer := route
		developer.Owner = "repair-owner"
		fixer := actor
		fixer.Subject.ID = developer.Owner
		asFixer := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			grant := authorize(a, k, id)
			grant.Subject = fixer.Subject
			return grant, nil
		}
		withQA := func() *runadmission.Development {
			u, e := runadmission.NewDevelopment(admission, []runadmission.TaskRoute{{DevelopmentRoute: lead}, {DevelopmentRoute: developer}, {DevelopmentRoute: peer}}, provider, provider)
			if e != nil {
				t.Fatal(e)
			}
			return u
		}
		service := withQA()
		original, e := service.Change(ctx, project, actor, create, "defective", permit)
		if e != nil {
			t.Fatal(e)
		}
		for _, deny := range []iamv1.Action{"", iamv1.ActionDevOpsRequirementEdit, iamv1.ActionDevOpsReleaseStart} {
			check := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
				if action == deny {
					return port.Authorization{}, port.ErrActionDenied
				}
				return permit(action, kind, id)
			}
			view, err := service.Read(ctx, project, actor, original.ID, check)
			if err != nil || len(view.Items) != 1 || view.CanDevelop != (deny == "") || view.CanRequestTest != (deny != iamv1.ActionDevOpsRequirementEdit) {
				t.Fatalf("denied %s: develop=%v request=%v %v", deny, view.CanDevelop, view.CanRequestTest, err)
			}
		}
		read := func(who port.Authorization, grant runadmission.TaskAuthorization, id string) runadmission.DevelopmentView {
			p, e := service.Read(ctx, project, who, id, grant)
			if e != nil || len(p.Items) != 1 {
				t.Fatal("read defect", e)
			}
			return p.Items[0]
		}
		merge := func(task domain.DevelopmentTask, who port.Authorization, grant runadmission.TaskAuthorization, n uint64) runadmission.DevelopmentView {
			key := task.ID
			provider.number = n
			provider.head = fmt.Sprintf("%040x", n)
			provider.merged = nil
			start.ID, submit.ID = task.ID, task.ID
			if _, e := service.Change(ctx, project, who, start, "start-"+key, grant); e != nil {
				t.Fatal("branch", e)
			}
			mr, e := service.Change(ctx, project, who, submit, "mr-"+key, grant)
			if e != nil {
				t.Fatal("submit", e)
			}
			provider.observed = mr
			for j := range 2 {
				if e := service.Poll(ctx); e != nil {
					t.Fatal("drive", e)
				}
				progress := read(who, grant, key)
				if len(progress.Runs) != 2 || progress.Runs[j].Run == "" || progress.Runs[j].Run == running.Runs[j].Run {
					t.Fatal("repair checks")
				}
				succeed(progress.Runs[j].Run)
			}
			provider.merged = &domain.TaskMerge{MR: n, Head: mr.Head, Commit: fmt.Sprintf("%040x", n+100), MergedAt: time.Now().UTC().Truncate(time.Millisecond)}
			for range 2 {
				if e := service.Poll(ctx); e != nil {
					t.Fatal("observe merge", e)
				}
			}
			result := read(who, grant, key)
			if result.Merge == nil || result.Merge.MR != n {
				t.Fatal("unconfirmed repair")
			}
			return result
		}
		candidate := merge(original, actor, permit, 25)
		planAt := uint64(5)
		for i := range 3 {
			who, grant := actor, runadmission.TaskAuthorization(permit)
			if i > 0 {
				who, grant = fixer, asFixer
			}
			request := domain.TaskTestCommand{Action: "REQUEST", ID: candidate.ID, Requirement: "address", Revision: 1, Commit: candidate.Merge.Commit, Reviewer: peer.Owner, Note: "Check address"}
			if _, e := service.Test(ctx, project, who, request, "qa-"+candidate.ID, grant); e != nil {
				t.Fatal("request repair check", e)
			}
			verdict := request
			verdict.Expected, verdict.Action, verdict.Severity, verdict.Note = 1, "RETURN", "MAJOR", "Missing alternate address"
			if i == 2 {
				verdict.Action, verdict.Severity, verdict.Note = "PASS", "", "Both work"
			}
			if _, e := service.Test(ctx, project, another, verdict, "issue-"+candidate.ID, asPeer); e != nil {
				t.Fatal("verdict", e)
			}
			if i == 2 {
				break
			}
			request.Expected = 2
			if _, e := service.Test(ctx, project, who, request, "bypass-"+candidate.ID, grant); !errors.Is(e, domain.ErrFlowConflict) {
				t.Fatal("retested defective SHA", e)
			}
			if g := gate(); g.OpenDefects != 1 || g.Status != "BLOCKED" {
				t.Fatal(g)
			}
			origin := read(actor, permit, original.ID)
			if origin.Defect == nil || origin.Defect.Status != "OPEN" || origin.Defect.Round != uint64(i) || origin.Defect.ID != original.ID {
				t.Fatal("lost open defect", origin.Defect)
			}
			fix := domain.DevelopmentCommand{Action: "CREATE", Title: "Repair address", PlanVersion: &planAt, Requirement: "address", RequirementVersion: 1, FixFor: candidate.ID, FailedCommit: candidate.Merge.Commit, ReturnVersion: 2}
			if i == 0 {
				fix.Assignee = peer.Owner
				if _, e := service.Change(ctx, project, actor, fix, "self-fix", permit); e == nil {
					t.Fatal("tester fixing own failure")
				}
				fix.Assignee = developer.Owner
				if _, e := service.Change(ctx, project, actor, fix, "revoked", denied); !errors.Is(e, port.ErrPermissionDenied) {
					t.Fatal("run access", e)
				}
			}
			outcomes := make(chan error, 2)
			for _, key := range []string{"claim-", "other-"} {
				go func() { _, e := service.Change(ctx, project, who, fix, key+fix.FixFor, grant); outcomes <- e }()
			}
			one, two := <-outcomes, <-outcomes
			if !(one == nil && errors.Is(two, domain.ErrFlowConflict) || two == nil && errors.Is(one, domain.ErrFlowConflict)) {
				t.Fatal("duplicate fix", one, two)
			}
			prefix := "claim-"
			next, e := service.Change(ctx, project, who, fix, prefix+fix.FixFor, grant)
			if errors.Is(e, domain.ErrFlowConflict) {
				next, e = service.Change(ctx, project, who, fix, "other-"+fix.FixFor, grant)
			}
			if e != nil || next.Repair.ID != original.ID || next.Owner != developer.Owner || next.Repair.Round != uint64(i+1) {
				t.Fatal("repair replay", e)
			}
			if page, e := service.Tests(ctx, project, another, original.ID, asPeer); e != nil || page.Items[0].Defect.Status != "FIXING" || page.Items[0].Defect.Task != "" {
				t.Fatal("exposed unsubmitted repair", e)
			}
			if p, e := service.Read(ctx, project, fixer, "", asFixer); e != nil || len(p.Items) != i+1 || p.Items[0].Repair.Note != "" || p.Items[0].Defect.ID != original.ID {
				t.Fatal("defect list scope", e)
			}
			if v := read(fixer, asFixer, next.ID); v.Repair.Note != verdict.Note {
				t.Fatal("lost reproduction details")
			}
			candidate = merge(next, fixer, asFixer, uint64(26+i))
			if origin := read(actor, permit, original.ID); origin.Defect.Status != "READY" || origin.TestStatus != "DEFECT" {
				t.Fatal("closed on merge")
			}
		}
		service = withQA()
		if p, e := service.Tests(ctx, project, another, original.ID, asPeer); e != nil || p.Items[0].Defect.Status != "CLOSED" || p.Items[0].Defect.MR != 27 || p.Items[0].TestStatus != "DEFECT" {
			t.Fatal("closure after restart", e)
		}
		if v := read(actor, permit, original.ID); v.Defect.Status != "CLOSED" || v.Defect.Task != "" {
			t.Fatal("unexpected access to second repair", v.Defect)
		}

		if g := gate(); g.OpenDefects != 0 || g.Passed < 2 {
			t.Fatal(g)
		}
		req.Expected = &v1
		req.Title, req.Criteria = "Address updated", "New criteria"
		if _, e := ledger.Requirement(ctx, "", project, "address", 0, actor, &req, "next-revision", permit); e != nil {
			t.Fatal("new revision", e)
		}
		if g := gate(); g.Status != "STALE" || g.Total != 0 || g.Revision != 2 {
			t.Fatal(g)
		}
		if link := tasks.TaskForRun(ctx, project, actor, invoked.Run, invoked.Pipeline, invoked.Check.Input, permit); link == nil ||
			link.Requirement == nil || link.Requirement.ID != "address" || link.Requirement.Title != "Address" ||
			link.Requirement.Version != 1 || link.Requirement.LatestVersion != 2 {
			t.Fatal("run followed a replacement requirement instead of its frozen version", link)
		}
		if v := read(actor, permit, original.ID); v.Defect.Status != "STALE" || v.RequirementTitle != "Address" || v.RequirementVersion != 1 || v.LatestRequirementVersion != 2 {
			t.Fatal("repair lost its original requirement")
		}
		if p, e := qa.Tests(ctx, project, another, review.ID, asPeer); e != nil || p.Items[0].TestStatus != "STALE" || p.Items[0].RequirementTitle != "Address" || p.Items[0].LatestRequirementVersion != 2 || p.Items[0].Tests.Criteria != "check address" || len(p.Items[0].Tests.Events) != 4 {
			t.Fatal("QA followed another requirement revision", e)
		}

	})

	// The two subscriptions consume the same run journal but have separate
	// inboxes. Only the Jira subscription can claim the external transition.
	principal := port.JiraPrincipal{Tenant: tenant, Project: project, Member: "user-one"}
	cipher := []byte(strings.Repeat("x", 64))
	bindingKey := domain.ContentDigest([]byte("installed"))
	replace := func(seq uint64, b []byte, action string) error {
		return repository.ReplaceJiraGrant(ctx, principal, bindingKey, seq, b, action, "user-one", "decision")
	}
	if err := replace(0, cipher, "AUTHORIZE"); err != nil {
		t.Fatal(err)
	}
	if err := replace(0, cipher, "AUTHORIZE"); !errors.Is(err, domain.ErrJiraChanged) {
		t.Fatal("raced grant", err)
	}
	other := principal
	other.Member = ""
	if v, b, err := repository.JiraGrant(ctx, other, bindingKey); err != nil || v != 0 || b != nil {
		t.Fatal("team read personal grant", err)
	}
	if err := replace(1, nil, "DISCONNECT"); err != nil {
		t.Fatal(err)
	}
	if v, b, err := repository.JiraGrant(ctx, principal, bindingKey); err != nil || v != 2 || b != nil {
		t.Fatal("grant not cleared", err)
	}
	if err := replace(1, cipher, "EXCHANGE_CONFIRMED"); !errors.Is(err, domain.ErrJiraChanged) {
		t.Fatal("disconnect lost", err)
	}
	if err := replace(2, cipher, "UNSUPPORTED"); err == nil {
		t.Fatal("write without valid audit")
	}
	if v, b, err := repository.JiraGrant(ctx, principal, bindingKey); err != nil || v != 2 || b != nil {
		t.Fatal("unaudited write", err)
	}
	jira := &jiraFixture{issue: domain.JiraIssue{Summary: "Fix billing", Description: "Update thresholds", Revision: domain.TicketRevision{Connection: bindingKey, Grant: domain.ContentDigest([]byte("grant")), ProjectID: "42", ID: "123", Key: "TEST-1", StatusID: "1", Status: "Open", Updated: time.Now().UTC().Truncate(time.Millisecond)}}}
	jira.issue.Revision.Digest = jira.issue.Digest()
	ledger.Jira = jira
	read := authorize(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
	allow := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		return authorize(a, k, id), nil
	}
	denyAdmin := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if a == iamv1.ActionDevOpsReleaseActivate {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		return allow(a, k, id)
	}
	if _, err := ledger.JiraAccess(ctx, project, read, port.JiraAccountCommand{Action: "ISSUE", Team: true, IssueKey: "TEST-1"}, denyAdmin); err == nil {
		t.Fatal("team access without management authority")
	}
	snapshot, err := ledger.JiraAccess(ctx, project, read, port.JiraAccountCommand{Action: "ISSUE", IssueKey: "TEST-1"}, denyAdmin)
	if err != nil || snapshot.Issue == nil || *snapshot.Issue != jira.issue {
		t.Fatal("personal preview", err)
	}
	cmd := domain.RequirementCommand{Action: "SAVE", Expected: &zero, Title: jira.issue.Summary, Design: jira.issue.Description, Changes: []domain.RequirementChange{}, Risk: "LOW", Release: "spring", PlannedAt: time.Now().UTC().Truncate(time.Second), Criteria: "Verify amounts", Jira: jira.issue.Revision}
	syncReq := func() (mainline.RequirementView, error) {
		return ledger.Requirement(ctx, "", project, "sync", 0, read, &cmd, "import-jira", allow)
	}
	cmd.Title = "foreign"
	if _, err := syncReq(); !errors.Is(err, domain.ErrJiraChanged) {
		t.Fatal("different content", err)
	}
	cmd.Title = jira.issue.Summary
	synced, err := syncReq()
	if err != nil || synced.State != "DRAFT" || synced.Jira != cmd.Jira {
		t.Fatal("sync draft", err)
	}
	pull := domain.WorkflowNode{Kind: "JIRA_SYNC", KindVersion: 1, Stage: "pull", Name: "Read", Direction: "PULL", ID: "ticket", Needs: []string{}}
	move := domain.WorkflowNode{Kind: "JIRA_TRANSITION", KindVersion: 1, Stage: "write", Name: "Advance", TargetStatus: "Done", ID: "done", Needs: []string{"check"}}
	graph := domain.WorkflowGraph{Stages: []domain.WorkflowStage{{ID: "pull", Name: "Issue"}, {ID: "verify", Name: "Verify"}, {ID: "write", Name: "Update"}}, Nodes: []domain.WorkflowNode{pull, {Kind: "PIPELINE", KindVersion: 1, Stage: "verify", Name: "Checks", Mode: "INVOKE", Pipeline: pipeline, Revision: &pinned, ID: "check", Needs: []string{"ticket"}}, move}}
	activateTicket := func(key string, graph domain.WorkflowGraph) domain.WorkflowDefinition {
		saved := save("define-"+key, domain.WorkflowCommand{Action: "SAVE", Name: key, Subject: "REQUIREMENT", Expected: &zero, Graph: &graph})
		return save("enable-"+key, domain.WorkflowCommand{Action: "ACTIVATE", ID: saved.ID, Expected: &saved.Revision, Digest: saved.Digest})
	}
	d := activateTicket("jira-mr", graph)
	js := sub
	js.Workflow, js.Digest = d.ID, d.Digest
	js.IssueKey, js.IssueID, js.StatusID = "TEST-1", "123", "1"
	reader = workflowSource{strings.Repeat("4", 40)}
	next := func(w runadmission.WorkflowSubscription) domain.WorkflowInstance {
		items, err := admission.PollJiraWorkflow(ctx, jira, reader, w)
		if err != nil || len(items) != 1 {
			t.Fatalf("ticket poll %s got %d, %v", w.Workflow, len(items), err)
		}
		i, err := admission.WorkflowInstance(ctx, tenant, project, items[0].Start.ID)
		if err != nil || !reflect.DeepEqual(i, items[0]) {
			t.Fatal("ticket replay", err)
		}
		return i
	}
	started := next(js)
	if len(started.Events) != 2 || started.Events[0].Snapshot != jira.issue || started.Steps["check"].State != "RUNNING" || started.Steps["done"].State != "WAITING" || jira.writes != 0 {
		t.Fatal("early transition")
	}
	succeed(started.Steps["check"].Run)
	if _, err := admission.PollGitLabWorkflow(ctx, reader, js); err == nil {
		t.Fatal("ticket consumed by gitlab")
	}
	done := next(js)
	if done.State != "SUCCEEDED" || len(done.Events) != 5 || done.Events[3].Kind != domain.WorkflowClaimed || done.Events[4].Receipt.StatusID != "2" || jira.writes != 1 {
		t.Fatal("transition did not follow pipeline", done.Steps)
	}
	t.Run("Jira execution discloses only workflow receipts", func(t *testing.T) {
		run := done.Steps["check"].Run
		if call := sharedCalls(t, "", "")[run]; call.Playback == nil || call.Node != "check" || call.Instance != done.Start.ID {
			t.Fatal("shared pipeline lost the Jira execution")
		}
		if call := sharedCalls(t, iamv1.ActionDevOpsRequirementRead, project)[run]; call.Run != run || call.Playback != nil {
			t.Fatal("Jira playback escaped requirement permission")
		}
		checked := readCheck(t, run)
		parent := ledger.WorkflowForRun(ctx, checked, actorRead, allowOrigin)
		if parent == nil || parent.Instance != done.Start.ID || parent.Node != "check" {
			t.Fatal("Jira invocation without a task lost its caller")
		}
		if ledger.WorkflowForRun(ctx, checked, actorRead, func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if action == iamv1.ActionDevOpsRequirementRead {
				return port.Authorization{}, port.ErrActionDenied
			}
			return authorize(action, kind, id), nil
		}) != nil {
			t.Fatal("Jira parent leaked without requirement permission")
		}
		key := mainline.WorkflowSelection{Instance: done.Start.ID}
		detail, err := readHistory(key, "")
		if err != nil || len(detail.Items) != 1 || detail.Items[0].Origin != "JIRA" || detail.Playback == nil || detail.Playback.TaskCandidate != "" || len(detail.Playback.Events) != 5 ||
			detail.Playback.Events[3].Kind != domain.WorkflowClaimed || detail.Playback.Events[4].Kind != domain.WorkflowTransitioned {
			t.Fatal("ticket history without a task", err)
		}
		raw, err := json.Marshal(detail)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"TEST-1", `"ticket":`, `"receipt":`, `"move":`, `"snapshot":`, `"sourceEventId":`, `"sourceConnectionId":`} {
			if strings.Contains(string(raw), s) {
				t.Fatal("leaked Jira or source data", s)
			}
		}
		if _, err := readHistory(key, iamv1.ActionDevOpsRequirementRead); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatal("read ticket without requirement access", err)
		}
		rows, err := readHistory(mainline.WorkflowSelection{Workflow: d.ID, Revision: d.Revision}, iamv1.ActionDevOpsRequirementRead)
		if err != nil || len(rows.Items) != 0 {
			t.Fatal("leaked ticket summary", err)
		}
	})
	if items, err := admission.PollJiraWorkflow(ctx, jira, reader, js); err != nil || len(items) != 0 || jira.writes != 1 {
		t.Fatal("duplicate claimed")
	}
	if replay, err := syncReq(); err != nil || replay.Version != 1 || replay.Jira != cmd.Jira {
		t.Fatal("committed import changed", err)
	}
	jira.reset()
	stale := next(js)
	succeed(stale.Steps["check"].Run)
	jira.issue.Revision.StatusID = "3"
	jira.issue.Revision.Digest = jira.issue.Digest()
	if i := next(js); i.State != "FAILED" || i.Steps["done"].Reason != "CHANGE_SUPERSEDED" || jira.writes != 1 {
		t.Fatal("status changed during build")
	}
	jira.reset()
	move.Needs = []string{"ticket"}
	d = activateTicket("jira-alone", domain.WorkflowGraph{Stages: []domain.WorkflowStage{graph.Stages[0], graph.Stages[2]}, Nodes: []domain.WorkflowNode{pull, move}})
	js.Source, js.Repository, js.Branch = "", "", ""
	js.Workflow, js.Digest = d.ID, d.Digest
	jira.unknown = true
	if i := next(js); i.State != "FAILED" || i.Steps["done"].Reason != "VERIFY_JIRA" || jira.writes != 2 || len(i.Start.Targets) != 0 {
		t.Fatal("ambiguous non-CI flow", i.Steps)
	}
	only, err := readHistory(mainline.WorkflowSelection{Workflow: d.ID, Revision: d.Revision}, iamv1.ActionDevOpsRunRead)
	if err != nil || len(only.Items) != 1 || only.Items[0].Binding != "" || only.Items[0].MR != 0 || only.Items[0].State != "FAILED" {
		t.Fatal("workflow without a pipeline", err)
	}
	item, err := readHistory(mainline.WorkflowSelection{Instance: only.Items[0].ID}, "")
	if err != nil || item.Playback == nil || len(item.Playback.Events) != 3 || item.Playback.Events[2].Kind != domain.WorkflowUnconfirmed {
		t.Fatal("missing unconfirmed transition", err)
	}
	if out, err := admission.PollJiraWorkflow(ctx, jira, nil, js); err != nil || len(out) != 0 || jira.writes != 2 {
		t.Fatal("retried ambiguous transition", err)
	}
}

type jiraFixture struct {
	issue   domain.JiraIssue
	writes  int
	unknown bool
}

func (f *jiraFixture) reset() {
	f.issue.Revision.Updated = f.issue.Revision.Updated.Add(time.Minute)
	f.issue.Revision.StatusID, f.issue.Revision.Status = "1", "Open"
	f.issue.Revision.Digest = f.issue.Digest()
}
func (f *jiraFixture) Account(context.Context, port.JiraPrincipal, port.Authorization, port.JiraAccountCommand) (port.JiraAccount, error) {
	return port.JiraAccount{}, domain.ErrJiraDenied
}
func (f *jiraFixture) Issue(_ context.Context, p port.JiraPrincipal, key string, moves bool) (domain.JiraIssue, []domain.JiraMove, error) {
	if p.Tenant != "tenant-workflow" || p.Project != "example" || p.Member != "" && p.Member != "user-one" || key != f.issue.Revision.Key || moves != (p.Member == "") {
		return domain.JiraIssue{}, nil, domain.ErrJiraDenied
	}
	var choices []domain.JiraMove
	if moves {
		choices = []domain.JiraMove{{ID: "31", Name: "Resolve", Target: "Done", TargetID: "2"}}
	}
	return f.issue, choices, nil
}
func (f *jiraFixture) Transition(_ context.Context, p port.JiraPrincipal, before domain.TicketRevision, m domain.JiraMove) (domain.JiraIssue, error) {
	f.writes++
	if p.Member != "" || m.ID != "31" || before != f.issue.Revision {
		return domain.JiraIssue{}, domain.ErrJiraChanged
	}
	if f.unknown {
		return domain.JiraIssue{}, domain.ErrJiraUncertain
	}
	f.issue.Revision.StatusID, f.issue.Revision.Status = m.TargetID, m.Target
	f.issue.Revision.Digest = f.issue.Digest()
	return f.issue, nil
}

type integrationProbe domain.MergeObservation

func (o integrationProbe) ObserveMerge(context.Context, domain.MergeProbe) (domain.MergeObservation, error) {
	return domain.MergeObservation(o), nil
}

func graphFixtureExec(t *testing.T, ctx context.Context, admin *pgx.Conn, query string, args ...any) {
	t.Helper()
	tag, e := admin.Exec(ctx, query, args...)
	if e != nil || tag.RowsAffected() != 1 {
		t.Fatalf("prepare isolated graph fixture: %v rows=%d", e, tag.RowsAffected())
	}
}

func goCheckGraph(serial bool) devopsv1.VerificationGraph {
	tasks := devopsv1.SourceTaskVersions()
	graph := devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{{Task: tasks[0], Needs: []string{}}, {Task: tasks[1], Needs: []string{}}}}
	if serial {
		graph.Nodes[0].Needs = []string{tasks[1].ID}
	}
	graph.MergeCandidate = serial
	return graph
}

func seedGraphRevision(t *testing.T, ctx context.Context, admin *pgx.Conn, pipeline devopsv1.Pipeline, revision devopsv1.PipelineRevision, number uint64, graph devopsv1.VerificationGraph) (devopsv1.Pipeline, devopsv1.PipelineRevision) {
	t.Helper()
	var err error
	r := revision
	r.Revision = number
	r.Spec.VerificationGraph = &graph
	r.Spec.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	r.ContentDigest = devopsv1.PipelineRevisionSpecDigest(r.Spec)
	r.ID, err = devopsv1.PipelineRevisionID(r.Scope, r.PipelineID, r.Revision, r.ContentDigest)
	if err != nil {
		t.Fatal(err)
	}
	p := pipeline
	p.ActiveRevision = &devopsv1.PipelineRevisionReference{ID: r.ID, Revision: r.Revision, ContentDigest: r.ContentDigest}
	graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.pipeline_revisions (tenant_id,id,pipeline_id,project_id,repository_binding_id,repository_binding_digest,revision,content_digest,activated_at,document)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, r.Scope.TenantID, r.ID, r.PipelineID, r.ProjectID, r.Spec.RepositoryBindingID, r.Spec.RepositoryBindingDigest, r.Revision, r.ContentDigest, r.ActivatedAt, r)

	return p, r
}

// The scheduling tests start from queued runs with prepared evidence.
// The process gates exercise activation and admission through the API.
func prepareGraphRuns(t *testing.T, ctx context.Context, admin *pgx.Conn,
	tenant devopsv1.TenantID, pipelineID, sourceRun devopsv1.ResourceID) (domain.PoolWorkload, func(devopsv1.VerificationGraph) devopsv1.PipelineRun) {
	t.Helper()
	var pipeline devopsv1.Pipeline
	var revision devopsv1.PipelineRevision
	var event devopsv1.SourceEvent
	var pool domain.PoolWorkload
	var original string
	err := admin.QueryRow(ctx, `SELECT p.document,r.document,s.document,a.executor_id,c.tenant_id,c.connection_id,c.principal,b.pool_id,c.public_key
		FROM delivery.executor_assignments a
		JOIN delivery.pipelines p ON p.tenant_id=a.tenant_id AND p.id=a.pipeline_id
		JOIN delivery.pipeline_revisions r ON r.tenant_id=p.tenant_id AND r.pipeline_id=p.id AND r.content_digest=a.revision_digest
		JOIN delivery.source_events s ON s.tenant_id=r.tenant_id AND s.repository_binding_id=r.repository_binding_id
		 AND s.repository_binding_digest=r.repository_binding_digest AND s.received_at>=r.activated_at
		JOIN delivery.executor_registrations e ON e.tenant_id=a.tenant_id AND e.executor_id=a.executor_id
		JOIN delivery.executor_capacity c ON c.tenant_id=e.tenant_id AND c.connection_id=e.connection_id AND c.principal=e.principal
		JOIN delivery.executor_pools b ON b.tenant_id=c.tenant_id AND b.connection_id=c.connection_id AND b.principal=c.principal
		WHERE a.tenant_id=$1 AND a.pipeline_id=$2 AND a.version=1
		 AND ($3::text='' OR EXISTS (SELECT FROM delivery.pipeline_runs v WHERE v.tenant_id=s.tenant_id AND v.id=$3
		      AND v.source_event_id=s.id AND v.pipeline_revision_id=r.id))
		 ORDER BY s.received_at,s.id LIMIT 1`, tenant, pipelineID, sourceRun).Scan(
		&pipeline, &revision, &event, &original, &pool.Tenant, &pool.Connection, &pool.Owner, &pool.Pool, &pool.Signer)
	if err != nil {
		t.Fatal("read existing signed pool and source", err)
	}
	sequence := 100
	configured := map[string]bool{}
	start := func(graph devopsv1.VerificationGraph) devopsv1.PipelineRun {
		t.Helper()
		sequence++
		p, r := seedGraphRevision(t, ctx, admin, pipeline, revision, uint64(sequence), graph)
		run, e := domain.NewPipelineRun(event, p, r)
		if e != nil {
			t.Fatal("admit graph", e)
		}
		// The process lane starts from a queued run. Only the repository-
		// only tests synthesize a completed FETCH with no filesystem.
		if sourceRun == "" && !graph.MergeCandidate {
			for _, state := range []devopsv1.PipelineRunState{devopsv1.PipelineRunFetching, devopsv1.PipelineRunVerifying} {
				run, e = domain.AdvancePipelineRun(run, state, "", run.UpdatedAt.Add(time.Microsecond))
				if e != nil {
					t.Fatal(e)
				}
			}
		}
		if !configured[r.ContentDigest] {
			graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.mainline_enrollments(tenant_id,pipeline_id,revision_digest,document,decision_id)
			SELECT tenant_id,pipeline_id,$4,jsonb_set(document,'{destination,revisionDigest}',to_jsonb($4::text)),decision_id
			FROM delivery.mainline_enrollments WHERE tenant_id=$1 AND pipeline_id=$2 AND revision_digest=$3`, tenant, pipelineID, revision.ContentDigest, r.ContentDigest)
			slot := fmt.Sprintf("node-%d", sequence)
			graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.delivery_executors(tenant_id,id,connection_id,principal,profile,decision_id,seen_at,ready_for)
			SELECT tenant_id,$3,connection_id,principal,jsonb_set(profile,'{id}',to_jsonb($3::text)),decision_id,seen_at,''
			FROM delivery.delivery_executors WHERE tenant_id=$1 AND id=$2`, tenant, original, slot)
			graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.executor_registrations(tenant_id,connection_id,principal,executor_id,document,decision_id,request_id)
			SELECT tenant_id,connection_id,principal,$3,jsonb_set(jsonb_set(document,'{id}',to_jsonb($3::text)),'{repository}',to_jsonb('team/'||$3::text)),decision_id,request_id
			FROM delivery.executor_registrations WHERE tenant_id=$1 AND executor_id=$2`, tenant, original, slot)
			graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.executor_assignments(tenant_id,executor_id,pipeline_id,revision_digest,version,paused,document,decision_id,request_id)
			SELECT tenant_id,$3,pipeline_id,$4,version,paused,jsonb_set(jsonb_set(document,'{command,executorId}',to_jsonb($3::text)),
			   '{command,revisionDigest}',to_jsonb($4::text)),decision_id,request_id
			FROM delivery.executor_assignments WHERE tenant_id=$1 AND executor_id=$2 AND version=1`, tenant, original, slot, r.ContentDigest)
			configured[r.ContentDigest] = true
		}
		input := run.Input
		graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.audit_operations (tenant_id,id,operation_kind,target_kind,target_id,created_at)
			VALUES($1,$2,'PIPELINE_RUN_CREATION','PIPELINE_RUN',$2,$3)`, tenant, run.ID, run.CreatedAt)
		graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.pipeline_runs(tenant_id,id,input_digest,source_event_id,source_event_digest,pipeline_id,project_id,
			pipeline_revision_id,pipeline_revision_digest,repository_binding_id,repository_binding_digest,creation_operation_id,
			state,stage,resource_version,created_at,updated_at,document,reason)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$2,$16,$17,$12,$13,$14,$15,NULLIF($18,''))`,
			tenant, run.ID, run.InputDigest, input.SourceEventID, input.SourceEventDigest, r.PipelineID, r.ProjectID, r.ID, r.ContentDigest,
			input.RepositoryBindingID, input.RepositoryBindingDigest, run.Status.ResourceVersion, run.CreatedAt, run.UpdatedAt, run,
			run.Status.State, run.Status.Stage, run.Status.Reason)
		if sourceRun == "" && !graph.MergeCandidate {
			graphFixtureExec(t, ctx, admin, `INSERT INTO delivery.source_archives(tenant_id,run_id,command_id,input_digest,archive_digest,archive_bytes,expanded_bytes,
			path_count,head_commit,trusted_base_commit,media_type,created_at)
			VALUES ($1,$2,$3,$4,$5,1024,4096,2,$6,$7,$8,$9)`, tenant, run.ID, string(run.ID)+":fetch:1", run.InputDigest,
				domain.ContentDigest([]byte(run.ID)), input.Change.HeadCommit, input.Change.TrustedBaseCommit, sourcearchive.MediaType, run.UpdatedAt)
		}
		return run
	}
	return pool, start
}

// Enroll the sequential fixture before its first claim. The coordinator
// still chooses its own tenant, attempt and frozen runner set.
func enrollSequentialPool(t *testing.T, ctx context.Context, api *devopspostgres.ControlPlaneRepository, admin *pgx.Conn, run devopsv1.PipelineRun) {
	t.Helper()
	tenant := run.Scope.TenantID
	var connection devopsv1.SourceConnection
	var repo devopsv1.RepositoryBinding
	if err := admin.QueryRow(ctx, `SELECT c.document,b.document FROM delivery.repository_bindings b JOIN delivery.source_connections c
        ON c.tenant_id=b.tenant_id AND c.id=b.source_connection_id WHERE b.tenant_id=$1 AND b.id=$2`, tenant, run.Input.RepositoryBindingID).Scan(&connection, &repo); err != nil {
		t.Fatal(err)
	}
	binding := repo.Spec
	scope := devopsv1.ResourceScope{TenantID: tenant}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	connect, line := binding.SourceConnectionID, run.PipelineID
	observe := authForTenant(tenant, iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, connect)
	access := authForTenant(tenant, iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, line)
	ledger := mainline.Ledger{Store: api}
	h := domain.ExecutorHeartbeat{Profile: domain.ExecutorProfile{ID: "origin-slot", Scope: scope, PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Source: connection.Spec, Binding: binding, RegistryPin: domain.ContentDigest([]byte("registry")), Repository: "team/orders", Target: domain.DeliveryTarget{Application: "orders", Deployment: "live", Component: "api", Generation: 1, Version: 3}}}
	offer := domain.CapacityObservation{Capacity: domain.Capacity{Scope: scope, Connection: connect, PublicKey: h.Profile.PublicKey, Source: connection.Spec, RegistryPin: h.Profile.RegistryPin, ArtifactRepositories: []string{"team/orders"}, Repositories: []devopsv1.RepositoryBindingSpec{binding}, Hosting: true}, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
	offer.Signature = hex.EncodeToString(ed25519.Sign(key, offer.SigningBytes()))
	catalog, err := ledger.Capacities(ctx, observe, connect, &offer)
	if err != nil {
		t.Fatal("capacity", err)
	}
	policy := domain.PoolPolicy{ID: "commerce", Parallelism: 1, Version: 1}
	if err = ledger.ConfigurePool(ctx, observe, connect, policy); err != nil {
		t.Fatal("pool", err)
	}
	grant := domain.Registration{PoolID: policy.ID, PoolVersion: policy.Version, CapacityDigest: catalog.Digest, Executor: h.Profile.ID, RepositoryID: binding.ExternalRepositoryID, Authorized: true, Repository: h.Profile.Repository, Target: h.Profile.Target}
	if _, err = ledger.Register(ctx, observe, connect, grant); err != nil {
		t.Fatal("registration", err)
	}
	h.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
	h.Signature = hex.EncodeToString(ed25519.Sign(key, h.SigningBytes()))
	x, err := ledger.Observe(ctx, observe, connect, h)
	if err != nil {
		t.Fatal("heartbeat", err)
	}
	if _, err = ledger.Assign(ctx, access, line, domain.ExecutorCommand{ExecutorID: x.Profile.ID, ProfileDigest: x.Digest, Revision: run.Input.PipelineRevisionDigest, Package: "./cmd/api", Deploy: true}); err != nil {
		t.Fatal("assign", err)
	}

	roster := devopsv1.PoolRunnerPrefix(tenant) + strings.Repeat("c", 64)
	graphFixtureExec(t, ctx, admin, `UPDATE delivery.executor_pools SET runner_set=$4,min_nodes=1
        WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3`, tenant, connect, observe.Subject, roster)
}

func signedSequentialReceipt(t *testing.T, c buildexecution.Command, result devopsbuildv1.Conclusion) *devopsbuildv1.Receipt {
	t.Helper()
	q := buildRequest(t, c)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	id, err := devopsbuildv1.ExecutionID(q)
	if err != nil {
		t.Fatal(err)
	}
	r := *buildReceipt(c, result)
	r.ExecutorID = strings.Split(q.RunnerSet, ",")[0]
	r.ContentDigest = devopsbuildv1.DigestReceipt(r)
	proof := devopsbuildv1.Completion{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind, ExecutionID: id, FencingToken: 1, Receipt: r}
	msg, err := devopsbuildv1.CompletionSigningBytes(q, proof)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := devopsbuildv1.AttestReceipt(q, r, 1, der, ed25519.Sign(key, msg))
	if err != nil {
		t.Fatal(err)
	}
	return &signed
}

func assertDurableVerification(
	t *testing.T, ctx context.Context, admin *pgx.Conn, api *devopspostgres.ControlPlaneRepository,
	worker *devopspostgres.BuildExecutionRepository, reporter *devopspostgres.CheckReportingRepository,
	pipelineID devopsv1.ResourceID, seedSequential func() devopsv1.PipelineRun, fetcher *devopspostgres.SourceAcquisitionRepository,
) {
	t.Helper()
	const tenant devopsv1.TenantID = "tenant-one"
	pool, admit := prepareGraphRuns(t, ctx, admin, tenant, pipelineID, "")
	start := func(serial bool) buildexecution.Command {
		run := admit(goCheckGraph(serial))
		if serial {
			cmd := claimExpectedSourceFetch(t, ctx, fetcher, run.ID)
			receipt := sourceArchiveReceipt(cmd)
			complete := sourceacquisition.Completion{Command: cmd, State: devopsv1.PipelineRunVerifying, Receipt: receipt}
			if _, err := fetcher.Complete(ctx, complete); err == nil {
				t.Fatal("trial accepted an ordinary MR archive")
			}
			receipt.MergeBase = strings.Repeat("c", len(receipt.HeadCommit))
			ready, err := fetcher.Complete(ctx, complete)
			if err != nil || !ready.MergeTrial.Equal(complete.Trial()) {
				t.Fatal("trial fetch completion", err)
			}
		}
		build := claimExpectedBuild(t, ctx, worker, run.ID, runlifecycle.ClaimExecute)
		measured := readCheckTiming(t, ctx, mainline.Ledger{Store: api}, build.Lease.Run)
		if measured.Execution == nil || measured.Execution.Revision != build.Revision.Revision ||
			measured.Execution.RevisionDigest != run.Input.PipelineRevisionDigest ||
			measured.Execution.Checkout != devopsv1.ResolveCheckout(serial) ||
			!reflect.DeepEqual(measured.Execution.Graph, *build.Revision.Spec.VerificationGraph) {
			t.Fatal("missing frozen graph before any node is reserved")
		}
		if !serial {
			// prepareGraphRuns creates these archives directly with no FETCH command.
			for _, step := range measured.Tasks {
				if step.Checkout != nil || step.Snapshot != nil {
					t.Fatal("attributed an archive without a matching completed command")
				}
			}
			return build
		}
		if len(measured.Tasks) < 1 || measured.Tasks[0].Checkout == nil || *measured.Tasks[0].Checkout != devopsv1.ResolveCheckout(true) {
			t.Fatal("checkout mode does not match activated plan")
		}
		if got := measured.Tasks[0].Snapshot; got == nil || got.ArchiveDigest != build.Archive.ArchiveDigest || got.MergeBase != build.Archive.MergeBase ||
			got.HeadCommit != build.Archive.HeadCommit || got.TrustedBaseCommit != build.Archive.TrustedBaseCommit || got.ArchiveBytes != build.Archive.ArchiveBytes ||
			got.ExpandedBytes != build.Archive.ExpandedBytes || got.PathCount != build.Archive.PathCount {
			t.Fatal("checkout does not identify the snapshot supplied to the build")
		}
		if build.Lease.Run.MergeTrial == nil || build.Lease.Run.MergeTrial.MergeBase != build.Archive.MergeBase {
			t.Fatal("claim lost trial evidence")
		}
		forged := build
		forged.Archive.ArchiveDigest = domain.ContentDigest([]byte("head"))
		if buildexecution.ValidateCommand(forged) == nil {
			t.Fatal("trial accepted another archive")
		}
		return build
	}
	prefix := devopsv1.PoolRunnerPrefix(tenant)
	roster := prefix + strings.Repeat("a", 64) + "," + prefix + strings.Repeat("b", 64) + "," + prefix + strings.Repeat("c", 64)
	resize := func(slots int) {
		graphFixtureExec(t, ctx, admin, `UPDATE delivery.executor_pools SET runner_set=$4,min_nodes=1,parallelism=$5,paused=false
			WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3`, tenant, pool.Connection, pool.Owner, roster, slots)
	}
	resize(2)
	graphFixtureExec(t, ctx, admin, `UPDATE delivery.executor_capacity SET seen_at=clock_timestamp() WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3`, tenant, pool.Connection, pool.Owner)
	poolID, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Truncate(time.Microsecond)
	for i, action := range []iamv1.Action{iamv1.ActionDevOpsExecutorPoolClaim, iamv1.ActionDevOpsExecutorPoolReceipt} {
		role, ok := port.WorkloadRole(action)
		if !ok {
			t.Fatal(action)
		}
		binding := iamv1.WorkloadRoleBinding{APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleBinding", ID: iamv1.WorkloadRoleBindingID("wrb-" + strings.Repeat(fmt.Sprint(i+1), 64)), AccountID: iamv1.AccountID(tenant), RoleID: "verify",
			Workload: iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsExecutorPool, ID: poolID},
			Template: iamv1.ServiceRoleTemplateReference{ID: role.Template, Version: role.CurrentVersion(), ContentDigest: domain.ContentDigest([]byte(action))},
			Status:   iamv1.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: stamp, UpdatedAt: stamp}
		if err := api.RecordVerificationGrant(ctx, pool, binding, action); err != nil {
			t.Fatal("install pool binding", err)
		}
	}
	sign := func(c buildexecution.Command, q devopsbuildv1.Request, result devopsbuildv1.Conclusion, fence uint64) (buildexecution.NodeExecution, domain.VerificationAccess) {
		t.Helper()
		pub, key, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		der, e := x509.MarshalPKIXPublicKey(pub)
		if e != nil {
			t.Fatal(e)
		}
		id, e := devopsbuildv1.ExecutionID(q)
		if e != nil {
			t.Fatal(e)
		}
		r := *buildReceipt(c, result)
		r.Node, r.CommandID, r.ExecutorID = q.Node, q.CommandID, strings.Split(roster, ",")[(q.Steps[0].Ordinal-1)%3]
		r.Steps = devopsbuildv1.Steps[devopsbuildv1.StepReceipt]{{Ordinal: q.Steps[0].Ordinal, Kind: q.Steps[0].Kind, Conclusion: devopsbuildv1.StepConclusion(result)}}
		r.ContentDigest = devopsbuildv1.DigestReceipt(r)
		completion := devopsbuildv1.Completion{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.CompletionKind, ExecutionID: id, FencingToken: fence, Receipt: r}
		msg, e := devopsbuildv1.CompletionSigningBytes(q, completion)
		if e != nil {
			t.Fatal(e)
		}
		signed, e := devopsbuildv1.AttestReceipt(q, r, fence, der, ed25519.Sign(key, msg))
		if e != nil {
			t.Fatal(e)
		}
		access := domain.VerificationAccess{Tenant: q.TenantID, Run: q.RunID, Command: q.CommandID, Input: q.InputDigest, Source: q.SourceArchiveDigest, Revision: q.PipelineRevisionDigest,
			Nodes: q.RunnerSet, Runner: r.ExecutorID, Key: domain.ContentDigest(der), Fence: fence, Request: signed.RunnerProof.RequestDigest, Effect: "RECEIPT", Evidence: r.ContentDigest, Nonce: domain.ContentDigest(msg)}
		if result == devopsbuildv1.ConclusionCancelled {
			access.Effect = "CANCELLED"
		}
		return buildexecution.NodeExecution{Request: q, Observation: &devopsbuildv1.Observation{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.ObservationKind, ExecutionID: id, State: devopsbuildv1.ExecutionTerminal, Receipt: &signed}}, access
	}
	approve := func(v domain.VerificationAccess) {
		t.Helper()
		g, e := api.LiveVerification(ctx, v)
		if e != nil || !g.Node || g.Pool != pool {
			t.Fatalf("live permission for %s: %v", v.Command, e)
		}
		if e = api.ApproveVerificationNode(ctx, v, g); e != nil {
			t.Fatalf("approve %s: %v", v.Command, e)
		}
	}
	deny := func(v domain.VerificationAccess) {
		t.Helper()
		if !v.Valid() {
			t.Fatal("invalid negative control")
		}
		if _, e := api.LiveVerification(ctx, v); !errors.Is(e, port.ErrPermissionDenied) {
			t.Fatalf("unexpected live permission: %v", e)
		}
	}
	turn := func(c buildexecution.Command, item *buildexecution.NodeExecution) buildexecution.NodeDecision {
		t.Helper()
		result, e := worker.ReconcileNodes(ctx, c, item)
		if e != nil {
			t.Fatal("reconcile nodes", e)
		}
		return result
	}
	// Two independent connections race the same lease. The loser must see
	// the committed intent, even if neither command has reached the gateway.
	race := func(left, right buildexecution.Command, first, second *buildexecution.NodeExecution) (buildexecution.NodeDecision, buildexecution.NodeDecision) {
		t.Helper()
		type outcome struct {
			d   buildexecution.NodeDecision
			err error
		}
		ch := make(chan outcome, 2)
		goNow := make(chan struct{})
		for i, c := range []buildexecution.Command{left, right} {
			item := []*buildexecution.NodeExecution{first, second}[i]
			go func() { <-goNow; d, e := worker.ReconcileNodes(ctx, c, item); ch <- outcome{d, e} }()
		}
		close(goNow)
		a, b := <-ch, <-ch
		if a.err != nil || b.err != nil {
			t.Fatalf("concurrent turns: %v / %v", a.err, b.err)
		}
		return a.d, b.d
	}
	nodeAttempt := func(c buildexecution.Command) domain.CheckTaskTiming {
		t.Helper()
		m := readCheckTiming(t, ctx, mainline.Ledger{Store: api}, c.Lease.Run)
		for _, w := range m.Tasks {
			if w.Stage == "VERIFY" && w.Attempt == int(c.Lease.Intent.Attempt) {
				return w
			}
		}
		t.Fatal("missing verification attempt")
		return domain.CheckTaskTiming{}
	}
	assertReceipt := func(w domain.CheckTaskTiming, node buildexecution.NodeExecution) {
		t.Helper()
		r := node.Observation.Receipt
		want := domain.CheckNodeReceipt{NodeID: r.Node.NodeID, Task: r.Node.Task, PlanDigest: r.Node.PlanDigest, ToolchainImageDigest: r.ToolchainImageDigest,
			SourceArchiveDigest: r.SourceArchiveDigest, ContentDigest: r.ContentDigest}
		if got := w.NodeReceipts[r.Node.Key()]; got != want {
			t.Fatalf("node receipt does not match the accepted observation for %s", r.Node.Task.ID)
		}
	}
	report := func(c buildexecution.Command, expected devopsbuildv1.Conclusion, test, vet string) {
		t.Helper()
		run, e := worker.Complete(ctx, buildexecution.Completion{Command: c, State: devopsv1.PipelineRunReporting})
		if e != nil || run.Status.State != devopsv1.PipelineRunReporting || !run.MergeTrial.Equal(c.Lease.Run.MergeTrial) {
			t.Fatal("complete joined verification", e)
		}
		command, found, e := reporter.Claim(ctx, "graph-reporter", checkreporting.LeaseDuration)
		if e != nil || !found || command.Join == nil || command.Lease.Run.ID != run.ID || command.Lease.Mode != runlifecycle.ClaimExecute ||
			command.Join.Conclusion != expected || command.Join.CommandID != c.Lease.Intent.CommandID ||
			command.Join.Steps[0].Conclusion != test || command.Join.Steps[1].Conclusion != vet {
			t.Fatal("claim joined evidence for reporting", expected, found, e)
		}
		original := *command.Join
		for _, mutate := range []func(*checkreporting.VerificationJoin){
			func(j *checkreporting.VerificationJoin) { j.Waves = [][]string{{"GO_TEST"}, {"GO_VET"}} },
			func(j *checkreporting.VerificationJoin) {
				j.SourceArchiveDigest = domain.ContentDigest([]byte("unrelated"))
			},
			func(j *checkreporting.VerificationJoin) { j.RunID = "another-run" },
			func(j *checkreporting.VerificationJoin) { j.ContentDigest = j.Steps[1].ReceiptDigest },
		} {
			copy := original
			mutate(&copy)
			changed := command
			changed.Join = &copy
			if e := checkreporting.ValidateCommand(changed); !errors.Is(e, checkreporting.ErrInvalidCommand) {
				t.Fatal("accepted unbound graph proof", e)
			}
		}
		receipt, e := checkreporting.NewReceipt(command, 200+command.Revision.Revision)
		if e != nil || receipt.BuildReceiptDigest != original.ContentDigest {
			t.Fatal("report receipt does not bind join", e)
		}
		state, reason := devopsv1.PipelineRunFailed, devopsv1.PipelineRunReasonVerificationFailed
		if expected == devopsbuildv1.ConclusionPassed {
			state, reason = devopsv1.PipelineRunSucceeded, devopsv1.PipelineRunReasonCompleted
		}
		terminal, e := reporter.Complete(ctx, checkreporting.Completion{Command: command, State: state, Reason: reason, Receipt: &receipt})
		if e != nil || terminal.Status.State != state {
			t.Fatal("complete joined report", e)
		}
		timing := readCheckTiming(t, ctx, mainline.Ledger{Store: api}, terminal)
		last := timing.Tasks[len(timing.Tasks)-1]
		if timing.Execution == nil || !last.ReportConfirmed || last.Stage != "REPORT" {
			t.Fatal("missing confirmed report", state)
		}
	}
	c := start(false)
	planned, e := buildexecution.Schedule(c, nil)
	if e != nil || len(planned.Ready) != 2 {
		t.Fatal("expected two graph candidates", e)
	}
	testLog := func(q devopsbuildv1.Request) devopsbuildv1.LogBatch {
		return postgresBuildLogBatch(t, q, q.Steps[0], devopsbuildv1.LogProgress{},
			[]string{"[stdout] one\n", "[stdout] two\n", "[stderr] three\n"})
	}
	if e := worker.AppendLogs(ctx, c, testLog(planned.Ready[1])); e == nil {
		t.Fatal("stored output before reserving a node")
	}
	a, b := race(c, c, nil, nil)
	if len(a.Ready) == 0 {
		a, b = b, a
	}
	if len(a.Ready) != 2 || len(b.Ready) != 0 || !reflect.DeepEqual(b.Observe, a.Ready) {
		t.Fatal("reservation lost or dispatched twice")
	}
	pending := nodeAttempt(c)
	if pending.NodeReceipts != nil {
		t.Fatal("unconfirmed reservations have no receipts")
	}
	pendingTimes := pending.NodeTimings
	if len(pendingTimes) != 2 {
		t.Fatal("missing node reservations", pendingTimes)
	}
	for _, n := range pendingTimes {
		if n.SettledAt != nil || n.ElapsedUs != nil || n.ReservedAt.Before(c.StartedAt) {
			t.Fatal("invented node settlement", n)
		}
	}

	first, one := sign(c, a.Ready[0], devopsbuildv1.ConclusionPassed, 2)
	for _, receipt := range []*devopsbuildv1.Receipt{nil, first.Observation.Receipt} {
		if _, err := worker.Complete(ctx, buildexecution.Completion{Command: c, State: devopsv1.PipelineRunReporting, Receipt: receipt}); err == nil {
			t.Fatal("reported unfinished graph")
		}
	}
	second, two := sign(c, a.Ready[1], devopsbuildv1.ConclusionPassed, 1)
	claim := one
	claim.Effect, claim.Evidence = "CLAIM", ""
	if g, e := api.LiveVerification(ctx, claim); e != nil || !g.Node {
		t.Fatal("node claim", e)
	}
	claim.Command = c.Lease.Intent.CommandID
	deny(claim)
	claim.Command = two.Command
	deny(claim)
	claim.Command = one.Command
	claim.Tenant = "tenant-two"
	claim.Runner = devopsv1.PoolRunnerPrefix(claim.Tenant) + strings.Repeat("a", 64)
	claim.Nodes = claim.Runner
	deny(claim)
	if _, e := worker.ReconcileNodes(ctx, c, &first); e == nil {
		t.Fatal("signature alone authorized receipt")
	}
	approve(one)
	approve(two)
	// The correct signature for another TLS peer and an older valid lease
	// are both unusable. A rejected turn rolls back its tentative write.
	for _, fence := range []uint64{1, 2} {
		foreign, wrong := sign(c, a.Ready[0], devopsbuildv1.ConclusionPassed, fence)
		grant, e := api.LiveVerification(ctx, wrong)
		if e != nil || !errors.Is(api.ApproveVerificationNode(ctx, wrong, grant), port.ErrPermissionDenied) {
			t.Fatal("conflicting approval", e)
		}
		if _, e = worker.ReconcileNodes(ctx, c, &foreign); e == nil {
			t.Fatal("wrong key or fence was accepted")
		}
	}
	makeRunTaskDue(t, ctx, admin, c.Lease.Intent.CommandID)
	recovered := claimExpectedBuild(t, ctx, worker, c.Lease.Run.ID, runlifecycle.ClaimObserve)
	if _, e := worker.ReconcileNodes(ctx, c, &first); !errors.Is(e, runlifecycle.ErrStaleLease) {
		t.Fatal("stale lease settled", e)
	}
	again := turn(recovered, nil)
	if len(again.Ready) != 0 || !reflect.DeepEqual(a.Ready, again.Observe) {
		t.Fatal("restart did not recover both original identities")
	}
	controller, e := runcontrol.NewService(api, runcontrol.Config{MaxTransactionAttempts: 5})
	if e != nil {
		t.Fatal(e)
	}
	read := func(command buildexecution.Command, cursor uint64, rid string) devopsv1.PipelineRunLogPage {
		t.Helper()
		id := command.Lease.Run.ID
		authz := auth(iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, id)
		authz.RequestID = rid
		page, err := controller.Logs(ctx, runcontrol.LogQuery{Authorization: authz, RunID: id, AfterSequence: cursor})
		if err != nil || devopsv1.ValidatePipelineRunLogPage(page) != nil {
			t.Fatal("read graph logs", err)
		}
		return page
	}
	test := postgresBuildLogBatch(t, a.Ready[0], a.Ready[0].Steps[0], devopsbuildv1.LogProgress{}, []string{
		"[stdout] t1\n", "[stdout] t2\n", "[stderr] t3\n", "[stdout] t4\n", "[stdout] t5\n"})
	vet := testLog(a.Ready[1])
	if e := worker.AppendLogs(ctx, c, vet); !errors.Is(e, runlifecycle.ErrStaleLease) {
		t.Fatal("stale lease wrote logs", e)
	}
	if e := worker.AppendLogs(ctx, recovered, vet); e != nil {
		t.Fatal("append vet log", e)
	}
	if page := read(recovered, 0, "node-log-vet"); page.NextSequence != 3 || page.HasMore {
		t.Fatal("observing first completed batch must not wait for test")
	}
	for _, batch := range []devopsbuildv1.LogBatch{test, vet, test} {
		if err := worker.AppendLogs(ctx, recovered, batch); err != nil {
			t.Fatal("append or replay node logs", err)
		}
	}
	other := postgresBuildLogBatch(t, a.Ready[1], a.Ready[1].Steps[0], devopsbuildv1.LogProgress{}, []string{"[stderr] changed\n"})
	if e := worker.AppendLogs(ctx, recovered, other); e == nil {
		t.Fatal("changed a published batch")
	}
	head := read(recovered, 0, "node-log-first-page")
	tail := read(recovered, head.NextSequence, "node-log-resume")
	if !head.HasMore || head.NextSequence != 4 || tail.HasMore || tail.NextSequence != 8 || len(tail.Chunks) != 4 {
		t.Fatal("public cursor did not span both node batches")
	}
	for i, chunk := range append(head.Chunks, tail.Chunks...) {
		batch, pos := vet, i
		if i >= len(vet.Chunks) {
			batch, pos = test, i-len(vet.Chunks)
		}
		source := batch.Chunks[pos]
		if chunk.Sequence != uint64(i+1) || chunk.NodeSequence == nil || *chunk.NodeSequence != source.Sequence ||
			chunk.Step != batch.Step || chunk.Content != source.Content {
			t.Fatalf("damaged node log at cursor %d", i+1)
		}
	}
	reads := 0
	readNode := func(id devopsv1.ResourceID, node devopsv1.VerificationLogNode, cursor uint64) devopsv1.PipelineRunLogPage {
		t.Helper()
		grant := auth(iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, id)
		reads++
		grant.RequestID = fmt.Sprintf("read-node-%d", reads)

		page, err := controller.Logs(ctx, runcontrol.LogQuery{Authorization: grant, RunID: id, AfterSequence: cursor, Node: &node})
		if err != nil || page.Node == nil || *page.Node != node {
			t.Fatal("scoped graph log", node, cursor, reads, err)
		}
		return page
	}
	selectNode := func(task devopsv1.VerificationStepKind, attempt uint32, cursor uint64) devopsv1.PipelineRunLogPage {
		return readNode(recovered.Lease.Run.ID, devopsv1.VerificationLogNode{Task: task, Attempt: attempt}, cursor)
	}
	front := selectNode(devopsv1.VerificationStepGoTest, 1, 0)
	rest := selectNode(devopsv1.VerificationStepGoTest, 1, front.NextSequence)
	if len(front.Chunks) != 4 || !front.HasMore || front.Truncated || front.NextSequence != 7 ||
		front.Chunks[0].Sequence != 4 || *front.Chunks[0].NodeSequence != 1 ||
		len(rest.Chunks) != 1 || rest.HasMore || rest.NextSequence != 8 || *rest.Chunks[0].NodeSequence != 5 {
		t.Fatal("lost the exact node across the page boundary")
	}
	if page := selectNode(devopsv1.VerificationStepGoVet, 1, 0); len(page.Chunks) != 3 || page.HasMore || page.Truncated || page.NextSequence != 3 {
		t.Fatal("sibling output participated in the page")
	}
	if page := selectNode(devopsv1.VerificationStepGoTest, 2, 0); len(page.Chunks) != 0 || page.Truncated || page.HasMore {
		t.Fatal("a lease takeover is not another attempt")
	}
	for _, node := range []*devopsv1.VerificationLogNode{nil, {Task: devopsv1.VerificationStepGoTest, Attempt: 1}} {
		otherTenant := authForTenant("tenant-two", iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, c.Lease.Run.ID)
		if _, err := controller.Logs(ctx, runcontrol.LogQuery{RunID: c.Lease.Run.ID, Node: node, Authorization: otherTenant}); !errors.Is(err, runcontrol.ErrNotFound) {
			t.Fatal("cross-tenant node logs", node, err)
		}
	}
	graphFixtureExec(t, ctx, admin, `UPDATE delivery.pipeline_run_logs SET created_at=transaction_timestamp()-interval '15 days',
		expires_at=transaction_timestamp()-interval '1 day' WHERE tenant_id=$1 AND run_id=$2 AND step_ordinal=2`, tenant, c.Lease.Run.ID)
	if p := read(recovered, 0, "node-log-expired"); !p.Truncated || !p.HasMore || len(p.Chunks) != 4 || p.Chunks[0].Sequence != 4 ||
		p.Chunks[0].NodeSequence == nil || *p.Chunks[0].NodeSequence != 1 {
		t.Fatal("expiry renumbered retained logs")
	}
	if page := selectNode(devopsv1.VerificationStepGoTest, 1, 0); page.Truncated || len(page.Chunks) != 4 || !page.HasMore {
		t.Fatal("sibling expiry crossed the selection")
	}
	if page := selectNode(devopsv1.VerificationStepGoVet, 1, 0); !page.Truncated || len(page.Chunks) != 0 || page.HasMore {
		t.Fatal("expired node returned sibling logs or hid expiration")
	}
	a, b = race(recovered, recovered, &first, &second)
	if !a.Joined {
		a, b = b, a
	}
	if !a.Joined || a.Conclusion != devopsbuildv1.ConclusionPassed || a.JoinedAt.IsZero() || b.Joined || b.Conclusion != "" || len(b.Observe) != 1 {
		t.Fatal("expected exactly one join")
	}
	settled := nodeAttempt(recovered)
	assertReceipt(settled, first)
	assertReceipt(settled, second)
	settledTimes := settled.NodeTimings
	for id, n := range pendingTimes {
		s := settledTimes[id]
		if !s.ReservedAt.Equal(n.ReservedAt) || s.SettledAt == nil || s.ElapsedUs == nil || *s.ElapsedUs != s.SettledAt.Sub(n.ReservedAt).Microseconds() {
			t.Fatal("changed reservation or missing confirmation", id)
		}
	}
	again = turn(recovered, &first)
	if again.Joined || again.Conclusion != a.Conclusion || !again.JoinedAt.Equal(a.JoinedAt) || len(again.Ready) > 0 {
		t.Fatal("replay produced a second join")
	}
	report(recovered, devopsbuildv1.ConclusionPassed, "PASSED", "PASSED")
	parallelRun := recovered.Lease.Run
	if replayed := nodeAttempt(recovered); !reflect.DeepEqual(settledTimes, replayed.NodeTimings) || !reflect.DeepEqual(settled.NodeReceipts, replayed.NodeReceipts) {
		t.Fatal("replay or join reset node clocks or receipts")
	}
	deny(one)
	deny(two)
	resize(1)
	c = start(false)
	a = turn(c, nil)
	if len(a.Ready) != 1 || len(turn(c, nil).Ready) != 0 {
		t.Fatal("overbooked last pool slot")
	}
	first, one = sign(c, a.Ready[0], devopsbuildv1.ConclusionFailed, 1)
	approve(one)
	b = turn(c, &first)
	if len(b.Ready) != 1 || b.Ready[0].CommandID == one.Command || b.Conclusion != "" {
		t.Fatal("independent task lost after slot release")
	}
	progress := readCheckTiming(t, ctx, mainline.Ledger{Store: api}, c.Lease.Run)
	last := progress.Tasks[len(progress.Tasks)-1]
	if last.NodeStates["GO_TEST"] != "FAILED" || last.NodeStates["GO_VET"] != "RESERVED" || last.Verification != nil || last.ReportConfirmed {
		t.Fatal("did not distinguish individual results from join")
	}
	assertReceipt(last, first)
	if len(last.NodeReceipts) != 1 {
		t.Fatal("reserved sibling must not have a receipt")
	}
	second, two = sign(c, b.Ready[0], devopsbuildv1.ConclusionPassed, 1)
	approve(two)
	if d := turn(c, &second); !d.Joined || d.Conclusion != devopsbuildv1.ConclusionFailed {
		t.Fatal("independent failure lost")
	}
	report(c, devopsbuildv1.ConclusionFailed, "FAILED", "PASSED")
	for _, conflict := range []bool{true, false} {
		cmd := claimExpectedSourceFetch(t, ctx, fetcher, admit(goCheckGraph(true)).ID)
		complete := sourceacquisition.Completion{Command: cmd, State: devopsv1.PipelineRunFailed, Reason: devopsv1.PipelineRunReasonSourceUnavailable, TrialConflict: conflict}
		stopped, err := fetcher.Complete(ctx, complete)
		if err != nil || stopped.MergeTrial == nil || !stopped.MergeTrial.Equal(complete.Trial()) || (stopped.MergeTrial.Status == "CONFLICT") != conflict {
			t.Fatal("failed trial lost evidence", err)
		}
	}
	c = start(true)
	a = turn(c, nil)
	if len(a.Ready) != 1 || a.Ready[0].Node.Task.ID != "GO_VET" {
		t.Fatal("serial predecessor bypassed")
	}
	first, one = sign(c, a.Ready[0], devopsbuildv1.ConclusionFailed, 1)
	approve(one)
	if d := turn(c, &first); !d.Joined || d.Conclusion != devopsbuildv1.ConclusionFailed || len(d.Ready) > 0 {
		t.Fatal("failed predecessor released its dependent")
	}
	report(c, devopsbuildv1.ConclusionFailed, "NOT_RUN", "FAILED")
	previous := readCheckTiming(t, ctx, mainline.Ledger{Store: api}, parallelRun)
	if previous.Execution == nil || previous.Execution.Graph.MergeCandidate ||
		len(previous.Execution.Graph.Nodes[0].Needs) != 0 || previous.Execution.RevisionDigest != parallelRun.Input.PipelineRevisionDigest {
		t.Fatal("later activation rewired a completed graph")
	}
	blocked := nodeAttempt(c)
	assertReceipt(blocked, first)
	if len(blocked.NodeReceipts) != 1 {
		t.Fatal("blocked successor has a receipt")
	}
	if times := blocked.NodeTimings; len(times) != 1 || times["GO_VET"].ElapsedUs == nil {
		t.Fatal("clock for blocked successor", times)
	}
	c = start(true)
	a = turn(c, nil)
	first, one = sign(c, a.Ready[0], devopsbuildv1.ConclusionPassed, 1)
	approve(one)
	b = turn(c, &first)
	if len(b.Ready) != 1 || b.Ready[0].Node.Task.ID != "GO_TEST" {
		t.Fatal("signed pass did not release its dependent")
	}
	second, two = sign(c, b.Ready[0], devopsbuildv1.ConclusionPassed, 1)
	if _, e = controller.Cancel(ctx, runcontrol.CancelCommand{Authorization: auth(iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, c.Lease.Run.ID),
		RunID: c.Lease.Run.ID, ExpectedResourceVersion: c.Lease.Run.Status.ResourceVersion, IdempotencyKey: "cancel-graph-node"}); e != nil {
		t.Fatal(e)
	}
	deny(two)
	if _, e = worker.ReconcileNodes(ctx, c, &second); !errors.Is(e, runlifecycle.ErrStaleLease) {
		t.Fatal("cancel did not fence success", e)
	}
	c = claimExpectedBuild(t, ctx, worker, c.Lease.Run.ID, runlifecycle.ClaimObserve)
	stop := turn(c, nil)
	if len(stop.Cancel) != 1 || stop.Cancel[0] != b.Ready[0] || len(stop.Ready) > 0 {
		t.Fatal("cancellation changed work")
	}
	second, two = sign(c, stop.Cancel[0], devopsbuildv1.ConclusionCancelled, 2)
	approve(two)
	if d := turn(c, &second); !d.Joined || d.Conclusion != devopsbuildv1.ConclusionCancelled {
		t.Fatal("cancelled run joined as success")
	}
	cancelling := nodeAttempt(c)
	assertReceipt(cancelling, first)
	if len(cancelling.NodeReceipts) != 1 {
		t.Fatal("cancelled node has a verification result")
	}
	if times := cancelling.NodeTimings; len(times) != 2 || times["GO_VET"].SettledAt == nil || times["GO_TEST"].SettledAt == nil || times["GO_TEST"].ReservedAt.Before(*times["GO_VET"].SettledAt) {
		t.Fatal("bad serial cancellation clocks", times)
	}

	if _, err := worker.Complete(ctx, buildexecution.Completion{Command: c, State: devopsv1.PipelineRunCancelled, Reason: devopsv1.PipelineRunReasonCancelled}); err != nil {
		t.Fatal("cancel joined graph", err)
	}
	if _, found, e := reporter.Claim(ctx, "graph-reporter", checkreporting.LeaseDuration); e != nil || found {
		t.Fatal("cancellation produced a report", e)
	}

	// The same script and parameters run in separate slots. Keep script-1
	// pending while the other branch advances through its direct prerequisites.
	resize(2)
	for _, fail := range []bool{false, true} {
		graph := goCheckGraph(false)
		graph.MergeCandidate = !fail
		graph.Nodes[0].Needs = []string{"script-1"}
		graph.Nodes[1].Needs = []string{"script-2"}
		for i, needs := range [][]string{{}, {}, {"GO_TEST"}, {"GO_VET"}} {
			graph.Nodes = append(graph.Nodes, devopsv1.VerificationNode{
				NodeID: fmt.Sprintf("script-%d", i+1), Task: devopsv1.FileSizeTask(), Needs: needs,
				Script: &devopsv1.FileSizeParameters{ScriptDigest: devopsv1.FileSizeScriptDigest, FileSet: "GO", MaxFileKiB: 32}})
		}
		run := admit(graph)
		if graph.MergeCandidate {
			cmd := claimExpectedSourceFetch(t, ctx, fetcher, run.ID)
			receipt := sourceArchiveReceipt(cmd)
			receipt.MergeBase = strings.Repeat("c", len(receipt.HeadCommit))
			if _, err := fetcher.Complete(ctx, sourceacquisition.Completion{Command: cmd, State: devopsv1.PipelineRunVerifying, Receipt: receipt}); err != nil {
				t.Fatal(err)
			}
		}
		command := claimExpectedBuild(t, ctx, worker, run.ID, runlifecycle.ClaimExecute)
		initial := turn(command, nil)
		if len(initial.Ready) != 2 || initial.Ready[0].Node.Key() != "script-1" || initial.Ready[1].Node.Key() != "script-2" || initial.Ready[0].CommandID == initial.Ready[1].CommandID {
			t.Fatal("identical scripts need separate reservations")
		}
		evidence := []buildexecution.NodeExecution{}
		settle := func(q devopsbuildv1.Request, result devopsbuildv1.Conclusion) buildexecution.NodeDecision {
			t.Helper()
			key := q.Node.Key()
			out := postgresBuildLogBatch(t, q, q.Steps[0], devopsbuildv1.LogProgress{}, []string{"[stdout] " + key + "\n"})
			for range 2 {
				if e := worker.AppendLogs(ctx, command, out); e != nil {
					t.Fatalf("append %s: %v", key, e)
				}
			}
			signed, access := sign(command, q, result, 1)
			approve(access)
			evidence = append(evidence, signed)
			return turn(command, &signed)
		}
		follow := func(d buildexecution.NodeDecision, key string) buildexecution.NodeDecision {
			t.Helper()
			if len(d.Ready) != 1 || d.Ready[0].Node.Key() != key {
				t.Fatal("expected runnable direct successor", key)
			}
			return settle(d.Ready[0], devopsbuildv1.ConclusionPassed)
		}
		d := settle(initial.Ready[1], devopsbuildv1.ConclusionPassed)
		d = follow(d, "GO_VET")
		d = follow(d, "script-4")
		if d.Joined || len(d.Observe) != 1 || d.Observe[0] != initial.Ready[0] || len(d.Ready) != 0 {
			t.Fatal("lost pending sibling")
		}
		outcome, testState := devopsbuildv1.ConclusionPassed, "PASSED"
		if fail {
			outcome, testState = devopsbuildv1.ConclusionFailed, "NOT_RUN"
		}
		d = settle(initial.Ready[0], outcome)
		if !fail {
			d = follow(d, "GO_TEST")
			d = follow(d, "script-3")
		}
		if !d.Joined || d.Conclusion != outcome || len(d.Ready) != 0 {
			t.Fatal("wrong terminal decision", outcome)
		}
		report(command, outcome, testState, "PASSED")
		if !fail {
			assertExecutionOrigin(t, ctx, mainline.Ledger{Store: api}, run, "VERIFIED", 6)
		}
		task := nodeAttempt(command)
		if len(task.NodeReceipts) != len(evidence) || len(task.NodeTimings) != len(evidence) || task.Verification == nil || len(task.Verification.Steps) != len(graph.Nodes) {
			t.Fatal("missing or fabricated evidence for instance")
		}
		page := read(command, 0, fmt.Sprintf("script-page-%t", fail))
		chunks := page.Chunks
		if page.HasMore {
			chunks = append(chunks, read(command, page.NextSequence, "script-tail").Chunks...)
		}
		if len(chunks) != len(evidence) {
			t.Fatal("incorrect number of log chunks", len(chunks))
		}
		for i, node := range evidence {
			assertReceipt(task, node)
			key := node.Request.Node.Key()
			chunk := chunks[i]
			if chunk.Node().Key() != key || chunk.Sequence != uint64(i+1) || chunk.Attempt != 1 || chunk.Content != "[stdout] "+key+"\n" || chunk.NodeSequence == nil || *chunk.NodeSequence != 1 {
				t.Fatal("mixed archive order or identity", i, key)
			}
			selected := readNode(run.ID, chunk.Node(), 0)
			if !reflect.DeepEqual(selected.Chunks, []devopsv1.PipelineRunLogChunk{chunk}) {
				t.Fatal("mixed instance logs", key)
			}
		}
		if fail && (task.Verification.Steps[4].Conclusion != "NOT_RUN" || task.Verification.Steps[5].Conclusion != "PASSED") {
			t.Fatal("failure propagated beyond direct dependencies")
		}
	}
	resize(3)
	firstGraph := admit(goCheckGraph(false))
	fixed := seedSequential()
	// The second tenant just claimed FETCH. After the first tenant gets
	// one turn, its backlog must not take the next VERIFY as well.
	left := claimExpectedBuild(t, ctx, worker, firstGraph.ID, runlifecycle.ClaimExecute)
	nextGraph := admit(goCheckGraph(false))
	if !nextGraph.UpdatedAt.Before(fixed.UpdatedAt) || fixed.Scope.TenantID == tenant {
		t.Fatal("expected an older graph competing with a newer sequential run in another tenant")
	}
	sequential := claimExpectedBuild(t, ctx, worker, fixed.ID, runlifecycle.ClaimExecute)
	right := claimExpectedBuild(t, ctx, worker, nextGraph.ID, runlifecycle.ClaimExecute)
	if left.Lease.TenantID != tenant || sequential.Lease.TenantID != fixed.Scope.TenantID || right.Lease.TenantID != tenant ||
		sequential.Revision.Spec.VerificationGraph != nil || sequential.Lease.Run.InputDigest != fixed.InputDigest {
		t.Fatal("mixed tenant rotation changed the run, tenant or verification plan")
	}
	if _, err := controller.Get(ctx, runcontrol.GetQuery{Authorization: auth(iamv1.ActionDevOpsRunRead,
		iamv1.ResourcePipelineRun, fixed.ID), RunID: fixed.ID}); !errors.Is(err, runcontrol.ErrNotFound) {
		t.Fatal("first tenant read the second tenant's verification", err)
	}
	if _, err := worker.Complete(ctx, buildexecution.Completion{Command: sequential, State: devopsv1.PipelineRunReporting,
		Receipt: signedSequentialReceipt(t, sequential, devopsbuildv1.ConclusionPassed)}); err != nil {
		t.Fatal("complete second tenant's verification", err)
	}
	t.Log("VERIFY rotation: graph tenant, sequential tenant, graph tenant")

	// Each graph already holds one slot. Race for the only remaining
	// slot in the first tenant's pool.
	a, b = race(left, right, nil, nil)
	if len(a.Ready) == 1 {
		a, b = b, a
	}
	if len(a.Ready) != 2 || len(b.Ready) != 1 {
		t.Fatalf("shared pool overbooked or idle: %d+%d", len(a.Ready), len(b.Ready))
	}
	if left.Lease.Run.ID == b.Ready[0].RunID {
		left, right = right, left
	}
	if len(turn(right, nil).Ready) != 0 {
		t.Fatal("fourth slot was issued")
	}
	// Both local cursors start at one. Concurrent writes must allocate two
	// disjoint ranges and neither response may depend on arrival order.
	writes := make(chan error, 2)
	for _, q := range a.Ready {
		batch := testLog(q)
		go func() { writes <- worker.AppendLogs(ctx, left, batch) }()
	}
	for range 2 {
		if err := <-writes; err != nil {
			t.Fatal("concurrent node logs", err)
		}
	}
	page := read(left, 0, "node-log-concurrent")
	if len(page.Chunks) != 4 || page.Chunks[0].Step == page.Chunks[3].Step || !page.HasMore {
		t.Fatal("concurrent node output lost")
	}
	if e := worker.AppendLogs(ctx, right, testLog(a.Ready[0])); e == nil {
		t.Fatal("accepted logs from another run")
	}
	full := testLog(b.Ready[0])
	full.Next.NativeBytes = devopsv1.FixedMaxLogBytes
	full.ContentDigest = devopsbuildv1.DigestLogBatch(full)
	if e := worker.AppendLogs(ctx, right, full); e != nil {
		t.Fatal("log at budget", e)
	}
	complete := func(c buildexecution.Command, q devopsbuildv1.Request) buildexecution.NodeDecision {
		t.Helper()
		node, effect := sign(c, q, devopsbuildv1.ConclusionPassed, 1)
		approve(effect)
		return turn(c, &node)
	}
	if d := complete(left, a.Ready[0]); d.Joined || len(d.Observe) != 1 {
		t.Fatal("premature join on partial completion")
	}
	graphFixtureExec(t, ctx, admin, `UPDATE delivery.executor_pools SET paused=true WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3`, tenant, pool.Connection, pool.Owner)
	if len(turn(right, nil).Ready) != 0 {
		t.Fatal("paused pool issued a new slot")
	}
	if !complete(left, a.Ready[1]).Joined {
		t.Fatal("pause prevented in-flight reconciliation")
	}
	resize(3)
	released := turn(right, nil)
	if len(released.Ready) != 1 || len(released.Observe) != 1 || released.Observe[0] != b.Ready[0] {
		t.Fatal("failed to consume a released slot")
	}
	extra := testLog(released.Ready[0])
	if e := worker.AppendLogs(ctx, right, extra); e == nil || read(right, 0, "node-log-limit").NextSequence != 3 {
		t.Fatal("second node exceeded run byte budget")
	}
	if complete(right, b.Ready[0]).Joined || !complete(right, released.Ready[0]).Joined {
		t.Fatal("shared slots lost join")
	}
	fixedCheck := claimExpectedCheckReport(t, ctx, reporter, fixed.ID, runlifecycle.ClaimExecute)
	receipt, err := checkreporting.NewReceipt(fixedCheck, 301)
	if err != nil || receipt.TenantID != fixed.Scope.TenantID || receipt.InputDigest != fixed.InputDigest {
		t.Fatal("sequential check was not bound to the second tenant", err)
	}
	if _, err := reporter.Complete(ctx, checkreporting.Completion{Command: fixedCheck, State: devopsv1.PipelineRunSucceeded,
		Reason: devopsv1.PipelineRunReasonCompleted, Receipt: &receipt}); err != nil {
		t.Fatal("complete second tenant's check", err)
	}
	report(left, devopsbuildv1.ConclusionPassed, "PASSED", "PASSED")
	report(right, devopsbuildv1.ConclusionPassed, "PASSED", "PASSED")
}

func assertVerificationResult(t *testing.T, timing domain.CheckTiming, outcome, test, vet string) {
	t.Helper()
	found := false
	for _, task := range timing.Tasks {
		v := task.Verification
		if v == nil {
			continue
		}
		if found || task.Stage != devopsv1.PipelineRunStageVerify || task.CompletedAt == nil ||
			v.Conclusion != outcome || len(v.Steps) != 2 || v.Steps[0].Conclusion != test || v.Steps[1].Conclusion != vet {
			t.Fatalf("wrong or duplicate verification outcome %+v", task)
		}
		found = true
	}
	if !found {
		t.Fatal("missing settled verification outcome", timing.RunID)
	}
}

func assertExecutionOrigin(t *testing.T, ctx context.Context, ledger mainline.Ledger, run devopsv1.PipelineRun, reason string, signed int) {
	t.Helper()
	a := authForTenant(run.Scope.TenantID, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, run.ProjectID)
	err := ledger.Store.WithinMainline(ctx, a, func(tx mainline.Transaction, _ time.Time) error {
		link := domain.RequirementChange{Pipeline: run.PipelineID, Run: run.ID, InputDigest: run.InputDigest}
		got, e := tx.ExecutionOrigin(ctx, link)
		if e != nil {
			return e
		}
		if got.RequirementChange != link || got.Reason != reason || got.Signed != signed || signed > 1 && got.Mode != "GRAPH" {
			t.Fatalf("origin %s x%d: %+v", reason, signed, got)
		}
		if signed > 0 {
			link.InputDigest = domain.ContentDigest([]byte("another source"))
			if wrong, e := tx.ExecutionOrigin(ctx, link); e != nil || wrong.Status != "MISMATCH" || wrong.Evidence != "" {
				t.Fatalf("borrowed proof: %+v %v", wrong, e)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("execution provenance", err)
	}
}

func readCheckTiming(t *testing.T, ctx context.Context, ledger mainline.Ledger, r devopsv1.PipelineRun) domain.CheckTiming {
	t.Helper()
	got, err := ledger.ChangeTiming(ctx, r.ProjectID, r.PipelineID, r.ID,
		auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, r.ProjectID),
		auth(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, r.PipelineID),
		auth(iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, r.ID))
	if err != nil || got.RunID != r.ID || got.Scope != r.Scope || got.PipelineID != r.PipelineID ||
		got.ProjectID != r.ProjectID || got.InputDigest != r.InputDigest || !got.StartedAt.Equal(r.CreatedAt) || got.Tasks == nil {
		t.Fatalf("wrong timing identity: %v", err)
	}
	return got
}

func assertTimingIsolation(t *testing.T, ctx context.Context, ledger mainline.Ledger, r devopsv1.PipelineRun) {
	t.Helper()
	for _, tc := range []struct {
		tenant            devopsv1.TenantID
		project, pipeline devopsv1.ResourceID
		differentActor    bool
	}{
		{"tenant-other", r.ProjectID, r.PipelineID, false},
		{r.Scope.TenantID, "other-project", r.PipelineID, false},
		{r.Scope.TenantID, r.ProjectID, "other-pipeline", false},
		{r.Scope.TenantID, r.ProjectID, r.PipelineID, true},
	} {
		read := authForTenant(tc.tenant, iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, r.ID)
		if tc.differentActor {
			read.Subject.ID = "another-reader"
		}
		got, err := ledger.ChangeTiming(ctx, tc.project, tc.pipeline, r.ID,
			authForTenant(tc.tenant, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, tc.project),
			authForTenant(tc.tenant, iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, tc.pipeline), read)
		if !errors.Is(err, domain.ErrPublicationDenied) || got.ElapsedUs != nil || got.RunID != "" || len(got.Tasks) > 0 {
			t.Fatal("returned timing outside the exact change", tc, err)
		}
	}
}

func assertDistribution(t *testing.T, ctx context.Context, ledger mainline.Ledger, a port.Authorization, r devopsv1.PipelineRun, artifact domain.ArtifactVersion, tag string, permit func(port.Authorization) mainline.ProjectAuthorization) {
	t.Helper()
	publisher := a
	publisher.Subject.ID = "publisher"
	use := func(who port.Authorization) mainline.ProjectAuthorization {
		return func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			switch action {
			case iamv1.ActionDevOpsPipelineRead, iamv1.ActionDevOpsRunRead, iamv1.ActionDevOpsDistributionRead:
			case iamv1.ActionDevOpsDistributionEdit:
				if who.Subject.ID != a.Subject.ID {
					return port.Authorization{}, port.ErrActionDenied
				}
			case iamv1.ActionDevOpsDistributionPublish:
				if who.Subject.ID != publisher.Subject.ID {
					return port.Authorization{}, port.ErrActionDenied
				}
			default:
				t.Fatalf("unexpected hosting or other grant %s", action)
			}
			return permit(who)(action, kind, id)
		}
	}
	apply := func(who port.Authorization, c domain.SoftwareReleaseCommand, key string) (mainline.SoftwareReleaseView, error) {
		return ledger.SoftwareRelease(ctx, "", r.ProjectID, r.PipelineID, tag, who, &c, key, use(who))
	}
	zero, one, two, three := uint64(0), uint64(1), uint64(2), uint64(3)
	pre := true
	create := domain.SoftwareReleaseCommand{Action: "SAVE", Expected: &zero, Title: "Freight quote", Notes: "Round the cart total once.", Prerelease: &pre, Run: r.ID, InputDigest: r.InputDigest, ManifestDigest: artifact.ManifestDigest}
	if _, err := apply(publisher, create, "create"); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal("publishing conferred editing", err)
	}
	forged := create
	forged.InputDigest = domain.ContentDigest([]byte("different input"))
	if _, err := apply(a, forged, "create"); !errors.Is(err, domain.ErrSoftwareReleaseConflict) {
		t.Fatal("wrong build", err)
	}
	draft, err := apply(a, create, "create")
	if err != nil || draft.State != "DRAFT" || draft.Version != 1 || draft.Repository != artifact.Destination.Repository ||
		draft.ArtifactID != artifact.ID || draft.MergeCommit != artifact.MergeCommit || draft.InventoryStatus != "VERIFIED" {
		t.Fatal("draft missing its signed publication", err)
	}
	edit := create
	edit.Notes += "\nVerified against the base tariff."
	edit.Expected = &one
	if _, e := apply(a, edit, "create"); !errors.Is(e, mainline.ErrStale) {
		t.Fatal("reused key with different inputs", e)
	}
	if got, e := apply(a, edit, "edit"); e != nil || got.Version != 2 || got.Notes != edit.Notes {
		t.Fatal("edit", e)
	}
	publish := domain.SoftwareReleaseCommand{Action: "PUBLISH", Expected: &one, ManifestDigest: draft.ManifestDigest}
	if _, e := apply(publisher, publish, "publish"); !errors.Is(e, domain.ErrSoftwareReleaseConflict) {
		t.Fatal("stale confirmation", e)
	}
	publish.Expected = &two
	if _, e := apply(a, publish, "publish"); !errors.Is(e, domain.ErrPublicationDenied) {
		t.Fatal("editing conferred publishing", e)
	}
	done, e := apply(publisher, publish, "publish")
	if e != nil || done.Author != a.Subject.ID || done.Actor != publisher.Subject.ID || done.Version != 3 || done.Notes != edit.Notes || done.State != "PUBLISHED" || !done.Prerelease {
		t.Fatal("publish", e)
	}
	for _, step := range []struct {
		who    port.Authorization
		c      domain.SoftwareReleaseCommand
		key    string
		result domain.SoftwareRelease
	}{{a, create, "create", draft.SoftwareRelease}, {publisher, publish, "publish", done.SoftwareRelease}} {
		if got, e := apply(step.who, step.c, step.key); e != nil || got.SoftwareRelease != step.result {
			t.Fatal("retry did not read original receipt", e)
		}
	}
	edit.Expected = &three
	if _, e := apply(a, edit, "overwrite"); !errors.Is(e, domain.ErrSoftwareReleaseConflict) {
		t.Fatal("edited published label", e)
	}
	revoked := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if action == iamv1.ActionDevOpsRunRead {
			return port.Authorization{}, port.ErrActionDenied
		}
		return use(publisher)(action, kind, id)
	}
	if v, e := ledger.SoftwareRelease(ctx, "", r.ProjectID, r.PipelineID, tag, publisher, &publish, "publish", revoked); !errors.Is(e, domain.ErrPublicationDenied) || v.Tag != "" {
		t.Fatal("lost run permission bypassed by retry", e)
	}
	for _, other := range []port.Authorization{authForTenant("tenant-two", iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, r.ProjectID), auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "foreign-project")} {
		if v, e := ledger.SoftwareRelease(ctx, "", devopsv1.ResourceID(other.Resource.ID), r.PipelineID, tag, other, nil, "", permit(other)); e == nil || v.Tag != "" {
			t.Fatal("foreign project read a release")
		}
	}
	for i := 0; i < 20; i++ {
		if _, e := ledger.SoftwareRelease(ctx, "", r.ProjectID, r.PipelineID, fmt.Sprintf("v2.0.%d", i), a, &create, "create", use(a)); e != nil {
			t.Fatal("pagination setup", e)
		}
	}
	page := func(who port.Authorization, after string) (mainline.SoftwareReleasePage, error) {
		return ledger.SoftwareReleases(ctx, r.ProjectID, r.PipelineID, who, after, use(who))
	}
	start := time.Now()
	first, e := page(a, "")
	if e != nil || len(first.Items) != 20 || first.Next == "" {
		t.Fatal("first page", e)
	}
	if _, e := page(publisher, first.Next); !errors.Is(e, domain.ErrInvalidSoftwareRelease) {
		t.Fatal("cursor used for another subject", e)
	}
	last, e := page(a, first.Next)
	if e != nil || len(last.Items) != 1 || last.Items[0] != done.SoftwareReleaseSummary || last.Next != "" {
		t.Fatal("missing original published version", e)
	}
	t.Logf("release list 20+1, changed identity rejected in %s excluding IAM transport", time.Since(start))
	t.Run("only one publisher can consume a draft version", func(t *testing.T) {
		race := first.Items[0].Tag
		publish.Expected = &one
		start := make(chan struct{})
		type outcome struct {
			actor string
			err   error
		}
		results := make(chan outcome, 2)
		for _, id := range []string{"publisher-one", "publisher-two"} {
			go func() {
				who := publisher
				who.Subject.ID = id
				<-start
				_, err := ledger.SoftwareRelease(ctx, "", r.ProjectID, r.PipelineID, race, who, &publish, "publish-"+id, permit(who))
				results <- outcome{id, err}
			}()
		}
		close(start)
		winner, loser := <-results, <-results
		if winner.err != nil {
			winner, loser = loser, winner
		}
		if winner.err != nil || !(errors.Is(loser.err, domain.ErrSoftwareReleaseConflict) || errors.Is(loser.err, mainline.ErrStale)) {
			t.Fatal("unexpected concurrent decisions", winner.err, loser.err)
		}
		v, err := ledger.SoftwareRelease(ctx, "", r.ProjectID, r.PipelineID, race, a, nil, "", use(a))
		if err != nil || v.State != "PUBLISHED" || v.Version != 2 || v.Actor != winner.actor || v.ManifestDigest != draft.ManifestDigest {
			t.Fatal("lost winning confirmation", err)
		}
	})

}

func assertConcurrentProjectAdmission(t *testing.T, ctx context.Context, admin *pgx.Conn, repository *devopspostgres.ControlPlaneRepository) {
	t.Helper()
	service, err := pipelineconfiguration.NewUsecase(repository, pipelineconfiguration.Config{
		ProjectLimitPerTenant: 1, MaxTransactionAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		command pipelineconfiguration.CreateProjectCommand
		project pipelineconfiguration.Result[devopsv1.DevOpsProject]
		err     error
	}
	tenants := []devopsv1.TenantID{"store-alpha", "store-beta"}
	const candidates = 4
	start := make(chan struct{})
	results := make(chan result, len(tenants)*candidates)
	for _, tenant := range tenants {
		for i := range candidates {
			id := devopsv1.ResourceID(fmt.Sprintf("checkout-%d", i))
			command := pipelineconfiguration.CreateProjectCommand{
				Authorization:  authForTenant(tenant, iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, id),
				Request:        devopsv1.CreateDevOpsProjectRequest{ID: id, Name: string(id)},
				IdempotencyKey: "open-" + string(id),
			}
			go func() {
				<-start
				project, err := service.CreateProject(ctx, command)
				results <- result{command, project, err}
			}()
		}
	}
	close(start)
	winners := map[devopsv1.TenantID]result{}
	for range cap(results) {
		r := <-results
		tenant := r.command.Authorization.TenantID
		if errors.Is(r.err, pipelineconfiguration.ErrProjectCapacityExceeded) {
			continue
		}
		if r.err != nil || r.project.Replayed || r.project.Value.Metadata.Scope.TenantID != tenant ||
			r.project.Value.Metadata.ID != r.command.Request.ID {
			t.Fatalf("unexpected project admission for %s: %+v", tenant, r)
		}
		if _, duplicate := winners[tenant]; duplicate {
			t.Fatalf("tenant %s obtained a second project", tenant)
		}
		winners[tenant] = r
	}
	for _, tenant := range tenants {
		win, ok := winners[tenant]
		if !ok {
			t.Fatalf("no project admitted for %s", tenant)
		}
		replay, err := service.CreateProject(ctx, win.command)
		if err != nil || !replay.Replayed || replay.Value != win.project.Value {
			t.Fatalf("replay at capacity for %s: %#v %v", tenant, replay, err)
		}
		var projects, receipts, events int
		err = admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM delivery.projects WHERE tenant_id=$1),
			(SELECT count(*) FROM delivery.mutations WHERE tenant_id=$1),
			(SELECT count(*) FROM delivery.audit_outbox WHERE tenant_id=$1)`, tenant).Scan(&projects, &receipts, &events)
		if err != nil || projects != 1 || receipts != 1 || events != 1 {
			t.Fatalf("%s at capacity projects=%d receipts=%d events=%d: %v", tenant, projects, receipts, events, err)
		}
	}
	t.Logf("tenant admission: %d attempts, %d projects, one receipt and one audit event per tenant", cap(results), len(winners))
}

func assertSourceFetcherAuthorityAndHeartbeat(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	sourceFetcher *devopspostgres.SourceAcquisitionRepository,
	controlPlane *devopspostgres.ControlPlaneRepository,
) {
	t.Helper()
	readiness, err := sourceFetcher.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessNotReady {
		t.Fatalf("source fetcher admitted a missing heartbeat=%#v err=%v", readiness, err)
	}
	apiReadiness, err := controlPlane.Readiness(ctx)
	if err != nil || apiReadiness.State != devopsv1.ReadinessNotReady {
		t.Fatalf("DevOps API admitted a missing source fetcher=%#v err=%v", apiReadiness, err)
	}
	for _, table := range []string{
		"pipeline_runs", "pipeline_run_tasks", "source_archives",
		"source_fetcher_heartbeat", "source_connections",
	} {
		table := table
		assertDenied(t, func() error {
			_, deniedErr := pool.Exec(ctx, `SELECT count(*) FROM delivery.`+table)
			return deniedErr
		})
	}
	assertDenied(t, func() error {
		_, deniedErr := pool.Exec(
			ctx, `SELECT * FROM delivery.claim_check_report_task('forged-fetcher', 30)`,
		)
		return deniedErr
	})
	var callableFunctions int
	if err := pool.QueryRow(ctx, `SELECT count(*)
		  FROM pg_catalog.pg_proc AS procedure
		  JOIN pg_catalog.pg_namespace AS namespace
		    ON namespace.oid = procedure.pronamespace
		 WHERE namespace.nspname = 'delivery'
		   AND has_function_privilege(current_user, procedure.oid, 'EXECUTE')`).Scan(
		&callableFunctions,
	); err != nil || callableFunctions != 5 {
		t.Fatalf("source fetcher callable function count=%d err=%v", callableFunctions, err)
	}
	if _, err := sourceFetcher.Heartbeat(ctx, "source-fetcher-integration"); err != nil {
		t.Fatalf("record source fetcher heartbeat: %v", err)
	}
	readiness, err = sourceFetcher.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessReady {
		t.Fatalf("source fetcher readiness=%#v err=%v", readiness, err)
	}
	apiReadiness, err = controlPlane.Readiness(ctx)
	if err != nil || apiReadiness.State != devopsv1.ReadinessReady {
		t.Fatalf("DevOps API source-fetcher readiness=%#v err=%v", apiReadiness, err)
	}
}

func assertCheckReporterAuthorityAndHeartbeat(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	repository *devopspostgres.CheckReportingRepository,
) {
	t.Helper()
	readiness, err := repository.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessNotReady {
		t.Fatalf("check reporter admitted a missing heartbeat=%#v err=%v", readiness, err)
	}
	for _, table := range []string{
		"source_connections", "repository_binding_revisions", "pipeline_revisions",
		"pipeline_runs", "pipeline_run_tasks", "build_receipts", "check_receipts",
		"check_reporter_heartbeat", "audit_operations", "audit_outbox",
	} {
		table := table
		assertDenied(t, func() error {
			_, deniedErr := pool.Exec(ctx, `SELECT count(*) FROM delivery.`+table)
			return deniedErr
		})
	}
	assertDenied(t, func() error {
		_, deniedErr := pool.Exec(ctx, `SELECT delivery.advance_pipeline_run_task(
			'tenant-one', 'pipeline-run-000000000000000000000000000000000000000000000000',
			'pipeline-run-000000000000000000000000000000000000000000000000:report:1',
			'check-reporter-forged', 1, 'SUCCEEDED', 'COMPLETED', '{}'::jsonb, '{}'::jsonb
		)`)
		return deniedErr
	})
	_, err = pool.Exec(ctx, `SELECT * FROM delivery.claim_pipeline_run_task(
		'generic-report-worker', 30
	)`)
	assertPostgresCode(t, err, "42883")
	for _, query := range []string{
		`SELECT * FROM delivery.claim_source_fetch_task('forged-reporter', 30)`,
		`SELECT * FROM delivery.claim_build_task('forged-reporter', 30)`,
		`SELECT * FROM delivery.claim_audit_event('forged-reporter', 30)`,
		`SELECT * FROM delivery.worker_readiness()`,
	} {
		query := query
		assertDenied(t, func() error {
			_, deniedErr := pool.Exec(ctx, query)
			return deniedErr
		})
	}
	var callableFunctions int
	if err := pool.QueryRow(ctx, `SELECT count(*)
		  FROM pg_catalog.pg_proc AS procedure
		  JOIN pg_catalog.pg_namespace AS namespace
		    ON namespace.oid = procedure.pronamespace
		 WHERE namespace.nspname = 'delivery'
		   AND has_function_privilege(current_user, procedure.oid, 'EXECUTE')`).Scan(
		&callableFunctions,
	); err != nil || callableFunctions != 6 {
		t.Fatalf("check reporter callable function count=%d err=%v", callableFunctions, err)
	}
	if _, err := repository.Heartbeat(ctx, "check-reporter-integration"); err != nil {
		t.Fatalf("record check reporter heartbeat: %v", err)
	}
	readiness, err = repository.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessReady {
		t.Fatalf("check reporter readiness=%#v err=%v", readiness, err)
	}
}

func assertBuildWorkerAuthorityAndHeartbeat(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	repository *devopspostgres.BuildExecutionRepository,
) {
	t.Helper()
	readiness, err := repository.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessNotReady {
		t.Fatalf("build worker admitted a missing heartbeat=%#v err=%v", readiness, err)
	}
	for _, table := range []string{
		"pipeline_runs", "pipeline_run_tasks", "source_archives",
		"build_receipts", "build_worker_heartbeat", "pipeline_revisions",
	} {
		table := table
		assertDenied(t, func() error {
			_, deniedErr := pool.Exec(ctx, `SELECT count(*) FROM delivery.`+table)
			return deniedErr
		})
	}
	assertDenied(t, func() error {
		_, deniedErr := pool.Exec(
			ctx, `SELECT * FROM delivery.claim_source_fetch_task('forged-build-worker', 30)`,
		)
		return deniedErr
	})
	if _, err := repository.Heartbeat(ctx, "build-worker-integration"); err != nil {
		t.Fatalf("record build worker heartbeat: %v", err)
	}
	readiness, err = repository.Readiness(ctx)
	if err != nil || readiness.State != devopsv1.ReadinessReady {
		t.Fatalf("build worker readiness=%#v err=%v", readiness, err)
	}
}

func assertRepositoryDiscoveryQueue(t *testing.T, ctx context.Context, api *devopspostgres.ControlPlaneRepository, worker *devopspostgres.SourceObservationRepository, connection devopsv1.SourceConnection) {
	t.Helper()
	request := domain.RepositoryLookup{Page: 1, RepositoryPath: "matrix/service"}
	other := connection
	other.Metadata.Scope.TenantID = "other-tenant"
	stale := connection
	stale.Metadata.ResourceVersion++
	for _, c := range []devopsv1.SourceConnection{other, stale} {
		reply, _, err := api.LookupRepositories(ctx, c, request)
		if err != nil || reply.Status != domain.SourceChanged {
			t.Fatalf("foreign or changed connection accepted: %v %v", reply.Status, err)
		}
	}
	for _, abandon := range []bool{false, true} {
		limit, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		type response struct {
			value domain.RepositoryObservation
			at    time.Time
			err   error
		}
		done := make(chan response, 1)
		go func() { v, at, err := api.LookupRepositories(limit, connection, request); done <- response{v, at, err} }()
		var work sourceobservation.Lookup
		for {
			item, ok, err := worker.ClaimLookup(limit)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				work = item
				break
			}
			select {
			case early := <-done:
				t.Fatalf("lookup finished before claim: %v", early.err)
			case <-time.After(10 * time.Millisecond):
			}
		}
		if work.Scope != connection.Metadata.Scope || work.Source.Metadata.ID != connection.Metadata.ID || work.Version != connection.Metadata.ResourceVersion || work.Request != request {
			t.Fatal("wrong lookup identity")
		}
		if _, ok, err := worker.ClaimLookup(limit); err != nil || ok {
			t.Fatal("duplicate claim", err)
		}
		answer := domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{bindingRequest("selection", "checkout", connection.Metadata.ID, "matrix/service").Spec}}
		if abandon {
			cancel()
			if got := <-done; got.err == nil || len(got.value.Items) > 0 {
				t.Fatal("returned an abandoned answer")
			}
		}
		foreign := work
		foreign.Scope.TenantID = "other-tenant"
		denied := domain.RepositoryObservation{Status: domain.SourceDenied}
		for _, x := range []struct {
			job    sourceobservation.Lookup
			answer domain.RepositoryObservation
		}{{foreign, denied}, {work, answer}, {work, denied}} {
			if err := worker.ReplyLookup(ctx, x.job, x.answer); err != nil {
				t.Fatal(err)
			}
		}
		if !abandon {
			got := <-done
			if got.err != nil || got.at.IsZero() || got.value.Status != answer.Status || len(got.value.Items) != 1 || got.value.Items[0] != answer.Items[0] {
				t.Fatalf("wrong reply: %s %v", got.value.Status, got.err)
			}
		}
		cancel()
	}
}

func assertSourceObservationPersistenceAndFencing(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	sourceObserverDSN string,
	apiPool *pgxpool.Pool,
	apiRepository *devopspostgres.ControlPlaneRepository,
	configuration *pipelineconfiguration.Usecase,
	connectionID devopsv1.ResourceID,
	bindingIDs []devopsv1.ResourceID,
	connectionSpec devopsv1.SourceConnectionSpec,
) uint64 {
	t.Helper()
	apiReadiness, err := apiRepository.Readiness(ctx)
	if err != nil || apiReadiness.State != devopsv1.ReadinessNotReady {
		t.Fatalf("DevOps API admitted a missing source observer=%#v err=%v", apiReadiness, err)
	}
	sourcePool, err := pgxpool.New(ctx, sourceObserverDSN)
	if err != nil {
		t.Fatal("connect DevOps source observer pool")
	}
	defer sourcePool.Close()
	repository, err := devopspostgres.NewSourceObservationRepository(sourcePool)
	if err != nil {
		t.Fatal(err)
	}
	connectionForLookup, err := configuration.GetSourceConnection(ctx, pipelineconfiguration.GetSourceConnectionQuery{
		Authorization: auth(iamv1.ActionDevOpsSourceConnectionRead, iamv1.ResourceSourceConnection, connectionID), SourceConnectionID: connectionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := apiRepository.WithinTransaction(ctx, connectionForLookup.Metadata.Scope.TenantID, func(ctx context.Context, tx pipelineconfiguration.Transaction) error {
		revision, err := tx.SourceConfigurationVersion(ctx, connectionID)
		if err == nil && revision != 2 {
			t.Fatalf("wrong rotated connection version %d", revision)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	assertRepositoryDiscoveryQueue(t, ctx, apiRepository, repository, connectionForLookup)
	for _, runtime := range []*pgxpool.Pool{apiPool, sourcePool} {
		assertDenied(t, func() error {
			_, denied := runtime.Exec(ctx, "SELECT * FROM delivery.repository_lookups")
			return denied
		})
	}
	sourceReadiness, err := repository.Readiness(ctx)
	if err != nil || sourceReadiness.State != devopsv1.ReadinessNotReady {
		t.Fatalf("source observer admitted a missing heartbeat=%#v err=%v", sourceReadiness, err)
	}
	assertDenied(t, func() error {
		_, deniedErr := sourcePool.Exec(ctx, `SELECT count(*) FROM delivery.source_observation_tasks`)
		return deniedErr
	})
	assertDenied(t, func() error {
		_, deniedErr := sourcePool.Exec(ctx, `SELECT * FROM delivery.readiness()`)
		return deniedErr
	})
	assertDenied(t, func() error {
		_, deniedErr := apiPool.Exec(
			ctx, `SELECT delivery.record_source_observer_heartbeat('forged-api')`,
		)
		return deniedErr
	})
	if _, err := repository.Heartbeat(ctx, "source-observer-integration"); err != nil {
		t.Fatalf("record source observer heartbeat: %v", err)
	}
	sourceReadiness, err = repository.Readiness(ctx)
	if err != nil || sourceReadiness.State != devopsv1.ReadinessReady {
		t.Fatalf("source observer readiness=%#v err=%v", sourceReadiness, err)
	}
	apiReadiness, err = apiRepository.Readiness(ctx)
	if err != nil || apiReadiness.State != devopsv1.ReadinessReady {
		t.Fatalf("DevOps API source readiness=%#v err=%v", apiReadiness, err)
	}

	connectionLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || connectionLease.Kind != sourceobservation.WorkSourceConnection ||
		connectionLease.ResourceID != connectionID {
		t.Fatalf("claim source connection=%#v found=%t err=%v", connectionLease, found, err)
	}
	observedConnection, err := repository.CompleteSourceConnection(
		ctx,
		connectionLease,
		domain.SourceConnectionHealthObservation{
			Health: devopsv1.SourceConnectionReady,
			Reason: devopsv1.SourceConnectionReasonObserved,
		},
	)
	if err != nil || observedConnection.Status.Health != devopsv1.SourceConnectionReady {
		t.Fatalf("complete source connection=%#v err=%v", observedConnection, err)
	}

	pendingBindings := make(map[devopsv1.ResourceID]bool, len(bindingIDs))
	observedBindings := make(map[devopsv1.ResourceID]devopsv1.RepositoryBinding, len(bindingIDs))
	for _, bindingID := range bindingIDs {
		pendingBindings[bindingID] = true
	}
	for range bindingIDs {
		lease, found, err := repository.Claim(
			ctx, "source-observer-integration", sourceobservation.LeaseDuration,
		)
		if err != nil || !found || lease.Kind != sourceobservation.WorkRepositoryBinding ||
			!pendingBindings[lease.ResourceID] {
			t.Fatalf("claim repository binding=%#v found=%t err=%v", lease, found, err)
		}
		observedBinding, err := repository.CompleteRepositoryBinding(
			ctx,
			lease,
			domain.RepositoryBindingHealthObservation{
				Health: devopsv1.RepositoryBindingReady,
				Reason: devopsv1.RepositoryBindingReasonObserved,
			},
		)
		if err != nil || observedBinding.Status.Health != devopsv1.RepositoryBindingReady {
			t.Fatalf("complete repository binding=%#v err=%v", observedBinding, err)
		}
		observedBindings[lease.ResourceID] = observedBinding
		delete(pendingBindings, lease.ResourceID)
	}
	if len(pendingBindings) != 0 {
		t.Fatalf("unobserved repository bindings=%v", pendingBindings)
	}

	scheduledConnection, err := configuration.RecheckSourceConnection(
		ctx,
		pipelineconfiguration.RecheckSourceConnectionCommand{
			Authorization: auth(
				iamv1.ActionDevOpsSourceConnectionRecheck,
				iamv1.ResourceSourceConnection,
				connectionID,
			),
			SourceConnectionID:      connectionID,
			ExpectedResourceVersion: observedConnection.Metadata.ResourceVersion,
			IdempotencyKey:          "recheck-connection-integration-one",
		},
	)
	if err != nil || !reflect.DeepEqual(scheduledConnection.Value, observedConnection) {
		t.Fatalf("schedule source connection recheck=%#v err=%v", scheduledConnection, err)
	}
	recheckLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || recheckLease.Kind != sourceobservation.WorkSourceConnection ||
		recheckLease.ResourceID != connectionID ||
		recheckLease.ResourceVersion != observedConnection.Metadata.ResourceVersion {
		t.Fatalf("claim scheduled source connection=%#v found=%t err=%v", recheckLease, found, err)
	}
	secondScheduledConnection, err := configuration.RecheckSourceConnection(
		ctx,
		pipelineconfiguration.RecheckSourceConnectionCommand{
			Authorization: auth(
				iamv1.ActionDevOpsSourceConnectionRecheck,
				iamv1.ResourceSourceConnection,
				connectionID,
			),
			SourceConnectionID:      connectionID,
			ExpectedResourceVersion: observedConnection.Metadata.ResourceVersion,
			IdempotencyKey:          "recheck-connection-integration-two",
		},
	)
	if err != nil || !reflect.DeepEqual(secondScheduledConnection.Value, observedConnection) {
		t.Fatalf("schedule leased source connection recheck=%#v err=%v", secondScheduledConnection, err)
	}
	var leaseOwner string
	var leaseFence int64
	if err := admin.QueryRow(ctx, `SELECT lease_owner, fencing_token
		FROM delivery.source_observation_tasks
		WHERE tenant_id = 'tenant-one' AND resource_kind = 'SOURCE_CONNECTION'
		  AND resource_id = $1`, connectionID).Scan(&leaseOwner, &leaseFence); err != nil ||
		leaseOwner != "source-observer-integration" || leaseFence != int64(recheckLease.FencingToken) {
		t.Fatalf("recheck replaced active lease owner=%q fence=%d err=%v", leaseOwner, leaseFence, err)
	}
	observedConnection, err = repository.CompleteSourceConnection(
		ctx,
		recheckLease,
		domain.SourceConnectionHealthObservation{
			Health: devopsv1.SourceConnectionReady,
			Reason: devopsv1.SourceConnectionReasonObserved,
		},
	)
	if err != nil || observedConnection.Status.Health != devopsv1.SourceConnectionReady ||
		observedConnection.Metadata.ResourceVersion != recheckLease.ResourceVersion+1 {
		t.Fatalf("complete scheduled source connection=%#v err=%v", observedConnection, err)
	}

	recheckBindingID := bindingIDs[0]
	observedBinding := observedBindings[recheckBindingID]
	scheduledBinding, err := configuration.RecheckRepositoryBinding(
		ctx,
		pipelineconfiguration.RecheckRepositoryBindingCommand{
			Authorization: auth(
				iamv1.ActionDevOpsRepositoryBindingRecheck,
				iamv1.ResourceRepositoryBinding,
				recheckBindingID,
			),
			RepositoryBindingID:     recheckBindingID,
			ExpectedResourceVersion: observedBinding.Metadata.ResourceVersion,
			IdempotencyKey:          "recheck-binding-integration",
		},
	)
	if err != nil || !reflect.DeepEqual(scheduledBinding.Value, observedBinding) {
		t.Fatalf("schedule repository binding recheck=%#v err=%v", scheduledBinding, err)
	}
	bindingRecheckLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || bindingRecheckLease.Kind != sourceobservation.WorkRepositoryBinding ||
		bindingRecheckLease.ResourceID != recheckBindingID ||
		bindingRecheckLease.ResourceVersion != observedBinding.Metadata.ResourceVersion {
		t.Fatalf("claim scheduled repository binding=%#v found=%t err=%v", bindingRecheckLease, found, err)
	}
	observedBinding, err = repository.CompleteRepositoryBinding(
		ctx,
		bindingRecheckLease,
		domain.RepositoryBindingHealthObservation{
			Health: devopsv1.RepositoryBindingReady,
			Reason: devopsv1.RepositoryBindingReasonObserved,
		},
	)
	if err != nil || observedBinding.Status.Health != devopsv1.RepositoryBindingReady ||
		observedBinding.Metadata.ResourceVersion != bindingRecheckLease.ResourceVersion+1 {
		t.Fatalf("complete scheduled repository binding=%#v err=%v", observedBinding, err)
	}
	observedBindings[recheckBindingID] = observedBinding
	assertSourceRecheckAuditFacts(t, ctx, admin)

	fairProjectID := devopsv1.ResourceID("project-source-fairness")
	if _, err := configuration.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{
		Authorization: authForTenant(
			"tenant-two", iamv1.ActionDevOpsProjectCreate,
			iamv1.ResourceDevOpsProject, fairProjectID,
		),
		Request: devopsv1.CreateDevOpsProjectRequest{
			ID: fairProjectID, Name: "project-source-fairness",
		},
		IdempotencyKey: "create-project-source-fairness",
	}); err != nil {
		t.Fatalf("create source fairness project: %v", err)
	}
	fairConnectionID := devopsv1.ResourceID("connection-source-fairness")
	if _, err := configuration.CreateSourceConnection(
		ctx,
		pipelineconfiguration.CreateSourceConnectionCommand{
			Authorization: authForTenant(
				"tenant-two", iamv1.ActionDevOpsSourceConnectionCreate,
				iamv1.ResourceSourceConnection, fairConnectionID,
			),
			Request: devopsv1.CreateSourceConnectionRequest{
				ID: fairConnectionID, Name: "connection-source-fairness",
				Spec: connectionSpec,
			},
			IdempotencyKey: "create-connection-source-fairness",
		},
	); err != nil {
		t.Fatalf("create source fairness connection: %v", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE delivery.source_observation_tasks
		SET available_at = created_at
		WHERE tenant_id = 'tenant-one'
		  AND resource_kind = 'SOURCE_CONNECTION' AND resource_id = $1`, connectionID); err != nil {
		t.Fatalf("make older tenant source task due: %v", err)
	}
	fairLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || fairLease.TenantID != "tenant-two" ||
		fairLease.ResourceID != fairConnectionID {
		t.Fatalf("tenant-fair source claim=%#v found=%t err=%v", fairLease, found, err)
	}
	if _, err := repository.CompleteSourceConnection(
		ctx,
		fairLease,
		domain.SourceConnectionHealthObservation{
			Health: devopsv1.SourceConnectionUnavailable,
			Reason: devopsv1.SourceConnectionReasonSecretUnavailable,
		},
	); err != nil {
		t.Fatalf("complete fair-tenant source observation: %v", err)
	}

	staleLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || staleLease.TenantID != "tenant-one" ||
		staleLease.ResourceID != connectionID {
		t.Fatalf("claim source fencing fixture=%#v found=%t err=%v", staleLease, found, err)
	}
	result, err := admin.Exec(ctx, `UPDATE delivery.source_observation_tasks
		SET lease_owner = NULL, lease_expires_at = NULL
		WHERE tenant_id = $1 AND resource_kind = $2 AND resource_id = $3
		  AND fencing_token = $4`,
		staleLease.TenantID, staleLease.Kind, staleLease.ResourceID, staleLease.FencingToken,
	)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("release source fencing fixture rows=%d err=%v", result.RowsAffected(), err)
	}
	currentLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || currentLease.ResourceID != connectionID ||
		currentLease.FencingToken <= staleLease.FencingToken {
		t.Fatalf("reclaim source fencing fixture=%#v found=%t err=%v", currentLease, found, err)
	}
	equalObservation := domain.SourceConnectionHealthObservation{
		Health: devopsv1.SourceConnectionReady,
		Reason: devopsv1.SourceConnectionReasonObserved,
	}
	if _, err := repository.CompleteSourceConnection(
		ctx, staleLease, equalObservation,
	); !errors.Is(err, sourceobservation.ErrStaleLease) {
		t.Fatalf("stale source fencing completion error=%v", err)
	}
	refreshedConnection, err := repository.CompleteSourceConnection(
		ctx, currentLease, equalObservation,
	)
	if err != nil || refreshedConnection.Status.Health != devopsv1.SourceConnectionReady ||
		refreshedConnection.Metadata.ResourceVersion != observedConnection.Metadata.ResourceVersion+1 {
		t.Fatalf("equal source health refresh=%#v err=%v", refreshedConnection, err)
	}

	if _, err := admin.Exec(ctx, `UPDATE delivery.source_observation_tasks
		SET available_at = created_at
		WHERE tenant_id = 'tenant-two'
		  AND resource_kind = 'SOURCE_CONNECTION' AND resource_id = $1`, fairConnectionID); err != nil {
		t.Fatalf("make stale-version source fixture due: %v", err)
	}
	staleVersionLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || staleVersionLease.TenantID != "tenant-two" ||
		staleVersionLease.ResourceID != fairConnectionID {
		t.Fatalf("claim stale-version source fixture=%#v found=%t err=%v", staleVersionLease, found, err)
	}
	updatedFairSpec := connectionSpec
	updatedFairSpec.FetchCredentialRef = "secret-fetch-fairness-v2"
	if _, err := configuration.UpdateSourceConnection(
		ctx,
		pipelineconfiguration.UpdateSourceConnectionCommand{
			Authorization: authForTenant(
				"tenant-two", iamv1.ActionDevOpsSourceConnectionUpdate,
				iamv1.ResourceSourceConnection, fairConnectionID,
			),
			SourceConnectionID:      fairConnectionID,
			ExpectedResourceVersion: staleVersionLease.ResourceVersion,
			Request: devopsv1.UpdateSourceConnectionRequest{
				Spec: updatedFairSpec,
			},
			IdempotencyKey: "update-connection-source-fairness",
		},
	); err != nil {
		t.Fatalf("update stale-version source fixture: %v", err)
	}
	if _, err := repository.CompleteSourceConnection(
		ctx,
		staleVersionLease,
		domain.SourceConnectionHealthObservation{
			Health: devopsv1.SourceConnectionUnavailable,
			Reason: devopsv1.SourceConnectionReasonSecretUnavailable,
		},
	); !errors.Is(err, sourceobservation.ErrStaleLease) {
		t.Fatalf("stale source resource-version completion error=%v", err)
	}
	currentVersionLease, found, err := repository.Claim(
		ctx, "source-observer-integration", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || currentVersionLease.TenantID != "tenant-two" ||
		currentVersionLease.ResourceID != fairConnectionID ||
		currentVersionLease.ResourceVersion != staleVersionLease.ResourceVersion+1 {
		t.Fatalf("claim current source version=%#v found=%t err=%v", currentVersionLease, found, err)
	}
	if _, err := repository.CompleteSourceConnection(
		ctx,
		currentVersionLease,
		domain.SourceConnectionHealthObservation{
			Health: devopsv1.SourceConnectionUnavailable,
			Reason: devopsv1.SourceConnectionReasonSecretUnavailable,
		},
	); err != nil {
		t.Fatalf("complete current source version: %v", err)
	}

	var healthOperations, healthEvents, connectionEvents, bindingEvents, sanitizedEvents int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM delivery.audit_operations
		  WHERE operation_kind = 'SOURCE_HEALTH_OBSERVATION'),
		count(*),
		count(*) FILTER (
			WHERE document->>'action' = 'devops.source-connection.health-transitioned'
		),
		count(*) FILTER (
			WHERE document->>'action' = 'devops.repository-binding.health-transitioned'
		),
		count(*) FILTER (
			WHERE document#>>'{actor,id}' = 'system-devops-source-observer'
			  AND document::text NOT LIKE '%gitea.example.com%'
			  AND document::text NOT LIKE '%secret-%'
		)
		FROM delivery.audit_outbox
		WHERE operation_id LIKE 'source-observation-%'`).Scan(
		&healthOperations, &healthEvents, &connectionEvents, &bindingEvents,
		&sanitizedEvents,
	); err != nil || healthOperations != 5 || healthEvents != 5 ||
		connectionEvents != 3 || bindingEvents != 2 || sanitizedEvents != 5 {
		t.Fatalf(
			"source health Audit operations=%d events=%d connection=%d binding=%d sanitized=%d err=%v",
			healthOperations, healthEvents, connectionEvents, bindingEvents,
			sanitizedEvents, err,
		)
	}
	return refreshedConnection.Metadata.ResourceVersion
}

func testGitLabTicketAccess(t *testing.T, ctx context.Context, configuration *pipelineconfiguration.Usecase, apiPool, observerPool *pgxpool.Pool, api *devopspostgres.ControlPlaneRepository, worker *devopspostgres.SourceObservationRepository) {
	t.Helper()
	for _, pool := range []*pgxpool.Pool{apiPool, observerPool} {
		assertDenied(t, func() error { _, err := pool.Exec(ctx, "SELECT * FROM delivery.gitlab_grants"); return err })
	}
	assertDenied(t, func() error {
		_, err := apiPool.Exec(ctx, "SELECT * FROM delivery.access_gitlab_grant('a','b',NULL,NULL)")
		return err
	})
	const id devopsv1.ResourceID = "personal-source"
	created, err := configuration.CreateSourceConnection(ctx, pipelineconfiguration.CreateSourceConnectionCommand{
		Authorization:  auth(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, id),
		Request:        devopsv1.CreateSourceConnectionRequest{ID: id, Name: "personal-source", Spec: devopsv1.SourceConnectionSpec{AdapterID: devopsv1.GitLabAdapterID, EndpointOrigin: "https://git.example.test", FetchCredentialRef: "project-service", GitLabOAuthRef: "operator-app", GitLabAccess: devopsv1.GitLabPersonal}},
		IdempotencyKey: "create-source-personal"})
	if err != nil {
		t.Fatal(err)
	}
	c := created.Value
	tenant := c.Metadata.Scope.TenantID
	// Directory labels are available before either member grants personal access.
	const project devopsv1.ResourceID = "project-integration"
	sources, err := configuration.ListRepositorySources(ctx, pipelineconfiguration.RepositoryDirectoryQuery{
		ProjectID:   project,
		ProjectRead: auth(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project),
		Directory:   auth(iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, project),
		Authorize: func(action iamv1.Action, kind iamv1.ResourceKind, key devopsv1.ResourceID) (port.Authorization, error) {
			if kind == iamv1.ResourceDevOpsProject && key == project || kind == iamv1.ResourceSourceConnection && key == id {
				return auth(action, kind, key), nil
			}
			return port.Authorization{}, port.ErrPermissionDenied
		},
	})
	if err != nil || len(sources.Items) != 1 || sources.Items[0] != (devopsv1.RepositorySource{ID: id, Name: c.Metadata.Name, Provider: "GITLAB", Personal: true}) {
		t.Fatalf("GitLab source missing before account authorization: %v, %v", sources.Items, err)
	}
	for index, actor := range []string{"alice", "bob", "alice"} {
		q := domain.RepositoryLookup{Actor: actor, Project: "project-integration", Account: &devopsv1.GitLabAccountRequest{Action: "STATUS"}}
		limit, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() {
			r, _, err := api.LookupRepositories(limit, c, q)
			if err == nil && (r.Account == nil || r.Account.Status != "UNLINKED") {
				err = errors.New("wrong public account reply")
			}
			done <- err
		}()
		var work sourceobservation.Lookup
		for {
			item, ok, err := worker.ClaimLookup(limit)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				work = item
				break
			}
			select {
			case e := <-done:
				t.Fatalf("unclaimed account lookup: %v", e)
			case <-time.After(time.Millisecond * 10):
			}
		}
		if work.Request.Actor != actor || work.Request.Project != q.Project {
			t.Fatal("actor or project changed")
		}
		if _, _, err := worker.GitLabGrant(ctx, "another-tenant", work.Ticket, nil, nil); err == nil {
			t.Fatal("cross tenant ticket")
		}
		v, data, err := worker.GitLabGrant(ctx, tenant, work.Ticket, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 && v == 0 && len(data) == 0 {
			payload := []byte(strings.Repeat("opaque", 12))
			if n, _, err := worker.GitLabGrant(ctx, tenant, work.Ticket, &v, payload); err != nil || n != 1 {
				t.Fatal("insert grant", n, err)
			}
			if _, _, err := worker.GitLabGrant(ctx, tenant, work.Ticket, &v, payload); err == nil {
				t.Fatal("duplicate insert accepted")
			}
			v = 1
			payload[0] = 'x'
			if n, _, err := worker.GitLabGrant(ctx, tenant, work.Ticket, &v, payload); err != nil || n != 2 {
				t.Fatal("replace grant", n, err)
			}
			if _, _, err := worker.GitLabGrant(ctx, tenant, work.Ticket, &v, payload); err == nil {
				t.Fatal("stale grant replacement")
			}
		} else if actor == "bob" && (v != 0 || len(data) > 0) || actor == "alice" && (v != 2 || len(data) != 72 || data[0] != 'x') {
			t.Fatal("grant scope not isolated", v)
		}
		if err := worker.ReplyLookup(ctx, work, domain.RepositoryObservation{Status: domain.SourceReadable, Account: &devopsv1.GitLabAccount{Status: "UNLINKED"}}); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, _, err := worker.GitLabGrant(ctx, tenant, work.Ticket, nil, nil); err == nil {
			t.Fatal("completed ticket still opens grant")
		}
		stop()
	}
}

func assertSourceRecheckAuditFacts(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT operation.operation_kind,
		mutation.document, mutation.result_document, outbox.document
		FROM delivery.mutations AS mutation
		JOIN delivery.audit_operations AS operation
		  ON operation.tenant_id = mutation.tenant_id AND operation.id = mutation.id
		JOIN delivery.audit_outbox AS outbox
		  ON outbox.tenant_id = mutation.tenant_id AND outbox.operation_id = mutation.id
		WHERE mutation.tenant_id = 'tenant-one'
		  AND mutation.mutation_kind IN ('RECHECK_SOURCE_CONNECTION', 'RECHECK_REPOSITORY_BINDING')
		ORDER BY mutation.created_at, mutation.id`)
	if err != nil {
		t.Fatalf("read source recheck Audit facts: %v", err)
	}
	defer rows.Close()
	counts := map[auditv1.Action]int{}
	count := 0
	for rows.Next() {
		var operationKind string
		var recordDocument, resultDocument, eventDocument []byte
		if err := rows.Scan(&operationKind, &recordDocument, &resultDocument, &eventDocument); err != nil {
			t.Fatal(err)
		}
		var record pipelineconfiguration.MutationRecord
		var result pipelineconfiguration.MutationResult
		var event auditv1.Event
		if err := json.Unmarshal(recordDocument, &record); err != nil {
			t.Fatalf("decode source recheck mutation: %v", err)
		}
		if err := json.Unmarshal(resultDocument, &result); err != nil {
			t.Fatalf("decode source recheck result: %v", err)
		}
		if err := json.Unmarshal(eventDocument, &event); err != nil {
			t.Fatalf("decode source recheck Audit fact: %v", err)
		}
		if operationKind != "SOURCE_RECHECK_SCHEDULED" ||
			pipelineconfiguration.ValidateStoredMutation(pipelineconfiguration.StoredMutation{
				Record: record,
				Result: result,
			}) != nil ||
			auditv1.ValidateEventForSource(auditv1.SourceDevOps, event) != nil ||
			event.Result != auditv1.ResultSucceeded || event.Target != record.Target ||
			event.IAMDecisionID != auditv1.DecisionID(record.IAMDecisionID) {
			t.Fatalf("source recheck operation=%s record=%#v result=%#v event=%#v",
				operationKind, record, result, event)
		}
		counts[event.Action]++
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 3 || counts[auditv1.ActionDevOpsSourceConnectionRecheckScheduled] != 2 ||
		counts[auditv1.ActionDevOpsRepositoryBindingRecheckScheduled] != 1 {
		t.Fatalf("source recheck Audit counts=%#v total=%d", counts, count)
	}
}

func assertTerminalAuditFacts(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT operation.operation_kind, operation.target_id, outbox.document
		FROM delivery.audit_operations AS operation
		JOIN delivery.audit_outbox AS outbox
		  ON outbox.tenant_id = operation.tenant_id AND outbox.operation_id = operation.id
		WHERE operation.operation_kind = 'PIPELINE_RUN_TERMINAL'
		ORDER BY operation.id`)
	if err != nil {
		t.Fatalf("read PipelineRun terminal Audit facts: %v", err)
	}
	defer rows.Close()
	counts := map[auditv1.Outcome]int{}
	actorCounts := map[auditv1.ActorID]int{}
	count := 0
	for rows.Next() {
		var operationKind, targetID string
		var document []byte
		if err := rows.Scan(&operationKind, &targetID, &document); err != nil {
			t.Fatal(err)
		}
		var event auditv1.Event
		if err := json.Unmarshal(document, &event); err != nil {
			t.Fatalf("decode PipelineRun terminal Audit fact: %v", err)
		}
		if err := auditv1.ValidateEventForSource(auditv1.SourceDevOps, event); err != nil ||
			operationKind != "PIPELINE_RUN_TERMINAL" || event.Action != auditv1.ActionDevOpsPipelineRunCompleted ||
			event.Target.ID != targetID ||
			(event.Actor.ID != "system-devops-run-worker" && event.Actor.ID != "system-devops-run-control") ||
			event.IAMDecisionID != "" {
			t.Fatalf("PipelineRun terminal Audit fact=%#v operation=%s target=%s err=%v", event, operationKind, targetID, err)
		}
		counts[event.Outcome]++
		actorCounts[event.Actor.ID]++
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 8 || counts[auditv1.OutcomeSucceeded] != 1 ||
		counts[auditv1.OutcomeCancelled] != 5 || counts[auditv1.OutcomeManualIntervention] != 1 ||
		counts[auditv1.OutcomeFailed] != 1 || actorCounts["system-devops-run-worker"] != 6 ||
		actorCounts["system-devops-run-control"] != 2 {
		t.Fatalf("PipelineRun terminal Audit outcome counts=%#v actors=%#v total=%d", counts, actorCounts, count)
	}
}

func assertCancellationAuditFacts(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT operation.target_id, mutation.document, outbox.document
		FROM delivery.audit_operations AS operation
		JOIN delivery.mutations AS mutation
		  ON mutation.tenant_id = operation.tenant_id AND mutation.id = operation.id
		JOIN delivery.audit_outbox AS outbox
		  ON outbox.tenant_id = operation.tenant_id AND outbox.operation_id = operation.id
		WHERE operation.operation_kind = 'PIPELINE_RUN_CANCELLATION'
		ORDER BY operation.id`)
	if err != nil {
		t.Fatalf("read PipelineRun cancellation facts: %v", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var targetID string
		var operationDocument, eventDocument []byte
		if err := rows.Scan(&targetID, &operationDocument, &eventDocument); err != nil {
			t.Fatal(err)
		}
		var operation runcontrol.CancellationOperation
		var event auditv1.Event
		if err := json.Unmarshal(operationDocument, &operation); err != nil {
			t.Fatalf("decode PipelineRun cancellation Operation: %v", err)
		}
		if err := json.Unmarshal(eventDocument, &event); err != nil {
			t.Fatalf("decode PipelineRun cancellation Audit fact: %v", err)
		}
		if err := runcontrol.ValidateCancellationOperation(operation); err != nil ||
			auditv1.ValidateEventForSource(auditv1.SourceDevOps, event) != nil ||
			string(operation.RunID) != targetID || event.Target.ID != targetID ||
			event.Action != auditv1.ActionDevOpsPipelineRunCancellationRequested ||
			event.Result != auditv1.ResultAccepted || event.Outcome != "" || event.Reason != "" ||
			event.Actor.ID != auditv1.ActorID(operation.RequestedBy.ID) ||
			string(event.IAMDecisionID) != operation.IAMDecisionID {
			t.Fatalf("PipelineRun cancellation operation=%#v event=%#v target=%s err=%v",
				operation, event, targetID, err)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("PipelineRun cancellation fact count=%d", count)
	}
}

func assertReplayAuditFacts(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT operation.target_id, mutation.command_target_id,
		mutation.document, mutation.result_document, outbox.document
		FROM delivery.audit_operations AS operation
		JOIN delivery.mutations AS mutation
		  ON mutation.tenant_id = operation.tenant_id AND mutation.id = operation.id
		JOIN delivery.audit_outbox AS outbox
		  ON outbox.tenant_id = operation.tenant_id AND outbox.operation_id = operation.id
		WHERE operation.operation_kind = 'PIPELINE_RUN_REPLAY'
		ORDER BY operation.id`)
	if err != nil {
		t.Fatalf("read PipelineRun replay facts: %v", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var targetID, sourceRunID string
		var operationDocument, resultDocument, eventDocument []byte
		if err := rows.Scan(
			&targetID, &sourceRunID, &operationDocument, &resultDocument, &eventDocument,
		); err != nil {
			t.Fatal(err)
		}
		var operation runcontrol.ReplayOperation
		var result devopsv1.PipelineRun
		var event auditv1.Event
		if err := json.Unmarshal(operationDocument, &operation); err != nil {
			t.Fatalf("decode PipelineRun replay Operation: %v", err)
		}
		if err := json.Unmarshal(resultDocument, &result); err != nil {
			t.Fatalf("decode PipelineRun replay result: %v", err)
		}
		if err := json.Unmarshal(eventDocument, &event); err != nil {
			t.Fatalf("decode PipelineRun replay Audit fact: %v", err)
		}
		if err := runcontrol.ValidateStoredReplay(runcontrol.StoredReplay{
			Operation: operation, Result: result,
		}); err != nil || auditv1.ValidateEventForSource(auditv1.SourceDevOps, event) != nil ||
			string(operation.SourceRunID) != sourceRunID || string(result.ID) != targetID ||
			result.Replay == nil || string(result.Replay.CommandID) != operation.ID ||
			event.Action != auditv1.ActionDevOpsPipelineRunReplayed ||
			event.Target.ID != targetID || event.Result != auditv1.ResultAccepted ||
			event.Actor.ID != auditv1.ActorID(operation.RequestedBy.ID) ||
			string(event.IAMDecisionID) != operation.IAMDecisionID {
			t.Fatalf("PipelineRun replay operation=%#v result=%#v event=%#v source=%s target=%s err=%v",
				operation, result, event, sourceRunID, targetID, err)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("PipelineRun replay fact count=%d", count)
	}
}

func assertRunLifecyclePersistenceAndFencing(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	workerPool *pgxpool.Pool,
	checkReporterPool *pgxpool.Pool,
	sourceFetcher *devopspostgres.SourceAcquisitionRepository,
	buildRepository *devopspostgres.BuildExecutionRepository,
	checkRepository *devopspostgres.CheckReportingRepository,
	runController *runcontrol.Service,
	ledger mainline.Ledger,
) {
	t.Helper()
	if command, found, err := checkRepository.Claim(
		ctx, "check-reporter-no-fetch", checkreporting.LeaseDuration,
	); err != nil || found {
		t.Fatalf("check reporter claimed FETCH=%#v found=%t err=%v", command, found, err)
	}
	firstCommand, found, err := sourceFetcher.Claim(
		ctx, "source-fetcher-first", sourceacquisition.LeaseDuration,
	)
	first := firstCommand.Lease
	if err != nil || !found || first.Mode != runlifecycle.ClaimExecute ||
		first.Run.Status.State != devopsv1.PipelineRunFetching ||
		first.Intent.Stage != devopsv1.PipelineRunStageFetch || first.FencingToken != 1 {
		t.Fatalf("first PipelineRun task claim=%#v found=%t err=%v", first, found, err)
	}
	_, err = admin.Exec(
		ctx,
		`SELECT delivery.advance_pipeline_run_task(
		    $1, $2, $3, $4, $5, 'VERIFYING', NULL, '{}'::jsonb, NULL
		)`,
		first.TenantID,
		first.Run.ID,
		first.Intent.CommandID,
		first.WorkerID,
		int64(first.FencingToken),
	)
	assertPostgresCode(t, err, "55000")
	renewedFirst, err := sourceFetcher.Renew(
		ctx, first.Guard(), sourceacquisition.LeaseDuration,
	)
	if err != nil || renewedFirst.Before(first.LeaseExpiresAt) {
		t.Fatalf("renew first PipelineRun task=%s err=%v", renewedFirst, err)
	}
	makeRunTaskDue(t, ctx, admin, first.Intent.CommandID)
	recoveredCommand, found, err := sourceFetcher.Claim(
		ctx, "source-fetcher-recovered", sourceacquisition.LeaseDuration,
	)
	recovered := recoveredCommand.Lease
	if err != nil || !found || recovered.Mode != runlifecycle.ClaimObserve ||
		recovered.Run.ID != first.Run.ID || recovered.Intent != first.Intent ||
		recovered.FencingToken != first.FencingToken+1 {
		t.Fatalf("recovered PipelineRun task claim=%#v found=%t err=%v", recovered, found, err)
	}
	if _, err := sourceFetcher.Renew(
		ctx, first.Guard(), sourceacquisition.LeaseDuration,
	); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("stale PipelineRun task renewal error=%v", err)
	}
	if _, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
		Command: recoveredCommand,
		State:   devopsv1.PipelineRunVerifying,
		Receipt: sourceArchiveReceipt(recoveredCommand),
	}); err != nil {
		t.Fatalf("complete recovered fetch task: %v", err)
	}
	if command, found, err := checkRepository.Claim(
		ctx, "check-reporter-no-verify", checkreporting.LeaseDuration,
	); err != nil || found {
		t.Fatalf("check reporter claimed VERIFY=%#v found=%t err=%v", command, found, err)
	}
	firstBuild := claimExpectedBuild(
		t, ctx, buildRepository, recovered.Run.ID, runlifecycle.ClaimExecute,
	)
	assertBuildReceiptTamperRejected(t, ctx, admin, workerPool, firstBuild)
	assertDenied(t, func() error {
		_, deniedErr := workerPool.Exec(ctx, `SELECT delivery.advance_pipeline_run_task(
			$1, $2, $3, $4, $5, 'REPORTING', NULL::text, '{}'::jsonb, NULL::jsonb
		)`, firstBuild.Lease.TenantID, firstBuild.Lease.Run.ID,
			firstBuild.Lease.Intent.CommandID, firstBuild.Lease.WorkerID,
			int64(firstBuild.Lease.FencingToken))
		return deniedErr
	})
	makeRunTaskDue(t, ctx, admin, firstBuild.Lease.Intent.CommandID)
	recoveredBuild := claimExpectedBuild(
		t, ctx, buildRepository, recovered.Run.ID, runlifecycle.ClaimObserve,
	)
	if !recoveredBuild.StartedAt.Equal(firstBuild.StartedAt) ||
		!recoveredBuild.DeadlineAt.Equal(firstBuild.DeadlineAt) {
		t.Fatalf(
			"build takeover changed execution window first=%s/%s recovered=%s/%s",
			firstBuild.StartedAt,
			firstBuild.DeadlineAt,
			recoveredBuild.StartedAt,
			recoveredBuild.DeadlineAt,
		)
	}
	if _, err := buildRepository.Renew(
		ctx, firstBuild.Lease.Guard(), buildexecution.LeaseDuration,
	); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("stale build task renewal error=%v", err)
	}
	renewedBuildLease, err := buildRepository.Renew(
		ctx, recoveredBuild.Lease.Guard(), buildexecution.LeaseDuration,
	)
	if err != nil || !renewedBuildLease.After(recoveredBuild.Lease.LeaseExpiresAt) {
		t.Fatalf(
			"renew current build task old=%s new=%s err=%v",
			recoveredBuild.Lease.LeaseExpiresAt,
			renewedBuildLease,
			err,
		)
	}
	firstBuildLog := assertBuildLogPersistence(
		t, ctx, admin, workerPool, buildRepository, firstBuild, recoveredBuild,
	)
	assertPublicBuildLogRead(
		t, ctx, admin, apiPool, runController, recoveredBuild.Lease.Run.ID,
	)
	if _, err := buildRepository.Complete(ctx, buildexecution.Completion{
		Command: firstBuild, State: devopsv1.PipelineRunReporting,
		Receipt: buildReceipt(firstBuild, devopsbuildv1.ConclusionPassed),
	}); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("stale build task completion error=%v", err)
	}
	if _, err := buildRepository.Complete(ctx, buildexecution.Completion{
		Command: recoveredBuild, State: devopsv1.PipelineRunReporting,
		Receipt: buildReceipt(recoveredBuild, devopsbuildv1.ConclusionPassed),
	}); err != nil {
		t.Fatalf("complete recovered build task: %v", err)
	}
	if err := buildRepository.AppendLogs(
		ctx, recoveredBuild, firstBuildLog,
	); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("completed build accepted a log replay: %v", err)
	}
	report := claimExpectedCheckReport(
		t, ctx, checkRepository, recovered.Run.ID, runlifecycle.ClaimExecute,
	)
	assertCheckReceiptTamperRejected(t, ctx, admin, checkReporterPool, report)
	reportReceipt, err := checkreporting.NewReceipt(report, 101)
	if err != nil {
		t.Fatalf("build check receipt: %v", err)
	}
	makeRunTaskDue(t, ctx, admin, report.Lease.Intent.CommandID)
	recoveredReport := claimExpectedCheckReport(
		t, ctx, checkRepository, recovered.Run.ID, runlifecycle.ClaimObserve,
	)
	if _, err := checkRepository.Complete(ctx, checkreporting.Completion{
		Command: report, State: devopsv1.PipelineRunSucceeded,
		Reason: devopsv1.PipelineRunReasonCompleted, Receipt: &reportReceipt,
	}); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("stale check report completion error=%v", err)
	}
	succeeded, err := checkRepository.Complete(ctx, checkreporting.Completion{
		Command: recoveredReport, State: devopsv1.PipelineRunSucceeded,
		Reason: devopsv1.PipelineRunReasonCompleted, Receipt: &reportReceipt,
	})
	if err != nil || succeeded.Status.CompletedAt == nil {
		t.Fatalf("complete successful PipelineRun=%#v err=%v", succeeded, err)
	}

	fetchCommand := claimExpectedSourceFetch(t, ctx, sourceFetcher, "")
	fetch := fetchCommand.Lease
	if _, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
		Command: fetchCommand,
		State:   devopsv1.PipelineRunVerifying,
		Receipt: sourceArchiveReceipt(fetchCommand),
	}); err != nil {
		t.Fatalf("advance reconciliation run to verify: %v", err)
	}
	build := claimExpectedBuild(
		t, ctx, buildRepository, fetch.Run.ID, runlifecycle.ClaimExecute,
	)
	if _, err := buildRepository.Complete(ctx, buildexecution.Completion{
		Command: build, State: devopsv1.PipelineRunReporting,
		Receipt: buildReceipt(build, devopsbuildv1.ConclusionFailed),
	}); err != nil {
		t.Fatalf("advance reconciliation run to report: %v", err)
	}
	assertVerificationResult(t, readCheckTiming(t, ctx, ledger, fetch.Run), "FAILED", "PASSED", "FAILED")
	report = claimExpectedCheckReport(
		t, ctx, checkRepository, fetch.Run.ID, runlifecycle.ClaimExecute,
	)
	reconciling, err := checkRepository.MarkUncertain(ctx, runlifecycle.Reconciliation{
		Lease: report.Lease, NextAttemptAt: databaseFuture(),
	})
	if err != nil || reconciling.Status.State != devopsv1.PipelineRunReconciling {
		t.Fatalf("mark report uncertain=%#v err=%v", reconciling, err)
	}
	makeRunTaskDue(t, ctx, admin, report.Lease.Intent.CommandID)
	observed := claimExpectedCheckReport(
		t, ctx, checkRepository, fetch.Run.ID, runlifecycle.ClaimObserve,
	)
	if observed.Lease.Intent.CommandID != report.Lease.Intent.CommandID {
		t.Fatalf("reconciliation replaced report intent: %#v", observed)
	}
	for expected := uint64(1); expected <= runlifecycle.MaximumReconciliationAttempts; expected++ {
		attempts, err := checkRepository.Defer(ctx, runlifecycle.Reconciliation{
			Lease: observed.Lease, NextAttemptAt: databaseFuture(),
		})
		if err != nil || attempts != expected {
			t.Fatalf("defer reconciliation %d returned %d: %v", expected, attempts, err)
		}
		makeRunTaskDue(t, ctx, admin, report.Lease.Intent.CommandID)
		observed = claimExpectedCheckReport(
			t, ctx, checkRepository, fetch.Run.ID, runlifecycle.ClaimObserve,
		)
		if observed.Lease.ReconciliationAttempts != expected {
			t.Fatalf("reconciliation attempts=%d want=%d", observed.Lease.ReconciliationAttempts, expected)
		}
	}
	if _, err := checkRepository.Defer(ctx, runlifecycle.Reconciliation{
		Lease: observed.Lease, NextAttemptAt: databaseFuture(),
	}); !errors.Is(err, runlifecycle.ErrReconciliationExhausted) {
		t.Fatalf("exhausted reconciliation deferral error=%v", err)
	}
	manual, err := checkRepository.Complete(ctx, checkreporting.Completion{
		Command: observed, State: devopsv1.PipelineRunManualIntervention,
		Reason: devopsv1.PipelineRunReasonReconciliationExhausted,
	})
	if err != nil || manual.Status.CompletedAt == nil {
		t.Fatalf("complete manual-intervention PipelineRun=%#v err=%v", manual, err)
	}

	cancelledCommand := claimExpectedSourceFetch(t, ctx, sourceFetcher, "")
	cancelledTask := cancelledCommand.Lease
	pending, err := runController.Cancel(ctx, runcontrol.CancelCommand{
		Authorization: auth(
			iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, cancelledTask.Run.ID,
		),
		RunID: cancelledTask.Run.ID, ExpectedResourceVersion: cancelledTask.Run.Status.ResourceVersion,
		IdempotencyKey: "cancel-active-integration",
	})
	if err != nil || pending.Value.Status.CompletedAt != nil ||
		pending.Value.Status.CancellationRequestedAt == nil ||
		pending.Value.Status.State != devopsv1.PipelineRunFetching {
		t.Fatalf("request active PipelineRun cancellation=%#v err=%v", pending, err)
	}
	if _, err := sourceFetcher.Renew(
		ctx, cancelledTask.Guard(), sourceacquisition.LeaseDuration,
	); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("cancelled PipelineRun retained its old lease: %v", err)
	}
	staleCancellation := cancelledCommand
	staleCancellation.Lease.Run = pending.Value
	if _, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
		Command: staleCancellation,
		State:   devopsv1.PipelineRunCancelled,
		Reason:  devopsv1.PipelineRunReasonCancelled,
	}); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("cancelled PipelineRun accepted its old fence: %v", err)
	}
	recoveredCancellationCommand := claimExpectedSourceFetch(
		t, ctx, sourceFetcher, cancelledTask.Run.ID,
	)
	recoveredCancellation := recoveredCancellationCommand.Lease
	if recoveredCancellation.Mode != runlifecycle.ClaimObserve ||
		recoveredCancellation.Intent != cancelledTask.Intent ||
		recoveredCancellation.Run.Status.CancellationRequestedAt == nil {
		t.Fatalf("cancelled PipelineRun did not recover its exact intent: %#v", recoveredCancellation)
	}
	cancelled, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
		Command: recoveredCancellationCommand,
		State:   devopsv1.PipelineRunCancelled,
		Reason:  devopsv1.PipelineRunReasonCancelled,
	})
	if err != nil || cancelled.Status.CompletedAt == nil ||
		cancelled.Status.Stage != devopsv1.PipelineRunStageFetch ||
		cancelled.Status.CancellationRequestedAt == nil ||
		!cancelled.Status.CancellationRequestedAt.Equal(*pending.Value.Status.CancellationRequestedAt) {
		t.Fatalf("complete active PipelineRun cancellation=%#v err=%v", cancelled, err)
	}

	failureCommand := claimExpectedSourceFetch(t, ctx, sourceFetcher, "")
	failed, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
		Command: failureCommand,
		State:   devopsv1.PipelineRunFailed,
		Reason:  devopsv1.PipelineRunReasonSourceUnavailable,
	})
	if err != nil || failed.Status.State != devopsv1.PipelineRunFailed ||
		failed.Status.Reason != devopsv1.PipelineRunReasonSourceUnavailable {
		t.Fatalf("complete failed source fetch=%#v err=%v", failed, err)
	}
	var failedReceiptCount int
	if err := admin.QueryRow(
		ctx,
		`SELECT count(*) FROM delivery.source_archives WHERE run_id = $1`,
		failureCommand.Lease.Run.ID,
	).Scan(&failedReceiptCount); err != nil || failedReceiptCount != 0 {
		t.Fatalf("failed source fetch receipt count=%d err=%v", failedReceiptCount, err)
	}

	type claimResult struct {
		lease runlifecycle.Lease
		found bool
		err   error
	}
	startClaims := make(chan struct{})
	claimResults := make(chan claimResult, 3)
	for index := 0; index < 3; index++ {
		index := index
		go func() {
			<-startClaims
			command, found, err := sourceFetcher.Claim(
				ctx,
				fmt.Sprintf("source-fetcher-quota-%d", index),
				sourceacquisition.LeaseDuration,
			)
			claimResults <- claimResult{lease: command.Lease, found: found, err: err}
		}()
	}
	close(startClaims)
	activeRuns := make([]runlifecycle.Lease, 0, runlifecycle.DefaultActiveRuns)
	for range 3 {
		result := <-claimResults
		if result.err != nil {
			t.Fatalf("concurrent active-run claim: %v", result.err)
		}
		if result.found {
			activeRuns = append(activeRuns, result.lease)
		}
	}
	if uint64(len(activeRuns)) != runlifecycle.DefaultActiveRuns ||
		activeRuns[0].Run.ID == activeRuns[1].Run.ID {
		t.Fatalf("concurrent active-run quota claims=%#v", activeRuns)
	}
	for _, active := range activeRuns {
		pending, err := runController.Cancel(ctx, runcontrol.CancelCommand{
			Authorization: auth(
				iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, active.Run.ID,
			),
			RunID: active.Run.ID, ExpectedResourceVersion: active.Run.Status.ResourceVersion,
			IdempotencyKey: "cancel-quota-" + string(active.Run.ID),
		})
		if err != nil || pending.Value.Status.CancellationRequestedAt == nil ||
			pending.Value.Status.CompletedAt != nil {
			t.Fatalf("request quota PipelineRun cancellation=%#v err=%v", pending, err)
		}
		if _, err := sourceFetcher.Renew(
			ctx, active.Guard(), sourceacquisition.LeaseDuration,
		); !errors.Is(err, runlifecycle.ErrStaleLease) {
			t.Fatalf("quota PipelineRun retained its old lease: %v", err)
		}
		recoveredCommand = claimExpectedSourceFetch(t, ctx, sourceFetcher, active.Run.ID)
		recovered = recoveredCommand.Lease
		if _, err := sourceFetcher.Complete(ctx, sourceacquisition.Completion{
			Command: recoveredCommand,
			State:   devopsv1.PipelineRunCancelled,
			Reason:  devopsv1.PipelineRunReasonCancelled,
		}); err != nil {
			t.Fatalf("cancel quota test PipelineRun: %v", err)
		}
	}
	var archiveCount, invalidArchiveCount int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM delivery.source_archives),
		(SELECT count(*)
		   FROM delivery.source_archives AS archive
		   JOIN delivery.pipeline_run_tasks AS task
		     ON task.tenant_id = archive.tenant_id
		    AND task.run_id = archive.run_id
		    AND task.command_id = archive.command_id
		  WHERE task.stage <> 'FETCH' OR task.status <> 'COMPLETED')`).Scan(
		&archiveCount, &invalidArchiveCount,
	); err != nil || archiveCount != 2 || invalidArchiveCount != 0 {
		t.Fatalf(
			"source archive receipts=%d invalid=%d err=%v",
			archiveCount, invalidArchiveCount, err,
		)
	}
	// The database also enforces admission independently of the reporting process.
	for _, update := range []string{
		`UPDATE delivery.check_receipts SET document=document-'adapterId'`,
		`UPDATE delivery.check_receipts SET document=jsonb_set(document,'{adapterId}','null'::jsonb)`,
		`UPDATE delivery.check_receipts SET adapter_id='source-adapter-unreviewed-v1',
		 document=jsonb_set(document,'{adapterId}','"source-adapter-unreviewed-v1"'::jsonb)`,
	} {
		_, updateErr := admin.Exec(ctx, update)
		var denied *pgconn.PgError
		if !errors.As(updateErr, &denied) || denied.Code != "23514" || denied.ConstraintName != "check_receipts_values_valid" {
			t.Fatalf("receipt without reviewed source identity: %v", updateErr)
		}
	}
	var checkReceiptCount, invalidCheckReceiptCount int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM delivery.check_receipts),
		(SELECT count(*)
		   FROM delivery.check_receipts AS receipt
		   JOIN delivery.pipeline_runs AS run
		     ON run.tenant_id = receipt.tenant_id
		    AND run.id = receipt.run_id
		   JOIN delivery.pipeline_run_tasks AS task
		     ON task.tenant_id = receipt.tenant_id
		    AND task.run_id = receipt.run_id
		    AND task.command_id = receipt.command_id
		  WHERE task.stage <> 'REPORT' OR task.status <> 'COMPLETED'
		     OR run.state NOT IN ('SUCCEEDED', 'FAILED'))`).Scan(
		&checkReceiptCount, &invalidCheckReceiptCount,
	); err != nil || checkReceiptCount != 1 || invalidCheckReceiptCount != 0 {
		t.Fatalf(
			"check receipts=%d invalid=%d err=%v",
			checkReceiptCount, invalidCheckReceiptCount, err,
		)
	}
	// The journey can outlive the 30-second heartbeat. This fixture drives
	// the repository directly, without the real reporter's background loop.
	if _, err := checkRepository.Heartbeat(ctx, "check-reporter-integration"); err != nil {
		t.Fatal(err)
	}
	reporterReadiness, err := checkRepository.Readiness(ctx)
	if err != nil || reporterReadiness.State != devopsv1.ReadinessReady {
		t.Fatalf("check reporter post-journey readiness=%#v err=%v", reporterReadiness, err)
	}
}

type unexpectedReport struct{ t *testing.T }

func (u unexpectedReport) ID() devopsv1.ResourceID { return "source-adapter-gitea-v1" }
func (u unexpectedReport) Create(context.Context, checkreporting.Command) (checkreporting.Receipt, error) {
	u.t.Fatal("workflow attempted a Git check")
	return checkreporting.Receipt{}, nil
}
func (u unexpectedReport) Observe(context.Context, checkreporting.Command) (checkreporting.Receipt, bool, error) {
	u.t.Fatal("workflow contacted a Git provider")
	return checkreporting.Receipt{}, false, nil
}

func claimExpectedCheckReport(
	t *testing.T,
	ctx context.Context,
	repository *devopspostgres.CheckReportingRepository,
	expectedRunID devopsv1.ResourceID,
	expectedMode runlifecycle.ClaimMode,
) checkreporting.Command {
	t.Helper()
	command, found, err := repository.Claim(
		ctx, "check-reporter-current", checkreporting.LeaseDuration,
	)
	if err != nil || !found || command.Lease.Run.ID != expectedRunID ||
		(command.Lease.Run.Status.State != devopsv1.PipelineRunReporting &&
			command.Lease.Run.Status.State != devopsv1.PipelineRunReconciling) ||
		command.Lease.Intent.Stage != devopsv1.PipelineRunStageReport ||
		command.Lease.Mode != expectedMode ||
		command.Connection.Metadata.ID != command.BindingRevision.Spec.SourceConnectionID ||
		command.BindingRevision.Metadata.ID != command.Lease.Run.Input.RepositoryBindingID ||
		command.BindingRevision.ContentDigest != command.Lease.Run.Input.RepositoryBindingDigest ||
		command.Revision.ID != command.Lease.Run.Input.PipelineRevisionID ||
		command.Revision.ContentDigest != command.Lease.Run.Input.PipelineRevisionDigest ||
		command.BuildReceipt.RunID != command.Lease.Run.ID ||
		command.BuildReceipt.InputDigest != command.Lease.Run.InputDigest {
		t.Fatalf(
			"claim REPORT run=%s mode=%s returned run=%s mode=%s found=%t err=%v",
			expectedRunID, expectedMode, command.Lease.Run.ID, command.Lease.Mode, found, err,
		)
	}
	return command
}

func claimExpectedBuild(
	t *testing.T,
	ctx context.Context,
	repository *devopspostgres.BuildExecutionRepository,
	expectedRunID devopsv1.ResourceID,
	expectedMode runlifecycle.ClaimMode,
) buildexecution.Command {
	t.Helper()
	command, found, err := repository.Claim(
		ctx, "build-worker-current", buildexecution.LeaseDuration,
	)
	if err != nil || !found || command.Lease.Run.ID != expectedRunID ||
		command.Lease.Run.Status.State != devopsv1.PipelineRunVerifying ||
		command.Lease.Intent.Stage != devopsv1.PipelineRunStageVerify ||
		command.Lease.Mode != expectedMode ||
		command.DeadlineAt.Sub(command.StartedAt) != buildexecution.ExecutionDeadline ||
		command.Archive.RunID != expectedRunID ||
		command.Revision.ID != command.Lease.Run.Input.PipelineRevisionID {
		t.Fatalf(
			"claim VERIFY run=%s returned %#v found=%t err=%v",
			expectedRunID,
			command,
			found,
			err,
		)
	}
	return command
}

func assertBuildReceiptTamperRejected(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	workerPool *pgxpool.Pool,
	command buildexecution.Command,
) {
	t.Helper()
	validDocument, err := json.Marshal(buildReceipt(command, devopsbuildv1.ConclusionPassed))
	if err != nil {
		t.Fatalf("encode build receipt fixture: %v", err)
	}
	tests := []struct {
		name        string
		wantMessage string
		mutate      func(map[string]any)
	}{
		{
			name:        "unknown field",
			wantMessage: "build receipt shape is invalid",
			mutate: func(document map[string]any) {
				document["nativeOutput"] = "must-not-cross-boundary"
			},
		},
		{
			name:        "foreign node with a recomputed receipt digest",
			wantMessage: "build receipt authority is invalid",
			mutate: func(document map[string]any) {
				r := buildReceipt(command, devopsbuildv1.ConclusionPassed)
				r.ExecutorID = devopsv1.PoolRunnerPrefix("other-tenant") + strings.Repeat("f", 64)
				document["executorId"] = r.ExecutorID
				document["contentDigest"] = devopsbuildv1.DigestReceipt(*r)
			},
		},
		{
			name:        "archive binding",
			wantMessage: "build receipt authority is invalid",
			mutate: func(document map[string]any) {
				document["sourceArchiveDigest"] = "sha256:" + strings.Repeat("0", 64)
			},
		},
		{
			name:        "content digest",
			wantMessage: "build receipt digest is invalid",
			mutate: func(document map[string]any) {
				document["contentDigest"] = "sha256:" + strings.Repeat("0", 64)
			},
		},
	}
	for _, test := range tests {
		t.Run("database rejects build receipt "+test.name, func(t *testing.T) {
			var document map[string]any
			if err := json.Unmarshal(validDocument, &document); err != nil {
				t.Fatalf("decode build receipt fixture: %v", err)
			}
			test.mutate(document)
			submitted, err := json.Marshal(document)
			if err != nil {
				t.Fatalf("encode changed build receipt: %v", err)
			}
			_, err = workerPool.Exec(
				ctx,
				`SELECT delivery.complete_build_task(
				    $1, $2, $3, $4, $5, 'REPORTING', NULL::text,
				    $6::jsonb, NULL::jsonb, NULL::jsonb
				)`,
				command.Lease.TenantID,
				command.Lease.Run.ID,
				command.Lease.Intent.CommandID,
				command.Lease.WorkerID,
				int64(command.Lease.FencingToken),
				submitted,
			)
			var postgresError *pgconn.PgError
			if !errors.As(err, &postgresError) || postgresError.Code != "22023" ||
				postgresError.Message != test.wantMessage {
				t.Fatalf("changed build receipt error=%v", err)
			}
		})
	}
	var count int
	if err := admin.QueryRow(
		ctx,
		`SELECT count(*) FROM delivery.build_receipts WHERE run_id = $1`,
		command.Lease.Run.ID,
	).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rejected build receipts persisted count=%d err=%v", count, err)
	}
}

func assertCheckReceiptTamperRejected(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	checkReporterPool *pgxpool.Pool,
	command checkreporting.Command,
) {
	t.Helper()
	receipt, err := checkreporting.NewReceipt(command, 101)
	if err != nil {
		t.Fatalf("build check receipt fixture: %v", err)
	}
	validDocument, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("encode check receipt fixture: %v", err)
	}
	tests := []struct {
		name        string
		wantMessage string
		mutate      func(map[string]any)
	}{
		{
			name:        "unknown field",
			wantMessage: "check receipt shape is invalid",
			mutate: func(document map[string]any) {
				document["providerResponse"] = "must-not-cross-boundary"
			},
		},
		{
			name:        "different source protocol",
			wantMessage: "check receipt authority is invalid",
			mutate: func(document map[string]any) {
				document["adapterId"] = "source-adapter-other-v1"
			},
		},
		{
			name:        "binding",
			wantMessage: "check receipt authority is invalid",
			mutate: func(document map[string]any) {
				document["repositoryBindingDigest"] = "sha256:" + strings.Repeat("0", 64)
			},
		},
		{
			name:        "request digest",
			wantMessage: "check request digest is invalid",
			mutate: func(document map[string]any) {
				document["requestDigest"] = "sha256:" + strings.Repeat("0", 64)
			},
		},
		{
			name:        "content digest",
			wantMessage: "check receipt digest is invalid",
			mutate: func(document map[string]any) {
				document["contentDigest"] = "sha256:" + strings.Repeat("0", 64)
			},
		},
	}
	for _, test := range tests {
		t.Run("database rejects check receipt "+test.name, func(t *testing.T) {
			var document map[string]any
			if err := json.Unmarshal(validDocument, &document); err != nil {
				t.Fatalf("decode check receipt fixture: %v", err)
			}
			test.mutate(document)
			submitted, err := json.Marshal(document)
			if err != nil {
				t.Fatalf("encode changed check receipt: %v", err)
			}
			_, err = checkReporterPool.Exec(
				ctx,
				`SELECT delivery.complete_check_report_task(
				    $1, $2, $3, $4, $5, 'SUCCEEDED', 'COMPLETED',
				    $6::jsonb, NULL::jsonb, NULL::jsonb
				)`,
				command.Lease.TenantID,
				command.Lease.Run.ID,
				command.Lease.Intent.CommandID,
				command.Lease.WorkerID,
				int64(command.Lease.FencingToken),
				submitted,
			)
			var postgresError *pgconn.PgError
			if !errors.As(err, &postgresError) || postgresError.Code != "22023" ||
				postgresError.Message != test.wantMessage {
				t.Fatalf("changed check receipt error=%v", err)
			}
		})
	}
	_, err = checkReporterPool.Exec(
		ctx,
		`SELECT delivery.complete_check_report_task(
		    $1, $2, $3, $4, $5, 'SUCCEEDED', 'COMPLETED',
		    NULL::jsonb, NULL::jsonb, NULL::jsonb
		)`,
		command.Lease.TenantID,
		command.Lease.Run.ID,
		command.Lease.Intent.CommandID,
		command.Lease.WorkerID,
		int64(command.Lease.FencingToken),
	)
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != "22023" ||
		postgresError.Message != "check report completion receipt is invalid" {
		t.Fatalf("receipt-free successful check completion error=%v", err)
	}
	var count int
	if err := admin.QueryRow(
		ctx,
		`SELECT count(*) FROM delivery.check_receipts WHERE run_id = $1`,
		command.Lease.Run.ID,
	).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rejected check receipts persisted count=%d err=%v", count, err)
	}
}

func buildReceipt(
	command buildexecution.Command,
	conclusion devopsbuildv1.Conclusion,
) *devopsbuildv1.Receipt {
	first := devopsbuildv1.StepConclusionPassed
	second := devopsbuildv1.StepConclusionPassed
	if conclusion == devopsbuildv1.ConclusionFailed {
		second = devopsbuildv1.StepConclusionFailed
	} else if conclusion == devopsbuildv1.ConclusionCancelled {
		first, second = devopsbuildv1.StepConclusionCancelled, devopsbuildv1.StepConclusionNotRun
	}
	receipt := devopsbuildv1.Receipt{
		TenantID:               command.Lease.TenantID,
		RunID:                  command.Lease.Run.ID,
		CommandID:              command.Lease.Intent.CommandID,
		InputDigest:            command.Lease.Run.InputDigest,
		SourceArchiveDigest:    command.Archive.ArchiveDigest,
		PipelineRevisionID:     command.Revision.ID,
		PipelineRevisionDigest: command.Revision.ContentDigest,
		ExecutorID:             "executor-integration",
		ExecutorProfile:        command.Revision.Spec.ExecutorProfile,
		ToolchainImageDigest:   command.Revision.Spec.ToolchainImageDigest,
		Conclusion:             conclusion,
		Steps: [2]devopsbuildv1.StepReceipt{
			{
				Ordinal: command.Revision.Spec.Steps[0].Ordinal,
				Kind:    command.Revision.Spec.Steps[0].Kind, Conclusion: first,
			},
			{
				Ordinal: command.Revision.Spec.Steps[1].Ordinal,
				Kind:    command.Revision.Spec.Steps[1].Kind, Conclusion: second,
			},
		},
	}
	receipt.ContentDigest = devopsbuildv1.DigestReceipt(receipt)
	return &receipt
}

func assertBuildLogPersistence(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	workerPool *pgxpool.Pool,
	repository *devopspostgres.BuildExecutionRepository,
	stale buildexecution.Command,
	current buildexecution.Command,
) devopsbuildv1.LogBatch {
	t.Helper()
	request := buildRequest(t, current)
	first := postgresBuildLogBatch(
		t, request, request.Steps[0], devopsbuildv1.LogProgress{},
		[]string{
			"[stdout] test ok\n", "[stdout] coverage ok\n",
			"[stderr] race scan ok\n", "[stdout] package scan ok\n",
		},
	)
	second := postgresBuildLogBatch(
		t, request, request.Steps[1], first.Next,
		[]string{"[stdout] vet ok\n", "[stdout] analyzer ok\n"},
	)
	if err := repository.AppendLogs(
		ctx, stale, first,
	); !errors.Is(err, runlifecycle.ErrStaleLease) {
		t.Fatalf("stale build log fence error=%v", err)
	}
	assertBuildLogTamperRejected(t, ctx, workerPool, current, first)
	if err := repository.AppendLogs(ctx, current, first); err != nil {
		t.Fatalf("append first build logs: %v", err)
	}
	if err := repository.AppendLogs(ctx, current, first); err != nil {
		t.Fatalf("replay equal first build logs: %v", err)
	}
	changed := first
	changed.Chunks = append([]devopsbuildv1.LogChunk(nil), first.Chunks...)
	changed.Chunks[0].Content = "[stdout] best ok\n"
	changed.Chunks[0].ContentDigest = devopsbuildv1.DigestLogChunk(
		changed.ExecutionID, changed.Step, changed.Chunks[0],
	)
	changed.ContentDigest = devopsbuildv1.DigestLogBatch(changed)
	if err := repository.AppendLogs(ctx, current, changed); err == nil {
		t.Fatal("changed build log sequence replay succeeded")
	} else {
		assertPostgresCode(t, err, "MX409")
	}
	if err := repository.AppendLogs(ctx, current, second); err != nil {
		t.Fatalf("append second build logs: %v", err)
	}

	var (
		count           int
		minimumSequence int64
		maximumSequence int64
		maximumBytes    int64
		expiredExactly  bool
	)
	if err := admin.QueryRow(
		ctx,
		`SELECT count(*), min(last_sequence), max(last_sequence),
		        max(next_normalized_bytes),
		        bool_and(expires_at = created_at + interval '14 days')
		   FROM delivery.pipeline_run_logs
		  WHERE tenant_id = $1 AND run_id = $2 AND command_id = $3`,
		current.Lease.TenantID,
		current.Lease.Run.ID,
		current.Lease.Intent.CommandID,
	).Scan(
		&count, &minimumSequence, &maximumSequence, &maximumBytes, &expiredExactly,
	); err != nil || count != 2 || minimumSequence != int64(first.Next.LastSequence) ||
		maximumSequence != int64(second.Next.LastSequence) ||
		maximumBytes != second.Next.NormalizedBytes || !expiredExactly {
		t.Fatalf(
			"stored build logs count=%d sequence=%d..%d bytes=%d retention=%t err=%v",
			count, minimumSequence, maximumSequence, maximumBytes, expiredExactly, err,
		)
	}
	return first
}

func assertPublicBuildLogRead(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	runController *runcontrol.Service,
	runID devopsv1.ResourceID,
) {
	t.Helper()
	read := func(after uint64) devopsv1.PipelineRunLogPage {
		page, err := runController.Logs(ctx, runcontrol.LogQuery{
			Authorization: auth(
				iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, runID,
			),
			RunID: runID, AfterSequence: after,
		})
		if err != nil {
			t.Fatalf("read PipelineRun logs after %d: %v", after, err)
		}
		if err := devopsv1.ValidatePipelineRunLogPage(page); err != nil {
			t.Fatalf("validate PipelineRun logs after %d: %v", after, err)
		}
		return page
	}
	first := read(0)
	if len(first.Chunks) != devopsv1.FixedLogPageChunkCount || !first.HasMore ||
		first.Truncated || first.NextSequence != 4 {
		t.Fatalf("first public PipelineRun log page=%#v", first)
	}
	for _, chunk := range first.Chunks {
		if chunk.Step != (devopsv1.VerificationStep{
			Ordinal: 1, Kind: devopsv1.VerificationStepGoTest,
		}) || !chunk.ExpiresAt.After(first.ReadAt) {
			t.Fatalf("first public PipelineRun log chunk=%#v", chunk)
		}
	}
	second := read(first.NextSequence)
	if len(second.Chunks) != 2 || second.HasMore || second.Truncated ||
		second.NextSequence != 6 {
		t.Fatalf("second public PipelineRun log page=%#v", second)
	}
	for _, chunk := range second.Chunks {
		if chunk.Step != (devopsv1.VerificationStep{
			Ordinal: 2, Kind: devopsv1.VerificationStepGoVet,
		}) {
			t.Fatalf("second public PipelineRun log chunk=%#v", chunk)
		}
	}
	empty := read(second.NextSequence)
	if len(empty.Chunks) != 0 || empty.HasMore || empty.Truncated ||
		empty.NextSequence != second.NextSequence {
		t.Fatalf("empty public PipelineRun log page=%#v", empty)
	}
	otherTenant := authForTenant(
		"tenant-two", iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, runID,
	)
	if _, err := runController.Logs(ctx, runcontrol.LogQuery{
		Authorization: otherTenant, RunID: runID,
	}); !errors.Is(err, runcontrol.ErrNotFound) {
		t.Fatalf("cross-tenant PipelineRun log read error=%v", err)
	}
	if _, err := admin.Exec(
		ctx,
		`UPDATE delivery.pipeline_run_logs
		    SET created_at = transaction_timestamp() - interval '15 days',
		        expires_at = transaction_timestamp() - interval '1 day'
		  WHERE tenant_id = 'tenant-one' AND run_id = $1 AND step_ordinal = 1`,
		runID,
	); err != nil {
		t.Fatalf("expire first PipelineRun log batch: %v", err)
	}
	truncatedAuthorization := auth(
		iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, runID,
	)
	truncatedAuthorization.RequestID = "request-log-retention-truncated"
	truncated, err := runController.Logs(ctx, runcontrol.LogQuery{
		Authorization: truncatedAuthorization, RunID: runID,
	})
	if err != nil || !truncated.Truncated || truncated.HasMore ||
		len(truncated.Chunks) != 2 || truncated.Chunks[0].Sequence != 5 ||
		truncated.NextSequence != 6 {
		t.Fatalf("retention-truncated PipelineRun logs=%#v err=%v", truncated, err)
	}

	var count, digestCount int
	var sanitized bool
	if err := admin.QueryRow(
		ctx,
		`SELECT count(*),
		        count(DISTINCT outbox.document->>'requestDigest'),
		        bool_and(
		            outbox.document->>'action' = 'devops.pipeline-run.logs-read'
		            AND outbox.document#>>'{target,kind}' = 'PIPELINE_RUN'
		            AND outbox.document#>>'{target,id}' = $1
		            AND outbox.document->>'result' = 'SUCCEEDED'
		            AND outbox.document->>'iamDecisionId' = $2
		            AND outbox.document::text NOT LIKE '%test ok%'
		            AND outbox.document::text NOT LIKE '%executionId%'
		            AND outbox.document::text NOT LIKE '%contentDigest%'
		        )
		   FROM delivery.audit_operations AS operation
		   JOIN delivery.audit_outbox AS outbox
		     ON outbox.tenant_id = operation.tenant_id
		    AND outbox.operation_id = operation.id
		  WHERE operation.tenant_id = 'tenant-one'
		    AND operation.operation_kind = 'PIPELINE_RUN_LOG_READ'
		    AND operation.target_kind = 'PIPELINE_RUN'
		    AND operation.target_id = $1`,
		runID, "decision-"+string(runID),
	).Scan(&count, &digestCount, &sanitized); err != nil ||
		count != 4 || digestCount != 3 || !sanitized {
		t.Fatalf("PipelineRun log Audit count=%d digests=%d sanitized=%t err=%v",
			count, digestCount, sanitized, err)
	}
	assertPipelineRunLogReadTamperRejected(t, ctx, admin, apiPool, runID)
}

func assertPipelineRunLogReadTamperRejected(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	runID devopsv1.ResourceID,
) {
	t.Helper()
	var eventDocument []byte
	if err := admin.QueryRow(
		ctx,
		`SELECT outbox.document
		   FROM delivery.audit_operations AS operation
		   JOIN delivery.audit_outbox AS outbox
		     ON outbox.tenant_id = operation.tenant_id
		    AND outbox.operation_id = operation.id
		  WHERE operation.tenant_id = 'tenant-one'
		    AND operation.operation_kind = 'PIPELINE_RUN_LOG_READ'
		    AND operation.target_id = $1
		    AND outbox.document->>'requestId' = 'request-integration'
		  ORDER BY operation.created_at, operation.id
		  LIMIT 1`,
		runID,
	).Scan(&eventDocument); err != nil {
		t.Fatalf("load PipelineRun log Audit fixture: %v", err)
	}
	var event auditv1.Event
	if err := json.Unmarshal(eventDocument, &event); err != nil {
		t.Fatalf("decode PipelineRun log Audit fixture: %v", err)
	}
	operation := runcontrol.LogReadOperation{
		SchemaVersion: "v1", ID: string(event.OperationID), TenantID: "tenant-one",
		Kind: "READ_PIPELINE_RUN_LOGS", RunID: runID,
		RequestedBy: devopsv1.SubjectRef{
			Kind: devopsv1.SubjectKind(event.Actor.Type), ID: string(event.Actor.ID),
		},
		IAMDecisionID: string(event.IAMDecisionID), IAMAction: iamv1.ActionDevOpsLogRead,
		IAMResource:   iamv1.ResourceReference{Kind: iamv1.ResourcePipelineRun, ID: string(runID)},
		RequestDigest: event.RequestDigest,
		Target:        event.Target,
		RequestID:     event.RequestID, CorrelationID: event.CorrelationID,
		TraceParent: event.TraceParent, CreatedAt: event.OccurredAt,
	}
	matched := false
	for _, cursor := range []uint64{0, 4, 6} {
		operation.AfterSequence = cursor
		if runcontrol.ValidateLogReadOperation(operation) == nil {
			matched = true
			break
		}
	}
	if !matched || runcontrol.ValidateLogReadSubmission(runcontrol.LogReadSubmission{
		Operation: operation, AuditEvent: event,
	}) != nil {
		t.Fatal("stored PipelineRun log Audit fixture does not reconstruct its Operation")
	}

	tests := []struct {
		name   string
		mutate func(map[string]any, map[string]any)
	}{
		{
			name: "independent log resource",
			mutate: func(operation, _ map[string]any) {
				operation["iamResource"].(map[string]any)["kind"] = "PIPELINE_LOG"
			},
		},
		{
			name: "changed Audit action",
			mutate: func(_ map[string]any, audit map[string]any) {
				audit["action"] = string(auditv1.ActionDevOpsPipelineRunCompleted)
			},
		},
		{
			name: "log content in Audit",
			mutate: func(_ map[string]any, audit map[string]any) {
				audit["content"] = "[stdout] forbidden"
			},
		},
	}
	for _, test := range tests {
		t.Run("database rejects PipelineRun log read "+test.name, func(t *testing.T) {
			tx, err := apiPool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if _, err := tx.Exec(ctx, "SET LOCAL TIME ZONE 'UTC'"); err != nil {
				t.Fatal(err)
			}
			var tenant string
			if err := tx.QueryRow(
				ctx, "SELECT set_config('matrix.devops_tenant_id', 'tenant-one', true)",
			).Scan(&tenant); err != nil || tenant != "tenant-one" {
				t.Fatalf("set PipelineRun log tenant=%q err=%v", tenant, err)
			}
			var now time.Time
			if err := tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&now); err != nil {
				t.Fatal(err)
			}
			currentOperation := operation
			currentOperation.CreatedAt = now.UTC()
			currentEvent := event
			currentEvent.OccurredAt = now.UTC()
			var operationMap, eventMap map[string]any
			operationBytes, _ := json.Marshal(currentOperation)
			eventBytes, _ := json.Marshal(currentEvent)
			if json.Unmarshal(operationBytes, &operationMap) != nil ||
				json.Unmarshal(eventBytes, &eventMap) != nil {
				t.Fatal("decode PipelineRun log tamper fixture")
			}
			test.mutate(operationMap, eventMap)
			operationBytes, _ = json.Marshal(operationMap)
			eventBytes, _ = json.Marshal(eventMap)
			var page []byte
			err = tx.QueryRow(
				ctx,
				`SELECT page_document FROM delivery.read_pipeline_run_logs(
				    $1, $2, $3::jsonb, $4::jsonb
				)`,
				runID, int64(operation.AfterSequence), operationBytes, eventBytes,
			).Scan(&page)
			assertPostgresCode(t, err, "22023")
		})
	}
}

func assertBuildLogTamperRejected(
	t *testing.T,
	ctx context.Context,
	workerPool *pgxpool.Pool,
	command buildexecution.Command,
	batch devopsbuildv1.LogBatch,
) {
	t.Helper()
	valid, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		wantMessage string
		mutate      func(map[string]any)
	}{
		{
			name: "unknown field", wantMessage: "build log batch is invalid",
			mutate: func(value map[string]any) { value["native"] = "forbidden" },
		},
		{
			name: "execution identity", wantMessage: "build log execution identity is invalid",
			mutate: func(value map[string]any) {
				value["executionId"] = "sha256:" + strings.Repeat("f", 64)
			},
		},
		{
			name: "chunk digest", wantMessage: "build log chunk digest is invalid",
			mutate: func(value map[string]any) {
				value["chunks"].([]any)[0].(map[string]any)["contentDigest"] =
					"sha256:" + strings.Repeat("f", 64)
			},
		},
		{
			name: "batch digest", wantMessage: "build log batch digest is invalid",
			mutate: func(value map[string]any) {
				value["contentDigest"] = "sha256:" + strings.Repeat("f", 64)
			},
		},
		{
			name: "control content", wantMessage: "build log chunk content is invalid",
			mutate: func(value map[string]any) {
				value["chunks"].([]any)[0].(map[string]any)["content"] =
					"[stdout] unsafe\x1b[31m"
			},
		},
	}
	for _, test := range tests {
		t.Run("database rejects build log "+test.name, func(t *testing.T) {
			var document map[string]any
			if err := json.Unmarshal(valid, &document); err != nil {
				t.Fatal(err)
			}
			test.mutate(document)
			submitted, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			_, err = workerPool.Exec(
				ctx,
				`SELECT delivery.append_build_logs($1, $2, $3, $4, $5, $6)`,
				command.Lease.TenantID,
				command.Lease.Run.ID,
				command.Lease.Intent.CommandID,
				command.Lease.WorkerID,
				int64(command.Lease.FencingToken),
				submitted,
			)
			var postgresError *pgconn.PgError
			if !errors.As(err, &postgresError) || postgresError.Code != "22023" ||
				postgresError.Message != test.wantMessage {
				t.Fatalf("changed build logs error=%v", err)
			}
		})
	}
}

func buildRequest(
	t *testing.T,
	command buildexecution.Command,
) devopsbuildv1.Request {
	t.Helper()
	steps := command.Revision.Spec.Steps
	request := devopsbuildv1.Request{
		RunnerSet:              command.RunnerSet,
		TenantID:               command.Lease.TenantID,
		RunID:                  command.Lease.Run.ID,
		CommandID:              command.Lease.Intent.CommandID,
		InputDigest:            command.Lease.Run.InputDigest,
		SourceArchiveDigest:    command.Archive.ArchiveDigest,
		SourceArchiveBytes:     command.Archive.ArchiveBytes,
		SourceExpandedBytes:    command.Archive.ExpandedBytes,
		SourcePathCount:        command.Archive.PathCount,
		PipelineRevisionID:     command.Revision.ID,
		PipelineRevisionDigest: command.Revision.ContentDigest,
		VerificationProfile:    command.Revision.Spec.VerificationProfile,
		ExecutorProfile:        command.Revision.Spec.ExecutorProfile,
		ToolchainImageDigest:   command.Revision.Spec.ToolchainImageDigest,
		DependencyEgress:       command.Revision.Spec.DependencyEgress,
		Steps:                  [2]devopsv1.VerificationStep{steps[0], steps[1]},
		Limits:                 command.Revision.Spec.Limits,
		StartedAt:              command.StartedAt,
		DeadlineAt:             command.DeadlineAt,
	}
	if err := devopsbuildv1.ValidateRequest(request); err != nil {
		t.Fatal(err)
	}
	return request
}

func postgresBuildLogBatch(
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

func admitExecutionRun(
	t *testing.T,
	ctx context.Context,
	configuration *pipelineconfiguration.Usecase,
	controlRepository *devopspostgres.ControlPlaneRepository,
	observerPool *pgxpool.Pool,
	tenant devopsv1.TenantID,
) devopsv1.ResourceID {
	t.Helper()
	projectID := devopsv1.ResourceID("project-process-gate")
	connectionID := devopsv1.ResourceID("connection-process-gate")
	bindingID := devopsv1.ResourceID("binding-process-gate")
	pipelineID := devopsv1.ResourceID("pipeline-process-gate")
	if _, err := configuration.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{
		Authorization: authForTenant(tenant, iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectID),
		Request: devopsv1.CreateDevOpsProjectRequest{
			ID: projectID, Name: "process-gate-project",
		},
		IdempotencyKey: "create-project-process-gate",
	}); err != nil {
		t.Fatal(err)
	}
	_, err := configuration.CreateSourceConnection(
		ctx,
		pipelineconfiguration.CreateSourceConnectionCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsSourceConnectionCreate,
				iamv1.ResourceSourceConnection,
				connectionID,
			),
			Request: devopsv1.CreateSourceConnectionRequest{
				ID: connectionID, Name: "process-gate-source",
				Spec: devopsv1.SourceConnectionSpec{
					AdapterID:           "source-adapter-gitea-v1",
					EndpointOrigin:      "https://gitea.process.example",
					WebhookSecretRef:    "process-webhook-secret",
					FetchCredentialRef:  "process-fetch-secret",
					ReportCredentialRef: "process-report-secret",
				},
			},
			IdempotencyKey: "create-connection-process-gate",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	bindingRequest := bindingRequest(bindingID, projectID, connectionID, "matrix/process-gate")
	bindingRequest.Spec.ExternalRepositoryID = "701"
	bindingRequest.Spec.TrustedDefaultBranch = "main"
	if _, err := configuration.CreateRepositoryBinding(
		ctx,
		pipelineconfiguration.CreateRepositoryBindingCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsRepositoryBindingCreate,
				iamv1.ResourceRepositoryBinding,
				bindingID,
			),
			Request: bindingRequest, IdempotencyKey: "create-binding-process-gate",
		},
	); err != nil {
		t.Fatal(err)
	}
	pipeline, err := configuration.CreatePipeline(
		ctx,
		pipelineconfiguration.CreatePipelineCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsPipelineCreate, iamv1.ResourcePipeline, pipelineID,
			),
			Request: devopsv1.CreatePipelineRequest{
				ID: pipelineID, Name: "process-gate-pipeline", ProjectID: projectID,
				Draft: draft(bindingID),
			},
			IdempotencyKey: "create-pipeline-process-gate",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configuration.ActivatePipeline(
		ctx,
		pipelineconfiguration.ActivatePipelineCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineID,
			),
			PipelineID: pipelineID, ExpectedResourceVersion: pipeline.Value.Metadata.ResourceVersion,
			IdempotencyKey: "activate-pipeline-process-gate",
		},
	); err != nil {
		t.Fatal(err)
	}

	observer, err := devopspostgres.NewSourceObservationRepository(observerPool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observer.Heartbeat(ctx, "source-observer-process-gate"); err != nil {
		t.Fatal(err)
	}
	connectionLease, found, err := observer.Claim(
		ctx, "source-observer-process-gate", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || connectionLease.TenantID != tenant || connectionLease.ResourceID != connectionID ||
		connectionLease.Kind != sourceobservation.WorkSourceConnection {
		t.Fatalf("claim process source connection=%#v found=%t err=%v", connectionLease, found, err)
	}
	observedConnection, err := observer.CompleteSourceConnection(
		ctx,
		connectionLease,
		domain.SourceConnectionHealthObservation{
			Health: devopsv1.SourceConnectionReady,
			Reason: devopsv1.SourceConnectionReasonObserved,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	bindingLease, found, err := observer.Claim(
		ctx, "source-observer-process-gate", sourceobservation.LeaseDuration,
	)
	if err != nil || !found || bindingLease.TenantID != tenant || bindingLease.Kind != sourceobservation.WorkRepositoryBinding ||
		bindingLease.ResourceID != bindingID {
		t.Fatalf("claim process repository binding=%#v found=%t err=%v", bindingLease, found, err)
	}
	if _, err := observer.CompleteRepositoryBinding(
		ctx,
		bindingLease,
		domain.RepositoryBindingHealthObservation{
			Health: devopsv1.RepositoryBindingReady,
			Reason: devopsv1.RepositoryBindingReasonObserved,
		},
	); err != nil {
		t.Fatal(err)
	}

	admission, err := runadmission.NewUsecase(
		controlRepository, runadmission.Config{MaxTransactionAttempts: 5},
	)
	if err != nil {
		t.Fatal(err)
	}
	command := sourceAdmissionCommand(
		connectionID,
		observedConnection.Metadata.ResourceVersion,
		bindingRequest.Spec.ExternalRepositoryID,
		"123e4567-e89b-42d3-a456-000000000701",
	)
	command.Change.Scope.TenantID = tenant
	command.Change.TrustedBaseBranch = "main"
	admitted, err := admission.Admit(ctx, command)
	if err != nil || admitted.Replayed || len(admitted.Admission.Runs) != 1 {
		t.Fatalf("admit process execution run=%#v err=%v", admitted, err)
	}
	return admitted.Admission.Runs[0].ID
}

func claimExpectedSourceFetch(
	t *testing.T,
	ctx context.Context,
	repository *devopspostgres.SourceAcquisitionRepository,
	expectedRunID devopsv1.ResourceID,
) sourceacquisition.Command {
	t.Helper()
	command, found, err := repository.Claim(
		ctx, "source-fetcher-current", sourceacquisition.LeaseDuration,
	)
	if err != nil || !found ||
		(expectedRunID != "" && command.Lease.Run.ID != expectedRunID) ||
		command.Lease.Run.Status.State != devopsv1.PipelineRunFetching ||
		command.Lease.Intent.Stage != devopsv1.PipelineRunStageFetch {
		t.Fatalf(
			"claim FETCH run=%s returned %#v found=%t err=%v",
			expectedRunID, command, found, err,
		)
	}
	return command
}

func sourceArchiveReceipt(
	command sourceacquisition.Command,
) *sourcearchive.Receipt {
	return &sourcearchive.Receipt{
		TenantID:          command.Lease.TenantID,
		RunID:             command.Lease.Run.ID,
		CommandID:         command.Lease.Intent.CommandID,
		InputDigest:       command.Lease.Run.InputDigest,
		HeadCommit:        command.Lease.Run.Input.Change.HeadCommit,
		TrustedBaseCommit: command.Lease.Run.Input.Change.TrustedBaseCommit,
		MediaType:         sourceacquisition.ArchiveMediaType,
		ArchiveDigest:     "sha256:" + strings.Repeat("a", 64),
		ArchiveBytes:      1024,
		ExpandedBytes:     4096,
		PathCount:         2,
	}
}

func makeRunTaskDue(t *testing.T, ctx context.Context, admin *pgx.Conn, commandID string) {
	t.Helper()
	result, err := admin.Exec(
		ctx,
		`UPDATE delivery.pipeline_run_tasks
		    SET available_at = transaction_timestamp(),
		        lease_expires_at = CASE
		            WHEN lease_owner IS NULL THEN NULL
		            ELSE transaction_timestamp() - interval '1 microsecond'
		        END
		  WHERE command_id = $1 AND status = 'INTENT'`,
		commandID,
	)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("make PipelineRun task due rows=%d err=%v", result.RowsAffected(), err)
	}
}

func databaseFuture() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)
}

func runtimeDSN(t *testing.T, adminDSN, role, password string) string {
	t.Helper()
	value, err := url.Parse(adminDSN)
	if err != nil || value.Scheme != "postgresql" {
		t.Fatal("parse DevOps integration DSN")
	}
	value.User = url.UserPassword(role, password)
	return value.String()
}

func auth(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) port.Authorization {
	return authForTenant("tenant-one", action, kind, id)
}

func authForTenant(
	tenantID devopsv1.TenantID,
	action iamv1.Action,
	kind iamv1.ResourceKind,
	id devopsv1.ResourceID,
) port.Authorization {
	return port.Authorization{
		TenantID: tenantID, Subject: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-one"},
		DecisionID: "decision-" + string(id), Action: action,
		Resource:  iamv1.ResourceReference{Kind: kind, ID: string(id)},
		RequestID: "request-integration", CorrelationID: "correlation-integration",
	}
}

func bindingRequest(id, projectID, connectionID devopsv1.ResourceID, path string) devopsv1.CreateRepositoryBindingRequest {
	return devopsv1.CreateRepositoryBindingRequest{ID: id, Name: string(id), ProjectID: projectID,
		Spec: devopsv1.RepositoryBindingSpec{SourceConnectionID: connectionID, ExternalRepositoryID: "external-" + id, RepositoryPath: path, TrustedDefaultBranch: "main"}}
}

func draft(bindingID devopsv1.ResourceID) devopsv1.PipelineDraftSpec {
	return devopsv1.PipelineDraftSpec{RepositoryBindingID: bindingID, TriggerPolicy: devopsv1.TriggerChange,
		VerificationProfile: devopsv1.VerificationGo126OfflineV1, DependencyEgress: devopsv1.DependencyEgressNone,
		ReporterPolicy: devopsv1.ReporterChangeCheckV1}
}

func sourceAdmissionCommand(
	connectionID devopsv1.ResourceID,
	connectionVersion uint64,
	externalRepositoryID devopsv1.ResourceID,
	deliveryID string,
) runadmission.Command {
	return runadmission.Command{
		Change: domain.NormalizedChange{
			Scope:                           devopsv1.ResourceScope{TenantID: "tenant-one"},
			SourceConnectionID:              connectionID,
			VerifiedSourceConnectionVersion: connectionVersion,
			ExternalRepositoryID:            externalRepositoryID,
			TrustedBaseBranch:               "release",
			DeliveryID:                      deliveryID,
			CanonicalPayloadDigest:          "sha256:" + strings.Repeat("a", 64),
			Change: devopsv1.ChangeIdentity{
				Number: 42, Action: devopsv1.ChangeUpdated,
				HeadCommit:        strings.Repeat("1", 40),
				TrustedBaseCommit: strings.Repeat("2", 40),
			},
		},
		RequestID: "request-admission-integration", CorrelationID: "correlation-admission-integration",
		TraceParent: "00-5bf92f3577b34da6a3ce929d0e0e4736-10f067aa0ba902b7-01",
	}
}

func signedGiteaIngressCommand(secret []byte, changed bool) sourceingress.Command {
	extra := ""
	if changed {
		extra = `,"sender":{"id":99,"login":"ignored-provider-user"}`
	}
	body := []byte(fmt.Sprintf(`{
  "action":"synchronized",
  "number":42,
  "repository":{
    "id":42,
    "full_name":"matrix/service",
    "url":"https://gitea.example.com/api/v1/repos/matrix/service",
    "html_url":"https://gitea.example.com/matrix/service",
    "clone_url":"https://gitea.example.com/matrix/service.git",
    "object_format_name":"sha1"
  },
  "pull_request":{
    "number":42,
    "base":{
      "ref":"release",
      "sha":"%s",
      "repo_id":42,
      "repo":{
        "id":42,
        "full_name":"matrix/service",
        "url":"https://gitea.example.com/api/v1/repos/matrix/service",
        "html_url":"https://gitea.example.com/matrix/service",
        "clone_url":"https://gitea.example.com/matrix/service.git",
        "object_format_name":"sha1"
      }
    },
    "head":{"ref":"feature/change","sha":"%s","repo_id":77}
  }%s
}`, strings.Repeat("2", 40), strings.Repeat("1", 40), extra))
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return sourceingress.Command{
		Scope:              devopsv1.ResourceScope{TenantID: "tenant-one"},
		SourceConnectionID: "connection-integration",
		Headers: map[devopsv1.ResourceID]map[string]string{
			"source-adapter-gitea-v1": {
				"X-Gitea-Event": "pull_request", "X-Gitea-Delivery": "123e4567-e89b-42d3-a456-426614174001",
				"X-Gitea-Signature": hex.EncodeToString(mac.Sum(nil)),
			},
		}, Body: body,
		RequestID: "request-admission-integration", CorrelationID: "correlation-admission-integration",
		TraceParent: "00-5bf92f3577b34da6a3ce929d0e0e4736-10f067aa0ba902b7-01",
	}
}

func assertDenied(t *testing.T, action func() error) {
	t.Helper()
	err := action()
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != "42501" {
		t.Fatalf("database action error=%v, want permission denied", err)
	}
}

func assertPostgresCode(t *testing.T, err error, code string) {
	t.Helper()
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != code {
		t.Fatalf("database action error=%v, want PostgreSQL code %s", err, code)
	}
}
