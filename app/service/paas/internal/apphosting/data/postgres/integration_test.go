package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/data/enrollmentissuer"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/domain/placement"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/createplacement"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/executionadmission"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/nodeenrollment"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/operationqueue"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/refreshexecutionprofile"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/transitionreservation"
	auditpostgres "github.com/xiak/matrix/app/service/paas/internal/audit/data/postgres"
	"github.com/xiak/matrix/app/service/paas/internal/audit/usecase/auditdispatch"
	paasmigration "github.com/xiak/matrix/app/service/paas/migration"
)

const (
	postgresIntegrationDSN = "MATRIX_PAAS_POSTGRES_TEST_DSN"
	apiTestRole            = "matrix_paas_test_api"
	apiTestPassword        = "matrix-api-test-only"
	workerTestRole         = "matrix_paas_test_worker"
	workerTestPassword     = "matrix-test-only"
)

func openIntegrationDatabase(t *testing.T, variable string) (context.Context, *pgx.Conn, *pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv(variable)
	if dsn == "" {
		t.Skipf("set %s to a disposable PostgreSQL 18 database", variable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	adminConfig, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse PostgreSQL integration DSN: %v", err)
	}
	if !strings.HasPrefix(adminConfig.Database, "matrix_paas_") {
		t.Fatalf(
			"refusing to mutate database %q; integration database name must start with matrix_paas_",
			adminConfig.Database,
		)
	}
	adminConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	admin, err := pgx.ConnectConfig(ctx, adminConfig)
	if err != nil {
		t.Fatalf("connect PostgreSQL integration database: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })

	applyMigrationTwiceAndVerify(t, ctx, admin)
	ensureAPITestRole(t, ctx, admin)
	ensureWorkerTestRole(t, ctx, admin)
	apiPool := openAPIPool(t, ctx, adminConfig)
	t.Cleanup(apiPool.Close)
	workerPool := openWorkerPool(t, ctx, adminConfig)
	t.Cleanup(workerPool.Close)

	return ctx, admin, apiPool, workerPool
}

func TestPostgresIntegration(t *testing.T) {
	ctx, admin, apiPool, workerPool := openIntegrationDatabase(t, postgresIntegrationDSN)
	prefix := fmt.Sprintf("integration-%x", time.Now().UnixNano())
	assertExecutionProfileRefresh(t, ctx, admin, apiPool, workerPool, prefix)
	fixture := seedIntegrationFixture(t, ctx, admin, prefix)
	applicationResult := assertApplicationLifecycle(t, ctx, admin, apiPool, fixture, prefix)
	assertDeliveryConsent(t, ctx, admin, apiPool, workerPool, fixture, applicationResult.Deployment)
	assertDeliveryConsentIsolationRequired(t, ctx, admin)
	assertRoleSubjectStorage(t, ctx, admin, applicationResult.Operation)
	assertAuditPersistenceAndFencing(t, ctx, admin, apiPool, workerPool, applicationResult)
	assertApplicationLabelLifecycle(t, ctx, admin, apiPool, fixture, prefix)
	assertApplicationDirectory(t, ctx, admin, apiPool, fixture, prefix)
	assertOperationQueue(t, ctx, admin, workerPool, applicationResult)
	planner, placementRepository, placementUsecase := newIntegrationPlacement(t, workerPool)
	commands := []createplacement.Command{
		fixture.placementCommand(fixture.deploymentIDs[0], prefix+"-operation-a", prefix+"-decision-a", "request-a"),
		fixture.placementCommand(fixture.deploymentIDs[1], prefix+"-operation-b", prefix+"-decision-b", "request-b"),
	}
	results, scheduledIndex := runConcurrentPlacements(
		t,
		ctx,
		placementUsecase,
		commands,
	)
	assertCapacityDidNotOvercommit(t, ctx, admin, fixture, results)
	assertExactReplayAndConflict(t, ctx, placementUsecase, commands, results)

	scheduledDecision := results[scheduledIndex].Decision
	reservationID, claimID := reservationIdentity(
		t,
		ctx,
		admin,
		fixture.tenantA,
		scheduledDecision.Metadata.ID,
	)
	assertWorkerRLS(t, ctx, workerPool, fixture, scheduledDecision.Metadata.ID, reservationID, claimID)

	reservationRepository, err := NewCapacityReservationRepository(workerPool)
	if err != nil {
		t.Fatalf("create capacity reservation repository: %v", err)
	}
	reservationUsecase, err := transitionreservation.NewUsecase(reservationRepository)
	if err != nil {
		t.Fatalf("create capacity reservation transition use case: %v", err)
	}
	assertReservationTransitions(
		t,
		ctx,
		admin,
		reservationUsecase,
		fixture,
		integrationPlacementGuard(commands[scheduledIndex]),
		reservationID,
		claimID,
	)

	assertAtomicRollbackAfterWrites(
		t,
		ctx,
		admin,
		planner,
		placementRepository,
		fixture,
		prefix,
	)
	assertPendingExpiry(
		t,
		ctx,
		admin,
		planner,
		placementRepository,
		reservationUsecase,
		fixture,
		prefix,
	)
	if os.Getenv("MATRIX_COMPOSE_E2E") == "1" {
		assertRealComposeWorkerWorkflow(
			t, ctx, admin, apiPool, workerPool, placementUsecase, fixture, prefix,
		)
	}
	assertInPlaceReplacementWorkflow(
		t,
		ctx,
		admin,
		apiPool,
		workerPool,
		placementUsecase,
		fixture,
		prefix,
	)
	assertDeploymentWorkerWorkflow(
		t,
		ctx,
		admin,
		apiPool,
		workerPool,
		placementUsecase,
		fixture,
		prefix,
	)
	assertNorthboundIAMAudit(t, ctx, admin, apiPool, workerPool, fixture, prefix)
	assertExecutionAdmission(t, ctx, admin, apiPool, workerPool, prefix)
	assertTerminalSessionPersistence(t, ctx, admin, apiPool, workerPool, fixture, prefix)
	assertExecutionTargetRemovalFencesCurrentWork(t, ctx, admin, apiPool, workerPool, prefix)
}

func assertApplicationDirectory(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	fixture integrationFixture,
	prefix string,
) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	ids := make([]paasv1.ResourceID, paasv1.ApplicationDirectoryPageSize+2)
	for index := range ids {
		ids[index] = paasv1.ResourceID(fmt.Sprintf("%s-directory-%03d", prefix, index))
		for _, tenant := range []struct {
			id          paasv1.TenantID
			environment string
		}{
			{fixture.tenantA, "production"},
			{fixture.tenantB, "tenant-b"},
		} {
			application := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application",
				Metadata: integrationMetadata(ids[index], string(ids[index]), paasv1.AuthorityTenant, tenant.id, 1, now, false)}
			application.Metadata.Labels = map[string]string{"environment": tenant.environment}
			if err := paasv1.ValidateApplication(application); err != nil {
				t.Fatalf("validate directory Application: %v", err)
			}
			execDocument(t, ctx, admin,
				`INSERT INTO paas.applications (tenant_id, id, resource_version, document)
				 VALUES ($1, $2, $3, $4::jsonb)`, tenant.id, ids[index], 1, integrationJSON(t, application))
		}
	}
	repository, err := NewApplicationRepository(apiPool)
	if err != nil {
		t.Fatalf("create Application directory repository: %v", err)
	}
	for _, tenant := range []struct {
		id              paasv1.TenantID
		environment     string
		forbiddenMarker string
	}{
		{fixture.tenantA, "production", "tenant-b"},
		{fixture.tenantB, "tenant-b", "production"},
	} {
		err := repository.WithinReadOnlyTransaction(ctx, tenant.id,
			func(transactionContext context.Context, transaction applicationlifecycle.Transaction) error {
				values, err := transaction.ListApplicationsAfter(transactionContext, ids[0], paasv1.ApplicationDirectoryPageSize+1)
				if err != nil {
					return err
				}
				if len(values) != paasv1.ApplicationDirectoryPageSize+1 || values[0].Metadata.ID != ids[1] ||
					values[len(values)-1].Metadata.ID != ids[paasv1.ApplicationDirectoryPageSize+1] {
					return fmt.Errorf("unexpected candidate window %#v", values)
				}
				for index, value := range values {
					if value.Metadata.Scope.TenantID != tenant.id || value.Metadata.Labels["environment"] != tenant.environment ||
						value.Metadata.Labels["environment"] == tenant.forbiddenMarker ||
						(index > 0 && value.Metadata.ID <= values[index-1].Metadata.ID) {
						return errors.New("Application directory crossed tenant RLS or ordering")
					}
				}
				loaded, err := transaction.LoadApplications(transactionContext, ids[1:paasv1.ApplicationDirectoryPageSize+1])
				if err != nil || len(loaded) != paasv1.ApplicationDirectoryPageSize {
					return fmt.Errorf("load exact Application snapshot: %w", err)
				}
				empty, err := transaction.LoadApplications(transactionContext, []paasv1.ResourceID{})
				if err != nil || empty == nil || len(empty) != 0 {
					return errors.New("empty Application snapshot changed shape")
				}
				return nil
			})
		if err != nil {
			t.Fatalf("tenant %s Application directory: %v", tenant.id, err)
		}
	}

	usecase, err := applicationlifecycle.NewUsecase(repository, applicationlifecycle.Config{MaxTransactionAttempts: 5})
	if err != nil {
		t.Fatalf("create Application directory use case: %v", err)
	}
	subject := integrationDirectorySubject(t, fixture.tenantA)
	snapshot, err := usecase.InspectApplicationDirectory(ctx, subject, ids[0])
	if err != nil || len(snapshot.Candidates) != paasv1.ApplicationDirectoryPageSize || !snapshot.HasMore ||
		snapshot.Candidates[0].ID != ids[1] || snapshot.Candidates[len(snapshot.Candidates)-1].ID != ids[paasv1.ApplicationDirectoryPageSize] {
		t.Fatalf("inspect real Application directory snapshot=%#v err=%v", snapshot, err)
	}
	decisions := integrationDirectoryDecisions(t, snapshot, subject)
	command := applicationlifecycle.ReadApplicationDirectoryCommand{Subject: subject, Snapshot: snapshot, Decisions: decisions}
	allowed, err := usecase.ReadApplicationDirectory(ctx, command)
	if err != nil || len(allowed) != paasv1.ApplicationDirectoryPageSize/2 {
		t.Fatalf("read filtered real Application directory=%d err=%v", len(allowed), err)
	}
	for _, value := range allowed {
		if value.Metadata.Scope.TenantID != fixture.tenantA || value.Metadata.Labels["environment"] != "production" {
			t.Fatalf("filtered directory leaked tenant or labels: %#v", value)
		}
	}

	changed := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application",
		Metadata: integrationMetadata(ids[2], string(ids[2]), paasv1.AuthorityTenant, fixture.tenantA, 2, now, false)}
	changed.Metadata.Labels = map[string]string{"environment": "restricted"}
	if err := paasv1.ValidateApplication(changed); err != nil {
		t.Fatal(err)
	}
	if tag, err := admin.Exec(ctx,
		`UPDATE paas.applications SET resource_version=$3, document=$4::jsonb WHERE tenant_id=$1 AND id=$2`,
		fixture.tenantA, ids[2], 2, integrationJSON(t, changed)); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("change authorized Application snapshot: rows=%d err=%v", tag.RowsAffected(), err)
	}
	if result, err := usecase.ReadApplicationDirectory(ctx, command); !errors.Is(err, applicationlifecycle.ErrAuthorizationSnapshotChanged) || result != nil {
		t.Fatalf("changed real Application snapshot returned %#v err=%v", result, err)
	}
	tenantB := readIntegrationApplication(t, ctx, admin, fixture.tenantB, ids[2])
	if tenantB.Metadata.ResourceVersion != 1 || tenantB.Metadata.Labels["environment"] != "tenant-b" {
		t.Fatalf("tenant A snapshot change crossed same-ID tenant B row: %#v", tenantB)
	}
}

func integrationDirectorySubject(t *testing.T, tenantID paasv1.TenantID) port.AuthorizationSubjectContext {
	t.Helper()
	profile, known := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	if !known {
		t.Fatal("PaaS authorization profile is missing")
	}
	_, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	return port.AuthorizationSubjectContext{TenantID: tenantID,
		Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-directory-user"},
		Profile: iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest}}
}

func integrationDirectoryDecisions(
	t *testing.T,
	snapshot applicationlifecycle.ApplicationDirectorySnapshot,
	subject port.AuthorizationSubjectContext,
) port.AuthorizationBatch {
	t.Helper()
	items := make([]port.AuthorizationBatchItem, len(snapshot.Candidates))
	for index, candidate := range snapshot.Candidates {
		request := port.AuthorizationRequest{Credential: "Bearer integration-directory",
			Action: port.AuthorizeApplicationRead, Resource: paasv1.ResourceRef{Kind: port.ResourceApplication, ID: candidate.ID},
			ResourceMode: iamv1.AuthorizationResourceInstance, SourceIP: "192.0.2.10", ResourceLabels: candidate.Labels,
			RequestID: fmt.Sprintf("request-directory-%03d", index), CorrelationID: "request-directory"}
		mapped, err := port.NewIAMAuthorizationRequest(request)
		if err != nil {
			t.Fatal(err)
		}
		items[index] = port.AuthorizationBatchItem{Resource: request.Resource, Allowed: index%2 == 0,
			DecisionID: fmt.Sprintf("decision-directory-%03d", index), RequestID: request.RequestID,
			RequestTags: mapped.RequestTags, ResourceTags: mapped.ResourceTags}
	}
	return port.AuthorizationBatch{TenantID: subject.TenantID, Subject: subject.Subject, Items: items}
}

type integrationFixture struct {
	tenantA                  paasv1.TenantID
	tenantB                  paasv1.TenantID
	applicationID            paasv1.ResourceID
	configurationID          paasv1.ResourceID
	configurationRevisionIDs []paasv1.ResourceID
	revisionID               paasv1.ResourceID
	policyID                 paasv1.ResourceID
	poolID                   paasv1.ResourceID
	targetID                 paasv1.ResourceID
	deploymentIDs            []paasv1.ResourceID
	observedAt               time.Time
}

func (fixture integrationFixture) placementCommand(
	deploymentID paasv1.ResourceID,
	operationID string,
	decisionID string,
	requestSeed string,
) createplacement.Command {
	return createplacement.Command{
		TenantID:      fixture.tenantA,
		OperationID:   paasv1.OperationID(operationID),
		DecisionID:    paasv1.ResourceID(decisionID),
		DeploymentID:  deploymentID,
		RequestDigest: integrationDigest(requestSeed),
		TraceID:       "trace-" + requestSeed,
	}
}

func integrationPlacementGuard(command createplacement.Command) operationqueue.LeaseGuard {
	return operationqueue.LeaseGuard{
		TenantID: command.TenantID, OperationID: command.OperationID,
		WorkerID: "worker-placement", FencingToken: 1,
	}
}

func assertRoleSubjectStorage(t *testing.T, ctx context.Context, admin *pgx.Conn, operation paasv1.Operation) {
	t.Helper()
	// Privileged, rolled-back storage-shape attacks are not IAM authority or
	// actual ROLE business acceptance; the independent process gate proves that.
	for _, subject := range []struct {
		encoded string
		valid   bool
	}{
		{`{"type":"USER","id":"storage-user"}`, true},
		{`{"type":"USER","id":"storage-user","accessKeyId":"storage-key"}`, true},
		{`{"type":"ROLE","id":"storage-role","roleSession":{"sessionId":"storage-session","sourceUserId":"storage-user"}}`, true},
		{`{"type":"ROLE","id":"storage-role","roleSession":{"sessionId":"storage-session","sourceServicePrincipalId":"service-paas"}}`, true},
		{`null`, false}, {`{}`, false}, {`{"type":"ROLE","id":"storage-role"}`, false},
		{`{"type":"USER","id":"storage-user","roleSession":null}`, false},
		{`{"type":"USER","id":"storage-user","accessKeyId":""}`, false},
		{`{"type":"SERVICE_ACCOUNT","id":"storage-service","accessKeyId":"storage-key"}`, false},
		{`{"type":"ROLE","id":"storage-role","roleSession":{"sessionId":"storage-session","sourceUserId":""}}`, false},
		{`{"type":"ROLE","id":"storage-role","roleSession":{"sessionId":"storage-session","sourceUserId":"storage-user","sourceSessionId":"private"}}`, false},
		{`{"type":"ROLE","id":"storage-role","roleSession":{"sessionId":"storage-session","sourceUserId":"storage-user","sourceServicePrincipalId":"service-paas"}}`, false},
		{`{"type":"GROUP","id":"storage-group"}`, false},
	} {
		for _, target := range []struct{ statement, constraint string }{
			{`UPDATE paas.operations SET document=jsonb_set(document,'{requestedBy}',$3::jsonb) WHERE tenant_id=$1 AND id=$2`, "operations_subject_valid"},
			{`UPDATE paas.audit_outbox SET document=jsonb_set(document,'{actor}',$3::jsonb) WHERE tenant_id=$1 AND operation_id=$2`, "audit_outbox_subject_valid"},
		} {
			tx, err := admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := tx.Exec(ctx, target.statement, operation.Scope.TenantID, operation.ID, subject.encoded)
			_ = tx.Rollback(ctx)
			if subject.valid {
				if err != nil || changed.RowsAffected() == 0 {
					t.Fatal("valid subject storage control did not reach real rows", err)
				}
			} else {
				var pgErr *pgconn.PgError
				documentConstraint := strings.TrimSuffix(target.constraint, "_subject_valid") + "_document_identity"
				if !errors.As(err, &pgErr) || pgErr.Code != "23514" ||
					(pgErr.ConstraintName != target.constraint && pgErr.ConstraintName != documentConstraint) {
					t.Fatal("malformed role lineage escaped its real storage constraint", target.constraint, err)
				}
			}
		}
	}
	for _, attack := range []string{
		`ALTER TABLE paas.operations DROP CONSTRAINT operations_subject_valid`,
		`ALTER TABLE paas.audit_outbox DROP CONSTRAINT audit_outbox_subject_valid`,
		`GRANT EXECUTE ON FUNCTION paas.subject_reference_valid(jsonb) TO PUBLIC`,
		`ALTER FUNCTION paas.subject_reference_valid(jsonb) STABLE`,
		`ALTER FUNCTION paas.subject_reference_valid(jsonb) SECURITY DEFINER`,
		`CREATE FUNCTION paas.subject_reference_valid(jsonb,text) RETURNS boolean LANGUAGE sql AS 'SELECT true'`,
	} {
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, attack); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install scoped PaaS role contract drift", err)
		}
		var ready bool
		err = tx.QueryRow(ctx, `SELECT paas.role_subject_contract_ready()`).Scan(&ready)
		_ = tx.Rollback(ctx)
		if err != nil || ready {
			t.Fatal("PaaS role storage contract drift remained ready", err)
		}
	}
}

func integrationAuthorization(
	tenantID paasv1.TenantID,
	subject paasv1.SubjectRef,
	requestSeed string,
) port.Authorization {
	return port.Authorization{
		TenantID:   tenantID,
		Subject:    subject,
		DecisionID: "decision-" + requestSeed,
		RequestID:  "request-" + requestSeed,
		AuditID:    "audit-" + requestSeed,
	}
}

func newIntegrationPlacement(t *testing.T, workerPool *pgxpool.Pool) (*placement.Planner, *PlacementRepository, *createplacement.Usecase) {
	t.Helper()
	planner, err := placement.NewV1Planner(5 * time.Minute)
	if err != nil {
		t.Fatalf("create placement planner: %v", err)
	}
	placementRepository, err := NewPlacementRepository(workerPool)
	if err != nil {
		t.Fatalf("create placement repository: %v", err)
	}
	placementUsecase, err := createplacement.NewUsecase(
		planner,
		placementRepository,
		createplacement.Config{
			PendingReservationTTL:  10 * time.Minute,
			MaxTransactionAttempts: 5,
		},
	)
	if err != nil {
		t.Fatalf("create placement use case: %v", err)
	}

	return planner, placementRepository, placementUsecase
}

func applyMigrationTwiceAndVerify(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	for attempt := 1; attempt <= 2; attempt++ {
		if err := paasmigration.Up(ctx, admin); err != nil {
			t.Fatalf("apply placement migration attempt %d: %v", attempt, err)
		}
	}
	if err := paasmigration.Verify(ctx, admin); err != nil {
		t.Fatalf("verify placement migration: %v", err)
	}
}

func ensureAPITestRole(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	var exists bool
	if err := admin.QueryRow(
		ctx,
		"SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)",
		apiTestRole,
	).Scan(&exists); err != nil {
		t.Fatalf("inspect API test role: %v", err)
	}
	if !exists {
		if _, err := admin.Exec(
			ctx,
			`CREATE ROLE matrix_paas_test_api
			 LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
			 PASSWORD 'matrix-api-test-only'`,
		); err != nil {
			t.Fatalf("create API test role: %v", err)
		}
	} else if _, err := admin.Exec(
		ctx,
		`ALTER ROLE matrix_paas_test_api
		 LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
		 PASSWORD 'matrix-api-test-only'`,
	); err != nil {
		t.Fatalf("reset API test role: %v", err)
	}
	if _, err := admin.Exec(ctx, "GRANT matrix_paas_api TO matrix_paas_test_api"); err != nil {
		t.Fatalf("grant API test membership: %v", err)
	}
}

func ensureWorkerTestRole(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	var exists bool
	if err := admin.QueryRow(
		ctx,
		"SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)",
		workerTestRole,
	).Scan(&exists); err != nil {
		t.Fatalf("inspect worker test role: %v", err)
	}
	if !exists {
		if _, err := admin.Exec(
			ctx,
			`CREATE ROLE matrix_paas_test_worker
			 LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
			 PASSWORD 'matrix-test-only'`,
		); err != nil {
			t.Fatalf("create worker test role: %v", err)
		}
	} else if _, err := admin.Exec(
		ctx,
		`ALTER ROLE matrix_paas_test_worker
		 LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
		 PASSWORD 'matrix-test-only'`,
	); err != nil {
		t.Fatalf("reset worker test role: %v", err)
	}
	if _, err := admin.Exec(
		ctx,
		"GRANT matrix_paas_worker TO matrix_paas_test_worker",
	); err != nil {
		t.Fatalf("grant worker test membership: %v", err)
	}
}

func openAPIPool(
	t *testing.T,
	ctx context.Context,
	adminConfig *pgx.ConnConfig,
) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(adminConfig.ConnString())
	if err != nil {
		t.Fatalf("parse API pool DSN: %v", err)
	}
	config.ConnConfig.User = apiTestRole
	config.ConnConfig.Password = apiTestPassword
	config.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("create API PostgreSQL pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping API PostgreSQL pool: %v", err)
	}
	return pool
}

func openWorkerPool(
	t *testing.T,
	ctx context.Context,
	adminConfig *pgx.ConnConfig,
) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(adminConfig.ConnString())
	if err != nil {
		t.Fatalf("parse worker pool DSN: %v", err)
	}
	config.ConnConfig.User = workerTestRole
	config.ConnConfig.Password = workerTestPassword
	config.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("create worker PostgreSQL pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping worker PostgreSQL pool: %v", err)
	}
	return pool
}

type integrationExecutionTargetAdapter struct {
	observation paasv1.ExecutionTargetObservation
}

func (adapter *integrationExecutionTargetAdapter) Capabilities(
	context.Context,
) (paasv1.AdapterCapabilitiesContract, error) {
	return paasv1.AdapterCapabilitiesContract{}, nil
}

func (adapter *integrationExecutionTargetAdapter) InspectExecutionTarget(
	context.Context,
	paasv1.InspectExecutionTargetRequest,
) (paasv1.ExecutionTargetObservation, error) {
	return paasv1.ExecutionTargetObservation{}, errors.New("unexpected target inspection")
}

func (adapter *integrationExecutionTargetAdapter) ObserveExecutionTarget(
	_ context.Context,
	request paasv1.ObserveExecutionTargetRequest,
) (paasv1.ExecutionTargetObservation, error) {
	if paasv1.ValidateObserveExecutionTargetRequest(request) != nil ||
		request.Command.ExecutionTargetID != adapter.observation.ExecutionTargetID {
		return paasv1.ExecutionTargetObservation{}, errors.New("invalid target observation request")
	}
	return adapter.observation, nil
}

func assertExecutionProfileRefresh(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	workerPool *pgxpool.Pool,
	prefix string,
) {
	t.Helper()
	installationID := prefix + "-profile-installation"
	tenantID := paasv1.TenantID(prefix + "-profile-tenant")
	ids := refreshexecutionprofile.IDs{
		PoolID:   "execution-pool-local",
		TargetID: "execution-target-local",
		PolicyID: "placement-policy-local",
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	adapter := &integrationExecutionTargetAdapter{observation: paasv1.ExecutionTargetObservation{
		ExecutionTargetID:   ids.TargetID,
		IdentityFingerprint: integrationDigest(prefix + "-machine"),
		Labels:              map[string]string{"matrix-os": "linux", "matrix-arch": "amd64"},
		Capacity: paasv1.Capacity{
			CPUMillis: 4000, MemoryBytes: 8 * 1024 * 1024 * 1024,
			StorageBytes: 100 * 1024 * 1024 * 1024, WorkloadSlots: 4,
		},
		Allocatable: paasv1.Capacity{
			CPUMillis: 4000, MemoryBytes: 4 * 1024 * 1024 * 1024,
			StorageBytes: 50 * 1024 * 1024 * 1024, WorkloadSlots: 4,
		},
		Health: paasv1.ExecutionTargetHealthReady,
		SupportedIsolationGuarantees: []paasv1.IsolationGuarantee{
			paasv1.IsolationWorkload,
		},
		ObservedAt: now,
	}}
	repository, err := NewExecutionProfileRepository(workerPool)
	if err != nil {
		t.Fatalf("create execution profile repository: %v", err)
	}
	service, err := refreshexecutionprofile.New(
		adapter,
		repository,
		refreshexecutionprofile.Config{
			InstallationID: installationID,
			TenantID:       tenantID, IDs: ids, MachineBindingRef: "local-machine-v1",
			ObservationTimeout: 5 * time.Second, MaximumObservationAge: 5 * time.Minute,
			MaxTransactionAttempts: 5,
		},
	)
	if err != nil {
		t.Fatalf("create execution profile service: %v", err)
	}
	if err := service.Refresh(ctx); err != nil {
		t.Fatalf("create execution profile through worker boundary: %v", err)
	}
	if err := service.Ready(ctx); err != nil {
		t.Fatalf("created execution profile readiness: %v", err)
	}
	if _, err := admin.Exec(ctx,
		"UPDATE paas.execution_targets SET installation_id = NULL WHERE id = $1",
		ids.TargetID,
	); err != nil {
		t.Fatalf("stage retained local target: %v", err)
	}
	if _, err := admin.Exec(ctx,
		"UPDATE paas.execution_pools SET installation_id = NULL WHERE id = $1",
		ids.PoolID,
	); err != nil {
		t.Fatalf("stage retained local pool: %v", err)
	}
	adapter.observation.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
	if err := service.Refresh(ctx); err != nil {
		t.Fatalf("refresh execution profile through worker boundary: %v", err)
	}
	var poolInstallation, targetInstallation string
	var poolVersion, targetVersion, policyVersion uint64
	if err := admin.QueryRow(
		ctx,
		`SELECT pool.installation_id,
		        target.installation_id,
		        pool.resource_version,
		        target.resource_version,
		        policy.resource_version
		   FROM paas.execution_pools AS pool
		   JOIN paas.execution_targets AS target
		     ON target.execution_pool_id = pool.id
		   JOIN paas.placement_policies AS policy
		     ON policy.tenant_id = $1
		    AND policy.id = $2
		  WHERE pool.id = $3
		    AND target.id = $4`,
		tenantID,
		ids.PolicyID,
		ids.PoolID,
		ids.TargetID,
	).Scan(&poolInstallation, &targetInstallation, &poolVersion, &targetVersion, &policyVersion); err != nil {
		t.Fatalf("read reconciled execution profile: %v", err)
	}
	if poolVersion != 2 || targetVersion != 2 || policyVersion != 1 {
		t.Fatalf(
			"execution profile versions pool=%d target=%d policy=%d",
			poolVersion,
			targetVersion,
			policyVersion,
		)
	}
	if poolInstallation != installationID || targetInstallation != installationID {
		t.Fatalf("retained local profile was not scoped: pool=%q target=%q", poolInstallation, targetInstallation)
	}
	enrolledTargetID := assertNodeEnrollmentPersistence(
		t, ctx, admin, apiPool, workerPool, installationID, ids.PoolID, prefix,
	)

	managedTargetID := paasv1.ResourceID(prefix + "-profile-node")
	managedAdapter := &admissionAdapter{
		targetID:    managedTargetID,
		fingerprint: integrationDigest(prefix + "-profile-node"),
	}
	admissionRepository, err := NewExecutionAdmissionRepository(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := executionadmission.New(admissionRepository, executionadmission.Config{
		InstallationID: installationID,
		Bindings: []executionadmission.Binding{{
			Ref: "node-binding", TargetID: managedTargetID,
			IdentityFingerprint: managedAdapter.fingerprint, Adapter: managedAdapter,
		}},
		ObservationTimeout: time.Second, MaximumObservationAge: 15 * time.Second,
		MaxTransactionAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization := port.Authorization{
		InstallationID: installationID,
		Subject:        paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "profile-platform-user"},
		DecisionID:     "profile-platform-decision", RequestID: "profile-platform-request",
	}
	registered, _, replayed, err := admission.RegisterTarget(ctx, executionadmission.RegisterTargetCommand{
		Authorization: authorization, IdempotencyKey: "register-profile-node",
		Request: paasv1.RegisterExecutionTargetRequest{
			ID: managedTargetID, Name: "profile-node", ExecutionPoolID: ids.PoolID,
			BindingRef: "node-binding",
			Labels:     map[string]string{"matrix-profile": "local-compose"},
		},
	})
	if err != nil || replayed || registered.Metadata.ID != managedTargetID {
		t.Fatalf("register node in built-in pool: replay=%v target=%#v err=%v", replayed, registered, err)
	}
	pool, err := admission.GetPool(ctx, authorization, ids.PoolID)
	if err != nil || pool.Status.ExecutionTargetCount != 3 || pool.Status.ReadyExecutionTargetCount != 3 {
		t.Fatalf("built-in pool did not retain all targets: %#v err=%v", pool, err)
	}
	pools, err := admission.ListPools(ctx, authorization)
	if err != nil || paasv1.ValidateExecutionPoolList(pools) != nil || len(pools.Items) != 1 ||
		pools.Items[0].Metadata.ID != ids.PoolID || pools.Items[0].Status.ExecutionTargetCount != 3 ||
		pools.Items[0].Status.ReadyExecutionTargetCount != 3 {
		t.Fatalf("list installation execution pools: %#v err=%v", pools, err)
	}
	localTarget, err := admission.GetTarget(ctx, authorization, ids.TargetID)
	if err != nil || localTarget.Spec.InfrastructureAdapter.Name != "localmachine" {
		t.Fatalf("installation cannot read built-in target: %#v err=%v", localTarget, err)
	}
	managedCalls := managedAdapter.calls.Load()
	inventory, err := admission.ListTargets(ctx, authorization)
	if err != nil || paasv1.ValidateExecutionTargetList(inventory) != nil || len(inventory.Items) != 3 ||
		string(inventory.Items[0].Metadata.ID) >= string(inventory.Items[1].Metadata.ID) ||
		string(inventory.Items[1].Metadata.ID) >= string(inventory.Items[2].Metadata.ID) ||
		managedAdapter.calls.Load() != managedCalls {
		t.Fatalf("list built-in and managed targets: inventory=%#v calls=%d err=%v", inventory, managedAdapter.calls.Load(), err)
	}
	listed := map[paasv1.ResourceID]paasv1.ExecutionTarget{}
	for _, item := range inventory.Items {
		listed[item.Metadata.ID] = item
	}
	if listed[ids.TargetID].Status.ObservedAt != localTarget.Status.ObservedAt ||
		listed[managedTargetID].Status.Usage == nil || registered.Status.Usage == nil ||
		listed[managedTargetID].Status.Usage.ObservedAt != registered.Status.Usage.ObservedAt {
		t.Fatal("inventory replaced persisted source timestamps")
	}
	encodedInventory, err := json.Marshal(inventory)
	if err != nil || strings.Contains(string(encodedInventory), "node-binding") ||
		strings.Contains(string(encodedInventory), "bindingRef") ||
		strings.Contains(string(encodedInventory), "identityFingerprint") {
		t.Fatalf("inventory leaked protected binding material: %s err=%v", encodedInventory, err)
	}
	adapter.observation.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
	if err := service.Refresh(ctx); err != nil {
		t.Fatalf("local refresh overwrote managed pool membership: %v", err)
	}
	pool, err = admission.GetPool(ctx, authorization, ids.PoolID)
	if err != nil || pool.Status.ExecutionTargetCount != 3 || pool.Status.ReadyExecutionTargetCount != 3 {
		t.Fatalf("local refresh changed managed pool membership: %#v err=%v", pool, err)
	}
	enrolledTarget, err := admission.GetTarget(ctx, authorization, enrolledTargetID)
	if err != nil {
		t.Fatalf("read enrolled target before removal: %v", err)
	}
	drained, err := admission.TransitionTarget(ctx, executionadmission.TransitionTargetCommand{
		Authorization: authorization, TargetID: enrolledTargetID,
		Action:                  paasv1.OperationDrainExecutionTarget,
		ExpectedResourceVersion: enrolledTarget.Metadata.ResourceVersion,
		IdempotencyKey:          prefix + "-drain-enrolled-target",
	})
	if err != nil || drained.Target.Spec.DesiredState != paasv1.ExecutionTargetDraining {
		t.Fatalf("drain enrolled target: result=%#v err=%v", drained, err)
	}
	removed, err := admission.TransitionTarget(ctx, executionadmission.TransitionTargetCommand{
		Authorization: authorization, TargetID: enrolledTargetID,
		Action:                  paasv1.OperationRemoveExecutionTarget,
		ExpectedResourceVersion: drained.Target.Metadata.ResourceVersion,
		IdempotencyKey:          prefix + "-remove-enrolled-target",
	})
	if err != nil || removed.Target.Spec.DesiredState != paasv1.ExecutionTargetRemoved {
		t.Fatalf("remove enrolled target: result=%#v err=%v", removed, err)
	}
	connectionRepository, err := NewEnrolledNodeConnectionRepository(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	disabledConnection, found, err := connectionRepository.LoadEnrolledNodeConnection(
		ctx, installationID, enrolledTargetID,
	)
	if err != nil || !found || disabledConnection.Enabled {
		t.Fatalf("removed target connection = %#v found=%t err=%v", disabledConnection, found, err)
	}
	outbox, err := auditpostgres.NewAuditOutboxRepository(workerPool)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		claim, found, err := outbox.Claim(ctx, "profile-audit-worker", 30*time.Second)
		if err != nil || !found || claim.InstallationID != installationID {
			t.Fatalf("claim installation admission fact: found=%v claim=%#v err=%v", found, claim, err)
		}
		if err := outbox.Complete(ctx, auditdispatch.Completion{
			InstallationID: claim.InstallationID, EventID: claim.EventID, Stream: claim.Stream,
			WorkerID: "profile-audit-worker", FencingToken: claim.FencingToken,
			Outcome: auditdispatch.OutcomeDelivered,
		}); err != nil {
			t.Fatalf("complete installation admission fact: %v", err)
		}
	}
	if _, err := workerPool.Exec(
		ctx,
		"UPDATE paas.execution_targets SET resource_version = resource_version WHERE id = $1",
		ids.TargetID,
	); err == nil {
		t.Fatal("worker login bypassed the execution profile function")
	}
	adapter.observation.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
	adapter.observation.Health = paasv1.ExecutionTargetHealthDegraded
	adapter.observation.SupportedIsolationGuarantees = nil
	if err := service.Refresh(ctx); err != nil {
		t.Fatalf("persist degraded execution profile through worker boundary: %v", err)
	}
	if err := service.Ready(ctx); err == nil {
		t.Fatal("persisted degraded execution profile reported ready")
	}
	adapter.observation.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
	adapter.observation.IdentityFingerprint = integrationDigest(prefix + "-other-machine")
	if err := service.Refresh(ctx); !errors.Is(err, refreshexecutionprofile.ErrConflict) {
		t.Fatalf("execution target identity change error = %v", err)
	}
}

func assertNodeEnrollmentPersistence(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	workerPool *pgxpool.Pool,
	installationID string,
	poolID paasv1.ResourceID,
	prefix string,
) paasv1.ResourceID {
	t.Helper()
	issuer, issuerPrivateKey := newIntegrationEnrollmentIssuer(t, installationID)
	repository, err := NewNodeEnrollmentRepository(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	admissionRepository, err := NewExecutionAdmissionRepository(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := executionadmission.New(admissionRepository, executionadmission.Config{
		InstallationID: installationID, ObservationTimeout: time.Second,
		MaximumObservationAge: 15 * time.Second, MaxTransactionAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	completionProbe := &integrationEnrollmentCompletionProbe{}
	enrollmentConfig := nodeenrollment.Config{
		InstallationID: installationID, Lifetime: 5 * time.Minute,
		CertificateLifetime:            30 * 24 * time.Hour,
		RecoveryChallengeLifetime:      2 * time.Minute,
		SupportedRuntimeContractDigest: integrationDigest("node-runtime-contract"),
		ControllerID:                   "paas-controller-v1", ManagementPort: 16443, CollectorPort: 19100,
		CompletionProbeTimeout: 5 * time.Second, CompletionProbe: completionProbe,
		CompletionAdmission:    admission,
		MaxTransactionAttempts: 5,
	}
	service, err := nodeenrollment.New(repository, issuer, enrollmentConfig)
	if err != nil {
		t.Fatal(err)
	}
	wrappingPrivateKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	wrappingPublicKey, err := x509.MarshalPKIXPublicKey(&wrappingPrivateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	authorization := port.Authorization{
		InstallationID: installationID,
		Subject:        paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "enrollment-platform-user"},
		DecisionID:     "enrollment-platform-decision",
		RequestID:      "enrollment-platform-request",
		AuditID:        "enrollment-platform-audit",
	}
	command := nodeenrollment.CreateCommand{
		Authorization:       authorization,
		IdempotencyKey:      prefix + "-enroll-node",
		ControlPlaneBaseURL: "https://matrix.invalid/api/paas/v1",
		Request: paasv1.CreateNodeEnrollmentRequest{
			Name:              "enrollment-host",
			ExecutionPoolID:   poolID,
			Labels:            map[string]string{"matrix-zone": "integration"},
			WrappingPublicKey: base64.RawURLEncoding.EncodeToString(wrappingPublicKey),
		},
	}
	created, err := service.Create(ctx, command)
	if err != nil || created.Replayed || paasv1.ValidateCreateNodeEnrollmentResponse(created.Response) != nil ||
		created.Operation.State != paasv1.OperationAccepted {
		t.Fatalf("create persisted node enrollment: result=%#v err=%v", created, err)
	}
	replayed, err := service.Create(ctx, command)
	if err != nil || !replayed.Replayed || !reflect.DeepEqual(replayed.Response, created.Response) ||
		!reflect.DeepEqual(replayed.Operation, created.Operation) {
		t.Fatalf("replay persisted node enrollment: result=%#v err=%v", replayed, err)
	}

	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(created.Response.WrappedCredential.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	label, err := paasv1.NodeEnrollmentCredentialWrappingLabel(
		installationID, created.Response.Enrollment.Metadata.ID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(label)
	credential, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, wrappingPrivateKey, ciphertext, label)
	if err != nil {
		t.Fatalf("decrypt one-time join credential: %v", err)
	}
	defer clear(credential)
	credentialDigest := sha256.Sum256(credential)
	if created.Response.Join.CredentialDigest != "sha256:"+hex.EncodeToString(credentialDigest[:]) {
		t.Fatal("wrapped join credential does not match its signed digest")
	}
	var (
		credentialSalt     []byte
		credentialVerifier string
		enrollmentState    string
		operationState     string
		operationAction    string
		storedCount        int
	)
	if err := admin.QueryRow(ctx, `SELECT enrollment.credential_salt,
			enrollment.credential_verifier, enrollment.state,
			operation.state, operation.action,
			count(*) OVER ()
		FROM paas.node_enrollments AS enrollment
		JOIN paas.operations AS operation
		  ON operation.authority_key = enrollment.authority_key
		 AND operation.id = enrollment.operation_id
		WHERE enrollment.installation_id = $1 AND enrollment.id = $2`,
		installationID, created.Response.Enrollment.Metadata.ID,
	).Scan(
		&credentialSalt, &credentialVerifier, &enrollmentState,
		&operationState, &operationAction, &storedCount,
	); err != nil {
		t.Fatalf("inspect persisted node enrollment: %v", err)
	}
	verifierInput := make([]byte, 0, len(credentialSalt)+len(credential))
	verifierInput = append(verifierInput, credentialSalt...)
	verifierInput = append(verifierInput, credential...)
	verifierDigest := sha256.Sum256(verifierInput)
	clear(verifierInput)
	if len(credentialSalt) != 32 || credentialVerifier != "sha256:"+hex.EncodeToString(verifierDigest[:]) ||
		credentialVerifier == created.Response.Join.CredentialDigest || enrollmentState != "WAITING_INSTALL" ||
		operationState != "ACCEPTED" || operationAction != "REGISTER_EXECUTION_TARGET" || storedCount != 1 {
		t.Fatal("node enrollment authority or salted credential verifier was not persisted exactly once")
	}
	_, err = admin.Exec(ctx, `UPDATE paas.node_enrollments SET credential_salt = NULL
		WHERE installation_id = $1 AND id = $2`,
		installationID, created.Response.Enrollment.Metadata.ID,
	)
	assertPostgresCode(t, err, "23514")
	retainingCredential := created.Response.Enrollment
	consumedAt := retainingCredential.Metadata.CreatedAt.Add(time.Microsecond)
	retainingCredential.State = paasv1.NodeEnrollmentVerifying
	retainingCredential.CredentialConsumedAt = &consumedAt
	retainingCredential.Metadata.ResourceVersion++
	retainingCredential.Metadata.UpdatedAt = consumedAt
	if paasv1.ValidateNodeEnrollment(retainingCredential) != nil {
		t.Fatal("invalid credential-retention attack fixture")
	}
	_, err = admin.Exec(ctx, `UPDATE paas.node_enrollments
		SET state = 'VERIFYING', resource_version = $3, document = $4::jsonb
		WHERE installation_id = $1 AND id = $2`,
		installationID, created.Response.Enrollment.Metadata.ID,
		retainingCredential.Metadata.ResourceVersion, integrationJSON(t, retainingCredential),
	)
	assertPostgresCode(t, err, "23514")

	read, err := service.Get(ctx, authorization, created.Response.Enrollment.Metadata.ID)
	listed, listErr := service.List(ctx, authorization)
	if err != nil || listErr != nil || !reflect.DeepEqual(read, created.Response.Enrollment) || len(listed.Items) != 1 ||
		!reflect.DeepEqual(listed.Items[0], created.Response.Enrollment) {
		t.Fatalf("read persisted node enrollment: get=%#v list=%#v errors=%v/%v", read, listed, err, listErr)
	}
	ordinaryJSON := strings.ToLower(string(integrationJSON(t, listed)))
	for _, forbidden := range []string{"wrappedcredential", "ciphertext", "credentialsalt", "credentialverifier"} {
		if strings.Contains(ordinaryJSON, forbidden) {
			t.Fatalf("ordinary node enrollment read exposed %s", forbidden)
		}
	}
	var visibleAcrossInstallations bool
	err = repository.WithinInstallation(ctx, installationID+"-other", func(
		transactionContext context.Context,
		transaction nodeenrollment.Transaction,
	) error {
		_, visibleAcrossInstallations, err = transaction.LoadEnrollment(
			transactionContext, created.Response.Enrollment.Metadata.ID,
		)
		return err
	})
	if err != nil || visibleAcrossInstallations {
		t.Fatalf("node enrollment crossed installation RLS boundary: visible=%t err=%v", visibleAcrossInstallations, err)
	}
	if _, err := apiPool.Exec(ctx, `UPDATE paas.node_enrollments
		SET resource_version = resource_version WHERE installation_id = $1 AND id = $2`,
		installationID, created.Response.Enrollment.Metadata.ID,
	); err == nil {
		t.Fatal("API login bypassed the node enrollment transition functions")
	}

	exchangeCreateCommand := command
	exchangeCreateCommand.IdempotencyKey = prefix + "-exchange-node"
	exchangeCreateCommand.Request.Name = "enrollment-exchange"
	exchangeCreateCommand.Request.Labels = map[string]string{
		"matrix-profile": "local-compose", "matrix-zone": "integration",
	}
	exchangeCreated, err := service.Create(ctx, exchangeCreateCommand)
	if err != nil {
		t.Fatalf("create exchangeable node enrollment: %v", err)
	}
	exchangeCredential := integrationEnrollmentCredential(
		t, exchangeCreated.Response, wrappingPrivateKey, installationID,
	)
	defer clear(exchangeCredential)
	_, nodePrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, collectorPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exchangeRequest := integrationEnrollmentExchangeRequest(
		t, exchangeCreated.Response, exchangeCredential, prefix+"-exchange",
		nodePrivateKey, collectorPrivateKey,
	)
	exchanged, err := service.Exchange(ctx, nodeenrollment.ExchangeCommand{
		EnrollmentID:        exchangeCreated.Response.Enrollment.Metadata.ID,
		ObservedPeerAddress: "192.168.50.10", Request: exchangeRequest,
	})
	if err != nil || exchanged.Enrollment.State != paasv1.NodeEnrollmentVerifying ||
		exchanged.Enrollment.Metadata.ResourceVersion != 2 ||
		paasv1.ValidateNodeEnrollmentExchangeResponseForRequest(exchanged.Response, exchangeRequest) != nil {
		t.Fatalf("exchange persisted node enrollment: result=%#v err=%v", exchanged, err)
	}
	if _, err := service.Exchange(ctx, nodeenrollment.ExchangeCommand{
		EnrollmentID:        exchangeCreated.Response.Enrollment.Metadata.ID,
		ObservedPeerAddress: "192.168.50.10", Request: exchangeRequest,
	}); !errors.Is(err, nodeenrollment.ErrCredentialConsumed) {
		t.Fatalf("replayed consumed credential error = %v", err)
	}
	nodePublicKey, collectorPublicKey, err := paasv1.NodeEnrollmentExchangePublicKeys(exchangeRequest)
	if err != nil {
		t.Fatal(err)
	}
	nodePublicKeyDigest := sha256.Sum256(nodePublicKey)
	collectorPublicKeyDigest := sha256.Sum256(collectorPublicKey)
	clear(nodePublicKey)
	clear(collectorPublicKey)
	challengeRequest := paasv1.CreateNodeEnrollmentRecoveryChallengeRequest{
		APIVersion:   paasv1.NodeEnrollmentRecoveryAPIVersion,
		Kind:         paasv1.NodeEnrollmentRecoveryChallengeRequestKind,
		EnrollmentID: exchangeRequest.EnrollmentID, InstallationID: exchangeRequest.InstallationID,
		ExecutionTargetID: exchangeRequest.ExecutionTargetID, ExchangeID: exchangeRequest.ExchangeID,
		MachineFingerprint:            exchangeRequest.MachineFingerprint,
		RuntimeContractDigest:         exchangeRequest.RuntimeContractDigest,
		NodePublicKeyFingerprint:      "sha256:" + hex.EncodeToString(nodePublicKeyDigest[:]),
		CollectorPublicKeyFingerprint: "sha256:" + hex.EncodeToString(collectorPublicKeyDigest[:]),
	}
	challenge, err := service.CreateRecoveryChallenge(ctx, nodeenrollment.RecoveryChallengeCommand{
		EnrollmentID: exchangeRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.10",
		Request: challengeRequest,
	})
	if err != nil || challenge.Enrollment.Metadata.ResourceVersion != 2 ||
		paasv1.ValidateNodeEnrollmentRecoveryChallengeForRequest(challenge.Challenge, challengeRequest) != nil {
		t.Fatalf("create persisted recovery challenge: result=%#v err=%v", challenge, err)
	}
	issuerCertificateDER, err := base64.RawURLEncoding.Strict().DecodeString(exchanged.Response.IssuerCertificate)
	if err != nil {
		t.Fatal(err)
	}
	issuerPrivateKeyDER, err := x509.MarshalPKCS8PrivateKey(issuerPrivateKey)
	if err != nil {
		clear(issuerCertificateDER)
		t.Fatal(err)
	}
	restartedIssuer, err := enrollmentissuer.New(installationID, issuerCertificateDER, issuerPrivateKeyDER)
	clear(issuerCertificateDER)
	clear(issuerPrivateKeyDER)
	if err != nil {
		t.Fatalf("restart enrollment issuer: %v", err)
	}
	restartedService, err := nodeenrollment.New(repository, restartedIssuer, enrollmentConfig)
	if err != nil {
		t.Fatal(err)
	}
	proofBytes, err := paasv1.NodeEnrollmentRecoveryProofSigningBytes(challenge.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	recoveryRequest := paasv1.RecoverNodeEnrollmentExchangeRequest{
		APIVersion:         paasv1.NodeEnrollmentRecoveryAPIVersion,
		Kind:               paasv1.NodeEnrollmentRecoveryProofRequestKind,
		Challenge:          challenge.Challenge,
		NodeSignature:      base64.RawURLEncoding.EncodeToString(ed25519.Sign(nodePrivateKey, proofBytes)),
		CollectorSignature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(collectorPrivateKey, proofBytes)),
	}
	clear(proofBytes)
	recoveredExchange, err := restartedService.RecoverExchange(ctx, nodeenrollment.RecoverExchangeCommand{
		EnrollmentID: exchangeRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.10",
		Request: recoveryRequest,
	})
	if err != nil || !reflect.DeepEqual(recoveredExchange.Response, exchanged.Response) ||
		!reflect.DeepEqual(recoveredExchange.Enrollment, exchanged.Enrollment) {
		t.Fatalf("recover persisted exchange after issuer restart: result=%#v err=%v", recoveredExchange, err)
	}
	replayedRecovery, err := restartedService.RecoverExchange(ctx, nodeenrollment.RecoverExchangeCommand{
		EnrollmentID: exchangeRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.10",
		Request: recoveryRequest,
	})
	if err != nil || !reflect.DeepEqual(replayedRecovery, recoveredExchange) {
		t.Fatalf("replay persisted exchange recovery: result=%#v err=%v", replayedRecovery, err)
	}

	var persistedExchange nodeenrollment.StoredEnrollment
	err = repository.WithinInstallation(ctx, installationID, func(
		transactionContext context.Context,
		transaction nodeenrollment.Transaction,
	) error {
		var found bool
		var loadErr error
		persistedExchange, found, loadErr = transaction.LoadEnrollment(
			transactionContext, exchangeCreated.Response.Enrollment.Metadata.ID,
		)
		if loadErr != nil {
			return loadErr
		}
		if !found {
			return errors.New("exchanged enrollment is absent")
		}
		return nil
	})
	if err != nil || persistedExchange.Exchange == nil || persistedExchange.SealedExchangeResult == nil ||
		len(persistedExchange.CredentialSalt) != 0 || persistedExchange.CredentialVerifier != "" ||
		persistedExchange.WrappedCredential.Ciphertext != "" {
		t.Fatalf("load persisted exchange: stored=%#v err=%v", persistedExchange, err)
	}
	defer persistedExchange.Clear()
	var exchangeDocument, sealedDocument string
	var exchangedCredentialCleared bool
	if err := admin.QueryRow(ctx, `SELECT
		credential_salt IS NULL AND credential_verifier IS NULL
			AND wrapped_credential_document IS NULL,
		exchange_document::text, sealed_exchange_result_document::text
		FROM paas.node_enrollments
		WHERE installation_id = $1 AND id = $2`,
		installationID, exchangeCreated.Response.Enrollment.Metadata.ID,
	).Scan(&exchangedCredentialCleared, &exchangeDocument, &sealedDocument); err != nil ||
		!exchangedCredentialCleared || len(exchangeDocument) > 16*1024 || len(sealedDocument) > 64*1024 {
		t.Fatalf("inspect exchanged credential storage: cleared=%t exchange=%d sealed=%d err=%v", exchangedCredentialCleared, len(exchangeDocument), len(sealedDocument), err)
	}
	for _, forbidden := range []string{
		base64.RawURLEncoding.EncodeToString(exchangeCredential),
		exchangeRequest.NodeCertificateRequest,
		exchangeRequest.CollectorCertificateRequest,
	} {
		if strings.Contains(exchangeDocument, forbidden) || strings.Contains(sealedDocument, forbidden) {
			t.Fatal("persisted node exchange retained raw credential or CSR material")
		}
	}
	_, err = admin.Exec(ctx, `UPDATE paas.node_enrollments
		SET exchange_document = jsonb_set(
			exchange_document, '{nodeListenAddress}', to_jsonb('8.8.8.8:16443'::text)
		)
		WHERE installation_id = $1 AND id = $2`,
		installationID, exchangeCreated.Response.Enrollment.Metadata.ID,
	)
	assertPostgresCode(t, err, "23514")

	completionRequest := paasv1.CompleteNodeEnrollmentRequest{
		APIVersion: paasv1.NodeEnrollmentExchangeAPIVersion, Kind: paasv1.NodeEnrollmentCompletionRequestKind,
		EnrollmentID: exchangeRequest.EnrollmentID, InstallationID: exchangeRequest.InstallationID,
		ExecutionTargetID: exchangeRequest.ExecutionTargetID, ExchangeID: exchangeRequest.ExchangeID,
		MachineFingerprint: exchangeRequest.MachineFingerprint, RuntimeContractDigest: exchangeRequest.RuntimeContractDigest,
		ControllerID: exchanged.Response.ControllerID, BindingRef: exchanged.Response.BindingRef,
		NodeListenAddress: exchanged.Response.NodeListenAddress, CollectorEndpoint: exchanged.Response.CollectorEndpoint,
		NodePublicKeyFingerprint:      "sha256:" + hex.EncodeToString(nodePublicKeyDigest[:]),
		CollectorPublicKeyFingerprint: "sha256:" + hex.EncodeToString(collectorPublicKeyDigest[:]),
	}
	completed, err := restartedService.Complete(ctx, nodeenrollment.CompleteCommand{
		EnrollmentID: exchangeRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.10",
		Request: completionRequest,
	})
	if err != nil || completed.Replayed || paasv1.ValidateCompleteNodeEnrollmentResponse(completed.Response) != nil ||
		completed.Response.Enrollment.State != paasv1.NodeEnrollmentReady ||
		completed.Response.Enrollment.Metadata.ResourceVersion != 3 ||
		completed.Response.Operation.ID != exchangeCreated.Operation.ID ||
		completed.Response.Operation.State != paasv1.OperationSucceeded || completionProbe.calls != 1 {
		t.Fatalf("complete persisted node enrollment: result=%#v probes=%d err=%v", completed, completionProbe.calls, err)
	}
	var (
		completedEnrollmentState, completedOperationState string
		completedVersion                                  uint64
		sealedCleared                                     bool
		storedBinding, storedFingerprint                  string
		storedController, storedEndpoint                  string
		connectionEnabled, allocationExists               bool
		auditCount                                        int
	)
	if err := admin.QueryRow(ctx, `SELECT enrollment.state, enrollment.resource_version,
			enrollment.sealed_exchange_result_document IS NULL, operation.state,
			target.binding_ref, target.identity_fingerprint,
			connection.controller_id, connection.endpoint, connection.enabled,
			EXISTS (SELECT 1 FROM paas.execution_target_allocations AS allocation
				WHERE allocation.execution_target_id = target.id),
			(SELECT count(*) FROM paas.audit_outbox AS outbox
				WHERE outbox.installation_id = enrollment.installation_id
				  AND outbox.operation_id = enrollment.operation_id
				  AND outbox.document->>'action' = 'paas.execution-target.registered')
		FROM paas.node_enrollments AS enrollment
		JOIN paas.operations AS operation
		  ON operation.authority_key = enrollment.authority_key
		 AND operation.id = enrollment.operation_id
		JOIN paas.execution_targets AS target
		  ON target.installation_id = enrollment.installation_id
		 AND target.id = enrollment.execution_target_id
		JOIN paas.enrolled_node_connections AS connection
		  ON connection.installation_id = enrollment.installation_id
		 AND connection.execution_target_id = enrollment.execution_target_id
		WHERE enrollment.installation_id = $1 AND enrollment.id = $2`,
		installationID, exchangeRequest.EnrollmentID,
	).Scan(
		&completedEnrollmentState, &completedVersion, &sealedCleared, &completedOperationState,
		&storedBinding, &storedFingerprint, &storedController, &storedEndpoint, &connectionEnabled,
		&allocationExists, &auditCount,
	); err != nil || completedEnrollmentState != "READY" || completedVersion != 3 || !sealedCleared ||
		completedOperationState != "SUCCEEDED" || storedBinding != completionRequest.BindingRef ||
		storedFingerprint != completionRequest.MachineFingerprint || storedController != completionRequest.ControllerID ||
		storedEndpoint != "https://"+completionRequest.NodeListenAddress || !connectionEnabled ||
		!allocationExists || auditCount != 1 {
		t.Fatalf("inspect atomic node completion: state=%q/%q version=%d sealed=%t binding=%q fingerprint=%q controller=%q endpoint=%q enabled=%t allocation=%t audit=%d err=%v",
			completedEnrollmentState, completedOperationState, completedVersion, sealedCleared,
			storedBinding, storedFingerprint, storedController, storedEndpoint, connectionEnabled,
			allocationExists, auditCount, err)
	}
	replayedCompletion, err := restartedService.Complete(ctx, nodeenrollment.CompleteCommand{
		EnrollmentID: exchangeRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.10",
		Request: completionRequest,
	})
	if err != nil || !replayedCompletion.Replayed ||
		!reflect.DeepEqual(replayedCompletion.Response, completed.Response) || completionProbe.calls != 1 {
		t.Fatalf("replay persisted node completion: result=%#v probes=%d err=%v", replayedCompletion, completionProbe.calls, err)
	}
	expectedConnection := port.EnrolledNodeConnection{
		InstallationID: installationID, ExecutionTargetID: exchangeRequest.ExecutionTargetID,
		ControllerID: completionRequest.ControllerID, BindingRef: completionRequest.BindingRef,
		Endpoint:            "https://" + completionRequest.NodeListenAddress,
		IdentityFingerprint: completionRequest.MachineFingerprint, Enabled: true,
	}
	for role, connectionPool := range map[string]*pgxpool.Pool{"api": apiPool, "worker": workerPool} {
		connectionRepository, repositoryErr := NewEnrolledNodeConnectionRepository(connectionPool)
		if repositoryErr != nil {
			t.Fatalf("create %s node connection reader: %v", role, repositoryErr)
		}
		loadedConnection, found, loadErr := connectionRepository.LoadEnrolledNodeConnection(
			ctx, installationID, exchangeRequest.ExecutionTargetID,
		)
		if loadErr != nil || !found || loadedConnection != expectedConnection {
			t.Fatalf("%s node connection read = %#v found=%t err=%v", role, loadedConnection, found, loadErr)
		}
		_, found, loadErr = connectionRepository.LoadEnrolledNodeConnection(
			ctx, installationID+"-other", exchangeRequest.ExecutionTargetID,
		)
		if loadErr != nil || found {
			t.Fatalf("%s node connection crossed installation RLS: found=%t err=%v", role, found, loadErr)
		}
	}
	var connectionVisible, connectionCrossVisible bool
	err = repository.WithinInstallation(ctx, installationID, func(
		transactionContext context.Context,
		transaction nodeenrollment.Transaction,
	) error {
		_, connectionVisible, err = transaction.LoadEnrolledNodeConnection(
			transactionContext, exchangeRequest.ExecutionTargetID,
		)
		return err
	})
	if err != nil || !connectionVisible {
		t.Fatalf("committed node connection is not installation-readable: visible=%t err=%v", connectionVisible, err)
	}
	err = repository.WithinInstallation(ctx, installationID+"-other", func(
		transactionContext context.Context,
		transaction nodeenrollment.Transaction,
	) error {
		_, connectionCrossVisible, err = transaction.LoadEnrolledNodeConnection(
			transactionContext, exchangeRequest.ExecutionTargetID,
		)
		return err
	})
	if err != nil || connectionCrossVisible {
		t.Fatalf("node connection crossed installation RLS boundary: visible=%t err=%v", connectionCrossVisible, err)
	}
	if _, err := apiPool.Exec(ctx, `UPDATE paas.enrolled_node_connections
		SET enabled = false WHERE installation_id = $1 AND execution_target_id = $2`,
		installationID, exchangeRequest.ExecutionTargetID,
	); err == nil {
		t.Fatal("API login bypassed the atomic node connection function")
	}

	failureCreateCommand := command
	failureCreateCommand.IdempotencyKey = prefix + "-completion-failure-node"
	failureCreateCommand.Request.Name = "enrollment-completion-failure"
	failureCreateCommand.Request.Labels = map[string]string{
		"matrix-profile": "local-compose", "matrix-zone": "integration",
	}
	failureCreated, err := service.Create(ctx, failureCreateCommand)
	if err != nil {
		t.Fatalf("create failure-closing enrollment: %v", err)
	}
	failureCredential := integrationEnrollmentCredential(
		t, failureCreated.Response, wrappingPrivateKey, installationID,
	)
	defer clear(failureCredential)
	failureRequest := integrationEnrollmentExchangeRequest(
		t, failureCreated.Response, failureCredential, prefix+"-completion-failure",
		integrationEd25519PrivateKey(t), integrationEd25519PrivateKey(t),
	)
	failureExchange, err := service.Exchange(ctx, nodeenrollment.ExchangeCommand{
		EnrollmentID: failureRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.16",
		Request: failureRequest,
	})
	if err != nil {
		t.Fatalf("exchange failure-closing enrollment: %v", err)
	}
	failureNodeKey, failureCollectorKey, err := paasv1.NodeEnrollmentExchangePublicKeys(failureRequest)
	if err != nil {
		t.Fatal(err)
	}
	failureNodeDigest := sha256.Sum256(failureNodeKey)
	failureCollectorDigest := sha256.Sum256(failureCollectorKey)
	clear(failureNodeKey)
	clear(failureCollectorKey)
	failureCompletion := paasv1.CompleteNodeEnrollmentRequest{
		APIVersion: paasv1.NodeEnrollmentExchangeAPIVersion, Kind: paasv1.NodeEnrollmentCompletionRequestKind,
		EnrollmentID: failureRequest.EnrollmentID, InstallationID: failureRequest.InstallationID,
		ExecutionTargetID: failureRequest.ExecutionTargetID, ExchangeID: failureRequest.ExchangeID,
		MachineFingerprint: failureRequest.MachineFingerprint, RuntimeContractDigest: failureRequest.RuntimeContractDigest,
		ControllerID: failureExchange.Response.ControllerID, BindingRef: failureExchange.Response.BindingRef,
		NodeListenAddress: failureExchange.Response.NodeListenAddress, CollectorEndpoint: failureExchange.Response.CollectorEndpoint,
		NodePublicKeyFingerprint:      "sha256:" + hex.EncodeToString(failureNodeDigest[:]),
		CollectorPublicKeyFingerprint: "sha256:" + hex.EncodeToString(failureCollectorDigest[:]),
	}
	completionProbe.err = paasv1.AdapterFault{Normalized: paasv1.NormalizedAdapterError{
		Class: paasv1.AdapterErrorPermissionDenied, Code: paasv1.ErrorAdapterRejected,
		Message: "test mTLS rejection", Retryable: false,
	}}
	_, err = restartedService.Complete(ctx, nodeenrollment.CompleteCommand{
		EnrollmentID: failureRequest.EnrollmentID, ObservedPeerAddress: "192.168.50.16",
		Request: failureCompletion,
	})
	completionProbe.err = nil
	if !errors.Is(err, nodeenrollment.ErrVerificationFailed) {
		t.Fatalf("definitive completion failure error = %v", err)
	}
	var failedState, failedOperationState, failedDiagnostic string
	var failedVersion uint64
	var failedSealedCleared, failedErrorStored bool
	var failedTargetCount, failedConnectionCount, failedAuditCount int
	if err := admin.QueryRow(ctx, `SELECT enrollment.state, enrollment.resource_version,
			enrollment.sealed_exchange_result_document IS NULL,
			enrollment.document#>>'{diagnostic,code}', operation.state,
			operation.error IS NOT NULL AND operation.error IS NOT DISTINCT FROM operation.document->'error',
			(SELECT count(*) FROM paas.execution_targets AS target
				WHERE target.id = enrollment.execution_target_id),
			(SELECT count(*) FROM paas.enrolled_node_connections AS connection
				WHERE connection.installation_id = enrollment.installation_id
				  AND connection.execution_target_id = enrollment.execution_target_id),
			(SELECT count(*) FROM paas.audit_outbox AS outbox
				WHERE outbox.authority_key = enrollment.authority_key
				  AND outbox.operation_id = enrollment.operation_id)
		FROM paas.node_enrollments AS enrollment
		JOIN paas.operations AS operation
		  ON operation.authority_key = enrollment.authority_key
		 AND operation.id = enrollment.operation_id
		WHERE enrollment.installation_id = $1 AND enrollment.id = $2`,
		installationID, failureRequest.EnrollmentID,
	).Scan(
		&failedState, &failedVersion, &failedSealedCleared, &failedDiagnostic,
		&failedOperationState, &failedErrorStored,
		&failedTargetCount, &failedConnectionCount, &failedAuditCount,
	); err != nil || failedState != "FAILED" || failedVersion != 3 || !failedSealedCleared ||
		failedDiagnostic != "MTLS_VERIFICATION_FAILED" || failedOperationState != "FAILED" ||
		!failedErrorStored || failedTargetCount != 0 || failedConnectionCount != 0 || failedAuditCount != 0 {
		t.Fatalf("inspect failed node completion: state=%q operation=%q version=%d sealed=%t diagnostic=%q error=%t target=%d connection=%d audit=%d err=%v",
			failedState, failedOperationState, failedVersion, failedSealedCleared, failedDiagnostic,
			failedErrorStored, failedTargetCount, failedConnectionCount, failedAuditCount, err)
	}

	concurrentCreateCommand := command
	concurrentCreateCommand.IdempotencyKey = prefix + "-concurrent-node"
	concurrentCreateCommand.Request.Name = "enrollment-concurrent"
	concurrentCreated, err := service.Create(ctx, concurrentCreateCommand)
	if err != nil {
		t.Fatalf("create concurrently exchangeable enrollment: %v", err)
	}
	concurrentCredential := integrationEnrollmentCredential(
		t, concurrentCreated.Response, wrappingPrivateKey, installationID,
	)
	defer clear(concurrentCredential)
	concurrentNodePrivateKey := integrationEd25519PrivateKey(t)
	concurrentCollectorPrivateKey := integrationEd25519PrivateKey(t)
	concurrentRequest := integrationEnrollmentExchangeRequest(
		t, concurrentCreated.Response, concurrentCredential, prefix+"-concurrent",
		concurrentNodePrivateKey, concurrentCollectorPrivateKey,
	)
	startExchange := make(chan struct{})
	exchangeErrors := make(chan error, 2)
	for range 2 {
		go func() {
			<-startExchange
			_, exchangeErr := service.Exchange(ctx, nodeenrollment.ExchangeCommand{
				EnrollmentID:        concurrentCreated.Response.Enrollment.Metadata.ID,
				ObservedPeerAddress: "192.168.50.11", Request: concurrentRequest,
			})
			exchangeErrors <- exchangeErr
		}()
	}
	close(startExchange)
	successes, consumed := 0, 0
	for range 2 {
		exchangeErr := <-exchangeErrors
		switch {
		case exchangeErr == nil:
			successes++
		case errors.Is(exchangeErr, nodeenrollment.ErrCredentialConsumed):
			consumed++
		default:
			t.Fatalf("concurrent node enrollment exchange error = %v", exchangeErr)
		}
	}
	if successes != 1 || consumed != 1 {
		t.Fatalf("concurrent node exchange outcomes success=%d consumed=%d", successes, consumed)
	}

	collisionCreateCommand := command
	collisionCreateCommand.IdempotencyKey = prefix + "-collision-node"
	collisionCreateCommand.Request.Name = "enrollment-collision"
	collisionCreated, err := service.Create(ctx, collisionCreateCommand)
	if err != nil {
		t.Fatalf("create public-key collision enrollment: %v", err)
	}
	collisionCredential := integrationEnrollmentCredential(
		t, collisionCreated.Response, wrappingPrivateKey, installationID,
	)
	defer clear(collisionCredential)
	collisionCollectorPrivateKey := integrationEd25519PrivateKey(t)
	collisionRequest := integrationEnrollmentExchangeRequest(
		t, collisionCreated.Response, collisionCredential, prefix+"-collision",
		collectorPrivateKey, collisionCollectorPrivateKey,
	)
	if _, err := service.Exchange(ctx, nodeenrollment.ExchangeCommand{
		EnrollmentID:        collisionCreated.Response.Enrollment.Metadata.ID,
		ObservedPeerAddress: "192.168.50.12", Request: collisionRequest,
	}); !errors.Is(err, nodeenrollment.ErrConflict) {
		t.Fatalf("cross-role public-key collision error = %v", err)
	}
	collisionEnrollment, err := service.Get(
		ctx, authorization, collisionCreated.Response.Enrollment.Metadata.ID,
	)
	if err != nil || collisionEnrollment.State != paasv1.NodeEnrollmentWaitingInstall ||
		collisionEnrollment.CredentialConsumedAt != nil {
		t.Fatalf("public-key collision changed enrollment: %#v / %v", collisionEnrollment, err)
	}
	identityCollisionScenarios := []struct {
		name   string
		mutate func(*paasv1.ExchangeNodeEnrollmentRequest)
	}{
		{name: "exchange-id", mutate: func(value *paasv1.ExchangeNodeEnrollmentRequest) {
			value.ExchangeID = exchangeRequest.ExchangeID
		}},
		{name: "machine", mutate: func(value *paasv1.ExchangeNodeEnrollmentRequest) {
			value.MachineFingerprint = exchangeRequest.MachineFingerprint
		}},
	}
	for _, scenario := range identityCollisionScenarios {
		identityCollisionCommand := command
		identityCollisionCommand.IdempotencyKey = prefix + "-" + scenario.name + "-collision-node"
		identityCollisionCommand.Request.Name = "enrollment-" + scenario.name + "-collision"
		identityCollisionCreated, createErr := service.Create(ctx, identityCollisionCommand)
		if createErr != nil {
			t.Fatalf("create %s collision enrollment: %v", scenario.name, createErr)
		}
		identityCollisionCredential := integrationEnrollmentCredential(
			t, identityCollisionCreated.Response, wrappingPrivateKey, installationID,
		)
		defer clear(identityCollisionCredential)
		identityCollisionRequest := integrationEnrollmentExchangeRequest(
			t, identityCollisionCreated.Response, identityCollisionCredential,
			prefix+"-"+scenario.name+"-collision",
			integrationEd25519PrivateKey(t), integrationEd25519PrivateKey(t),
		)
		scenario.mutate(&identityCollisionRequest)
		if paasv1.ValidateExchangeNodeEnrollmentRequest(identityCollisionRequest) != nil {
			t.Fatalf("invalid %s collision fixture", scenario.name)
		}
		if _, exchangeErr := service.Exchange(ctx, nodeenrollment.ExchangeCommand{
			EnrollmentID:        identityCollisionCreated.Response.Enrollment.Metadata.ID,
			ObservedPeerAddress: "192.168.50.15",
			Request:             identityCollisionRequest,
		}); !errors.Is(exchangeErr, nodeenrollment.ErrConflict) {
			t.Fatalf("%s collision error = %v", scenario.name, exchangeErr)
		}
		identityCollisionEnrollment, getErr := service.Get(
			ctx, authorization, identityCollisionCreated.Response.Enrollment.Metadata.ID,
		)
		if getErr != nil || identityCollisionEnrollment.State != paasv1.NodeEnrollmentWaitingInstall ||
			identityCollisionEnrollment.CredentialConsumedAt != nil {
			t.Fatalf(
				"%s collision changed enrollment: %#v / %v",
				scenario.name, identityCollisionEnrollment, getErr,
			)
		}
	}

	crossRoleCommands := [2]nodeenrollment.CreateCommand{command, command}
	crossRoleCommands[0].IdempotencyKey = prefix + "-cross-role-node-a"
	crossRoleCommands[0].Request.Name = "enrollment-cross-role-a"
	crossRoleCommands[1].IdempotencyKey = prefix + "-cross-role-node-b"
	crossRoleCommands[1].Request.Name = "enrollment-cross-role-b"
	var crossRoleCreated [2]nodeenrollment.CreateResult
	var crossRoleCredentials [2][]byte
	for index := range crossRoleCommands {
		crossRoleCreated[index], err = service.Create(ctx, crossRoleCommands[index])
		if err != nil {
			t.Fatalf("create concurrent cross-role collision enrollment %d: %v", index, err)
		}
		crossRoleCredentials[index] = integrationEnrollmentCredential(
			t, crossRoleCreated[index].Response, wrappingPrivateKey, installationID,
		)
		defer clear(crossRoleCredentials[index])
	}
	crossRoleKeyA := integrationEd25519PrivateKey(t)
	crossRoleKeyB := integrationEd25519PrivateKey(t)
	crossRoleRequests := [2]paasv1.ExchangeNodeEnrollmentRequest{
		integrationEnrollmentExchangeRequest(
			t, crossRoleCreated[0].Response, crossRoleCredentials[0], prefix+"-cross-role-a",
			crossRoleKeyA, crossRoleKeyB,
		),
		integrationEnrollmentExchangeRequest(
			t, crossRoleCreated[1].Response, crossRoleCredentials[1], prefix+"-cross-role-b",
			crossRoleKeyB, crossRoleKeyA,
		),
	}
	readCommittedService, err := nodeenrollment.New(
		&readCommittedNodeEnrollmentRepository{
			NodeEnrollmentRepository: repository,
			barrier:                  newConcurrentExchangeBarrier(),
		},
		issuer,
		enrollmentConfig,
	)
	if err != nil {
		t.Fatal(err)
	}
	type crossRoleOutcome struct {
		index int
		err   error
	}
	startCrossRoleExchange := make(chan struct{})
	crossRoleOutcomes := make(chan crossRoleOutcome, len(crossRoleRequests))
	for index := range crossRoleRequests {
		go func(index int) {
			<-startCrossRoleExchange
			_, exchangeErr := readCommittedService.Exchange(ctx, nodeenrollment.ExchangeCommand{
				EnrollmentID:        crossRoleCreated[index].Response.Enrollment.Metadata.ID,
				ObservedPeerAddress: fmt.Sprintf("192.168.50.%d", 13+index),
				Request:             crossRoleRequests[index],
			})
			crossRoleOutcomes <- crossRoleOutcome{index: index, err: exchangeErr}
		}(index)
	}
	close(startCrossRoleExchange)
	crossRoleSuccesses, crossRoleConflicts := 0, 0
	for range crossRoleRequests {
		outcome := <-crossRoleOutcomes
		switch {
		case outcome.err == nil:
			crossRoleSuccesses++
		case errors.Is(outcome.err, nodeenrollment.ErrConflict):
			crossRoleConflicts++
		default:
			t.Fatalf("concurrent cross-role collision exchange %d error = %v", outcome.index, outcome.err)
		}
	}
	if crossRoleSuccesses != 1 || crossRoleConflicts != 1 {
		t.Fatalf(
			"concurrent cross-role key outcomes success=%d conflict=%d",
			crossRoleSuccesses, crossRoleConflicts,
		)
	}
	waiting, verifying := 0, 0
	for index := range crossRoleCreated {
		value, getErr := service.Get(
			ctx, authorization, crossRoleCreated[index].Response.Enrollment.Metadata.ID,
		)
		if getErr != nil {
			t.Fatalf("read concurrent cross-role collision enrollment %d: %v", index, getErr)
		}
		switch value.State {
		case paasv1.NodeEnrollmentWaitingInstall:
			if value.CredentialConsumedAt != nil {
				t.Fatalf("rejected cross-role collision enrollment %d consumed its credential", index)
			}
			waiting++
		case paasv1.NodeEnrollmentVerifying:
			if value.CredentialConsumedAt == nil {
				t.Fatalf("accepted cross-role collision enrollment %d retained its credential", index)
			}
			verifying++
		default:
			t.Fatalf("concurrent cross-role collision enrollment %d state = %s", index, value.State)
		}
	}
	if waiting != 1 || verifying != 1 {
		t.Fatalf("concurrent cross-role persisted states waiting=%d verifying=%d", waiting, verifying)
	}

	revocableCommand := command
	revocableCommand.IdempotencyKey = prefix + "-revoke-node"
	revocableCommand.Request.Name = "enrollment-revoke"
	revocable, err := service.Create(ctx, revocableCommand)
	if err != nil {
		t.Fatalf("create revocable node enrollment: %v", err)
	}
	revokeCommand := nodeenrollment.RevokeCommand{
		Authorization:           authorization,
		EnrollmentID:            revocable.Response.Enrollment.Metadata.ID,
		ExpectedResourceVersion: revocable.Response.Enrollment.Metadata.ResourceVersion,
		IdempotencyKey:          prefix + "-revoke-enrollment",
	}
	revoked, err := service.Revoke(ctx, revokeCommand)
	if err != nil || revoked.Replayed || revoked.Enrollment.State != paasv1.NodeEnrollmentRevoked ||
		revoked.Enrollment.Metadata.ResourceVersion != 2 || revoked.Enrollment.ReplacedByID != "" {
		t.Fatalf("revoke persisted node enrollment: result=%#v err=%v", revoked, err)
	}
	revokedReplay, err := service.Revoke(ctx, revokeCommand)
	if err != nil || !revokedReplay.Replayed || !reflect.DeepEqual(revokedReplay.Enrollment, revoked.Enrollment) {
		t.Fatalf("replay persisted node enrollment revocation: result=%#v err=%v", revokedReplay, err)
	}
	var terminationFingerprint, terminationDigest, replacedByID string
	var revokedCredentialCleared bool
	if err := admin.QueryRow(ctx, `SELECT
			COALESCE(termination_idempotency_fingerprint, ''),
			COALESCE(termination_request_digest, ''),
			COALESCE(replaced_by_id, ''),
			credential_salt IS NULL AND credential_verifier IS NULL
				AND wrapped_credential_document IS NULL
		FROM paas.node_enrollments
		WHERE installation_id = $1 AND id = $2`,
		installationID, revoked.Enrollment.Metadata.ID,
	).Scan(&terminationFingerprint, &terminationDigest, &replacedByID, &revokedCredentialCleared); err != nil ||
		terminationFingerprint == "" || terminationDigest == "" || replacedByID != "" || !revokedCredentialCleared {
		t.Fatalf("inspect persisted node enrollment revocation: fingerprint=%q digest=%q replacement=%q err=%v", terminationFingerprint, terminationDigest, replacedByID, err)
	}

	regenerableCommand := command
	regenerableCommand.IdempotencyKey = prefix + "-regenerable-node"
	regenerableCommand.Request.Name = "enrollment-regenerate"
	regenerable, err := service.Create(ctx, regenerableCommand)
	if err != nil {
		t.Fatalf("create regenerable node enrollment: %v", err)
	}
	regenerateCommand := nodeenrollment.RegenerateCommand{
		Authorization:           authorization,
		EnrollmentID:            regenerable.Response.Enrollment.Metadata.ID,
		ExpectedResourceVersion: regenerable.Response.Enrollment.Metadata.ResourceVersion,
		IdempotencyKey:          prefix + "-regenerate-enrollment",
		Request: paasv1.RegenerateNodeEnrollmentRequest{
			WrappingPublicKey: base64.RawURLEncoding.EncodeToString(wrappingPublicKey),
		},
		ControlPlaneBaseURL: command.ControlPlaneBaseURL,
	}
	regenerated, err := service.Regenerate(ctx, regenerateCommand)
	if err != nil || regenerated.Replayed ||
		regenerated.Response.Enrollment.Metadata.ID == regenerable.Response.Enrollment.Metadata.ID ||
		regenerated.Response.Enrollment.ExecutionTargetID == regenerable.Response.Enrollment.ExecutionTargetID {
		t.Fatalf("regenerate persisted node enrollment: result=%#v err=%v", regenerated, err)
	}
	regeneratedReplay, err := service.Regenerate(ctx, regenerateCommand)
	if err != nil || !regeneratedReplay.Replayed ||
		!reflect.DeepEqual(regeneratedReplay.Response, regenerated.Response) ||
		!reflect.DeepEqual(regeneratedReplay.Operation, regenerated.Operation) {
		t.Fatalf("replay persisted node enrollment regeneration: result=%#v err=%v", regeneratedReplay, err)
	}
	var sourceState, sourceOperationState, replacementState string
	var sourceCredentialCleared, replacementCredentialPresent bool
	if err := admin.QueryRow(ctx, `SELECT source.state, source_operation.state,
			replacement.state, source.replaced_by_id,
			source.credential_salt IS NULL AND source.credential_verifier IS NULL
				AND source.wrapped_credential_document IS NULL,
			replacement.credential_salt IS NOT NULL AND replacement.credential_verifier IS NOT NULL
				AND replacement.wrapped_credential_document IS NOT NULL
		FROM paas.node_enrollments AS source
		JOIN paas.operations AS source_operation
		  ON source_operation.authority_key = source.authority_key
		 AND source_operation.id = source.operation_id
		JOIN paas.node_enrollments AS replacement
		  ON replacement.installation_id = source.installation_id
		 AND replacement.id = source.replaced_by_id
		WHERE source.installation_id = $1 AND source.id = $2`,
		installationID, regenerable.Response.Enrollment.Metadata.ID,
	).Scan(&sourceState, &sourceOperationState, &replacementState, &replacedByID,
		&sourceCredentialCleared, &replacementCredentialPresent); err != nil ||
		sourceState != "REVOKED" || sourceOperationState != "CANCELLED" ||
		replacementState != "WAITING_INSTALL" || replacedByID != string(regenerated.Response.Enrollment.Metadata.ID) ||
		!sourceCredentialCleared || !replacementCredentialPresent {
		t.Fatalf("inspect atomic enrollment replacement: source=%s operation=%s replacement=%s id=%s err=%v", sourceState, sourceOperationState, replacementState, replacedByID, err)
	}

	stagedEnrollment := created.Response.Enrollment
	stagedEnrollment.ExpiresAt = stagedEnrollment.Metadata.CreatedAt.Add(time.Microsecond)
	stagedJoin := created.Response.Join
	stagedJoin.ExpiresAt = stagedEnrollment.ExpiresAt
	stagedJoin.Signature = ""
	commitment, err := paasv1.NodeEnrollmentJoinSigningBytes(stagedJoin)
	if err != nil {
		t.Fatal(err)
	}
	stagedJoin.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuerPrivateKey, commitment))
	if paasv1.ValidateNodeEnrollment(stagedEnrollment) != nil || paasv1.ValidateNodeEnrollmentJoin(stagedJoin) != nil {
		t.Fatal("invalid overdue node enrollment fixture")
	}
	if _, err := admin.Exec(ctx, `UPDATE paas.node_enrollments
		SET expires_at = $3, document = $4::jsonb, join_document = $5::jsonb
		WHERE installation_id = $1 AND id = $2`,
		installationID, stagedEnrollment.Metadata.ID, stagedEnrollment.ExpiresAt,
		integrationJSON(t, stagedEnrollment), integrationJSON(t, stagedJoin),
	); err != nil {
		t.Fatalf("stage overdue node enrollment: %v", err)
	}
	expired, err := service.Get(ctx, authorization, stagedEnrollment.Metadata.ID)
	if err != nil || expired.State != paasv1.NodeEnrollmentExpired ||
		expired.Metadata.ResourceVersion != 2 || expired.Diagnostic == nil ||
		expired.Diagnostic.Code != paasv1.NodeEnrollmentDiagnosticExpired {
		t.Fatalf("expire persisted node enrollment: enrollment=%#v err=%v", expired, err)
	}
	var terminalAt *time.Time
	var expiredCredentialCleared bool
	if err := admin.QueryRow(ctx, `SELECT operation.state, operation.terminal_at,
			enrollment.credential_salt IS NULL AND enrollment.credential_verifier IS NULL
				AND enrollment.wrapped_credential_document IS NULL
		FROM paas.operations AS operation
		JOIN paas.node_enrollments AS enrollment
		  ON enrollment.authority_key = operation.authority_key
		 AND enrollment.operation_id = operation.id
		WHERE enrollment.installation_id = $1 AND enrollment.id = $2`,
		installationID, stagedEnrollment.Metadata.ID,
	).Scan(&operationState, &terminalAt, &expiredCredentialCleared); err != nil ||
		operationState != "CANCELLED" || terminalAt == nil || !expiredCredentialCleared {
		t.Fatalf("expiration did not close registration Operation atomically: state=%s terminal=%v err=%v", operationState, terminalAt, err)
	}
	return exchangeRequest.ExecutionTargetID
}

type readCommittedNodeEnrollmentRepository struct {
	*NodeEnrollmentRepository
	barrier *concurrentExchangeBarrier
}

func (repository *readCommittedNodeEnrollmentRepository) WithinInstallation(
	ctx context.Context,
	installationID string,
	callback func(context.Context, nodeenrollment.Transaction) error,
) error {
	return repository.withinInstallation(
		ctx,
		installationID,
		pgx.ReadCommitted,
		func(transactionContext context.Context, transaction nodeenrollment.Transaction) error {
			return callback(transactionContext, concurrentExchangeTransaction{
				Transaction: transaction,
				barrier:     repository.barrier,
			})
		},
	)
}

type concurrentExchangeTransaction struct {
	nodeenrollment.Transaction
	barrier *concurrentExchangeBarrier
}

func (transaction concurrentExchangeTransaction) ExchangeEnrollment(
	ctx context.Context,
	before nodeenrollment.StoredEnrollment,
	after nodeenrollment.StoredEnrollment,
) error {
	if err := transaction.barrier.wait(ctx); err != nil {
		return err
	}
	return transaction.Transaction.ExchangeEnrollment(ctx, before, after)
}

type concurrentExchangeBarrier struct {
	mutex   sync.Mutex
	arrived int
	ready   chan struct{}
}

func newConcurrentExchangeBarrier() *concurrentExchangeBarrier {
	return &concurrentExchangeBarrier{ready: make(chan struct{})}
}

func (barrier *concurrentExchangeBarrier) wait(ctx context.Context) error {
	barrier.mutex.Lock()
	barrier.arrived++
	if barrier.arrived == 2 {
		close(barrier.ready)
	}
	ready := barrier.ready
	barrier.mutex.Unlock()
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type integrationEnrollmentCompletionProbe struct {
	err   error
	calls int
}

func (probe *integrationEnrollmentCompletionProbe) Probe(
	_ context.Context,
	connection port.EnrolledNodeConnection,
	_ paasv1.InspectExecutionTargetRequest,
) (paasv1.AdapterCapabilitiesContract, paasv1.ExecutionTargetObservation, error) {
	probe.calls++
	if probe.err != nil {
		return paasv1.AdapterCapabilitiesContract{}, paasv1.ExecutionTargetObservation{}, probe.err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	capabilities := paasv1.AdapterCapabilitiesContract{
		Adapter: paasv1.AdapterRef{Kind: paasv1.AdapterInfrastructure, Name: "nodehttps", ContractVersion: "v1"},
		Actions: []paasv1.AdapterAction{
			paasv1.AdapterCapabilities,
			paasv1.AdapterInspectExecutionTarget,
			paasv1.AdapterObserveExecutionTarget,
		},
		IsolationGuarantees: []paasv1.IsolationGuarantee{paasv1.IsolationWorkload},
		ObservedAt:          now,
	}
	observation := paasv1.ExecutionTargetObservation{
		ExecutionTargetID: connection.ExecutionTargetID, IdentityFingerprint: connection.IdentityFingerprint,
		Health:                       paasv1.ExecutionTargetHealthReady,
		Capacity:                     paasv1.Capacity{CPUMillis: 4000, MemoryBytes: 8 << 30, StorageBytes: 100 << 30, WorkloadSlots: 32},
		Allocatable:                  paasv1.Capacity{CPUMillis: 3000, MemoryBytes: 6 << 30, StorageBytes: 80 << 30, WorkloadSlots: 24},
		SupportedIsolationGuarantees: []paasv1.IsolationGuarantee{paasv1.IsolationWorkload}, ObservedAt: now,
		Usage: &paasv1.ExecutionTargetUsage{
			ObservedAt: now, ValidUntil: now.Add(15 * time.Second),
			CPU:              paasv1.CPUUsage{State: paasv1.MeasurementUnavailable},
			Memory:           paasv1.MemoryUsage{State: paasv1.MeasurementUnavailable},
			FilesystemsState: paasv1.MeasurementUnavailable,
		},
	}
	return capabilities, observation, nil
}

func newIntegrationEnrollmentIssuer(
	t *testing.T,
	installationID string,
) (*enrollmentissuer.Issuer, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "matrix-integration-enrollment-issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	issuerURI, err := paasv1.NodeEnrollmentIssuerURI(installationID)
	if err != nil {
		t.Fatal(err)
	}
	certificateTemplate.URIs = append(certificateTemplate.URIs, issuerURI)
	certificateDER, err := x509.CreateCertificate(
		rand.Reader, certificateTemplate, certificateTemplate, publicKey, privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := enrollmentissuer.New(
		installationID, certificateDER, privateKeyDER,
	)
	clear(privateKeyDER)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, privateKey
}

func integrationEnrollmentCredential(
	t *testing.T,
	created paasv1.CreateNodeEnrollmentResponse,
	wrappingPrivateKey *rsa.PrivateKey,
	installationID string,
) []byte {
	t.Helper()
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(created.WrappedCredential.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	label, err := paasv1.NodeEnrollmentCredentialWrappingLabel(
		installationID, created.Enrollment.Metadata.ID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(label)
	credential, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, wrappingPrivateKey, ciphertext, label)
	clear(ciphertext)
	if err != nil {
		t.Fatalf("decrypt integration enrollment credential: %v", err)
	}
	digest := sha256.Sum256(credential)
	if len(credential) != 32 || created.Join.CredentialDigest != "sha256:"+hex.EncodeToString(digest[:]) {
		clear(credential)
		t.Fatal("integration enrollment credential differs from its signed commitment")
	}
	return credential
}

func integrationEd25519PrivateKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return privateKey
}

func integrationEnrollmentExchangeRequest(
	t *testing.T,
	created paasv1.CreateNodeEnrollmentResponse,
	credential []byte,
	identitySeed string,
	nodePrivateKey ed25519.PrivateKey,
	collectorPrivateKey ed25519.PrivateKey,
) paasv1.ExchangeNodeEnrollmentRequest {
	t.Helper()
	certificateRequest := func(privateKey ed25519.PrivateKey) string {
		encoded, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, privateKey)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(encoded)
	}
	identityDigest := sha256.Sum256([]byte(identitySeed))
	request := paasv1.ExchangeNodeEnrollmentRequest{
		APIVersion:   paasv1.NodeEnrollmentExchangeAPIVersion,
		Kind:         paasv1.NodeEnrollmentExchangeRequestKind,
		EnrollmentID: created.Enrollment.Metadata.ID, InstallationID: created.Join.InstallationID,
		ExecutionTargetID:           created.Enrollment.ExecutionTargetID,
		ExchangeID:                  "node-exchange-" + hex.EncodeToString(identityDigest[:16]),
		Credential:                  base64.RawURLEncoding.EncodeToString(credential),
		MachineFingerprint:          integrationDigest(identitySeed + "-machine"),
		RuntimeContractDigest:       integrationDigest("node-runtime-contract"),
		Listener:                    paasv1.NodeEnrollmentListenerClaim{ManagementPort: 16443, CollectorPort: 19100},
		NodeCertificateRequest:      certificateRequest(nodePrivateKey),
		CollectorCertificateRequest: certificateRequest(collectorPrivateKey),
	}
	if err := paasv1.ValidateExchangeNodeEnrollmentRequest(request); err != nil {
		t.Fatalf("build integration enrollment exchange request: %v", err)
	}
	return request
}

func seedIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	prefix string,
) integrationFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	fixture := integrationFixture{
		tenantA:         paasv1.TenantID(prefix + "-tenant-a"),
		tenantB:         paasv1.TenantID(prefix + "-tenant-b"),
		applicationID:   paasv1.ResourceID(prefix + "-application"),
		configurationID: paasv1.ResourceID(prefix + "-configuration"),
		configurationRevisionIDs: []paasv1.ResourceID{
			paasv1.ResourceID(prefix + "-configuration-revision-a"),
			paasv1.ResourceID(prefix + "-configuration-revision-b"),
		},
		revisionID: paasv1.ResourceID(prefix + "-revision"),
		policyID:   paasv1.ResourceID(prefix + "-policy"),
		poolID:     paasv1.ResourceID(prefix + "-pool"),
		targetID:   paasv1.ResourceID(prefix + "-target"),
		deploymentIDs: []paasv1.ResourceID{
			paasv1.ResourceID(prefix + "-deployment-a"),
			paasv1.ResourceID(prefix + "-deployment-b"),
		},
		observedAt: now.Add(-time.Second),
	}
	application := paasv1.Application{
		APIVersion: paasv1.APIVersion,
		Kind:       "Application",
		Metadata: integrationMetadata(
			fixture.applicationID,
			"application",
			paasv1.AuthorityTenant,
			fixture.tenantA,
			1,
			now,
			false,
		),
	}
	configuration := paasv1.Configuration{
		APIVersion: paasv1.APIVersion,
		Kind:       "Configuration",
		Metadata: integrationMetadata(
			fixture.configurationID,
			"configuration",
			paasv1.AuthorityTenant,
			fixture.tenantA,
			1,
			now,
			false,
		),
		ApplicationID: fixture.applicationID,
	}
	configurationRevisions := make([]paasv1.ConfigurationRevision, 0, 2)
	for index, value := range []string{"one", "two"} {
		values := map[string]string{
			"MATRIX_SETTING":    value,
			"MATRIX_GENERATION": fmt.Sprintf("%d", index+1),
		}
		configurationRevisions = append(configurationRevisions, paasv1.ConfigurationRevision{
			APIVersion: paasv1.APIVersion,
			Kind:       "ConfigurationRevision",
			Metadata: integrationMetadata(
				fixture.configurationRevisionIDs[index],
				fmt.Sprintf("config-%c", 'a'+rune(index)),
				paasv1.AuthorityTenant,
				fixture.tenantA,
				1,
				now,
				true,
			),
			Spec: paasv1.ConfigurationRevisionSpec{
				ConfigurationID: fixture.configurationID,
				Values:          values,
				ContentDigest:   paasv1.ConfigurationValuesDigest(values),
			},
		})
	}
	revision := paasv1.ApplicationRevision{
		APIVersion: paasv1.APIVersion,
		Kind:       "ApplicationRevision",
		Metadata: integrationMetadata(
			fixture.revisionID,
			"revision",
			paasv1.AuthorityTenant,
			fixture.tenantA,
			1,
			now,
			true,
		),
		Spec: paasv1.ApplicationRevisionSpec{
			ApplicationID: fixture.applicationID,
			Revision:      "v1",
			ContentDigest: integrationDigest(prefix + "-revision-content"),
			Components: []paasv1.ApplicationRevisionComponent{{
				Name: "web",
				Artifact: paasv1.ArtifactRef{
					Kind:    paasv1.ArtifactOCIImage,
					Locator: "registry.invalid/matrix/integration-web",
					Digest:  integrationDigest(prefix + "-artifact"),
				},
				Resources: paasv1.ResourceRequirements{
					CPUMillis:   100,
					MemoryBytes: 32 * 1024 * 1024,
				},
				Endpoints: []paasv1.ApplicationEndpoint{{
					Name: "ready", Port: 8080, Protocol: paasv1.EndpointHTTP,
					Visibility: paasv1.EndpointPrivate,
				}},
				Inputs: []paasv1.ComponentInput{
					{
						Name: "settings", Kind: paasv1.InputConfiguration,
						Injection: paasv1.InjectionEnvironment,
					},
					{
						Name: "credential", Kind: paasv1.InputSecret,
						Injection: paasv1.InjectionFile,
					},
				},
			}},
		},
	}
	policy := paasv1.PlacementPolicy{
		APIVersion: paasv1.APIVersion,
		Kind:       "PlacementPolicy",
		Metadata: integrationMetadata(
			fixture.policyID,
			"policy",
			paasv1.AuthorityTenant,
			fixture.tenantA,
			1,
			now,
			false,
		),
		Spec: paasv1.PlacementPolicySpec{
			RequiredIsolationGuarantee: paasv1.IsolationWorkload,
			EligibleExecutionPoolIDs:   []paasv1.ResourceID{fixture.poolID},
			Strategy:                   paasv1.PlacementFirstFit,
		},
	}
	pool := paasv1.ExecutionPool{
		APIVersion: paasv1.APIVersion,
		Kind:       "ExecutionPool",
		Metadata: integrationMetadata(
			fixture.poolID,
			"pool",
			paasv1.AuthorityPlatform,
			"",
			1,
			now,
			false,
		),
		Spec: paasv1.ExecutionPoolSpec{
			AllowedIsolationGuarantees: []paasv1.IsolationGuarantee{
				paasv1.IsolationWorkload,
			},
		},
		Status: paasv1.ExecutionPoolStatus{
			Phase:                     paasv1.ExecutionPoolReady,
			ExecutionTargetCount:      1,
			ReadyExecutionTargetCount: 1,
			ObservedAt:                fixture.observedAt,
		},
	}
	capacity := paasv1.Capacity{
		CPUMillis:     100,
		MemoryBytes:   32 * 1024 * 1024,
		WorkloadSlots: 1,
	}
	target := paasv1.ExecutionTarget{
		APIVersion: paasv1.APIVersion,
		Kind:       "ExecutionTarget",
		Metadata: integrationMetadata(
			fixture.targetID,
			"target",
			paasv1.AuthorityPlatform,
			"",
			1,
			now,
			false,
		),
		Spec: paasv1.ExecutionTargetSpec{
			ExecutionPoolID: fixture.poolID,
			InfrastructureAdapter: paasv1.AdapterRef{
				Kind:            paasv1.AdapterInfrastructure,
				Name:            "localmachine",
				ContractVersion: "v1",
			},
			DeploymentExecutor: paasv1.AdapterRef{
				Kind:            paasv1.AdapterDeploymentExecutor,
				Name:            "compose",
				ContractVersion: "v1",
			},
			DesiredState: paasv1.ExecutionTargetActive,
		},
		Status: paasv1.ExecutionTargetStatus{
			Health:                       paasv1.ExecutionTargetHealthReady,
			Capacity:                     capacity,
			Allocatable:                  capacity,
			SupportedIsolationGuarantees: []paasv1.IsolationGuarantee{paasv1.IsolationWorkload},
			ObservedAt:                   fixture.observedAt,
		},
	}
	assertContractValid(t, application, revision, policy, pool, target)
	if err := paasv1.ValidateConfiguration(configuration); err != nil {
		t.Fatalf("invalid Configuration fixture: %v", err)
	}
	for _, configurationRevision := range configurationRevisions {
		if err := paasv1.ValidateConfigurationRevision(configurationRevision); err != nil {
			t.Fatalf("invalid ConfigurationRevision fixture: %v", err)
		}
	}

	execDocument(t, ctx, admin,
		`INSERT INTO paas.applications (tenant_id, id, resource_version, document)
		 VALUES ($1, $2, $3, $4::jsonb)`,
		fixture.tenantA, fixture.applicationID, 1, integrationJSON(t, application),
	)
	execDocument(t, ctx, admin,
		`INSERT INTO paas.configurations
		 (tenant_id, id, application_id, resource_version, document)
		 VALUES ($1, $2, $3, $4, $5::jsonb)`,
		fixture.tenantA,
		fixture.configurationID,
		fixture.applicationID,
		1,
		integrationJSON(t, configuration),
	)
	for _, configurationRevision := range configurationRevisions {
		execDocument(t, ctx, admin,
			`INSERT INTO paas.configuration_revisions
			 (tenant_id, id, configuration_id, content_digest, resource_version, document)
			 VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
			fixture.tenantA,
			configurationRevision.Metadata.ID,
			configurationRevision.Spec.ConfigurationID,
			configurationRevision.Spec.ContentDigest,
			1,
			integrationJSON(t, configurationRevision),
		)
	}
	execDocument(t, ctx, admin,
		`INSERT INTO paas.application_revisions
		 (tenant_id, id, application_id, content_digest, resource_version, document)
		 VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
		fixture.tenantA,
		fixture.revisionID,
		fixture.applicationID,
		revision.Spec.ContentDigest,
		1,
		integrationJSON(t, revision),
	)
	execDocument(t, ctx, admin,
		`INSERT INTO paas.placement_policies (tenant_id, id, resource_version, document)
		 VALUES ($1, $2, $3, $4::jsonb)`,
		fixture.tenantA, fixture.policyID, 1, integrationJSON(t, policy),
	)
	execDocument(t, ctx, admin,
		`INSERT INTO paas.execution_pools (id, resource_version, document)
		 VALUES ($1, $2, $3::jsonb)`,
		fixture.poolID, 1, integrationJSON(t, pool),
	)
	execDocument(t, ctx, admin,
		`INSERT INTO paas.execution_targets
		 (id, execution_pool_id, resource_version, document)
		 VALUES ($1, $2, $3, $4::jsonb)`,
		fixture.targetID, fixture.poolID, 1, integrationJSON(t, target),
	)
	if _, err := admin.Exec(
		ctx,
		`INSERT INTO paas.execution_target_allocations (execution_target_id)
		 VALUES ($1)`,
		fixture.targetID,
	); err != nil {
		t.Fatalf("insert execution target allocation: %v", err)
	}
	for index, deploymentID := range fixture.deploymentIDs {
		suffix := string(rune('a' + index))
		seedDeployment(
			t, ctx, admin, fixture, deploymentID,
			paasv1.OperationID(prefix+"-operation-"+suffix), now,
		)
	}
	return fixture
}

func seedDeployment(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	fixture integrationFixture,
	deploymentID paasv1.ResourceID,
	creationOperationID paasv1.OperationID,
	now time.Time,
) {
	t.Helper()
	operation := paasv1.Operation{
		APIVersion: paasv1.APIVersion,
		Kind:       "Operation",
		ID:         creationOperationID,
		Scope: paasv1.ResourceScope{
			Kind:     paasv1.AuthorityTenant,
			TenantID: fixture.tenantA,
		},
		Action: paasv1.OperationDeploy,
		Target: paasv1.ResourceRef{
			Kind: "Deployment",
			ID:   deploymentID,
		},
		RequestedBy: paasv1.SubjectRef{
			Type: paasv1.SubjectSystemUser,
			ID:   "system",
		},
		IdempotencyFingerprint: integrationDigest(string(deploymentID) + "-idempotency"),
		RequestDigest:          integrationDigest(string(deploymentID) + "-request"),
		State:                  paasv1.OperationPlanning,
		Attempt:                1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := paasv1.ValidateOperation(operation); err != nil {
		t.Fatalf("invalid creation Operation fixture: %v", err)
	}
	execDocument(t, ctx, admin,
		`INSERT INTO paas.operations (
		     tenant_id, id, action, target_kind, target_id,
		     idempotency_fingerprint, request_digest, state, attempt,
		     next_attempt_at, lease_owner, lease_expires_at, fencing_token,
		     created_at, updated_at, document
		 ) VALUES (
		     $1, $2, $3, $4, $5, $6, $7, $8, $9,
		     $10, 'worker-placement', $10::timestamptz + interval '10 minutes', 1,
		     $10, $10, $11::jsonb
		 )`,
		fixture.tenantA,
		operation.ID,
		operation.Action,
		operation.Target.Kind,
		operation.Target.ID,
		operation.IdempotencyFingerprint,
		operation.RequestDigest,
		operation.State,
		operation.Attempt,
		now,
		integrationJSON(t, operation),
	)
	deployment := paasv1.Deployment{
		APIVersion: paasv1.APIVersion,
		Kind:       "Deployment",
		Metadata: integrationMetadata(
			deploymentID,
			"deployment",
			paasv1.AuthorityTenant,
			fixture.tenantA,
			1,
			now,
			false,
		),
		Generation: 1,
		Spec: paasv1.DeploymentSpec{
			ApplicationRevisionID: fixture.revisionID,
			PlacementPolicyID:     fixture.policyID,
			DesiredState:          paasv1.DeploymentDesiredRunning,
			Components: []paasv1.DeploymentComponent{{
				Name:     "web",
				Replicas: 1,
			}},
		},
		Status: paasv1.DeploymentStatus{
			Phase:              paasv1.DeploymentPending,
			CurrentOperationID: creationOperationID,
			ObservedAt:         now.Add(-time.Second),
		},
	}
	if err := paasv1.ValidateDeployment(deployment); err != nil {
		t.Fatalf("invalid Deployment fixture: %v", err)
	}
	execDocument(t, ctx, admin,
		`INSERT INTO paas.deployments
		 (tenant_id, id, generation, application_revision_id, policy_id, resource_version, document)
		 VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
		fixture.tenantA,
		deploymentID,
		deployment.Generation,
		fixture.revisionID,
		fixture.policyID,
		1,
		integrationJSON(t, deployment),
	)
	generation := paasv1.DeploymentGeneration{
		APIVersion:           paasv1.APIVersion,
		Kind:                 "DeploymentGeneration",
		Scope:                deployment.Metadata.Scope,
		DeploymentID:         deployment.Metadata.ID,
		Generation:           deployment.Generation,
		Spec:                 deployment.Spec,
		CreatedByOperationID: creationOperationID,
		CreatedAt:            now,
	}
	generation.ContentDigest = paasv1.DeploymentSpecContentDigest(generation.Spec)
	if err := paasv1.ValidateDeploymentGeneration(generation); err != nil {
		t.Fatalf("invalid DeploymentGeneration fixture: %v", err)
	}
	execDocument(t, ctx, admin,
		`INSERT INTO paas.deployment_generations (
		     tenant_id, deployment_id, generation, application_revision_id,
		     policy_id, content_digest, created_by_operation_id, created_at, document
		 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)`,
		fixture.tenantA,
		generation.DeploymentID,
		generation.Generation,
		generation.Spec.ApplicationRevisionID,
		generation.Spec.PlacementPolicyID,
		generation.ContentDigest,
		generation.CreatedByOperationID,
		generation.CreatedAt,
		integrationJSON(t, generation),
	)
}

func assertContractValid(
	t *testing.T,
	application paasv1.Application,
	revision paasv1.ApplicationRevision,
	policy paasv1.PlacementPolicy,
	pool paasv1.ExecutionPool,
	target paasv1.ExecutionTarget,
) {
	t.Helper()
	checks := []struct {
		name string
		err  error
	}{
		{"Application", paasv1.ValidateApplication(application)},
		{"ApplicationRevision", paasv1.ValidateApplicationRevision(revision)},
		{"PlacementPolicy", paasv1.ValidatePlacementPolicy(policy)},
		{"ExecutionPool", paasv1.ValidateExecutionPool(pool)},
		{"ExecutionTarget", paasv1.ValidateExecutionTarget(target)},
	}
	for _, check := range checks {
		if check.err != nil {
			t.Fatalf("invalid %s fixture: %v", check.name, check.err)
		}
	}
}

func integrationMetadata(
	id paasv1.ResourceID,
	name string,
	authority paasv1.AuthorityKind,
	tenantID paasv1.TenantID,
	resourceVersion uint64,
	now time.Time,
	immutable bool,
) paasv1.ResourceMetadata {
	createdAt := now.Add(-time.Hour)
	updatedAt := now.Add(-time.Minute)
	if immutable {
		updatedAt = createdAt
	}
	return paasv1.ResourceMetadata{
		ID:   id,
		Name: name,
		Scope: paasv1.ResourceScope{
			Kind:     authority,
			TenantID: tenantID,
		},
		Labels:          map[string]string{"gate": "postgres-integration"},
		ResourceVersion: resourceVersion,
		CreatedAt:       createdAt,
		UpdatedAt:       updatedAt,
	}
}

var errInjectedAfterApplicationWrites = errors.New("injected failure after application writes")

type failAfterApplicationSubmitRepository struct {
	delegate applicationlifecycle.Repository
}

func (repository failAfterApplicationSubmitRepository) WithinTransaction(
	ctx context.Context,
	tenantID paasv1.TenantID,
	callback func(context.Context, applicationlifecycle.Transaction) error,
) error {
	return repository.delegate.WithinTransaction(
		ctx,
		tenantID,
		func(callbackContext context.Context, transaction applicationlifecycle.Transaction) error {
			return callback(
				callbackContext,
				failAfterApplicationSubmitTransaction{Transaction: transaction},
			)
		},
	)
}

func (repository failAfterApplicationSubmitRepository) WithinReadOnlyTransaction(
	ctx context.Context,
	tenantID paasv1.TenantID,
	callback func(context.Context, applicationlifecycle.Transaction) error,
) error {
	return repository.delegate.WithinReadOnlyTransaction(ctx, tenantID, callback)
}

type failAfterApplicationSubmitTransaction struct {
	applicationlifecycle.Transaction
}

type addSecondApplicationLabelRepository struct {
	delegate applicationlifecycle.Repository
}

func (repository addSecondApplicationLabelRepository) WithinTransaction(
	ctx context.Context,
	tenantID paasv1.TenantID,
	callback func(context.Context, applicationlifecycle.Transaction) error,
) error {
	return repository.delegate.WithinTransaction(ctx, tenantID,
		func(callbackContext context.Context, transaction applicationlifecycle.Transaction) error {
			return callback(callbackContext, addSecondApplicationLabelTransaction{Transaction: transaction})
		})
}

func (repository addSecondApplicationLabelRepository) WithinReadOnlyTransaction(
	ctx context.Context,
	tenantID paasv1.TenantID,
	callback func(context.Context, applicationlifecycle.Transaction) error,
) error {
	return repository.delegate.WithinReadOnlyTransaction(ctx, tenantID, callback)
}

type addSecondApplicationLabelTransaction struct {
	applicationlifecycle.Transaction
}

func (transaction addSecondApplicationLabelTransaction) UpdateApplicationLabel(
	ctx context.Context,
	submission applicationlifecycle.ApplicationLabelSubmission,
) error {
	submission.Application.Metadata.Labels["tampered"] = "not-authorized"
	return transaction.Transaction.UpdateApplicationLabel(ctx, submission)
}

func (transaction failAfterApplicationSubmitTransaction) UpdateApplicationLabel(
	ctx context.Context,
	submission applicationlifecycle.ApplicationLabelSubmission,
) error {
	if err := transaction.Transaction.UpdateApplicationLabel(ctx, submission); err != nil {
		return err
	}
	return errInjectedAfterApplicationWrites
}

func (transaction failAfterApplicationSubmitTransaction) SubmitDeployment(
	ctx context.Context,
	submission applicationlifecycle.Submission,
) error {
	if err := transaction.Transaction.SubmitDeployment(ctx, submission); err != nil {
		return err
	}
	return errInjectedAfterApplicationWrites
}

func assertDeliveryConsentIsolationRequired(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	// A restored installation must reject drift even if the original policy
	// and the table-level grants are still present.
	for _, q := range []string{
		"CREATE POLICY leak ON paas.deployment_delivery_permits USING (true)",
		"ALTER TABLE paas.deployment_delivery_permits NO FORCE ROW LEVEL SECURITY",
		"ALTER POLICY tenant_isolation ON paas.deployment_delivery_permits WITH CHECK (true)",
		"ALTER TABLE paas.deployment_delivery_permits DROP CONSTRAINT delivery_permit_scope",
		"GRANT SELECT(scope) ON paas.deployment_delivery_permits TO matrix_paas_worker",
		"GRANT UPDATE(scope) ON paas.deployment_delivery_permits TO matrix_paas_api",
		"REVOKE INSERT ON paas.deployment_delivery_permits FROM matrix_paas_api",
		"CREATE POLICY leak ON paas.deployment_delivery_consents USING (true)",
		"ALTER POLICY tenant_isolation ON paas.deployment_delivery_consents WITH CHECK (true)",
		"ALTER TABLE paas.deployment_delivery_consents NO FORCE ROW LEVEL SECURITY",
		"GRANT SELECT(project_id) ON paas.deployment_delivery_consents TO matrix_paas_worker",
		"GRANT UPDATE(expires_at) ON paas.deployment_delivery_consents TO matrix_paas_api",
		"REVOKE INSERT ON paas.deployment_delivery_consents FROM matrix_paas_api",
	} {
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, q); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		verify := paasmigration.Verify(ctx, tx)
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if verify == nil {
			t.Fatalf("accepted invalid deployment authority: %s", q)
		}
	}
	if err := paasmigration.Verify(ctx, admin); err != nil {
		t.Fatalf("restored schema: %v", err)
	}
}

func assertDeliveryConsent(t *testing.T, ctx context.Context, admin *pgx.Conn, api, worker *pgxpool.Pool, f integrationFixture, d paasv1.Deployment) {
	t.Helper()
	repo, err := NewApplicationRepository(api)
	if err != nil {
		t.Fatal(err)
	}
	hash := func(name string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(string(d.Metadata.ID)+name))) }
	g := applicationlifecycle.DeliveryConsent{Tenant: f.tenantA, Deployment: d.Metadata.ID, BindingID: "wrb-" + hash("binding"), RoleID: "slr-" + hash("role"), TemplateDigest: "sha256:" + hash("template"),
		Installation: "installation-primary", Source: "service-devops", Project: "checkout", ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour), Generation: d.Generation, Version: d.Metadata.ResourceVersion, KeyDigest: "sha256:" + hash("command")}
	for _, mutate := range []func(*applicationlifecycle.DeliveryConsent){
		func(changed *applicationlifecycle.DeliveryConsent) { changed.Version++ },
		func(changed *applicationlifecycle.DeliveryConsent) { changed.Generation++ },
		func(changed *applicationlifecycle.DeliveryConsent) { changed.Tenant = f.tenantB },
		func(changed *applicationlifecycle.DeliveryConsent) {
			changed.ExpiresAt = time.Now().UTC().Truncate(time.Second).Add(-time.Second)
		},
	} {
		next := g
		mutate(&next)
		if err = repo.RegisterDeliveryConsent(ctx, next); !errors.Is(err, applicationlifecycle.ErrResourceVersionConflict) {
			t.Fatalf("missing, stale or expired target: %v", err)
		}
	}
	for n := 0; n < 2; n++ {
		if err = repo.RegisterDeliveryConsent(ctx, g); err != nil {
			t.Fatalf("consent apply/replay: %v", err)
		}
	}
	for _, mutate := range []func(*applicationlifecycle.DeliveryConsent){
		func(x *applicationlifecycle.DeliveryConsent) { x.Project = "other" },
		func(x *applicationlifecycle.DeliveryConsent) { x.ExpiresAt = x.ExpiresAt.Add(time.Minute) },
		func(x *applicationlifecycle.DeliveryConsent) { x.BindingID = "wrb-" + hash("new") },
		func(x *applicationlifecycle.DeliveryConsent) { x.KeyDigest = "sha256:" + hash("new") },
	} {
		changed := g
		mutate(&changed)
		if err = repo.RegisterDeliveryConsent(ctx, changed); !errors.Is(err, applicationlifecycle.ErrResourceVersionConflict) {
			t.Fatalf("consent change accepted: %v", err)
		}
	}
	if got, ok, err := repo.DeliveryConsent(ctx, f.tenantA, g.BindingID); err != nil || !ok || got != g {
		t.Fatalf("wrong consent: %v", err)
	}
	if _, ok, err := repo.DeliveryConsent(ctx, f.tenantB, g.BindingID); err != nil || ok {
		t.Fatalf("tenant B accessed tenant A's consent: %v", err)
	}
	err = withinTenantTransaction(ctx, api, f.tenantB, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var leaked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM paas.deployment_delivery_consents WHERE binding_id=$1)`, g.BindingID).Scan(&leaked); err != nil {
			return err
		}
		if leaked {
			return errors.New("auth scope ignored by RLS")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	permit := applicationlifecycle.DeliveryPermitRecord{
		Tenant: f.tenantA, Deployment: d.Metadata.ID, BindingID: "wrb-" + hash("release"), RoleID: "slr-" + hash("release-role"), TemplateDigest: g.TemplateDigest,
		Installation: g.Installation, Purpose: paasv1.DeliveryRelease, KeyDigest: "sha256:" + hash("permit-key"), Actor: "checkout-user", Decision: "update", RevisionDecision: "create",
		Scope: paasv1.DeliveryPermitScope{ProjectID: g.Project, PipelineID: "freight", ApplicationID: f.applicationID, RevisionID: d.Spec.ApplicationRevisionID,
			Generation: d.Generation, ResourceVersion: d.Metadata.ResourceVersion, Component: "web", Repository: "team/freight", RegistryPin: g.TemplateDigest, ExpiresAt: g.ExpiresAt.Format(time.RFC3339)},
	}
	for _, change := range []func(*applicationlifecycle.DeliveryPermitRecord){
		func(x *applicationlifecycle.DeliveryPermitRecord) { x.Scope.Generation++ },
		func(x *applicationlifecycle.DeliveryPermitRecord) { x.Scope.ResourceVersion++ },
		func(x *applicationlifecycle.DeliveryPermitRecord) { x.Scope.RevisionID = "foreign" },
		func(x *applicationlifecycle.DeliveryPermitRecord) { x.Tenant = f.tenantB },
		func(x *applicationlifecycle.DeliveryPermitRecord) {
			x.Scope.ExpiresAt = time.Now().UTC().Add(-time.Second).Format(time.RFC3339)
		},
	} {
		c := permit
		change(&c)
		if e := repo.RegisterPermit(ctx, c); !errors.Is(e, applicationlifecycle.ErrResourceVersionConflict) {
			t.Fatalf("invalid write grant: %v", e)
		}
	}
	if e := repo.RegisterPermit(ctx, permit); e != nil {
		t.Fatal(e)
	}
	fresh := permit
	fresh.Decision = "reauthorized"
	fresh.RevisionDecision = "second"
	if e := repo.RegisterPermit(ctx, fresh); e != nil {
		t.Fatal(e)
	}
	fresh.Scope.PipelineID = "other"
	if e := repo.RegisterPermit(ctx, fresh); !errors.Is(e, applicationlifecycle.ErrResourceVersionConflict) {
		t.Fatalf("grant changed on replay: %v", e)
	}
	if stored, found, e := repo.Permit(ctx, permit.Tenant, permit.BindingID); e != nil || !found || stored != permit {
		t.Fatalf("first approval lost: %v", e)
	}
	if _, found, e := repo.Permit(ctx, f.tenantB, permit.BindingID); e != nil || found {
		t.Fatalf("grant escaped tenant: %v", e)
	}
	if e := withinTenantTransaction(ctx, api, f.tenantB, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var seen bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM paas.deployment_delivery_permits WHERE binding_id=$1)`, permit.BindingID).Scan(&seen); err != nil {
			return err
		}
		if seen {
			return errors.New("tenant B read a foreign write grant")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	siblingTenant := f.tenantB + "-delivery"
	// Give another tenant the same application, revision and deployment IDs.
	// Neither a duplicated binding ID nor a matching target can cross its scope.
	for _, q := range []struct {
		stmt string
		id   paasv1.ResourceID
	}{
		{`INSERT INTO paas.applications (tenant_id,id,resource_version,document)
 SELECT $1,id,resource_version,jsonb_set(document,'{metadata,scope,tenantId}',to_jsonb($1::text))
 FROM paas.applications WHERE tenant_id=$2 AND id=$3`, f.applicationID},
		{`INSERT INTO paas.application_revisions (tenant_id,id,application_id,content_digest,resource_version,document)
 SELECT $1,id,application_id,content_digest,resource_version,jsonb_set(document,'{metadata,scope,tenantId}',to_jsonb($1::text))
 FROM paas.application_revisions WHERE tenant_id=$2 AND id=$3`, f.revisionID},
		{`INSERT INTO paas.placement_policies (tenant_id,id,resource_version,document)
 SELECT $1,id,resource_version,jsonb_set(document,'{metadata,scope,tenantId}',to_jsonb($1::text))
 FROM paas.placement_policies WHERE tenant_id=$2 AND id=$3`, f.policyID},
	} {
		execDocument(t, ctx, admin, q.stmt, siblingTenant, f.tenantA, q.id)
	}
	sibling := f
	sibling.tenantA = siblingTenant
	seedDeployment(t, ctx, admin, sibling, d.Metadata.ID, "create-sibling", time.Now().UTC().Truncate(time.Microsecond))
	other := permit
	other.Tenant = siblingTenant
	other.Actor = "other-operator"
	other.KeyDigest = "sha256:" + hash("other-intent")
	if err := repo.RegisterPermit(ctx, other); err != nil {
		t.Fatal("register sibling", err)
	}
	for _, v := range []applicationlifecycle.DeliveryPermitRecord{permit, other} {
		if got, found, e := repo.Permit(ctx, v.Tenant, v.BindingID); e != nil || !found || got != v {
			t.Fatalf("read wrong actor with same deployment/binding ID: %v", e)
		}
	}
	e := repo.WithinTransaction(ctx, f.tenantA, func(ctx context.Context, tr applicationlifecycle.Transaction) error {
		db := tr.(*applicationTransaction)
		if err := db.ConfirmDelivery(ctx, permit, g.BindingID, g.ExpiresAt); err != nil {
			return err
		}
		for _, bad := range []applicationlifecycle.DeliveryPermitRecord{other, fresh} {
			if err := db.ConfirmDelivery(ctx, bad, g.BindingID, g.ExpiresAt); !errors.Is(err, applicationlifecycle.ErrResourceVersionConflict) {
				return errors.New("mismatched grant passed final check")
			}
		}
		if err := db.ConfirmDelivery(ctx, permit, g.BindingID, time.Now().Add(-time.Second)); !errors.Is(err, applicationlifecycle.ErrResourceVersionConflict) {
			return errors.New("expired intent reached commit")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	e = repo.WithinTransaction(ctx, siblingTenant, func(ctx context.Context, tr applicationlifecycle.Transaction) error {
		return tr.(*applicationTransaction).ConfirmDelivery(ctx, other, g.BindingID, g.ExpiresAt)
	})
	if !errors.Is(e, applicationlifecycle.ErrResourceVersionConflict) {
		t.Fatal("sibling reused observer", e)
	}
	for _, q := range []struct {
		pool *pgxpool.Pool
		sql  string
	}{
		{api, "UPDATE paas.deployment_delivery_consents SET project_id='other' WHERE binding_id=$1"},
		{api, "DELETE FROM paas.deployment_delivery_consents WHERE binding_id=$1"},
		{worker, "SELECT 1 FROM paas.deployment_delivery_consents WHERE binding_id=$1"},
		{api, "UPDATE paas.deployment_delivery_permits SET actor_id='another' WHERE binding_id=$1"},
		{api, "DELETE FROM paas.deployment_delivery_permits WHERE binding_id=$1"},
		{worker, "SELECT 1 FROM paas.deployment_delivery_permits WHERE binding_id=$1"},
		{worker, "INSERT INTO paas.deployment_delivery_permits(binding_id) VALUES ($1)"},
	} {
		err = withinTenantTransaction(ctx, q.pool, f.tenantA, pgx.TxOptions{}, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q.sql, g.BindingID); return err })
		assertPostgresCode(t, err, "42501")
	}
}

func assertApplicationLifecycle(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	fixture integrationFixture,
	prefix string,
) applicationlifecycle.Result {
	t.Helper()
	repository, err := NewApplicationRepository(apiPool)
	if err != nil {
		t.Fatalf("create application repository: %v", err)
	}
	if err := repository.WithinReadOnlyTransaction(ctx, fixture.tenantA,
		func(transactionContext context.Context, transaction applicationlifecycle.Transaction) error {
			actual, ok := transaction.(*applicationTransaction)
			if !ok {
				return errors.New("read-only application transaction has an unexpected implementation")
			}
			var readOnly, effectiveTenant string
			if err := actual.tx.QueryRow(transactionContext, "SHOW transaction_read_only").Scan(&readOnly); err != nil {
				return err
			}
			if err := actual.tx.QueryRow(transactionContext, "SELECT paas.current_tenant_id()").Scan(&effectiveTenant); err != nil {
				return err
			}
			application, found, err := transaction.LoadApplication(transactionContext, fixture.applicationID)
			if err != nil {
				return err
			}
			if readOnly != "on" || effectiveTenant != string(fixture.tenantA) || !found || application.Metadata.ID != fixture.applicationID {
				return errors.New("authorization inspection did not use the exact tenant read-only transaction")
			}
			return nil
		}); err != nil {
		t.Fatalf("application authorization read-only transaction: %v", err)
	}
	if err := repository.WithinReadOnlyTransaction(ctx, fixture.tenantB,
		func(transactionContext context.Context, transaction applicationlifecycle.Transaction) error {
			_, found, err := transaction.LoadApplication(transactionContext, fixture.applicationID)
			if err != nil {
				return err
			}
			if found {
				return errors.New("read-only authorization inspection crossed tenant RLS")
			}
			return nil
		}); err != nil {
		t.Fatalf("application authorization read-only tenant RLS: %v", err)
	}
	usecase, err := applicationlifecycle.NewUsecase(
		repository,
		applicationlifecycle.Config{MaxTransactionAttempts: 5},
	)
	if err != nil {
		t.Fatalf("create application lifecycle use case: %v", err)
	}
	deploymentID := paasv1.ResourceID(prefix + "-submitted-deployment")
	command := applicationlifecycle.SubmitCommand{
		Authorization: integrationAuthorization(
			fixture.tenantA,
			paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-user"},
			"submit-deployment",
		),
		DeploymentID:   deploymentID,
		Name:           "submitted",
		Spec:           applicationIntegrationSpec(fixture, fixture.configurationRevisionIDs[0]),
		IdempotencyKey: "submit-deployment",
	}
	created, err := usecase.Submit(ctx, command)
	if err != nil {
		t.Fatalf("submit application Deployment through API login: %v", err)
	}
	if created.Deployment.Generation != 1 || created.Operation.State != paasv1.OperationAccepted {
		t.Fatalf("created application result = %#v", created)
	}
	replay, err := usecase.Submit(ctx, command)
	if err != nil {
		t.Fatalf("replay application Deployment through API login: %v", err)
	}
	if !replay.Replayed || replay.Operation.ID != created.Operation.ID {
		t.Fatalf("application replay = %#v, want Operation %q", replay, created.Operation.ID)
	}
	changed := command
	changed.Spec = applicationIntegrationSpec(fixture, fixture.configurationRevisionIDs[0])
	changed.Spec.Components[0].Replicas = 2
	if _, err := usecase.Submit(ctx, changed); !errors.Is(
		err,
		applicationlifecycle.ErrIdempotencyConflict,
	) {
		t.Fatalf("changed application replay error = %v", err)
	}
	stale := command
	stale.IdempotencyKey = "stale-create"
	stale.Spec = applicationIntegrationSpec(fixture, fixture.configurationRevisionIDs[1])
	if _, err := usecase.Submit(ctx, stale); !errors.Is(
		err,
		applicationlifecycle.ErrResourceVersionConflict,
	) {
		t.Fatalf("stale application If-Match error = %v", err)
	}

	if err := repository.WithinTransaction(
		ctx,
		fixture.tenantB,
		func(transactionContext context.Context, transaction applicationlifecycle.Transaction) error {
			_, found, err := transaction.LoadDeployment(transactionContext, deploymentID)
			if err != nil {
				return err
			}
			if found {
				return errors.New("tenant B read tenant A Deployment")
			}
			return nil
		},
	); err != nil {
		t.Fatalf("API tenant RLS: %v", err)
	}
	permissionErr := withinTenantTransaction(
		ctx,
		apiPool,
		fixture.tenantA,
		pgx.TxOptions{AccessMode: pgx.ReadWrite},
		func(tx pgx.Tx) error {
			_, err := tx.Exec(
				ctx,
				`UPDATE paas.deployment_generations
				    SET content_digest = content_digest
				  WHERE tenant_id = $1 AND deployment_id = $2 AND generation = 1`,
				fixture.tenantA,
				deploymentID,
			)
			return err
		},
	)
	assertPostgresCode(t, permissionErr, "42501")

	faultDeploymentID := paasv1.ResourceID(prefix + "-application-fault")
	faultUsecase, err := applicationlifecycle.NewUsecase(
		failAfterApplicationSubmitRepository{delegate: repository},
		applicationlifecycle.Config{MaxTransactionAttempts: 1},
	)
	if err != nil {
		t.Fatalf("create fault-injected application use case: %v", err)
	}
	faultCommand := command
	faultCommand.DeploymentID = faultDeploymentID
	faultCommand.Name = "fault"
	faultCommand.IdempotencyKey = "fault-after-submit"
	if _, err := faultUsecase.Submit(ctx, faultCommand); !errors.Is(
		err,
		errInjectedAfterApplicationWrites,
	) {
		t.Fatalf("fault-injected application error = %v", err)
	}
	var deployments int
	var generations int
	var operations int
	var auditEvents int
	if err := admin.QueryRow(
		ctx,
		`SELECT
		    (SELECT count(*) FROM paas.deployments
		      WHERE tenant_id = $1 AND id = $2),
		    (SELECT count(*) FROM paas.deployment_generations
		      WHERE tenant_id = $1 AND deployment_id = $2),
		    (SELECT count(*) FROM paas.operations
		      WHERE tenant_id = $1 AND target_id = $2),
		    (SELECT count(*) FROM paas.audit_outbox
		      WHERE tenant_id = $1 AND document#>>'{target,id}' = $2)`,
		fixture.tenantA,
		faultDeploymentID,
	).Scan(&deployments, &generations, &operations, &auditEvents); err != nil {
		t.Fatalf("inspect rolled-back application submission: %v", err)
	}
	if deployments != 0 || generations != 0 || operations != 0 || auditEvents != 0 {
		t.Fatalf(
			"application transaction leaked rows: deployments=%d generations=%d operations=%d audit=%d",
			deployments,
			generations,
			operations,
			auditEvents,
		)
	}
	return created
}

func assertApplicationLabelLifecycle(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	apiPool *pgxpool.Pool,
	fixture integrationFixture,
	prefix string,
) {
	t.Helper()
	repository, err := NewApplicationRepository(apiPool)
	if err != nil {
		t.Fatalf("create Application repository for labels: %v", err)
	}
	usecase, err := applicationlifecycle.NewUsecase(repository, applicationlifecycle.Config{MaxTransactionAttempts: 5})
	if err != nil {
		t.Fatalf("create Application label use case: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	tenantBApplication := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application",
		Metadata: integrationMetadata(fixture.applicationID, "tenant-b-application", paasv1.AuthorityTenant,
			fixture.tenantB, 1, now, false)}
	tenantBApplication.Metadata.Labels = map[string]string{"environment": "tenant-b", "gate": "postgres-integration"}
	if err := paasv1.ValidateApplication(tenantBApplication); err != nil {
		t.Fatalf("validate tenant B same-ID Application: %v", err)
	}
	execDocument(t, ctx, admin,
		`INSERT INTO paas.applications (tenant_id, id, resource_version, document)
		 VALUES ($1, $2, $3, $4::jsonb)`, fixture.tenantB, fixture.applicationID, 1,
		integrationJSON(t, tenantBApplication))

	setAuthorization := integrationAuthorization(fixture.tenantA,
		paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "set-application-label")
	setAuthorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
	setCommand := applicationlifecycle.SetApplicationLabelCommand{Authorization: setAuthorization,
		ApplicationID: fixture.applicationID, LabelKey: "environment", Value: "production",
		ExpectedResourceVersion: 1, IdempotencyKey: "set-application-environment"}
	set, err := usecase.SetApplicationLabel(ctx, setCommand)
	if err != nil || set.Replayed || set.ResourceVersion != 2 ||
		set.Operation.Action != paasv1.OperationSetApplicationLabel {
		t.Fatalf("set Application label through API login: result=%#v err=%v", set, err)
	}
	replayed, err := usecase.SetApplicationLabel(ctx, setCommand)
	if err != nil || !replayed.Replayed || replayed.Operation.ID != set.Operation.ID || replayed.ResourceVersion != 2 {
		t.Fatalf("replay Application label set: result=%#v err=%v", replayed, err)
	}
	changedReplay := setCommand
	changedReplay.Value = "staging"
	changedReplay.Authorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}
	if _, err := usecase.SetApplicationLabel(ctx, changedReplay); !errors.Is(err, applicationlifecycle.ErrIdempotencyConflict) {
		t.Fatalf("changed Application label replay error = %v", err)
	}

	setConcurrent := setCommand
	setConcurrent.Value, setConcurrent.ExpectedResourceVersion, setConcurrent.IdempotencyKey = "staging", 2, "concurrent-set-environment"
	setConcurrent.Authorization = integrationAuthorization(fixture.tenantA,
		paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "concurrent-set-application-label")
	setConcurrent.Authorization.ResourceTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
	setConcurrent.Authorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}
	deleteConcurrent := applicationlifecycle.DeleteApplicationLabelCommand{Authorization: integrationAuthorization(fixture.tenantA,
		paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "concurrent-delete-application-label"),
		ApplicationID: fixture.applicationID, LabelKey: "environment", ExpectedResourceVersion: 2,
		IdempotencyKey: "concurrent-delete-environment"}
	deleteConcurrent.Authorization.ResourceTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
	deleteConcurrent.Authorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
	start := make(chan struct{})
	errorsByMutation := make([]error, 2)
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		_, errorsByMutation[0] = usecase.SetApplicationLabel(ctx, setConcurrent)
	}()
	go func() {
		defer wait.Done()
		<-start
		_, errorsByMutation[1] = usecase.DeleteApplicationLabel(ctx, deleteConcurrent)
	}()
	close(start)
	wait.Wait()
	succeeded, conflicted := 0, 0
	for _, mutationErr := range errorsByMutation {
		switch {
		case mutationErr == nil:
			succeeded++
		case errors.Is(mutationErr, applicationlifecycle.ErrResourceVersionConflict):
			conflicted++
		default:
			t.Fatalf("concurrent Application label mutation error = %v", mutationErr)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("concurrent Application label outcomes = %#v", errorsByMutation)
	}

	current := readIntegrationApplication(t, ctx, admin, fixture.tenantA, fixture.applicationID)
	if current.Metadata.ResourceVersion != 3 {
		t.Fatalf("Application resourceVersion after concurrent mutation = %d", current.Metadata.ResourceVersion)
	}
	if current.Metadata.Labels["environment"] == "" {
		restoreAuthorization := integrationAuthorization(fixture.tenantA,
			paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "restore-application-label")
		restoreAuthorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}
		restored, err := usecase.SetApplicationLabel(ctx, applicationlifecycle.SetApplicationLabelCommand{
			Authorization: restoreAuthorization, ApplicationID: fixture.applicationID, LabelKey: "environment",
			Value: "staging", ExpectedResourceVersion: 3, IdempotencyKey: "restore-application-environment"})
		if err != nil || restored.ResourceVersion != 4 {
			t.Fatalf("restore Application label after concurrent delete: result=%#v err=%v", restored, err)
		}
		current = readIntegrationApplication(t, ctx, admin, fixture.tenantA, fixture.applicationID)
	}
	deleteAuthorization := integrationAuthorization(fixture.tenantA,
		paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "delete-application-label")
	deleteAuthorization.ResourceTags = []iamv1.AuthorizationTag{{Key: "environment", Value: current.Metadata.Labels["environment"]}}
	deleteAuthorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: current.Metadata.Labels["environment"]}}
	deleted, err := usecase.DeleteApplicationLabel(ctx, applicationlifecycle.DeleteApplicationLabelCommand{
		Authorization: deleteAuthorization, ApplicationID: fixture.applicationID, LabelKey: "environment",
		ExpectedResourceVersion: current.Metadata.ResourceVersion, IdempotencyKey: "delete-application-environment"})
	if err != nil || deleted.ResourceVersion != current.Metadata.ResourceVersion+1 {
		t.Fatalf("delete Application label through API login: result=%#v err=%v", deleted, err)
	}
	current = readIntegrationApplication(t, ctx, admin, fixture.tenantA, fixture.applicationID)
	if _, present := current.Metadata.Labels["environment"]; present {
		t.Fatalf("deleted Application label remains in %#v", current.Metadata.Labels)
	}
	tenantBAfter := readIntegrationApplication(t, ctx, admin, fixture.tenantB, fixture.applicationID)
	if tenantBAfter.Metadata.ResourceVersion != 1 || tenantBAfter.Metadata.Labels["environment"] != "tenant-b" {
		t.Fatalf("tenant A label mutation crossed RLS into tenant B: %#v", tenantBAfter)
	}
	tamperedUsecase, err := applicationlifecycle.NewUsecase(addSecondApplicationLabelRepository{delegate: repository},
		applicationlifecycle.Config{MaxTransactionAttempts: 1})
	if err != nil {
		t.Fatalf("create tampered label use case: %v", err)
	}
	tamperedAuthorization := integrationAuthorization(fixture.tenantA,
		paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "tampered-application-label")
	tamperedAuthorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "tampered"}}
	_, tamperedErr := tamperedUsecase.SetApplicationLabel(ctx, applicationlifecycle.SetApplicationLabelCommand{
		Authorization: tamperedAuthorization, ApplicationID: fixture.applicationID, LabelKey: "environment", Value: "tampered",
		ExpectedResourceVersion: current.Metadata.ResourceVersion, IdempotencyKey: "tampered-application-environment"})
	assertPostgresCode(t, tamperedErr, "22023")
	afterTamper := readIntegrationApplication(t, ctx, admin, fixture.tenantA, fixture.applicationID)
	if afterTamper.Metadata.ResourceVersion != current.Metadata.ResourceVersion ||
		afterTamper.Metadata.Labels["environment"] != "" || afterTamper.Metadata.Labels["tampered"] != "" {
		t.Fatalf("database admitted an unproved second label mutation: %#v", afterTamper)
	}

	faultUsecase, err := applicationlifecycle.NewUsecase(failAfterApplicationSubmitRepository{delegate: repository},
		applicationlifecycle.Config{MaxTransactionAttempts: 1})
	if err != nil {
		t.Fatalf("create fault-injected label use case: %v", err)
	}
	faultAuthorization := integrationAuthorization(fixture.tenantA,
		paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "integration-label-user"}, "fault-application-label")
	faultAuthorization.RequestTags = []iamv1.AuthorizationTag{{Key: "environment", Value: "fault"}}
	var beforeFaultOperations, beforeFaultEvents int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM paas.operations WHERE tenant_id=$1 AND target_kind='Application' AND target_id=$2
		 AND action IN ('SET_APPLICATION_LABEL','DELETE_APPLICATION_LABEL')),
		(SELECT count(*) FROM paas.audit_outbox WHERE tenant_id=$1 AND document#>>'{target,id}'=$2
		 AND document->>'action' IN ('paas.application-label.updated','paas.application-label.deleted'))`,
		fixture.tenantA, fixture.applicationID).Scan(&beforeFaultOperations, &beforeFaultEvents); err != nil {
		t.Fatalf("inspect Application label rows before injected fault: %v", err)
	}
	if _, err := faultUsecase.SetApplicationLabel(ctx, applicationlifecycle.SetApplicationLabelCommand{
		Authorization: faultAuthorization, ApplicationID: fixture.applicationID, LabelKey: "environment", Value: "fault",
		ExpectedResourceVersion: current.Metadata.ResourceVersion, IdempotencyKey: "fault-application-environment"}); !errors.Is(err, errInjectedAfterApplicationWrites) {
		t.Fatalf("fault-injected Application label mutation error = %v", err)
	}
	afterFault := readIntegrationApplication(t, ctx, admin, fixture.tenantA, fixture.applicationID)
	if afterFault.Metadata.ResourceVersion != current.Metadata.ResourceVersion || afterFault.Metadata.Labels["environment"] != "" {
		t.Fatalf("fault-injected Application label mutation leaked state: %#v", afterFault)
	}
	var afterFaultOperations, afterFaultEvents int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM paas.operations WHERE tenant_id=$1 AND target_kind='Application' AND target_id=$2
		 AND action IN ('SET_APPLICATION_LABEL','DELETE_APPLICATION_LABEL')),
		(SELECT count(*) FROM paas.audit_outbox WHERE tenant_id=$1 AND document#>>'{target,id}'=$2
		 AND document->>'action' IN ('paas.application-label.updated','paas.application-label.deleted'))`,
		fixture.tenantA, fixture.applicationID).Scan(&afterFaultOperations, &afterFaultEvents); err != nil {
		t.Fatalf("inspect fault-injected label rows: %v", err)
	}
	if afterFaultOperations != beforeFaultOperations || afterFaultEvents != beforeFaultEvents {
		t.Fatalf("fault-injected label transaction leaked Operation/Audit rows: %d/%d -> %d/%d",
			beforeFaultOperations, beforeFaultEvents, afterFaultOperations, afterFaultEvents)
	}
}

func readIntegrationApplication(t *testing.T, ctx context.Context, admin *pgx.Conn,
	tenantID paasv1.TenantID, applicationID paasv1.ResourceID) paasv1.Application {
	t.Helper()
	var document []byte
	if err := admin.QueryRow(ctx, `SELECT document FROM paas.applications WHERE tenant_id=$1 AND id=$2`,
		tenantID, applicationID).Scan(&document); err != nil {
		t.Fatalf("read Application %s/%s: %v", tenantID, applicationID, err)
	}
	var application paasv1.Application
	if err := decodeDocument("Application", document, &application); err != nil {
		t.Fatalf("decode Application %s/%s: %v", tenantID, applicationID, err)
	}
	return application
}

func assertOperationQueue(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	workerPool *pgxpool.Pool,
	applicationResult applicationlifecycle.Result,
) {
	t.Helper()
	repository, err := NewOperationQueueRepository(workerPool)
	if err != nil {
		t.Fatalf("create Operation queue repository: %v", err)
	}
	readiness, err := repository.Readiness(ctx)
	if err != nil || readiness.State != paasv1.ReadinessReady ||
		paasv1.ValidateReadiness(readiness) != nil {
		t.Fatalf("read PaaS worker readiness: value=%#v err=%v", readiness, err)
	}
	queue, err := operationqueue.NewQueue(
		repository,
		operationqueue.Config{LeaseDuration: 30 * time.Second},
	)
	if err != nil {
		t.Fatalf("create Operation queue: %v", err)
	}
	first, found, err := queue.ClaimNext(ctx, "worker-a")
	if err != nil {
		t.Fatalf("claim application Operation: %v", err)
	}
	if !found || first.Operation.ID != applicationResult.Operation.ID ||
		first.FencingToken != 1 || first.Operation.Attempt != 1 {
		t.Fatalf("first Operation lease = %#v", first)
	}
	if _, found, err := queue.ClaimNext(ctx, "worker-b"); err != nil || found {
		t.Fatalf("concurrent Operation claim found/error = %v/%v", found, err)
	}
	planning, err := queue.Advance(ctx, operationqueue.Transition{
		Lease: first,
		State: paasv1.OperationPlanning,
	})
	if err != nil {
		t.Fatalf("advance Operation to planning: %v", err)
	}
	if _, err := admin.Exec(
		ctx,
		`UPDATE paas.operations
		    SET lease_expires_at = transaction_timestamp() - interval '1 second'
		  WHERE tenant_id = $1 AND id = $2`,
		planning.TenantID,
		planning.Operation.ID,
	); err != nil {
		t.Fatalf("expire first worker lease: %v", err)
	}
	second, found, err := queue.ClaimNext(ctx, "worker-b")
	if err != nil {
		t.Fatalf("reclaim expired Operation: %v", err)
	}
	if !found || second.FencingToken != 2 || second.Operation.Attempt != 2 ||
		second.Operation.State != paasv1.OperationPlanning {
		t.Fatalf("reclaimed Operation lease = %#v", second)
	}
	if _, err := queue.Advance(ctx, operationqueue.Transition{
		Lease: planning,
		State: paasv1.OperationQueued,
	}); !errors.Is(err, operationqueue.ErrStaleLease) {
		t.Fatalf("expired worker transition error = %v, want stale lease", err)
	}
	for _, state := range []paasv1.OperationState{
		paasv1.OperationQueued,
		paasv1.OperationExecuting,
		paasv1.OperationReconciling,
		paasv1.OperationExecuting,
		paasv1.OperationVerifying,
	} {
		second, err = queue.Advance(ctx, operationqueue.Transition{Lease: second, State: state})
		if err != nil {
			t.Fatalf("advance Operation to %s: %v", state, err)
		}
	}
	second, err = queue.Advance(ctx, operationqueue.Transition{
		Lease:        second,
		State:        paasv1.OperationSucceeded,
		ReleaseLease: true,
	})
	if err != nil {
		t.Fatalf("complete Operation: %v", err)
	}
	if second.Operation.State != paasv1.OperationSucceeded ||
		second.Operation.TerminalAt == nil || second.WorkerID != "" {
		t.Fatalf("completed Operation lease = %#v", second)
	}
	var attempt uint64
	var fencingToken uint64
	var leaseOwner *string
	if err := admin.QueryRow(
		ctx,
		`SELECT attempt, fencing_token, lease_owner
		   FROM paas.operations
		  WHERE tenant_id = $1 AND id = $2`,
		applicationResult.Operation.Scope.TenantID,
		applicationResult.Operation.ID,
	).Scan(&attempt, &fencingToken, &leaseOwner); err != nil {
		t.Fatalf("inspect completed Operation lease: %v", err)
	}
	if attempt != 2 || fencingToken != 2 || leaseOwner != nil {
		t.Fatalf(
			"completed Operation attempt/fencing/owner = %d/%d/%v",
			attempt,
			fencingToken,
			leaseOwner,
		)
	}
}

func applicationIntegrationSpec(
	fixture integrationFixture,
	configurationRevisionID paasv1.ResourceID,
) paasv1.DeploymentSpec {
	return paasv1.DeploymentSpec{
		ApplicationRevisionID: fixture.revisionID,
		PlacementPolicyID:     fixture.policyID,
		DesiredState:          paasv1.DeploymentDesiredRunning,
		Components: []paasv1.DeploymentComponent{{
			Name:     "web",
			Replicas: 1,
			Bindings: []paasv1.ComponentBinding{{
				Name:                    "settings",
				ConfigurationRevisionID: configurationRevisionID,
			}, {
				Name: "credential",
				SecretVersion: &paasv1.SecretVersionReference{
					SecretID: paasv1.ResourceID(string(fixture.applicationID) + "-credential"),
					Version:  "version-0001",
				},
			}},
		}},
	}
}

func runConcurrentPlacements(
	t *testing.T,
	ctx context.Context,
	usecase *createplacement.Usecase,
	commands []createplacement.Command,
) ([]createplacement.Result, int) {
	t.Helper()
	results := make([]createplacement.Result, len(commands))
	errs := make([]error, len(commands))
	start := make(chan struct{})
	var wait sync.WaitGroup
	wait.Add(len(commands))
	for index := range commands {
		go func(index int) {
			defer wait.Done()
			<-start
			results[index], errs[index] = usecase.CreatePlacement(
				ctx, commands[index], integrationPlacementGuard(commands[index]),
			)
		}(index)
	}
	close(start)
	wait.Wait()
	for index, err := range errs {
		if err != nil {
			t.Fatalf("concurrent placement %d: %v", index, err)
		}
	}
	scheduledIndex := -1
	unschedulable := 0
	for index, result := range results {
		switch result.Decision.Outcome {
		case paasv1.PlacementScheduled:
			if scheduledIndex != -1 {
				t.Fatalf("multiple concurrent placements scheduled: %#v", results)
			}
			scheduledIndex = index
		case paasv1.PlacementUnschedulable:
			unschedulable++
		default:
			t.Fatalf("unexpected placement outcome %q", result.Decision.Outcome)
		}
	}
	if scheduledIndex == -1 || unschedulable != len(results)-1 {
		t.Fatalf("placement outcomes = %#v", results)
	}
	return results, scheduledIndex
}

func assertCapacityDidNotOvercommit(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	fixture integrationFixture,
	results []createplacement.Result,
) {
	t.Helper()
	var consumingClaims int
	var cpuMillis int64
	var memoryBytes int64
	var workloadSlots int64
	if err := admin.QueryRow(
		ctx,
		`SELECT count(*),
		        COALESCE(sum(cpu_millis), 0),
		        COALESCE(sum(memory_bytes), 0),
		        COALESCE(sum(workload_slots), 0)
		   FROM paas.capacity_claims
		  WHERE execution_target_id = $1
		    AND (
		        state = 'ACTIVE'
		        OR (state = 'PENDING' AND lease_expires_at > transaction_timestamp())
		    )`,
		fixture.targetID,
	).Scan(&consumingClaims, &cpuMillis, &memoryBytes, &workloadSlots); err != nil {
		t.Fatalf("read consuming capacity claims: %v", err)
	}
	var targetDocument []byte
	if err := admin.QueryRow(
		ctx,
		"SELECT document FROM paas.execution_targets WHERE id = $1",
		fixture.targetID,
	).Scan(&targetDocument); err != nil {
		t.Fatalf("read execution target capacity: %v", err)
	}
	var target paasv1.ExecutionTarget
	if err := decodeDocument("ExecutionTarget", targetDocument, &target); err != nil {
		t.Fatalf("decode execution target capacity: %v", err)
	}
	if consumingClaims != 1 ||
		cpuMillis > target.Status.Capacity.CPUMillis ||
		memoryBytes > target.Status.Capacity.MemoryBytes ||
		workloadSlots > target.Status.Capacity.WorkloadSlots {
		t.Fatalf(
			"capacity overcommit: claims=%d cpu=%d memory=%d slots=%d",
			consumingClaims,
			cpuMillis,
			memoryBytes,
			workloadSlots,
		)
	}
	var decisions int
	if err := admin.QueryRow(
		ctx,
		"SELECT count(*) FROM paas.placement_decisions WHERE tenant_id = $1",
		fixture.tenantA,
	).Scan(&decisions); err != nil {
		t.Fatalf("count placement decisions: %v", err)
	}
	if decisions < len(results) {
		t.Fatalf("placement decisions = %d, want at least %d", decisions, len(results))
	}
}

func assertExactReplayAndConflict(
	t *testing.T,
	ctx context.Context,
	usecase *createplacement.Usecase,
	commands []createplacement.Command,
	results []createplacement.Result,
) {
	t.Helper()
	for index, command := range commands {
		replay, err := usecase.CreatePlacement(
			ctx, command, integrationPlacementGuard(command),
		)
		if err != nil {
			t.Fatalf("replay placement %d: %v", index, err)
		}
		if !replay.Replayed || !reflect.DeepEqual(replay.Decision, results[index].Decision) {
			t.Fatalf("replay %d = %#v, want identical %#v", index, replay, results[index])
		}
		conflict := command
		conflict.RequestDigest = integrationDigest(fmt.Sprintf("conflict-%d", index))
		if _, err := usecase.CreatePlacement(
			ctx, conflict, integrationPlacementGuard(conflict),
		); !errors.Is(
			err,
			createplacement.ErrIdempotencyConflict,
		) {
			t.Fatalf("changed replay %d error = %v, want idempotency conflict", index, err)
		}
	}
}

func reservationIdentity(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	tenantID paasv1.TenantID,
	decisionID paasv1.ResourceID,
) (paasv1.ResourceID, string) {
	t.Helper()
	var reservationID string
	var claimID string
	if err := admin.QueryRow(
		ctx,
		`SELECT id, capacity_claim_id::text
		   FROM paas.capacity_reservations
		  WHERE tenant_id = $1 AND decision_id = $2`,
		tenantID,
		decisionID,
	).Scan(&reservationID, &claimID); err != nil {
		t.Fatalf("read capacity reservation identity: %v", err)
	}
	return paasv1.ResourceID(reservationID), claimID
}

func assertWorkerRLS(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	fixture integrationFixture,
	decisionID paasv1.ResourceID,
	reservationID paasv1.ResourceID,
	claimID string,
) {
	t.Helper()
	withWorkerTenant(t, ctx, pool, fixture.tenantB, func(tx pgx.Tx) {
		for _, query := range []struct {
			statement string
			identity  any
		}{
			{"SELECT count(*) FROM paas.deployments WHERE id = $1", fixture.deploymentIDs[0]},
			{"SELECT count(*) FROM paas.placement_decisions WHERE id = $1", decisionID},
			{"SELECT count(*) FROM paas.capacity_reservations WHERE id = $1", reservationID},
		} {
			var count int
			if err := tx.QueryRow(ctx, query.statement, query.identity).Scan(&count); err != nil {
				t.Fatalf("tenant B RLS read: %v", err)
			}
			if count != 0 {
				t.Fatalf("tenant B observed tenant A row through %q", query.statement)
			}
		}
	})

	withWorkerTenant(t, ctx, pool, fixture.tenantB, func(tx pgx.Tx) {
		_, err := tx.Exec(
			ctx,
			"DELETE FROM paas.placement_decisions WHERE id = $1",
			decisionID,
		)
		assertPostgresCode(t, err, "42501")
	})
	withWorkerTenant(t, ctx, pool, fixture.tenantA, func(tx pgx.Tx) {
		_, err := tx.Exec(
			ctx,
			"UPDATE paas.capacity_claims SET state = 'RELEASED' WHERE id = $1::uuid",
			claimID,
		)
		assertPostgresCode(t, err, "42501")
	})
}

func assertReservationTransitions(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	usecase *transitionreservation.Usecase,
	fixture integrationFixture,
	guard operationqueue.LeaseGuard,
	reservationID paasv1.ResourceID,
	claimID string,
) {
	t.Helper()
	tenantBGuard := guard
	tenantBGuard.TenantID = fixture.tenantB
	_, err := usecase.Transition(ctx, transitionreservation.Command{
		TenantID:                fixture.tenantB,
		ReservationID:           reservationID,
		Action:                  transitionreservation.ActionActivate,
		ExpectedResourceVersion: 1,
	}, tenantBGuard)
	if !errors.Is(err, transitionreservation.ErrStaleLease) {
		t.Fatalf("tenant B transition error = %v, want stale lease", err)
	}

	activate := transitionreservation.Command{
		TenantID:                fixture.tenantA,
		ReservationID:           reservationID,
		Action:                  transitionreservation.ActionActivate,
		ExpectedResourceVersion: 1,
	}
	result, err := usecase.Transition(ctx, activate, guard)
	if err != nil {
		t.Fatalf("activate capacity reservation: %v", err)
	}
	if result.State != placement.CapacityClaimActive || result.ResourceVersion != 2 || result.Replayed {
		t.Fatalf("activate result = %#v", result)
	}
	replay, err := usecase.Transition(ctx, activate, guard)
	if err != nil {
		t.Fatalf("replay activate capacity reservation: %v", err)
	}
	if replay.State != result.State || replay.ResourceVersion != result.ResourceVersion || !replay.Replayed {
		t.Fatalf("activate replay = %#v, want %#v as replay", replay, result)
	}

	release := transitionreservation.Command{
		TenantID:                fixture.tenantA,
		ReservationID:           reservationID,
		Action:                  transitionreservation.ActionRelease,
		ExpectedResourceVersion: 2,
	}
	result, err = usecase.Transition(ctx, release, guard)
	if err != nil {
		t.Fatalf("release capacity reservation: %v", err)
	}
	if result.State != placement.CapacityClaimReleased || result.ResourceVersion != 3 || result.Replayed {
		t.Fatalf("release result = %#v", result)
	}
	replay, err = usecase.Transition(ctx, release, guard)
	if err != nil {
		t.Fatalf("replay release capacity reservation: %v", err)
	}
	if replay.State != result.State || replay.ResourceVersion != result.ResourceVersion || !replay.Replayed {
		t.Fatalf("release replay = %#v, want %#v as replay", replay, result)
	}

	var claimState string
	var claimVersion uint64
	var claimLease *time.Time
	var reservationVersion uint64
	if err := admin.QueryRow(
		ctx,
		`SELECT claim.state,
		        claim.resource_version,
		        claim.lease_expires_at,
		        reservation.resource_version
		   FROM paas.capacity_claims AS claim
		   JOIN paas.capacity_reservations AS reservation
		     ON reservation.capacity_claim_id = claim.id
		  WHERE claim.id = $1::uuid`,
		claimID,
	).Scan(&claimState, &claimVersion, &claimLease, &reservationVersion); err != nil {
		t.Fatalf("verify released capacity reservation: %v", err)
	}
	if claimState != "RELEASED" || claimVersion != 3 || reservationVersion != 3 || claimLease != nil {
		t.Fatalf(
			"released rows state=%s claimVersion=%d reservationVersion=%d lease=%v",
			claimState,
			claimVersion,
			reservationVersion,
			claimLease,
		)
	}
}

var errInjectedAfterDecisionWrites = errors.New("injected failure after decision writes")

type failAfterCreateRepository struct {
	delegate createplacement.Repository
}

func (repository failAfterCreateRepository) WithinTransaction(
	ctx context.Context,
	tenantID paasv1.TenantID,
	guard operationqueue.LeaseGuard,
	callback func(context.Context, createplacement.Transaction) error,
) error {
	return repository.delegate.WithinTransaction(
		ctx,
		tenantID,
		guard,
		func(callbackContext context.Context, transaction createplacement.Transaction) error {
			return callback(callbackContext, failAfterCreateTransaction{Transaction: transaction})
		},
	)
}

type failAfterCreateTransaction struct {
	createplacement.Transaction
}

func (transaction failAfterCreateTransaction) CreateDecision(
	ctx context.Context,
	creation createplacement.DecisionCreation,
) error {
	if err := transaction.Transaction.CreateDecision(ctx, creation); err != nil {
		return err
	}
	return errInjectedAfterDecisionWrites
}

func assertAtomicRollbackAfterWrites(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	planner *placement.Planner,
	repository *PlacementRepository,
	fixture integrationFixture,
	prefix string,
) {
	t.Helper()
	deploymentID := paasv1.ResourceID(prefix + "-deployment-fault")
	seedDeployment(
		t, ctx, admin, fixture, deploymentID,
		paasv1.OperationID(prefix+"-operation-fault"),
		time.Now().UTC().Truncate(time.Microsecond),
	)
	var claimsBefore int
	if err := admin.QueryRow(
		ctx,
		"SELECT count(*) FROM paas.capacity_claims WHERE execution_target_id = $1",
		fixture.targetID,
	).Scan(&claimsBefore); err != nil {
		t.Fatalf("count claims before injected failure: %v", err)
	}
	usecase, err := createplacement.NewUsecase(
		planner,
		failAfterCreateRepository{delegate: repository},
		createplacement.Config{
			PendingReservationTTL:  10 * time.Minute,
			MaxTransactionAttempts: 1,
		},
	)
	if err != nil {
		t.Fatalf("create fault-injected placement use case: %v", err)
	}
	command := fixture.placementCommand(
		deploymentID,
		prefix+"-operation-fault",
		prefix+"-decision-fault",
		"request-fault",
	)
	if _, err := usecase.CreatePlacement(
		ctx, command, integrationPlacementGuard(command),
	); !errors.Is(
		err,
		errInjectedAfterDecisionWrites,
	) {
		t.Fatalf("fault-injected placement error = %v", err)
	}
	var decisions int
	var reservations int
	var claimsAfter int
	if err := admin.QueryRow(
		ctx,
		"SELECT count(*) FROM paas.placement_decisions WHERE tenant_id = $1 AND id = $2",
		fixture.tenantA,
		command.DecisionID,
	).Scan(&decisions); err != nil {
		t.Fatalf("count rolled-back decision: %v", err)
	}
	if err := admin.QueryRow(
		ctx,
		"SELECT count(*) FROM paas.capacity_reservations WHERE tenant_id = $1 AND decision_id = $2",
		fixture.tenantA,
		command.DecisionID,
	).Scan(&reservations); err != nil {
		t.Fatalf("count rolled-back reservation: %v", err)
	}
	if err := admin.QueryRow(
		ctx,
		"SELECT count(*) FROM paas.capacity_claims WHERE execution_target_id = $1",
		fixture.targetID,
	).Scan(&claimsAfter); err != nil {
		t.Fatalf("count claims after injected failure: %v", err)
	}
	if decisions != 0 || reservations != 0 || claimsAfter != claimsBefore {
		t.Fatalf(
			"atomic rollback failed: decisions=%d reservations=%d claims=%d before=%d",
			decisions,
			reservations,
			claimsAfter,
			claimsBefore,
		)
	}
}

func assertPendingExpiry(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	planner *placement.Planner,
	repository *PlacementRepository,
	transitionUsecase *transitionreservation.Usecase,
	fixture integrationFixture,
	prefix string,
) {
	t.Helper()
	deploymentID := paasv1.ResourceID(prefix + "-deployment-expiry")
	seedDeployment(
		t, ctx, admin, fixture, deploymentID,
		paasv1.OperationID(prefix+"-operation-expiry"),
		time.Now().UTC().Truncate(time.Microsecond),
	)
	usecase, err := createplacement.NewUsecase(
		planner,
		repository,
		createplacement.Config{
			PendingReservationTTL:  time.Microsecond,
			MaxTransactionAttempts: 3,
		},
	)
	if err != nil {
		t.Fatalf("create expiring placement use case: %v", err)
	}
	command := fixture.placementCommand(
		deploymentID,
		prefix+"-operation-expiry",
		prefix+"-decision-expiry",
		"request-expiry",
	)
	result, err := usecase.CreatePlacement(
		ctx, command, integrationPlacementGuard(command),
	)
	if err != nil {
		t.Fatalf("create expiring placement: %v", err)
	}
	if result.Decision.Outcome != paasv1.PlacementScheduled {
		t.Fatalf("expiring placement outcome = %q", result.Decision.Outcome)
	}
	reservationID, _ := reservationIdentity(
		t,
		ctx,
		admin,
		fixture.tenantA,
		result.Decision.Metadata.ID,
	)
	activate := transitionreservation.Command{
		TenantID:                fixture.tenantA,
		ReservationID:           reservationID,
		Action:                  transitionreservation.ActionActivate,
		ExpectedResourceVersion: 1,
	}
	guard := integrationPlacementGuard(command)
	if _, err := transitionUsecase.Transition(ctx, activate, guard); !errors.Is(
		err,
		transitionreservation.ErrInvalidTransition,
	) {
		t.Fatalf("activate expired reservation error = %v", err)
	}
	expire := activate
	expire.Action = transitionreservation.ActionExpire
	expired, err := transitionUsecase.Transition(ctx, expire, guard)
	if err != nil {
		t.Fatalf("expire pending reservation: %v", err)
	}
	if expired.State != placement.CapacityClaimReleased ||
		expired.ResourceVersion != 2 ||
		expired.Replayed {
		t.Fatalf("expire result = %#v", expired)
	}
	replay, err := transitionUsecase.Transition(ctx, expire, guard)
	if err != nil {
		t.Fatalf("replay pending expiry: %v", err)
	}
	if !replay.Replayed || replay.State != expired.State || replay.ResourceVersion != expired.ResourceVersion {
		t.Fatalf("expiry replay = %#v, want %#v as replay", replay, expired)
	}
}

func withWorkerTenant(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
	tenantID paasv1.TenantID,
	callback func(pgx.Tx),
) {
	t.Helper()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatalf("begin direct worker transaction: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(
		ctx,
		"SELECT set_config('matrix.tenant_id', $1, true)",
		string(tenantID),
	); err != nil {
		t.Fatalf("set direct worker tenant: %v", err)
	}
	callback(tx)
}

func assertPostgresCode(t *testing.T, err error, code string) {
	t.Helper()
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != code {
		t.Fatalf("PostgreSQL error = %v, want SQLSTATE %s", err, code)
	}
}

func execDocument(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	statement string,
	arguments ...any,
) {
	t.Helper()
	if _, err := admin.Exec(ctx, statement, arguments...); err != nil {
		t.Fatalf("seed PostgreSQL integration fixture: %v", err)
	}
}

func integrationJSON(t *testing.T, value any) string {
	t.Helper()
	document, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode integration fixture: %v", err)
	}
	return string(document)
}

func integrationDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:])
}
