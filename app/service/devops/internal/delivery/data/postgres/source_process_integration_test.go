//go:build linux

package postgres_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	auditmigration "github.com/xiak/matrix/app/service/audit/migration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/iamhttp"
	devopspostgres "github.com/xiak/matrix/app/service/devops/internal/delivery/data/postgres"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcearchivefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/buildexecution"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/checkreporting"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
	devopsmigration "github.com/xiak/matrix/app/service/devops/migration"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
	iammigration "github.com/xiak/matrix/app/service/iam/migration"
)

const (
	sourceProcessDSNEnvironment             = "MATRIX_DEVOPS_SOURCE_PROCESS_TEST_DSN"
	changesProcessDSNEnvironment            = "MATRIX_DEVOPS_CHANGES_PROCESS_TEST_DSN"
	sourceProcessGiteaUpstreamEnvironment   = "MATRIX_DEVOPS_SOURCE_PROCESS_TEST_GITEA_UPSTREAM"
	sourceProcessGiteaEndpointEnvironment   = "MATRIX_DEVOPS_SOURCE_PROCESS_TEST_GITEA_ENDPOINT"
	sourceProcessAPIEnvironment             = "MATRIX_DEVOPS_SOURCE_PROCESS_API_BINARY"
	sourceProcessIAMEnvironment             = "MATRIX_DEVOPS_SOURCE_PROCESS_IAM_BINARY"
	sourceProcessAuditAPIEnvironment        = "MATRIX_DEVOPS_SOURCE_PROCESS_AUDIT_API_BINARY"
	sourceProcessAuditDispatcherEnvironment = "MATRIX_DEVOPS_SOURCE_PROCESS_AUDIT_DISPATCHER_BINARY"
	sourceProcessReporterEnvironment        = "MATRIX_DEVOPS_SOURCE_PROCESS_REPORTER_BINARY"
	sourceProcessObserverEnvironment        = "MATRIX_DEVOPS_SOURCE_PROCESS_OBSERVER_BINARY"
	sourceProcessFetcherEnvironment         = "MATRIX_DEVOPS_SOURCE_PROCESS_FETCHER_BINARY"

	sourceProcessFixtureUsername = "matrixobserver"
	sourceProcessFixturePassword = "MatrixObserver-Test-2026!"
	sourceProcessWebhookSecret   = "source-process-webhook-secret-00000001"
	sourceProcessTenantID        = devopsv1.TenantID("tenant-source-process")
	sourceProcessProjectID       = devopsv1.ResourceID("project-source-process")
	sourceProcessConnectionID    = devopsv1.ResourceID("connection-source-process")
	sourceProcessBindingID       = devopsv1.ResourceID("binding-source-process")
	sourceProcessPipelineID      = devopsv1.ResourceID("pipeline-source-process")
	sourceProcessDeliveryID      = "123e4567-e89b-42d3-a456-000000000702"
	sourceProcessServiceSecret   = "mx1.SourceProcessDevOpsServiceCredential000000001"
	sourceProcessIAMSecret       = "mx1.SourceProcessIAMCredential00000000000000000001"
	sourceProcessPlatformSecret  = "mx1.SourceProcessPlatformCredential00000000000001"
	sourceProcessPaaSSecret      = "mx1.SourceProcessPaaSCredential00000000000000001"
	sourceProcessAuditSecret     = "mx1.SourceProcessAuditCredential00000000000000001"
	sourceProcessVerifierSecret  = "mx1.SourceProcessVerifierCredential00000000000001"
	sourceProcessAdminPassword   = "Source-Process-Initial-Administrator-Password-73!"
	sourceProcessInstallationID  = "installation-source-process"
)

// TestSignedGiteaChangeRecoversThroughSourceFetcherProcess is the opt-in Gate B
// source subjourney. A real Gitea change crosses the physical DevOps HTTP
// process, backed by the physical IAM authority, and becomes one signed
// admission and one archive. The first source-
// fetcher is killed after publishing that archive but before PostgreSQL can
// acknowledge it; a replacement observes the immutable effect under a larger
// fence without another provider fetch. The same run crosses the physical
// mTLS gateway/build-worker/runsc runner and check-reporter boundaries, with
// crash recovery after both sandbox submission and Gitea status creation.
// Finally, the physical Audit service accepts one event before the first
// dispatcher dies; a replacement replays it idempotently and drains the exact
// immutable facts without another external outcome.
func TestSignedGiteaChangeRecoversThroughSourceFetcherProcess(t *testing.T) {
	exerciseSourceProcess(t, sourceProcessDSNEnvironment)
}

const signedSlotDSN = "MATRIX_DEVOPS_SIGNED_SLOT_PROCESS_TEST_DSN"

// A tenant cancels a real change after a fenced handover. On the same
// source, the graph exercises node takeover and a lost provider response.
// The mTLS clients sign controlled results without running a sandbox.
func TestSignedPoolTakeoverWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, signedSlotDSN)
}

// Read the actual route with a bounded client. A settled node is drained
// even if the other verification is still running.
func followProcessNode(t *testing.T, ctx context.Context, api, reader string, id devopsv1.ResourceID, node devopsv1.VerificationLogNode, after uint64, closed bool) (devopsv1.PipelineRunLogPage, []devopsv1.VerificationLogPreview, devopsv1.PipelineRunState) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	path := api + "/v1/runs/" + string(id) + "/log-stream?afterSequence=" + strconv.FormatUint(after, 10) + "&lang=en&node=" + node.Key() + "&attempt=" + strconv.Itoa(int(node.Attempt))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+reader)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	dec := json.NewDecoder(io.LimitReader(res.Body, 128<<10))
	var frame struct {
		Type     string
		Page     devopsv1.PipelineRunLogPage
		Previews []devopsv1.VerificationLogPreview
	}
	var note struct {
		Type, Markdown  string
		RunID           devopsv1.ResourceID
		ThroughSequence uint64
		Node            devopsv1.VerificationLogNode
		State           devopsv1.PipelineRunState
	}
	if res.StatusCode != 200 || dec.Decode(&frame) != nil || dec.Decode(&note) != nil {
		t.Fatalf("follow %v status=%d", node, res.StatusCode)
	}
	p := frame.Page
	if frame.Type != "PAGE" || p.RunID != id || p.AfterSequence != after || p.Node == nil || *p.Node != node || devopsv1.ValidatePipelineRunLogPage(p) != nil ||
		note.Type != "INSIGHT" || note.Node != node || note.RunID != id || note.ThroughSequence != p.NextSequence || !strings.Contains(note.Markdown, node.Key()) ||
		strings.Contains(note.Markdown, "[stdout]") || strings.Contains(note.Markdown, "GO_VET") && strings.Contains(note.Markdown, "GO_TEST") {
		t.Fatal("wrong node scope on PAGE or INSIGHT", node)
	}
	if closed {
		var end struct {
			Type, Reason string
			RunID        devopsv1.ResourceID
			Node         devopsv1.VerificationLogNode
			NextSequence uint64
		}
		if dec.Decode(&end) != nil || end.Type != "END" || end.Reason != "COMPLETE" || end.RunID != id || end.Node != node || end.NextSequence != p.NextSequence || len(frame.Previews) != 0 {
			t.Fatal("node drain depended on a sibling or exposed a preview", node)
		}
	}
	return p, frame.Previews, note.State
}

// The read path can be exercised without a build sandbox. The independent
// execution gate still requires every worker, the sandbox and audit delivery.
func TestProjectChangesRecoverWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, changesProcessDSNEnvironment)
}

const templateProcessDSN = "MATRIX_DEVOPS_RELEASE_TEMPLATE_PROCESS_TEST_DSN"

// Two projects in separate authorities with the same local identifiers.
// No publication, deployment grant, or active release is required.
func TestReleaseTemplatesWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, templateProcessDSN)
}

func exerciseSourceProcess(t *testing.T, environment string) {
	t.Helper()
	delivery := environment == deliveryBuildDSN || environment == deliveryPublicationDSN
	rotation := environment == rotationSlotDSN
	perRepository := environment == multiPoolDSN
	fullSource := environment == multiSourceExecutionDSN || perRepository
	multiSource := environment == multiSourceDSN || fullSource
	powerLoss := environment == powerLossGraphDSN
	graph := environment == graphSlotDSN || rotation || powerLoss
	sandbox := delivery || graph || environment == repairSlotDSN || environment == idleSlotDSN || environment == lostSlotDSN
	adminDSN := os.Getenv(environment)
	if adminDSN == "" {
		t.Skipf("set %s to a clean disposable PostgreSQL 18 database", environment)
	}
	limit := 10 * time.Minute
	if fullSource {
		limit = 15 * time.Minute
	}
	if environment == idleSlotDSN {
		limit = 39 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()

	apiBinary := requiredExecutionProcessBinary(t, sourceProcessAPIEnvironment)
	iamBinary := requiredExecutionProcessBinary(t, sourceProcessIAMEnvironment)
	auditAPIBinary := requiredExecutionProcessBinary(t, sourceProcessAuditAPIEnvironment)
	reporterBinary := requiredExecutionProcessBinary(t, sourceProcessReporterEnvironment)
	observerBinary := requiredExecutionProcessBinary(t, sourceProcessObserverEnvironment)
	fetcherBinary := requiredExecutionProcessBinary(t, sourceProcessFetcherEnvironment)
	upstream := requireSourceProcessUpstream(t, os.Getenv(sourceProcessGiteaUpstreamEnvironment))
	providerEndpoint := requireSourceProcessEndpoint(
		t, os.Getenv(sourceProcessGiteaEndpointEnvironment),
	)
	adminConfig, err := pgx.ParseConfig(adminDSN)
	if err != nil || !strings.HasPrefix(adminConfig.Database, "matrix_devops_source_process_") {
		t.Fatal("DevOps source process database configuration is unsafe")
	}
	admin, err := pgx.ConnectConfig(ctx, adminConfig)
	if err != nil {
		t.Fatal("connect DevOps source process database")
	}
	defer admin.Close(context.Background())
	assertCleanSourceProcessDatabase(t, ctx, admin)

	apiPassword := "mxp1.source-process-api-000000000000000000000000"
	reporterPassword := "mxp1.source-process-reporter-0000000000000000000"
	fetcherPassword := "mxp1.source-process-fetcher-00000000000000000000"
	observerPassword := "mxp1.source-process-observer-0000000000000000000"
	workerPassword := "mxp1.source-process-worker-000000000000000000000"
	iamAPIPassword := "mxp1.source-process-iam-api-000000000000000000000"
	iamWorkerPassword := "mxp1.source-process-iam-worker-00000000000000000"
	auditRuntimePassword := "mxp1.source-process-audit-runtime-000000000000000"
	apiDSN := runtimeDSN(t, adminDSN, "matrix_devops_api_login", apiPassword)
	reporterDSN := runtimeDSN(t, adminDSN, "matrix_devops_check_reporter_login", reporterPassword)
	fetcherDSN := runtimeDSN(t, adminDSN, "matrix_devops_source_fetcher_login", fetcherPassword)
	observerDSN := runtimeDSN(t, adminDSN, "matrix_devops_source_observer_login", observerPassword)
	workerDSN := runtimeDSN(t, adminDSN, "matrix_devops_worker_login", workerPassword)
	iamAPIDSN := runtimeDSN(t, adminDSN, "matrix_iam_api_login", iamAPIPassword)
	iamWorkerDSN := runtimeDSN(t, adminDSN, "matrix_iam_worker_login", iamWorkerPassword)
	auditRuntimeDSN := runtimeDSN(
		t, adminDSN, "matrix_audit_runtime_login", auditRuntimePassword,
	)
	for attempt := 1; attempt <= 2; attempt++ {
		if err := iammigration.Apply(ctx, adminDSN, iamAPIDSN, iamWorkerDSN); err != nil {
			t.Fatalf("apply source process IAM migration attempt %d: %v", attempt, err)
		}
		if err := auditmigration.Apply(ctx, adminDSN, auditRuntimeDSN); err != nil {
			t.Fatalf("apply source process Audit migration attempt %d: %v", attempt, err)
		}
		if err := devopsmigration.Apply(
			ctx, adminDSN, apiDSN, reporterDSN, fetcherDSN, observerDSN, workerDSN,
		); err != nil {
			t.Fatalf("apply source process migration attempt %d: %v", attempt, err)
		}
	}
	if err := iammigration.VerifyInstalled(ctx, adminDSN, iamAPIDSN, iamWorkerDSN); err != nil {
		t.Fatalf("verify source process IAM migration: %v", err)
	}
	if err := auditmigration.VerifyInstalled(ctx, adminDSN, auditRuntimeDSN); err != nil {
		t.Fatalf("verify source process Audit migration: %v", err)
	}
	if err := devopsmigration.VerifyInstalled(
		ctx, adminDSN, apiDSN, reporterDSN, fetcherDSN, observerDSN, workerDSN,
	); err != nil {
		t.Fatalf("verify source process migration: %v", err)
	}

	temporary := t.TempDir()
	chmodExact(t, temporary, 0o700)
	webhookRoot := makeExecutionProcessDirectory(t, temporary, "source-webhooks", 0o700)
	fetchRoot := makeExecutionProcessDirectory(t, temporary, "source-fetch", 0o700)
	reportRoot := makeExecutionProcessDirectory(t, temporary, "source-report", 0o700)
	archiveRoot := makeExecutionProcessDirectory(t, temporary, "source-archives", 0o700)
	host := ""
	if environment == heartbeatProcessDSN || sandbox || fullSource {
		host = "127.0.0.1"
	}
	endpoint, provider, providerCalls := newSourceProcessProvider(t, upstream, providerEndpoint, host)
	scope := devopsv1.ResourceScope{TenantID: sourceProcessTenantID}
	trustRoot := makeExecutionProcessDirectory(t, temporary, "source-trust", 0o700)
	writeSourceProcessTrust(t, scope, endpoint, provider, trustRoot)
	repository := provisionSourceProcessRepository(t, upstream, sourceProcessFixtureUsername)
	freight := sourceProcessFreight
	if sandbox {
		freight = strings.Replace(freight, ">= 5000", "> 5000", 1)
	}
	if delivery {
		freight = checkoutProgram(freight)
	}
	var change sourceProcessChange
	if environment != nativeWebhookDSN && !multiSource && environment != templateProcessDSN {
		change = provisionSourceProcessChange(t, upstream, repository, freight, rotation)
	}
	fetchCredential := provisionSourceProcessToken(
		t, upstream, repository.owner, "source-process-fetch", []string{"read:repository", "read:user"},
	)
	reportCredential := provisionSourceProcessToken(
		t, upstream, repository.owner, "source-process-report", []string{"write:repository", "read:user"},
	)
	writeSourceProcessAccess(t, scope, webhookRoot, fetchRoot, reportRoot, "source-process", sourceProcessWebhookSecret, fetchCredential.value, reportCredential.value)

	apiPool := openExecutionProcessPool(t, ctx, apiDSN)
	defer apiPool.Close()
	controlRepository, err := devopspostgres.NewControlPlaneRepository(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := pipelineconfiguration.NewUsecase(
		controlRepository, pipelineconfiguration.Config{MaxTransactionAttempts: 5},
	)
	if err != nil {
		t.Fatal(err)
	}
	active := configureSourceProcess(t, ctx, configuration, sourceProcessTenantID, endpoint, repository)
	runController, err := runcontrol.NewService(
		controlRepository, runcontrol.Config{MaxTransactionAttempts: 5},
	)
	if err != nil {
		t.Fatal(err)
	}

	apiDSNPath := writeExecutionProcessFile(
		t, temporary, "source-api-dsn", []byte(apiDSN), 0o600,
	)
	reporterDSNPath := writeExecutionProcessFile(
		t, temporary, "source-reporter-dsn", []byte(reporterDSN), 0o600,
	)
	workerDSNPath := writeExecutionProcessFile(
		t, temporary, "source-worker-dsn", []byte(workerDSN), 0o600,
	)
	observerDSNPath := writeExecutionProcessFile(
		t, temporary, "source-observer-dsn", []byte(observerDSN), 0o600,
	)
	fetcherDSNPath := writeExecutionProcessFile(
		t, temporary, "source-fetcher-dsn", []byte(fetcherDSN), 0o600,
	)
	devopsServiceCredentialPath := writeExecutionProcessFile(
		t, temporary, "source-api-service-credential",
		[]byte(sourceProcessServiceSecret), 0o600,
	)
	iamDSNPath := writeExecutionProcessFile(
		t, temporary, "source-iam-dsn", []byte(iamAPIDSN), 0o600,
	)
	auditRuntimeDSNPath := writeExecutionProcessFile(
		t, temporary, "source-audit-dsn", []byte(auditRuntimeDSN), 0o600,
	)
	auditServiceCredentialPath := writeExecutionProcessFile(
		t, temporary, "source-audit-service-credential",
		[]byte(sourceProcessAuditSecret), 0o600,
	)
	bootstrapBytes, err := iamv1.EncodeBootstrapDocument(sourceProcessBootstrap(t))
	if err != nil {
		t.Fatalf("encode source process IAM bootstrap: %v", err)
	}
	bootstrapPath := writeExecutionProcessFile(
		t, temporary, "source-iam-bootstrap.json", bootstrapBytes, 0o600,
	)
	clear(bootstrapBytes)
	cursorKeyPath := writeExecutionProcessFile(
		t, temporary, "source-audit-cursor-key",
		[]byte(hex.EncodeToString(bytes.Repeat([]byte{0x73}, 32))), 0o600,
	)

	iamAddress := reserveExecutionProcessAddress(t)
	auditAPIAddress := reserveDistinctExecutionProcessAddress(t, iamAddress)
	observerAddress := reserveDistinctExecutionProcessAddress(t, iamAddress, auditAPIAddress)
	bootstrapReporterAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress,
	)
	firstFetcherAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress,
	)
	secondFetcherAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress,
		firstFetcherAddress,
	)
	apiAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress,
		firstFetcherAddress, secondFetcherAddress,
	)
	firstRecoveryReporterAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress, firstFetcherAddress,
		secondFetcherAddress, apiAddress,
	)
	secondRecoveryReporterAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress, firstFetcherAddress,
		secondFetcherAddress, apiAddress, firstRecoveryReporterAddress,
	)
	firstAuditDispatcherAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress, firstFetcherAddress,
		secondFetcherAddress, apiAddress, firstRecoveryReporterAddress,
		secondRecoveryReporterAddress,
	)
	secondAuditDispatcherAddress := reserveDistinctExecutionProcessAddress(
		t, iamAddress, auditAPIAddress, observerAddress, bootstrapReporterAddress, firstFetcherAddress,
		secondFetcherAddress, apiAddress, firstRecoveryReporterAddress,
		secondRecoveryReporterAddress, firstAuditDispatcherAddress,
	)
	iamEndpoint := "http://" + iamAddress
	auditEndpoint := "http://" + auditAPIAddress
	auditProxy := newSourceProcessAuditProxy(t, auditEndpoint)
	children := make([]*executionProcessChild, 0, 10)
	t.Cleanup(func() {
		for index := len(children) - 1; index >= 0; index-- {
			children[index].stop()
		}
		assertSourceProcessOutputSafe(t, children, []string{
			sourceProcessWebhookSecret, fetchCredential.value, reportCredential.value,
			sourceProcessServiceSecret, sourceProcessIAMSecret, sourceProcessPlatformSecret,
			sourceProcessPaaSSecret, sourceProcessAuditSecret, sourceProcessVerifierSecret,
			sourceProcessAdminPassword, apiPassword, reporterPassword, fetcherPassword,
			observerPassword, workerPassword, iamAPIPassword, iamWorkerPassword,
			auditRuntimePassword, temporary,
		})
	})
	start := func(binary string, environment []string) *executionProcessChild {
		child := startExecutionProcess(t, binary, environment)
		children = append(children, child)
		return child
	}
	// Keep installation-only authority material out of every worker.
	digest, err := iamv1.BootstrapDigest(sourceProcessBootstrap(t))
	if err != nil {
		t.Fatal(err)
	}
	key := func() []byte {
		material := make([]byte, 32)
		if _, err := rand.Read(material); err != nil {
			t.Fatal(err)
		}
		return material
	}
	material := func() iamv1.Secret { return sourceProcessSecret(t, base64.RawURLEncoding.EncodeToString(key())) }
	access, err := iamv1.EncodeAccessKeyWrappingKeyring(iamv1.AccessKeyWrappingKeyring{
		APIVersion: iamv1.APIVersion, Kind: "AccessKeyWrappingKeyring", Purpose: iamv1.AccessKeyWrappingPurpose,
		Scope:               iamv1.AccessKeyWrappingScope{InstallationID: sourceProcessInstallationID, BootstrapDigest: digest},
		ActiveWrappingKeyID: "access-key-wrapping-v1", Keys: []iamv1.AccessKeyWrappingKey{{WrappingKeyID: "access-key-wrapping-v1", FormatVersion: 1, KeyMaterial: material()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	totp, err := iamv1.EncodeTOTPKeyring(iamv1.TOTPKeyring{
		APIVersion: iamv1.APIVersion, Kind: "TOTPKeyring", Purpose: iamv1.TOTPWrappingPurpose,
		Scope:          iamv1.TOTPWrappingScope{InstallationID: sourceProcessInstallationID, BootstrapDigest: digest},
		KeysetRevision: 1, ActiveKeyID: "totp-wrapping-v1", Keys: []iamv1.TOTPWrappingKey{{KeyID: "totp-wrapping-v1", FormatVersion: 1, KeyMaterial: material()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	accessPath := writeExecutionProcessFile(t, temporary, "source-iam-wrapping", access, 0600)
	totpPath := writeExecutionProcessFile(t, temporary, "source-iam-totp", totp, 0600)
	clear(access)
	clear(totp)
	iamCursor := writeExecutionProcessFile(t, temporary, "source-iam-cursor", []byte(hex.EncodeToString(key())), 0600)
	iamEnv := []string{
		"MATRIX_IAM_DATABASE_DSN_FILE=" + iamDSNPath,
		"MATRIX_IAM_BOOTSTRAP_FILE=" + bootstrapPath,
		"MATRIX_IAM_CURSOR_KEY_FILE=" + iamCursor,
		"MATRIX_IAM_ACCESS_KEY_WRAPPING_KEYRING_FILE=" + accessPath,
		"MATRIX_IAM_TOTP_KEYRING_FILE=" + totpPath,
		"MATRIX_IAM_LISTEN_ADDRESS=" + iamAddress,
	}
	iamProcess := start(iamBinary, iamEnv)
	waitExecutionProcessHTTPStatus(t, ctx, iamProcess, iamEndpoint+"/ready", http.StatusOK)
	enrollSourceProcessDevOpsService(
		t, ctx, adminDSN, iamAPIDSN, iamWorkerDSN,
	)
	assertSourceProcessDevOpsIdentity(t, ctx, iamEndpoint, sourceProcessServiceSecret)
	auditProcess := start(auditAPIBinary, []string{
		"MATRIX_AUDIT_DATABASE_DSN_FILE=" + auditRuntimeDSNPath,
		"MATRIX_AUDIT_IAM_ENDPOINT=" + iamEndpoint,
		"MATRIX_AUDIT_SERVICE_CREDENTIAL_FILE=" + auditServiceCredentialPath,
		"MATRIX_AUDIT_CURSOR_KEY_FILE=" + cursorKeyPath,
		"MATRIX_AUDIT_LISTEN_ADDRESS=" + auditAPIAddress,
	})
	waitExecutionProcessHTTPStatus(
		t, ctx, auditProcess, auditEndpoint+"/ready", http.StatusOK,
	)
	observerEnvironment := []string{
		"MATRIX_DEVOPS_SOURCE_OBSERVER_DATABASE_DSN_FILE=" + observerDSNPath,
		"MATRIX_DEVOPS_SOURCE_OBSERVER_WEBHOOK_ROOT=" + webhookRoot,
		"MATRIX_DEVOPS_SOURCE_OBSERVER_FETCH_ROOT=" + fetchRoot,
		"MATRIX_DEVOPS_SOURCE_OBSERVER_REPORT_ROOT=" + reportRoot,
		"MATRIX_DEVOPS_SOURCE_OBSERVER_TRUST_ROOT=" + trustRoot,
		"MATRIX_DEVOPS_SOURCE_OBSERVER_WORKER_ID=source-observer-process",
		"MATRIX_DEVOPS_SOURCE_OBSERVER_LISTEN_ADDRESS=" + observerAddress,
	}
	observer := start(observerBinary, observerEnvironment)
	waitExecutionProcessHTTPStatus(
		t, ctx, observer, "http://"+observerAddress+"/ready", http.StatusOK,
	)
	waitSourceProcessConfigurationReady(t, ctx, configuration, sourceProcessTenantID, sourceProcessConnectionID, sourceProcessBindingID, observer)

	bootstrapReporter := start(reporterBinary, sourceProcessReporterEnvironmentValues(
		reporterDSNPath, reportRoot, trustRoot,
		"source-reporter-process-bootstrap", bootstrapReporterAddress,
	))
	waitExecutionProcessHTTPStatus(
		t, ctx, bootstrapReporter,
		"http://"+bootstrapReporterAddress+"/ready", http.StatusOK,
	)
	firstFetcherEnvironment := sourceProcessFetcherEnvironmentValues(
		fetcherDSNPath, fetchRoot, archiveRoot, trustRoot,
		"source-fetcher-process-first", firstFetcherAddress,
	)
	assertSourceProcessFetcherEnvironment(
		t, firstFetcherEnvironment, webhookRoot, reportRoot,
		sourceProcessWebhookSecret, fetchCredential.value, reportCredential.value,
		"SSL_CERT_FILE=",
	)
	firstFetcher := start(fetcherBinary, firstFetcherEnvironment)
	waitExecutionProcessHTTPStatus(
		t, ctx, firstFetcher, "http://"+firstFetcherAddress+"/ready", http.StatusOK,
	)
	apiEnv := []string{
		"MATRIX_DEVOPS_DATABASE_DSN_FILE=" + apiDSNPath,
		"MATRIX_DEVOPS_IAM_ENDPOINT=" + iamEndpoint,
		"MATRIX_DEVOPS_SERVICE_CREDENTIAL_FILE=" + devopsServiceCredentialPath,
		"MATRIX_DEVOPS_WEBHOOK_SECRET_ROOT=" + webhookRoot,
	}
	var slotAuthority, slotClient string
	if sandbox || environment == signedSlotDSN || fullSource {
		slotAuthority, slotClient = newSlotRoute(t)
	}
	if environment == signedSlotDSN {
		apiEnv = append(apiEnv, "MATRIX_DEVOPS_MR_AUTHORITY_DIRECTORY="+slotAuthority)
	}
	api := start(apiBinary, append(apiEnv, "MATRIX_DEVOPS_LISTEN_ADDRESS="+apiAddress))
	apiEndpoint := "http://" + apiAddress
	waitExecutionProcessHTTPStatus(t, ctx, api, apiEndpoint+"/ready", http.StatusOK)

	configurePool := func(installation *poolInstallation) {
		if environment == heartbeatProcessDSN || sandbox || fullSource {
			installation.gitCert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
			installation.readToken = []byte(fetchCredential.value)
		}
		installation.start = func(live *nodeProbeProcesses) string {
			address := reserveExecutionProcessAddress(t)
			env := append(slices.Clone(apiEnv), "MATRIX_DEVOPS_LISTEN_ADDRESS="+address, "MATRIX_DEVOPS_POOL_PROBE_DIRECTORY="+live.routes)
			if live.heartbeats != "" {
				env = append(env, "MATRIX_DEVOPS_POOL_HEARTBEAT_DIRECTORY="+live.heartbeats)
			}
			if live.schedule != "" {
				env = append(env, "MATRIX_DEVOPS_MR_AUTHORITY_DIRECTORY="+slotAuthority, "MATRIX_DEVOPS_MR_SCHEDULE_DIRECTORY="+live.schedule)
			}
			if live.builds != "" {
				env = append(env, "MATRIX_DEVOPS_DELIVERY_BUILD_DIRECTORY="+live.builds)
			}
			if live.publication != "" {
				env = append(env, "MATRIX_DEVOPS_DELIVERY_PUBLICATION_DIRECTORY="+live.publication)
			}
			child := start(apiBinary, env)
			live.api = child
			origin := "http://" + address
			waitExecutionProcessHTTPStatus(t, ctx, child, origin+"/ready", http.StatusOK)
			return origin
		}
	}

	if environment == templateProcessDSN {
		peer, _ := configurePeerSource(t, ctx, upstream, provider, endpoint, configuration, observer, trustRoot, webhookRoot, fetchRoot, reportRoot)
		for tenant, owner := range map[devopsv1.TenantID]string{sourceProcessTenantID: repository.owner, peerTenant: peer.owner} {
			second := provisionSourceProcessRepository(t, upstream, owner)
			configureProcessPipeline(t, ctx, configuration, tenant, sourceProcessProjectID, sourceProcessConnectionID, second, "packing")
		}
		users := provisionSourceProcessUsers(t, ctx, iamEndpoint)
		users.verifyReleaseTemplates(t, iamEndpoint, apiEndpoint)
		return
	}

	if environment == nativeWebhookDSN || multiSource {
		peer, webhook := configurePeerSource(t, ctx, upstream, provider, endpoint, configuration, observer, trustRoot, webhookRoot, fetchRoot, reportRoot)
		if multiSource {
			secondUpstream := requireSourceProcessUpstream(t, os.Getenv("MATRIX_DEVOPS_SOURCE_PROCESS_TEST_SECOND_GITEA_UPSTREAM"))
			secondEndpoint := requireSourceProcessEndpoint(t, os.Getenv("MATRIX_DEVOPS_SOURCE_PROCESS_TEST_SECOND_GITEA_ENDPOINT"))
			if secondUpstream.String() == upstream.String() || secondEndpoint.String() == endpoint {
				t.Fatal("two distinct Gitea instances and origins required")
			}
			secondary := ""
			if perRepository {
				secondary = "127.0.0.2"
			}
			origin, secondProvider, _ := newSourceProcessProvider(t, secondUpstream, secondEndpoint, secondary)
			writeSourceProcessTrust(t, scope, origin, secondProvider, trustRoot)
			fetch := provisionSourceProcessToken(t, secondUpstream, repository.owner, "second-fetch", []string{"read:repository", "read:user"})
			report := provisionSourceProcessToken(t, secondUpstream, repository.owner, "second-report", []string{"write:repository", "read:user"})
			secondHook := rand.Text() + rand.Text()
			writeSourceProcessAccess(t, scope, webhookRoot, fetchRoot, reportRoot, "second", secondHook, fetch.value, report.value)
			configureProcessConnection(t, ctx, configuration, sourceProcessTenantID, origin, "second")
			// The pool signs the complete repository catalog of the primary
			// owner. Create both repositories before the first observation.
			packing := provisionSourceProcessRepository(t, upstream, repository.owner)
			users := provisionSourceProcessUsers(t, ctx, iamEndpoint)
			peerAdmin := users.openPeerTenant(t, iamEndpoint)
			group := configureSourceProjects(t, ctx, configuration, observer, apiEndpoint, upstream, secondUpstream, repository, packing, peer, webhook, secondHook)
			verify := func(worker *devopspostgres.BuildExecutionRepository, slots map[sourceHookTarget]*nodeProbeProcesses, revoke func()) {
				users.verifyMultiSourceWebhooks(t, ctx, admin, configuration, runController, worker, bootstrapReporter, iamEndpoint, apiEndpoint, provider.URL, archiveRoot, peerAdmin, group, slots, revoke)
			}
			if fullSource {
				g := &signedSlotGate{verificationRoute: slotClient, workerDSN: workerDSN, archiveRoot: archiveRoot, socket: requiredExecutionProcessSocket(t), twoOrigins: perRepository}
				installation := &poolInstallation{plain: apiEndpoint, signed: g}
				configurePool(installation)
				defer clear(installation.readToken)
				if perRepository {
					partner := *installation
					partner.gitCert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secondProvider.Certificate().Raw})
					partner.readToken = []byte(fetch.value)
					defer clear(partner.readToken)
					slots, revoke := users.authorizeSourcePools(t, ctx, group, iamEndpoint, apiEndpoint, peerAdmin, controlRepository, installation, &partner)
					verify(nil, slots, revoke)
					return
				}
				g.compete = func(live *nodeProbeProcesses) {
					t.Helper()
					regular := startRegularRunner(t, g)
					defer regular.stop()
					live.runner = live.startRunner(0)
					defer live.runner.stop()
					worker := g.launchWorker()
					defer worker.stop()
					verify(nil, map[sourceHookTarget]*nodeProbeProcesses{group.initial: live}, nil)
				}
				grant := func(label string, statements ...iamv1.PolicyStatement) iamv1.PolicyAttachment {
					return users.grantTo(string(users.user.ID), label, statements...)
				}
				grant("source-pipeline", iamv1.PolicyStatement{SID: "read", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineRead},
					Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(sourceProcessPipelineID)}}})
				users.verifySourceProcessPool(t, ctx, iamEndpoint, apiEndpoint, peerAdmin, controlRepository, grant, installation, packing.bindingSpec(sourceProcessConnectionID))
			} else {
				workerPool := openExecutionProcessPool(t, ctx, workerDSN)
				defer workerPool.Close()
				worker, err := devopspostgres.NewBuildExecutionRepository(workerPool)
				if err != nil {
					t.Fatal(err)
				}
				verify(worker, nil, nil)
			}
			return
		}
		verifyNativeWebhooks(t, ctx, admin, runController, firstFetcher, upstream, provider.URL, apiEndpoint, repository, peer, webhook)
		return
	}

	users := provisionSourceProcessUsers(t, ctx, iamEndpoint)
	if graph {
		active = activateSourceProcessGraph(t, users, iamEndpoint, apiEndpoint, active, rotation || powerLoss, rotation)
	}

	body := sourceProcessWebhookBody(t, provider.URL, repository, change, "opened")
	webhookEndpoint := apiEndpoint + "/v1/source-ingress/" + string(sourceProcessTenantID) +
		"/" + string(sourceProcessConnectionID)
	postSourceProcessWebhook(
		t, ctx, webhookEndpoint, sourceProcessDeliveryID, body, strings.Repeat("0", sha256.Size*2),
		http.StatusUnauthorized,
	)

	lock, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lockOpen := true
	t.Cleanup(func() {
		if lockOpen {
			_ = lock.Rollback(context.Background())
		}
	})
	if _, err := lock.Exec(ctx, "LOCK TABLE delivery.source_archives IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	correlationID := postSourceProcessWebhook(
		t, ctx, webhookEndpoint, sourceProcessDeliveryID, body,
		sourceProcessSignature(body, sourceProcessWebhookSecret), http.StatusNoContent,
	)
	postSourceProcessWebhook(
		t, ctx, webhookEndpoint, sourceProcessDeliveryID, body,
		sourceProcessSignature(body, sourceProcessWebhookSecret), http.StatusNoContent,
	)
	changedBody := append(append([]byte(nil), body...), '\n')
	postSourceProcessWebhook(
		t, ctx, webhookEndpoint, sourceProcessDeliveryID, changedBody,
		sourceProcessSignature(changedBody, sourceProcessWebhookSecret), http.StatusConflict,
	)
	run := readSourceProcessRun(t, ctx, admin, sourceProcessTenantID)
	if run.Input.PipelineRevisionID != active.Revision.ID || run.Input.PipelineRevisionDigest != active.Revision.ContentDigest {
		t.Fatal("source admission did not use the activated revision")
	}
	waitSourceProcessArchive(t, ctx, archiveRoot, firstFetcher)
	if providerCalls.uploadPacks.Load() != 1 {
		t.Fatalf(
			"source process provider upload-pack requests=%d want=1",
			providerCalls.uploadPacks.Load(),
		)
	}
	firstFetcher.crash(t)
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	lockOpen = false
	assertSourceProcessUnacknowledged(t, ctx, admin, run.ID)
	expireSourceProcessLease(t, ctx, admin, run.ID)

	secondFetcherEnvironment := sourceProcessFetcherEnvironmentValues(
		fetcherDSNPath, fetchRoot, archiveRoot, trustRoot,
		"source-fetcher-process-second", secondFetcherAddress,
	)
	secondFetcher := start(fetcherBinary, secondFetcherEnvironment)
	waitExecutionProcessHTTPStatus(
		t, ctx, secondFetcher, "http://"+secondFetcherAddress+"/ready", http.StatusOK,
	)
	completed := waitSourceProcessVerifying(
		t, ctx, runController, sourceProcessTenantID, run.ID, secondFetcher,
	)
	if completed.Input != run.Input || completed.InputDigest != run.InputDigest ||
		completed.Status.Stage != devopsv1.PipelineRunStageVerify ||
		completed.Status.State != devopsv1.PipelineRunVerifying {
		t.Fatalf("source process completed run=%#v", completed)
	}
	// Pool probes and renewal start additional API replicas after IAM setup.
	// Their readiness requires live fetch, report and observer heartbeats.
	// These gates issue no more MR work, so let the fixture stop the workers
	// on cleanup instead of racing the freshness window of the last beat.
	keepSourceWorkers := environment == heartbeatProcessDSN || environment == nodeProbeDSN
	if !keepSourceWorkers {
		secondFetcher.stop()
	}
	// In-flight runs have no reason. Their original delivery still has to
	// be replayable, with the same conflict semantics as a queued run.
	postSourceProcessWebhook(t, ctx, webhookEndpoint, sourceProcessDeliveryID, body,
		sourceProcessSignature(body, sourceProcessWebhookSecret), http.StatusNoContent)
	postSourceProcessWebhook(t, ctx, webhookEndpoint, sourceProcessDeliveryID, changedBody,
		sourceProcessSignature(changedBody, sourceProcessWebhookSecret), http.StatusConflict)
	if replayed := readSourceProcessRun(t, ctx, admin, sourceProcessTenantID); replayed.ID != run.ID || replayed.InputDigest != run.InputDigest ||
		replayed.Status.ResourceVersion != completed.Status.ResourceVersion {
		t.Fatal("redelivery changed the in-flight run")
	}
	// Further pushes require current observations of the connection and
	// binding, including while no interactive session exists.
	if !sandbox && !keepSourceWorkers {
		observer.stop()
	}
	if !keepSourceWorkers {
		bootstrapReporter.stop()
	}
	if environment == changesProcessDSNEnvironment || environment == nodeProbeDSN || environment == heartbeatProcessDSN || environment == signedSlotDSN || sandbox {
		var installation *poolInstallation
		if environment != changesProcessDSNEnvironment {
			installation = &poolInstallation{plain: apiEndpoint}
		}
		if environment == signedSlotDSN || sandbox {
			g := &signedSlotGate{
				delivery: delivery,
				idle:     environment == idleSlotDSN, loseFirst: environment == lostSlotDSN,
				verificationRoute: slotClient, workerDSN: workerDSN, archiveRoot: archiveRoot, run: completed,
			}
			if environment == deliveryPublicationDSN {
				g.publication = &publicationFault{moveTag: func(tag, commit string) {
					moveFreightTag(t, upstream, repository, tag, commit, change.HeadCommit)
				}}
			}
			installation.signed = g
			if sandbox {
				g.socket = requiredExecutionProcessSocket(t)
			}
			if rotation {
				g.compete = func(live *nodeProbeProcesses) {
					t.Helper()
					competing, cancel := context.WithTimeout(ctx, 5*time.Minute)
					defer cancel()
					peer, webhook := configurePeerSource(t, competing, upstream, provider, endpoint, configuration, observer, trustRoot, webhookRoot, fetchRoot, reportRoot)
					left := tenantCheck{run: completed, repo: repository, head: change}
					right := tenantCheck{repo: peer, head: provisionSourceProcessChange(t, upstream, peer, strings.Replace(sourceProcessFreight, "subtotalCents >= 5000", "subtotalCents == 0 || subtotalCents >= 5000", 1), false)}
					fetcher := start(fetcherBinary, secondFetcherEnvironment)
					checks := queueTenantChecks(t, competing, admin, runController, fetcher, provider.URL, apiEndpoint, upstream, left, right, webhook)
					fetcher.stop()
					before := providerCalls.statusCreates.Load()

					verifyTenantExecution(t, competing, admin, runController, g, live, checks)
					reporter := start(reporterBinary, sourceProcessReporterEnvironmentValues(reporterDSNPath, reportRoot, trustRoot, "source-reporter-process-first", firstRecoveryReporterAddress))
					defer reporter.stop()
					verifyTenantReports(t, competing, admin, runController, reporter, upstream, g.winner, checks)
					g.competingChecks = checks
					if providerCalls.statusCreates.Load() != before+3 {
						t.Fatal("unexpected number of MR reports")
					}
				}
			} else if sandbox {
				g.build = func(live *nodeProbeProcesses, worker *executionProcessChild, reject bool) {
					t.Helper()
					buildCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
					defer cancel()
					current, head := completed, change
					if !reject {
						if delivery {
							installFreightHook(t, upstream, repository, webhookEndpoint, sourceProcessWebhookSecret, "push", "pull_request")
						}
						head = correctFreightThreshold(t, upstream, repository, change, delivery)
						if !delivery {
							payload := sourceProcessWebhookBody(t, provider.URL, repository, head, "synchronized")
							for range 2 {
								postSourceProcessWebhook(t, buildCtx, webhookEndpoint, "123e4567-e89b-42d3-a456-000000000703", payload,
									sourceProcessSignature(payload, sourceProcessWebhookSecret), http.StatusNoContent)
							}
						}
						id := waitForCorrectedFreight(t, buildCtx, admin, run, head)
						fetcher := start(fetcherBinary, secondFetcherEnvironment)
						defer fetcher.stop()
						current = waitSourceProcessVerifying(t, buildCtx, runController, sourceProcessTenantID, id, fetcher)
						if current.InputDigest == completed.InputDigest || string(current.Input.Change.HeadCommit) != head.HeadCommit || current.Input.PipelineRevisionDigest != completed.Input.PipelineRevisionDigest {
							t.Fatal("MR update lacked a fresh input under the same revision")
						}
					}
					prior := providerCalls.statusCreates.Load()
					docker := newExecutionProcessDockerClient(t, g.socket)
					defer docker.removeExecutionProcessContainers(t)
					outage := !reject && !g.idle
					slot, winner := 0, g.winner
					if powerLoss && !reject {
						// The first VM stays down for the corrected commit.
						slot, winner = 1, live.backup
					}
					var lost devopsbuildv1.Assignment
					if outage && g.loseFirst {
						// Simulate a disconnected east node exactly between source
						// download and execution. No sandbox or result is fabricated.
						var src []byte
						lost, src = receiveSlotSource(t, buildCtx, worker, live.lost, current, live.runnerSet)
						if lost.FencingToken != 1 || live.lost.RunnerID() != winner || live.backup == "" || live.backup == winner {
							t.Fatal("unexpected first owner")
						}
						t.Logf("east lost after %d source bytes at fence 1", len(src))
						slot, winner = 1, live.backup
					}
					if outage {
						iamProcess.stop()
						if exited, _ := iamProcess.poll(); !exited {
							t.Fatal("test IAM did not stop")
						}
					}
					started := time.Now()
					live.runner = live.startRunner(slot)
					defer live.runner.stop()
					if outage {
						// A real process outage outlasts both the local window and
						// the capacity lease. No role or previous allow may be used.
						for time.Since(started) < 47*time.Second {
							if exited, _ := live.runner.poll(); exited || len(docker.gateContainers(t)) > 0 {
								t.Fatal("slot exited or ran without IAM")
							}
							time.Sleep(300 * time.Millisecond)
						}
						var expired bool
						if err := admin.QueryRow(buildCtx, `SELECT c.seen_at<=clock_timestamp()-interval '45 seconds'
                            AND NOT c.heartbeat_blocked AND v.state='VERIFYING'
                            AND EXISTS(SELECT FROM delivery.delivery_executors x WHERE x.tenant_id=c.tenant_id
                               AND x.connection_id=c.connection_id AND x.principal=c.principal
                               AND x.route_seen_at<=clock_timestamp()-interval '45 seconds' AND NOT x.route_blocked)

                            AND NOT EXISTS(SELECT FROM delivery.build_receipts b WHERE b.tenant_id=v.tenant_id AND b.run_id=v.id)
                            AND NOT EXISTS(SELECT FROM delivery.pipeline_run_logs l WHERE l.tenant_id=v.tenant_id AND l.run_id=v.id)
                            FROM delivery.executor_capacity c JOIN delivery.pipeline_runs v USING(tenant_id)
                            WHERE c.tenant_id=$1 AND v.id=$2 AND c.connection_id=$3`, current.Scope.TenantID, current.ID, sourceProcessConnectionID).Scan(&expired); err != nil || !expired || time.Now().Before(lost.LeaseExpiresAt) {
							t.Fatalf("IAM outage did not preserve the pending task under stale capacity: %v", err)
						}
						t.Logf("IAM unavailable for %s, no sandbox, log or result", time.Since(started))
						started = time.Now()
						iamProcess = start(iamBinary, iamEnv)
						waitExecutionProcessHTTPStatus(t, buildCtx, iamProcess, iamEndpoint+"/ready", http.StatusOK)
					}
					if outage {
						live.restartedAt = started
					}
					var interrupted *interruptedGraph
					if powerLoss && reject {
						interrupted = awaitGraphMachineLoss(t, buildCtx, admin, current, live.runner, winner)
						winner = live.backup
						if winner == "" || winner == interrupted.east {
							t.Fatal("missing independent backup slot")
						}
						live.runner = live.startRunner(1)
						defer live.runner.stop()
					}
					if graph {
						docker.waitGraphSandboxes(t, buildCtx, live.runner, interrupted != nil)
					} else {
						effect := waitExecutionProcessContainerRunning(t, buildCtx, docker, live.runner)
						t.Logf("observed dedicated sandbox %.12s after %s", effect, time.Since(started))
					}
					reporting := waitExecutionProcessRunReporting(t, buildCtx, runController, current.Scope.TenantID, current.ID, live.runner, worker, g.gateway, live.gateway, live.api)
					if reporting.Input != current.Input || reporting.InputDigest != current.InputDigest || len(docker.gateContainers(t)) != 0 {
						t.Fatal("input changed or residual sandbox")
					}
					reporter := start(reporterBinary, sourceProcessReporterEnvironmentValues(
						reporterDSNPath, reportRoot, trustRoot, "source-reporter-process-first", firstRecoveryReporterAddress))
					defer reporter.stop()
					terminal := waitSourceProcessReported(t, buildCtx, runController, sourceProcessTenantID, current.ID, reporter, reject)
					statusID := assertSourceProcessProviderStatus(t, upstream, repository, head, terminal)
					if providerCalls.statusCreates.Load() != prior+1 || terminal.Input != current.Input || terminal.InputDigest != current.InputDigest {
						t.Fatal("duplicate report or substituted input")
					}
					if graph {
						assertGraphSlotReport(t, buildCtx, admin, terminal, winner, statusID, reject, interrupted)
					} else {
						assertSlotReport(t, buildCtx, admin, terminal, winner, statusID, reject, lost)
					}
					from := "slot launch"
					if outage {
						from = "IAM restart"
					}
					t.Logf("Gitea MR #%d head %.10s status %d, %s/%s, %s to verified report %s", head.Number, head.HeadCommit, statusID, terminal.Status.State, terminal.Status.Reason, from, time.Since(started))
					if delivery && !reject {
						commit := mergeReviewedFreight(t, ctx, upstream, repository, head)
						awaitMainlineBuild(t, ctx, admin, terminal, commit, live)
					}
				}
			}
		}
		if environment == nodeProbeDSN || environment == heartbeatProcessDSN || sandbox {
			configurePool(installation)
			defer clear(installation.readToken)
		}
		users.verifySourceProcessChanges(t, ctx, iamEndpoint, apiEndpoint, completed, controlRepository, installation)
		if environment == signedSlotDSN || sandbox {
			expectedReceipts := 1
			if sandbox {
				expectedReceipts = 2
				if graph {
					expectedReceipts *= len(active.Revision.Spec.VerificationGraph.Nodes)
				}
				expectedRuns := 2
				if rotation {
					expectedRuns++
				}
				expectedArtifacts := 0
				if environment == deliveryPublicationDSN {
					expectedArtifacts = 1
				}
				var affected, checks, artifacts int
				if err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM delivery.build_receipts),(SELECT count(*) FROM delivery.check_receipts),(SELECT count(*) FROM delivery.artifact_versions)`).Scan(&affected, &checks, &artifacts); err != nil || affected != expectedRuns || checks != expectedRuns || artifacts != expectedArtifacts {
					t.Fatalf("invalid MR evidence %d/%d/%d: %v", affected, checks, artifacts, err)
				}
			} else {
				var doc []byte
				var count int
				if e := admin.QueryRow(ctx, `select document,count(*) over() from delivery.build_receipts where tenant_id=$1 and run_id=$2`, completed.Scope.TenantID, completed.ID).Scan(&doc, &count); e != nil || count != 1 {
					t.Fatalf("receipt count %d err %v", count, e)
				}
				var receipt devopsbuildv1.Receipt
				if json.Unmarshal(doc, &receipt) != nil || devopsbuildv1.ValidateReceiptShape(receipt) != nil || receipt.Conclusion != devopsbuildv1.ConclusionCancelled ||
					receipt.RunnerProof.FencingToken != 2 || receipt.InputDigest != completed.InputDigest || receipt.ExecutorID != installation.signed.winner {
					t.Fatal("missing or inconsistent durable signed proof")
				}
				t.Logf("one confirmed signed cancellation for %s at fence %d", receipt.RunID, receipt.RunnerProof.FencingToken)
			}
			if err := devopsmigration.VerifyInstalled(ctx, adminDSN, apiDSN, reporterDSN, fetcherDSN, observerDSN, workerDSN); err != nil {
				t.Fatalf("verify installation with signed receipt: %v", err)
			}
			var claims, receipts, sessions, decisions int
			if err := admin.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action_name='devops.executor-pool.claim'),
			  count(*) FILTER (WHERE action_name='devops.executor-pool.receipt'),
			  count(DISTINCT document#>>'{subject,roleSession,sessionId}'),count(DISTINCT document->>'correlationId')
			  FROM iam.authorization_decisions WHERE allowed AND action_name IN ('devops.executor-pool.claim','devops.executor-pool.receipt')`).Scan(&claims, &receipts, &sessions, &decisions); err != nil || (!sandbox && claims != 4) || (sandbox && claims < 2*expectedReceipts) || receipts != expectedReceipts || claims+receipts != sessions || sessions != decisions {
				t.Fatalf("task grants %d/%d, sessions %d, correlations %d: %v", claims, receipts, sessions, decisions, err)
			}
			t.Logf("unique slot decisions %d with %d distinct service sessions", decisions, sessions)
			if environment == signedSlotDSN {
				_, admit := prepareGraphRuns(t, ctx, admin, completed.Scope.TenantID, completed.PipelineID, completed.ID)
				queued := admit(goCheckGraph(false))
				fetcher := start(fetcherBinary, secondFetcherEnvironment)
				defer fetcher.stop()
				checked := waitSourceProcessVerifying(t, ctx, runController, sourceProcessTenantID, queued.ID, fetcher)
				fetcher.stop()
				installation.signed.verifyGraph(t, ctx, admin, checked)
				creates, reads := providerCalls.statusCreates.Load(), providerCalls.statusReads.Load()
				providerCalls.dropStatusResponse.Store(true)
				reporter := start(reporterBinary, sourceProcessReporterEnvironmentValues(
					reporterDSNPath, reportRoot, trustRoot, "source-reporter-graph", firstRecoveryReporterAddress))
				defer reporter.stop()
				waitGraphReportUncertain(t, ctx, admin, checked, reporter)
				reporter.crash(t)
				if providerCalls.dropStatusResponse.Load() || providerCalls.statusCreates.Load() != creates+1 ||
					providerCalls.statusReads.Load() != reads {
					t.Fatal("expected one graph write without a response before recovery")
				}
				recovery := start(reporterBinary, sourceProcessReporterEnvironmentValues(
					reporterDSNPath, reportRoot, trustRoot, "source-reporter-graph-recovery", secondRecoveryReporterAddress))
				defer recovery.stop()
				terminal := waitSourceProcessReported(t, ctx, runController, sourceProcessTenantID, checked.ID, recovery, true)
				recovery.stop()
				status := assertSourceProcessProviderStatus(t, upstream, repository, change, terminal)
				if providerCalls.statusCreates.Load() != creates+1 || providerCalls.statusReads.Load() != reads+1 ||
					terminal.Input != checked.Input || terminal.InputDigest != checked.InputDigest {
					t.Fatal("graph recovery must only observe the original check")
				}
				var digest string
				var document []byte
				if err := admin.QueryRow(ctx, `SELECT b.content_digest, c.document FROM delivery.build_receipts b
					JOIN delivery.check_receipts c USING(tenant_id,run_id)
					WHERE b.tenant_id=$1 AND b.run_id=$2`, checked.Scope.TenantID, checked.ID).Scan(&digest, &document); err != nil {
					t.Fatal(err)
				}
				assertReportedChange(t, terminal, sourceProcessConnectionID, sourceProcessBindingID, digest, status, document)
				t.Logf("recovered graph failure on Gitea MR #%d at %.10s, status %d, one POST and one GET", change.Number, change.HeadCommit, status)
				installation.signed.readGraphLogs(checked.ID)
			}

		}
		if sandbox || environment == heartbeatProcessDSN || environment == signedSlotDSN {
			if environment == deliveryPublicationDSN {
				var drafts, issued, people, history, hosted, runs int
				err := admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE version=1 AND authority='devops.distribution.edit'),
                    count(*) FILTER(WHERE version=2 AND authority='devops.distribution.publish'),
                    count(DISTINCT actor_id),(SELECT count(*) FROM delivery.mainline_history),
                    (SELECT count(hosting_evidence) FROM delivery.mainline_history),
                    (SELECT count(*) FROM delivery.pipeline_runs)
                    FROM delivery.software_release_revisions s
                    WHERE s.tag='v1.0.0' AND 5=(SELECT count(DISTINCT d.action_name) FROM iam.authorization_decisions d
                      WHERE d.tenant_id=s.tenant_id AND d.id=ANY(s.decision_ids) AND d.allowed
                        AND d.document->>'requestId'=s.request_id AND d.document#>>'{subject,id}'=s.actor_id
                        AND d.action_name IN ('devops.project.read','devops.distribution.read','devops.pipeline.read','devops.run.read',s.authority))`).
					Scan(&drafts, &issued, &people, &history, &hosted, &runs)
				if err != nil || drafts != 1 || issued != 1 || people != 2 || history != 4 || hosted != 0 || runs != 2 {
					t.Fatalf("independent issuance: drafts=%d published=%d actors=%d transitions=%d hosted=%d runs=%d: %v", drafts, issued, people, history, hosted, runs, err)
				}
				var n, sessions, stored int
				if err := admin.QueryRow(ctx, `SELECT count(*),count(DISTINCT d.document#>>'{subject,roleSession,sessionId}'),(SELECT count(*) FROM delivery.artifact_versions)
 FROM delivery.mainline_history h JOIN iam.authorization_decisions d ON h.tenant_id=d.tenant_id AND h.decision_id=d.id
 WHERE d.allowed AND d.document->>'requestId'=h.request_id
 AND ((h.version=3 AND h.phase='PUBLISHING' AND d.action_name='devops.delivery-route.publication.write') OR
 (h.version=4 AND h.phase='PUBLISHED' AND d.action_name='devops.delivery-route.publication.read'))`).Scan(&n, &sessions, &stored); err != nil || n != 2 || sessions != 2 || stored != 1 {
					t.Fatalf("publication decision or artifact mismatch %d %d %d: %v", n, sessions, stored, err)
				}
			}
			if sandbox {
				var decisions, sessions int
				e := admin.QueryRow(ctx, `SELECT count(*),count(DISTINCT document#>>'{subject,roleSession,sessionId}') FROM iam.authorization_decisions WHERE allowed AND action_name='devops.delivery-route.heartbeat'`).Scan(&decisions, &sessions)
				if e != nil || sessions < 3 || decisions < 6 {
					t.Fatalf("route decisions %d sessions %d: %v", decisions, sessions, e)
				}
				t.Logf("route decisions %d using %d independent service sessions", decisions, sessions)
			}
			var all, matched, renewed, sessions int
			err := admin.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE n=1),count(*) FILTER(WHERE action_name='devops.executor-pool.heartbeat'),
                count(DISTINCT session) FILTER(WHERE action_name='devops.executor-pool.heartbeat')
                FROM (SELECT d.tenant_id,d.id,d.action_name,d.document#>>'{subject,roleSession,sessionId}' AS session,count(o.event_id) AS n
                  FROM iam.authorization_decisions d LEFT JOIN iam.audit_outbox o
                  ON o.tenant_id=d.tenant_id AND o.event_document#>>'{target,id}'=d.id AND o.event_document->>'action'='iam.authorization.decided'
                  AND o.event_document->>'result'=CASE WHEN d.allowed THEN 'ALLOWED' ELSE 'DENIED' END
                  GROUP BY d.tenant_id,d.id) decisions`).Scan(&all, &matched, &renewed, &sessions)
			if err != nil || all == 0 || all != matched || ((environment == heartbeatProcessDSN || sandbox) && (renewed == 0 || sessions < 3)) {
				t.Fatalf("audit/role evidence decisions=%d matched=%d renewals=%d sessions=%d err=%v", all, matched, renewed, sessions, err)
			}
			t.Logf("IAM decisions with one matching audit outbox event: %d/%d; heartbeat decisions=%d sessions=%d", matched, all, renewed, sessions)
		}
		return
	}
	auditDispatcherBinary := requiredExecutionProcessBinary(
		t, sourceProcessAuditDispatcherEnvironment,
	)
	dockerSocket := requiredExecutionProcessSocket(t)
	executionBinaries := executionProcessBinaries{
		gateway: requiredExecutionProcessBinary(t, executionProcessGatewayEnvironment),
		buildWorker: requiredExecutionProcessBinary(
			t, executionProcessBuildWorkerEnvironment,
		),
		runner: requiredExecutionProcessBinary(t, executionProcessRunnerEnvironment),
	}
	reporting := recoverExecutionProcessRun(
		t, ctx, admin, executionBinaries, dockerSocket, workerDSN, archiveRoot,
		temporary, runController, completed,
		[]string{
			sourceProcessWebhookSecret, fetchCredential.value, reportCredential.value,
			sourceProcessServiceSecret, sourceProcessAuditSecret, workerPassword,
		},
	)
	if reporting.Input != run.Input || reporting.InputDigest != run.InputDigest ||
		reporting.Status.Stage != devopsv1.PipelineRunStageReport ||
		reporting.Status.State != devopsv1.PipelineRunReporting {
		t.Fatalf("source process reporting run=%#v", reporting)
	}
	reportLock, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reportLockOpen := true
	t.Cleanup(func() {
		if reportLockOpen {
			_ = reportLock.Rollback(context.Background())
		}
	})
	if _, err := reportLock.Exec(
		ctx, "LOCK TABLE delivery.check_receipts IN SHARE MODE",
	); err != nil {
		t.Fatal(err)
	}
	firstRecoveryReporter := start(
		reporterBinary,
		sourceProcessReporterEnvironmentValues(
			reporterDSNPath, reportRoot, trustRoot,
			"source-reporter-process-first", firstRecoveryReporterAddress,
		),
	)
	waitExecutionProcessHTTPStatus(
		t, ctx, firstRecoveryReporter,
		"http://"+firstRecoveryReporterAddress+"/ready", http.StatusOK,
	)
	waitSourceProcessProviderStatusCreate(t, ctx, firstRecoveryReporter, providerCalls)
	firstRecoveryReporter.crash(t)
	if err := reportLock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	reportLockOpen = false
	assertSourceProcessReportUnacknowledged(t, ctx, admin, run.ID)
	expireSourceProcessReportLease(t, ctx, admin, run.ID)
	secondRecoveryReporter := start(
		reporterBinary,
		sourceProcessReporterEnvironmentValues(
			reporterDSNPath, reportRoot, trustRoot,
			"source-reporter-process-second", secondRecoveryReporterAddress,
		),
	)
	waitExecutionProcessHTTPStatus(
		t, ctx, secondRecoveryReporter,
		"http://"+secondRecoveryReporterAddress+"/ready", http.StatusOK,
	)
	terminal := waitSourceProcessReported(
		t, ctx, runController, sourceProcessTenantID, run.ID, secondRecoveryReporter, false,
	)
	providerStatusID := assertSourceProcessProviderStatus(
		t, upstream, repository, change, terminal,
	)
	if providerCalls.statusCreates.Load() != 1 || providerCalls.statusReads.Load() != 1 {
		t.Fatalf(
			"source process provider status creates=%d reads=%d want=1/1",
			providerCalls.statusCreates.Load(), providerCalls.statusReads.Load(),
		)
	}
	expectedAudits := readSourceProcessPendingAudits(t, ctx, admin)
	firstAuditDispatcher := start(auditDispatcherBinary, []string{
		"MATRIX_DEVOPS_AUDIT_DATABASE_DSN_FILE=" + workerDSNPath,
		"MATRIX_DEVOPS_AUDIT_ENDPOINT=" + auditProxy.server.URL,
		"MATRIX_DEVOPS_AUDIT_CREDENTIAL_FILE=" + devopsServiceCredentialPath,
		"MATRIX_DEVOPS_AUDIT_WORKER_ID=source-audit-process-first",
		"MATRIX_DEVOPS_AUDIT_LISTEN_ADDRESS=" + firstAuditDispatcherAddress,
	})
	waitExecutionProcessHTTPStatus(
		t, ctx, firstAuditDispatcher,
		"http://"+firstAuditDispatcherAddress+"/ready", http.StatusOK,
	)
	crashedAuditEvent := waitSourceProcessAuditCommit(
		t, ctx, admin, firstAuditDispatcher, auditProxy, expectedAudits,
	)
	firstAuditDispatcher.crash(t)
	expireSourceProcessAuditLease(t, ctx, admin, crashedAuditEvent)
	secondAuditDispatcher := start(auditDispatcherBinary, []string{
		"MATRIX_DEVOPS_AUDIT_DATABASE_DSN_FILE=" + workerDSNPath,
		"MATRIX_DEVOPS_AUDIT_ENDPOINT=" + auditProxy.server.URL,
		"MATRIX_DEVOPS_AUDIT_CREDENTIAL_FILE=" + devopsServiceCredentialPath,
		"MATRIX_DEVOPS_AUDIT_WORKER_ID=source-audit-process-second",
		"MATRIX_DEVOPS_AUDIT_LISTEN_ADDRESS=" + secondAuditDispatcherAddress,
	})
	waitExecutionProcessHTTPStatus(
		t, ctx, secondAuditDispatcher,
		"http://"+secondAuditDispatcherAddress+"/ready", http.StatusOK,
	)
	deliveredAudits := waitSourceProcessAuditDelivery(
		t, ctx, admin, secondAuditDispatcher, auditProxy, expectedAudits,
		crashedAuditEvent,
	)
	secondAuditDispatcher.stop()
	assertSourceProcessRunAudits(t, deliveredAudits, run, correlationID)
	assertSourceProcessEvidence(
		t, ctx, admin, archiveRoot, run, terminal, repository, correlationID,
		providerCalls.uploadPacks.Load(), providerCalls.statusCreates.Load(),
		providerCalls.statusReads.Load(),
		providerStatusID,
		[]string{
			sourceProcessWebhookSecret, fetchCredential.value, reportCredential.value,
			sourceProcessServiceSecret, sourceProcessIAMSecret,
			sourceProcessPlatformSecret, sourceProcessPaaSSecret,
			sourceProcessAuditSecret, sourceProcessVerifierSecret,
			sourceProcessAdminPassword,
		},
	)
	users.verifySourceProcessChanges(t, ctx, iamEndpoint, apiEndpoint, terminal, controlRepository, nil)
}

type processMutation struct {
	command any
	key     string
	version uint64
}

// Retry one human consent even after a second confirmation has been blocked.
func checkRecoveryIntents(t *testing.T, block func(), blocked func(), resume func(string, int), recovered func()) {
	t.Helper()
	for _, key := range []string{"first", "second", "third"} {
		block()
		blocked()
		if key == "third" {
			resume("first", http.StatusConflict)
			blocked()
			resume("second", http.StatusOK)
			blocked()
		}
		resume(key, http.StatusOK)
		recovered()
	}
	t.Log("three explicit resumes, old and duplicate confirmations did not reopen the last block")
}

type sourceProcessUsers struct {
	call                                         func(string, string, string, any, int) []byte
	login                                        func(string, string, string) string
	activate                                     func(string, string, string, string) string
	grantTo                                      func(string, string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment
	user                                         iamv1.User
	root, credential, readerName, readerPassword string
}

func provisionSourceProcessUsers(t *testing.T, ctx context.Context, iamAPI string) sourceProcessUsers {
	t.Helper()
	call := func(method, path, credential string, data any, want int) []byte {
		t.Helper()
		retry, explicit := data.(processMutation)
		if explicit {
			data = retry.command
		}
		var raw []byte
		if data != nil {
			var err error
			raw, err = json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if data != nil {
			req.Header.Set("Content-Type", "application/json")
			if _, preview := data.(domain.PlanCheckRequest); !preview && !strings.HasPrefix(path, iamAPI+"/") {
				req.Header.Set("Idempotency-Key", domain.ContentDigest(raw))
			}
		}
		// Replay a single consent intent across an intervening pause. Even a
		// caller updating expectedVersion must never resurrect a revoked role.
		if c, ok := data.(mainline.RouteDelegationCommand); ok && c.Action == "BIND" {
			req.Header.Set("Idempotency-Key", domain.ContentDigest([]byte("delivery-role-"+c.Workload)))
		}
		if explicit {
			req.Header.Set("Idempotency-Key", domain.ContentDigest([]byte(retry.key)))
			if retry.version != 0 {
				req.Header.Set("If-Match", "\""+strconv.FormatUint(retry.version, 10)+"\"")
			}
		}
		if credential != "" {
			req.Header.Set("Authorization", "Bearer "+credential)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil || res.StatusCode != want {
			var problem struct{ Code, Title string }
			_ = json.Unmarshal(b, &problem)
			t.Fatalf("HTTP %s %s = %d want %d (%s %s)", method, path, res.StatusCode, want, problem.Code, problem.Title)
		}
		return b
	}
	login := func(name, password, request string) string {
		t.Helper()
		r := call(http.MethodPost, iamAPI+"/v1/auth/login", "", map[string]string{"loginName": name, "password": password, "requestId": request}, http.StatusOK)
		var auth iamv1.LoginResponse
		if json.Unmarshal(r, &auth) != nil || iamv1.ValidateLoginResponse(auth) != nil {
			t.Fatal("login response")
		}
		return string(auth.Credential.CopyBytes())
	}
	activate := func(name, initial, request, password string) string {
		t.Helper()
		first := login(name, initial, request+"-initial")
		call(http.MethodPost, iamAPI+"/v1/auth/password", first, map[string]string{"currentPassword": initial, "newPassword": password, "requestId": request + "-change"}, http.StatusOK)
		return login(name, password, request+"-active")
	}
	root := activate("source.admin", sourceProcessAdminPassword, "proof-primary", "Test-7!"+rand.Text())
	initial := "Reader-7!" + rand.Text()
	var user iamv1.User
	if json.Unmarshal(call(http.MethodPost, iamAPI+"/v1/users", root, map[string]any{
		"loginName": "freight.reader", "displayName": "Freight reader", "initialPassword": initial,
		"permissionBoundary": nil, "requestId": "proof-create-user",
	}, http.StatusCreated), &user) != nil || string(user.AccountID) != string(sourceProcessTenantID) {
		t.Fatal("reader provisioning")
	}
	readerName, readerPassword := user.LoginName+"@"+string(user.AccountID), "Test-7!"+rand.Text()
	credential := activate(readerName, initial, "proof-reader", readerPassword)
	grantTo := sourceProjectGrants(t, call, iamAPI, root)
	return sourceProcessUsers{call: call, login: login, activate: activate, grantTo: grantTo, user: user, root: root, credential: credential, readerName: readerName, readerPassword: readerPassword}
}

func sourceProjectGrants(t *testing.T, call func(string, string, string, any, int) []byte, iamAPI, root string) func(string, string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment {
	t.Helper()
	return func(target, label string, statements ...iamv1.PolicyStatement) iamv1.PolicyAttachment {
		t.Helper()
		var policy iamv1.PolicyDetail
		policyResponse := call(http.MethodPost, iamAPI+"/v1/policies", root, iamv1.CreatePolicyRequest{
			DisplayName: label, RequestID: label + "-create", Document: iamv1.PolicyDocument{
				LanguageVersion: iamv1.PolicyLanguageVersion, Scope: iamv1.AuthorityScopeTenant, Statements: statements,
			},
		}, http.StatusCreated)
		if json.Unmarshal(policyResponse, &policy) != nil {
			t.Fatal("reader policy")
		}
		var result iamv1.PolicyAttachment
		attachment := call(http.MethodPost, iamAPI+"/v1/policy-attachments", root, iamv1.CreatePolicyAttachmentRequest{
			Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: target},
			PolicyID: policy.Policy.ID, PolicyResourceVersion: policy.Policy.ResourceVersion, RequestID: label + "-grant",
		}, http.StatusOK)
		if json.Unmarshal(attachment, &result) != nil || result.Target.ID != target {
			t.Fatal("reader grant")
		}
		return result
	}
}

func (u sourceProcessUsers) openPeerTenant(t *testing.T, iamAPI string) string {
	t.Helper()
	initial := "Test-8!" + rand.Text()
	u.call(http.MethodPost, iamAPI+"/v1/accounts", u.root, map[string]string{
		"id": string(peerTenant), "displayName": "Other tenant", "rootLoginName": "proof.other", "rootDisplayName": "Other owner",
		"initialPassword": initial, "requestId": "proof-tenant-other"}, http.StatusCreated)
	return u.activate("proof.other", initial, "proof-secondary", "Test-7!"+rand.Text())
}

func (u sourceProcessUsers) verifyReleaseTemplates(t *testing.T, iamAPI, api string) {
	t.Helper()
	call := u.call
	project := "project-source-process"
	grant := func(label string, kind iamv1.ResourceKind, id string, action iamv1.Action) iamv1.PolicyAttachment {
		return u.grantTo(string(u.user.ID), label, iamv1.PolicyStatement{
			SID: "item", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{action},
			Resources: []iamv1.PolicyResourceSelector{{Kind: kind, Match: iamv1.PolicyResourceExact, ID: id}},
		})
	}
	revoke := func(a iamv1.PolicyAttachment, id string) {
		call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(a.ID)+":revoke", u.root, iamv1.RevokePolicyAttachmentRequest{ResourceVersion: a.ResourceVersion, RequestID: id}, 200)
	}
	url := api + "/v1/projects/" + project + "/release-templates"
	flow := api + "/v1/projects/" + project + "/release-flow"
	graph := domain.ReleaseGraph{PlanRequired: true,
		Nodes: []domain.ReleaseNode{{ID: "verify1", Kind: "VERIFY", Pipeline: sourceProcessPipelineID, X: 30, Y: 40}, {ID: "verify2", Kind: "VERIFY", Pipeline: "pipeline-packing", X: 30, Y: 200}, {ID: "review", Kind: "APPROVAL", X: 320, Y: 120}, {ID: "ship", Kind: "RELEASE", X: 620, Y: 120}},
		Edges: []domain.ReleaseEdge{{From: "verify1", To: "review"}, {From: "verify2", To: "review"}, {From: "review", To: "ship"}}}
	zero := uint64(0)
	cmd := domain.SaveTemplate{Name: "正式发布", Expected: &zero, Graph: graph}
	list := func(credential string, n int) {
		t.Helper()
		var result struct {
			Items []domain.ReleaseTemplateSummary
		}
		if json.Unmarshal(call(http.MethodGet, url, credential, nil, 200), &result) != nil || result.Items == nil || len(result.Items) != n {
			t.Fatal("template directory", n)
		}
	}
	save := func(credential string, c domain.SaveTemplate) domain.ReleaseTemplate {
		t.Helper()
		var result domain.ReleaseTemplate
		if json.Unmarshal(call(http.MethodPost, url, credential, c, 200), &result) != nil || result.Name != c.Name || !reflect.DeepEqual(result.Graph, c.Graph) {
			t.Fatal("template save")
		}
		return result
	}
	call(http.MethodGet, url, u.credential, nil, 403)
	models := api + "/v1/projects/" + project + "/workflow-models"
	nodeTypes := api + "/v1/projects/" + project + "/workflow-node-types"
	call(http.MethodGet, models, u.credential, nil, 403)
	call(http.MethodGet, nodeTypes, u.credential, nil, 403)
	grant("read-project", iamv1.ResourceDevOpsProject, project, iamv1.ActionDevOpsProjectRead)
	var library mainline.WorkflowNodeCatalog
	if json.Unmarshal(call(http.MethodGet, nodeTypes, u.credential, nil, 200), &library) != nil || library.Scope.TenantID != sourceProcessTenantID || library.Project != devopsv1.ResourceID(project) || !reflect.DeepEqual(library.Items, domain.WorkflowNodeTypes()) {
		t.Fatal("project node catalog")
	}
	type modelDirectory struct {
		Items []domain.WorkflowSummary `json:"items"`
	}
	checkModels := func(access string, count int) {
		t.Helper()
		var list modelDirectory
		if json.Unmarshal(call(http.MethodGet, models, access, nil, 200), &list) != nil || list.Items == nil || len(list.Items) != count {
			t.Fatal("workflow model listing", count)
		}
	}
	checkModels(u.credential, 0)
	draft := domain.WorkflowCommand{Action: "SAVE", Expected: &zero, Name: "Cross-repository handoff", Subject: "REQUIREMENT", Graph: &domain.WorkflowGraph{
		Stages: []domain.WorkflowStage{{ID: "prepare", Name: "Prepare"}, {ID: "verify", Name: "Verify"}, {ID: "join", Name: "Gate"}},
		Nodes: []domain.WorkflowNode{
			{ID: "issue", Stage: "prepare", Name: "Sync", Kind: "JIRA_SYNC", KindVersion: 1, Direction: "PULL", Needs: []string{}},
			{ID: "build", Stage: "verify", Name: "Build", Kind: "PIPELINE", KindVersion: 1, Mode: "INVOKE", Pipeline: "pipeline-packing", Needs: []string{"issue"}},
			{ID: "review", Stage: "verify", Name: "Review", Kind: "CODE_REVIEW", KindVersion: 1, MinimumReviews: 2, Needs: []string{"issue"}},
			{ID: "join", Stage: "join", Name: "Join", Kind: "JOIN", KindVersion: 1, Needs: []string{"build", "review"}},
		},
	}}
	call(http.MethodPost, models, u.credential, draft, 403)
	grant("read-freight", iamv1.ResourcePipeline, string(sourceProcessPipelineID), iamv1.ActionDevOpsPipelineRead)
	edit := grant("edit-template", iamv1.ResourceDevOpsProject, project, iamv1.ActionDevOpsReleaseEdit)
	call(http.MethodPost, url, u.credential, cmd, 403)
	call(http.MethodPost, models, u.credential, draft, 403)
	packing := grant("read-packing", iamv1.ResourcePipeline, "pipeline-packing", iamv1.ActionDevOpsPipelineRead)
	revise := func(access string, command domain.WorkflowCommand) domain.WorkflowDefinition {
		t.Helper()
		var result domain.WorkflowDefinition
		if json.Unmarshal(call(http.MethodPost, models, access, command, 200), &result) != nil || !result.ValidFor(result.Scope.TenantID, devopsv1.ResourceID(project)) {
			t.Fatal("invalid definition")
		}
		return result
	}
	model := revise(u.credential, draft)
	if model.Scope.TenantID != sourceProcessTenantID || model.Version != 1 || model.Active != nil {
		t.Fatal("workflow identity")
	}
	selectVersion := domain.WorkflowCommand{Action: "ACTIVATE", Expected: &model.Revision, ID: model.ID, Digest: model.Digest}
	call(http.MethodPost, models, u.credential, selectVersion, 403)
	enable := grant("enable-model", iamv1.ResourceDevOpsProject, project, iamv1.ActionDevOpsReleaseActivate)
	activation := revise(u.credential, selectVersion)
	if activation.Active == nil || *activation.Active != model.WorkflowVersion || activation.Revision != 2 || !reflect.DeepEqual(revise(u.credential, draft), model) {
		t.Fatal("activation and prior receipt")
	}
	revoke(enable, "stop-workflow-activation")
	call(http.MethodPost, models, u.credential, selectVersion, 403)
	historicalModel := models + "?id=" + model.ID + "&revision=1"
	var start domain.WorkflowDefinition
	if json.Unmarshal(call(http.MethodGet, historicalModel, u.credential, nil, 200), &start) != nil || !reflect.DeepEqual(start, model) {
		t.Fatal("model history")
	}
	checkModels(u.credential, 1)
	first := save(u.credential, cmd)
	if first.Version != 1 || !first.ValidFor(sourceProcessTenantID, devopsv1.ResourceID(project)) {
		t.Fatal("first revision")
	}
	exact := url + "?templateId=" + string(first.ID) + "&version=1"
	changed := cmd
	changed.ID, changed.Expected, changed.Graph.PlanRequired = first.ID, &first.Version, false
	if second := save(u.credential, changed); second.Version != 2 || second.ID != first.ID || second.Digest == first.Digest {
		t.Fatal("version")
	}
	call(http.MethodPost, url, u.credential, processMutation{command: changed, key: "another-change"}, 409)
	if r := save(u.credential, cmd); !reflect.DeepEqual(first, r) {
		t.Fatal("retry returned latest")
	}
	fix := cmd
	fix.Name, fix.Graph.PlanRequired = "紧急修复", false
	save(u.credential, fix)
	list(u.credential, 2)
	var current mainline.ReleaseView
	if json.Unmarshal(call(http.MethodGet, flow, u.credential, nil, 200), &current) != nil || current.Version != 0 || current.State != "EMPTY" {
		t.Fatal("template changed release")
	}
	var historical domain.ReleaseTemplate
	if json.Unmarshal(call(http.MethodGet, exact, u.credential, nil, 200), &historical) != nil || !reflect.DeepEqual(historical, first) {
		t.Fatal("history")
	}
	ref := historical.Reference()
	receipt := domain.ReleaseCommand{Action: "SAVE", Expected: &zero, Graph: &historical.Graph, Template: &ref}
	call(http.MethodPost, flow, u.credential, receipt, 403)
	mismatch := receipt
	mismatch.Graph = &changed.Graph
	call(http.MethodPost, flow, u.root, mismatch, 409)
	stale := ref
	stale.Version++
	mismatch.Graph, mismatch.Template = receipt.Graph, &stale
	call(http.MethodPost, flow, u.root, mismatch, 409)
	adopt := processMutation{command: receipt, key: "use-template-v1"}
	want := &domain.ReleaseTemplateOrigin{ReleaseTemplateRef: ref, Name: first.Name}
	for range 2 {
		if json.Unmarshal(call(http.MethodPost, flow, u.root, adopt, 200), &current) != nil || current.Version != 1 || !reflect.DeepEqual(current.Template, want) {
			t.Fatal("save or retry lost the exact historical revision")
		}
	}
	mismatch.Template = nil
	call(http.MethodPost, flow, u.root, processMutation{command: mismatch, key: adopt.key}, 409)
	third := fix
	third.Name = "音视频联发"
	save(u.credential, third)
	current = mainline.ReleaseView{}
	if json.Unmarshal(call(http.MethodGet, flow, u.credential, nil, 200), &current) != nil || current.State != "DRAFT" || current.Version != 1 || !reflect.DeepEqual(current.Graph, &first.Graph) || !reflect.DeepEqual(current.Template, want) {
		t.Fatal("draft mutated")
	}
	other := u.openPeerTenant(t, iamAPI)
	list(other, 0)
	call(http.MethodGet, exact, other, nil, 403)
	call(http.MethodPost, url, other, cmd, 403)
	var member iamv1.User
	password := "Test-9!" + rand.Text()
	if json.Unmarshal(call(http.MethodPost, iamAPI+"/v1/users", other, map[string]any{
		"loginName": "release.editor", "displayName": "Release editor", "initialPassword": password,
		"permissionBoundary": nil, "requestId": "peer-editor-create",
	}, http.StatusCreated), &member) != nil || string(member.AccountID) != string(peerTenant) {
		t.Fatal("peer editor")
	}
	editor := u.activate(member.LoginName+"@"+string(member.AccountID), password, "proof-peer-editor", "Test-7!"+rand.Text())
	sourceProjectGrants(t, call, iamAPI, other)(string(member.ID), "team-template",
		iamv1.PolicyStatement{SID: "project", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsReleaseEdit},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsProject, Match: iamv1.PolicyResourceExact, ID: project}}},
		iamv1.PolicyStatement{SID: "pipelines", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineRead},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(sourceProcessPipelineID)},
				{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: "pipeline-packing"}}})
	checkModels(editor, 0)
	call(http.MethodGet, historicalModel, editor, nil, 403)
	isolated := revise(editor, draft)
	if isolated.ID == model.ID || isolated.Scope.TenantID != peerTenant || isolated.Digest == model.Digest {
		t.Fatal("workflow leaked across tenants")
	}
	peer := save(editor, cmd)
	if peer.ID == first.ID || !peer.ValidFor(peerTenant, devopsv1.ResourceID(project)) {
		t.Fatal("cross-tenant revision")
	}
	call(http.MethodPost, flow, other, receipt, 409)
	list(other, 1)
	list(u.credential, 3)
	revoke(edit, "stop-edit")
	call(http.MethodPost, url, u.credential, cmd, 403)
	call(http.MethodGet, exact, u.credential, nil, 200)
	call(http.MethodPost, models, u.credential, draft, 403)
	revoke(packing, "stop-packing")
	checkModels(u.credential, 0)
	checkModels(editor, 1)
	call(http.MethodGet, historicalModel, u.credential, nil, 403)
	list(u.credential, 0)
	call(http.MethodGet, exact, u.credential, nil, 403)
	call(http.MethodGet, flow, u.credential, nil, 403)
	list(other, 1)
	u.verifyTeamTasks(t, iamAPI, api, editor, other, string(member.ID), historical.Graph)
	t.Log("template history, explicit draft copy, two independent projects and current grants verified")
}

func (u sourceProcessUsers) verifyTeamTasks(t *testing.T, iamAPI, api, peerEditor, peerAdmin, peerID string, graph domain.ReleaseGraph) {
	const project = "project-source-process"
	base := api + "/v1/projects/" + project
	path := base + "/team-tasks"
	call := u.call
	statement := func(actions ...iamv1.Action) iamv1.PolicyStatement {
		return iamv1.PolicyStatement{SID: "task", Effect: iamv1.PolicyAllow, Actions: actions,
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsProject, Match: iamv1.PolicyResourceExact, ID: project}}}
	}
	zero := uint64(0)
	create := domain.TeamTaskCommand{Action: "SUBMIT", Expected: &zero, Name: "跨服务联调", MinimumPipelines: 2, Reason: "运费与包装分别核验"}
	post := func(credential string, cmd domain.TeamTaskCommand) domain.TeamTask {
		t.Helper()
		var result domain.TeamTask
		if json.Unmarshal(call(http.MethodPost, path, credential, cmd, 200), &result) != nil {
			t.Fatal("task receipt")
		}
		return result
	}
	call("POST", path, u.credential, create, 403)
	author := u.grantTo(string(u.user.ID), "task-submitter", statement(iamv1.ActionDevOpsTeamTaskSubmit))
	pending := post(u.credential, create)
	if !pending.ValidFor(sourceProcessTenantID, project) || pending.Active != nil || pending.Latest.State != "PENDING" {
		t.Fatal("unexpected task")
	}
	history := path + "?id=" + pending.ID + "&revision=1"
	call("GET", history, peerEditor, nil, 403)
	sourceProjectGrants(t, call, iamAPI, peerAdmin)(peerID, "task-peer", statement(iamv1.ActionDevOpsTeamTaskSubmit))
	peer := post(peerEditor, create)
	if peer.ID == pending.ID || !peer.ValidFor(peerTenant, project) || peer.Latest.DefinitionDigest == pending.Latest.DefinitionDigest {
		t.Fatal("tenant task identity")
	}
	approve := domain.TeamTaskCommand{Action: "APPROVE", Expected: &pending.Revision, ID: pending.ID, Digest: pending.Latest.DefinitionDigest, Reason: "已核对预检范围"}
	call("POST", path, u.credential, approve, 403)
	u.grantTo(string(u.user.ID), "task-review-too", statement(iamv1.ActionDevOpsTeamTaskReview))
	call("POST", path, u.credential, approve, 403)
	var reviewer iamv1.User
	initial := "Test-9!" + rand.Text()
	if json.Unmarshal(call("POST", iamAPI+"/v1/users", u.root, map[string]any{
		"loginName": "plan.reviewer", "displayName": "Team reviewer", "initialPassword": initial, "permissionBoundary": nil, "requestId": "task-reviewer-create",
	}, 201), &reviewer) != nil {
		t.Fatal("reviewer")
	}
	access := u.activate(reviewer.LoginName+"@"+string(reviewer.AccountID), initial, "task-reviewer", "Test-7!"+rand.Text())
	u.grantTo(string(reviewer.ID), "task-reviewer", statement(iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsTeamTaskReview))
	call("POST", path, access, create, 403)
	start := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	q := domain.PlanCheckRequest{Release: "联调", OpensAt: start, ClosesAt: start.Add(time.Hour), Tasks: domain.PlanTaskVersions()[1:2], TeamTasks: []domain.TeamTaskRef{pending.Latest.TeamTaskRef}}
	call("POST", base+"/plan-check", u.credential, q, 403)
	u.grantTo(string(u.user.ID), "task-read", statement(iamv1.ActionDevOpsRequirementRead, iamv1.ActionDevOpsRequirementEdit))
	call("POST", base+"/plan-check", u.credential, q, 409)
	wrong := approve
	wrong.Digest = peer.Latest.DefinitionDigest
	call("POST", path, access, wrong, 409)
	// Project release permissions are explicit grants. The task reviewer
	// has neither the edit nor the activation permission.
	u.grantTo(string(u.user.ID), "gate-editor", statement(iamv1.ActionDevOpsReleaseEdit, iamv1.ActionDevOpsReleaseActivate),
		iamv1.PolicyStatement{SID: "source", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineRead, iamv1.ActionDevOpsPipelineActivate}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(sourceProcessPipelineID)}, {Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: "pipeline-packing"}}})
	templates, flow := base+"/release-templates", base+"/release-flow"
	graph.Nodes = append(graph.Nodes, domain.ReleaseNode{ID: "joint", Kind: "PLAN_CHECK", Task: &pending.Latest.TeamTaskRef, X: 30, Y: 360})
	graph.Edges = append(graph.Edges, domain.ReleaseEdge{From: "joint", To: "review"})
	planned := domain.SaveTemplate{Name: "跨服务正式版", Graph: graph, Expected: &zero}
	call("POST", templates, u.credential, planned, 409)
	call("POST", templates, peerEditor, planned, 409)
	approved := post(access, approve)
	if approved.Active == nil || approved.Active.Version != 1 || approved.Actor == pending.Actor || approved.Revision != 2 {
		t.Fatal("approval")
	}
	var template domain.ReleaseTemplate
	if json.Unmarshal(call("POST", templates, u.credential, planned, 200), &template) != nil || !reflect.DeepEqual(template.Graph, graph) {
		t.Fatal("active team task not bound to template")
	}
	var prior mainline.ReleaseView
	if json.Unmarshal(call("GET", flow, u.credential, nil, 200), &prior) != nil || prior.State != "DRAFT" {
		t.Fatal("historical draft")
	}
	ref := template.Reference()
	save := domain.ReleaseCommand{Action: "SAVE", Expected: &prior.Version, Graph: &graph, Template: &ref}
	change := func(cmd domain.ReleaseCommand, state string) mainline.ReleaseView {
		t.Helper()
		var view mainline.ReleaseView
		if json.Unmarshal(call("POST", flow, u.credential, cmd, 200), &view) != nil || view.State != state || view.Version != *cmd.Expected+1 || len(view.PlanChecks) != 0 {
			t.Fatal("unexpected release view", cmd.Action, view.Version, view.State)
		}
		return view
	}
	draft := change(save, "DRAFT")
	// Each test repository has its own real pipeline, target and signing
	// identity. Register both through the same boundary as an executor.
	for _, id := range graph.Pipelines() {
		pipeline := api + "/v1/pipelines/" + string(id)
		var p devopsv1.Pipeline
		if json.Unmarshal(call("GET", pipeline, u.root, nil, 200), &p) != nil || p.ActiveRevision == nil {
			t.Fatal("missing active pipeline")
		}
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		e := domain.Enrollment{PublicKey: hex.EncodeToString(pub), Target: domain.DeliveryTarget{Application: "app-" + id, Deployment: "dep-" + id, Component: "api", Generation: 1, Version: 1},
			Destination: domain.Destination{Scope: devopsv1.ResourceScope{TenantID: sourceProcessTenantID}, ProjectID: project, PipelineID: id, RevisionDigest: p.ActiveRevision.ContentDigest, Repository: "team/" + string(id), RegistryPin: domain.ContentDigest([]byte("registry"))}}
		call("POST", pipeline+"/delivery/activate", u.root, e, 200)
	}
	armed := change(domain.ReleaseCommand{Action: "ACTIVATE", Expected: &draft.Version}, "ARMED")
	if armed.Template == nil || armed.Template.ReleaseTemplateRef != ref || !reflect.DeepEqual(armed.Graph, &graph) {
		t.Fatal("activated the wrong task version")
	}
	if again := post(u.credential, create); !reflect.DeepEqual(again, pending) {
		t.Fatal("retry changed decision")
	}
	call("POST", path, access, processMutation{command: approve, key: "other-approve"}, 409)
	call("POST", path, u.credential, processMutation{command: create, key: "receipt"}, 409)
	call("POST", base+"/requirements/packing-rate", u.credential, map[string]any{"action": "SAVE", "expectedVersion": 0, "title": "包装费规则", "release": q.Release, "plannedAt": start, "risk": "MEDIUM", "design": "阶梯收费", "criteria": "阶梯边界", "changes": []domain.RequirementChange{}}, 200)
	run := func() string {
		t.Helper()
		var report domain.PlanCheckResult
		if json.Unmarshal(call("POST", base+"/plan-check", u.credential, q, 200), &report) != nil || report.Status != "BLOCKED" || len(report.Checks) != 2 ||
			report.Checks[0].Status != "PASSED" || report.Checks[1].DefinitionDigest != q.TeamTasks[0].DefinitionDigest || !reflect.DeepEqual(report.Checks[1].FailedIDs, []string{"packing-rate"}) || report.InputDigest == "" {
			t.Fatal("composed project check")
		}
		return report.InputDigest
	}
	first := run()
	next := post(u.credential, domain.TeamTaskCommand{Action: "SUBMIT", ID: pending.ID, Expected: &approved.Revision, MinimumPipelines: 1, Reason: "小版本"})
	if next.Active == nil || next.Latest.Version != 2 || run() != first {
		t.Fatal("pending revision displaced active")
	}
	approve.Digest, approve.Expected = next.Latest.DefinitionDigest, &next.Revision
	second := post(access, approve)
	call("POST", base+"/plan-check", u.credential, q, 409)
	// Replaying the original write returns its original revision, but
	// creating a new template from that old version must now fail.
	var replay domain.ReleaseTemplate
	if json.Unmarshal(call("POST", templates, u.credential, planned, 200), &replay) != nil || !reflect.DeepEqual(template, replay) {
		t.Fatal("retry changed the template")
	}
	planned.Name = "旧版新编排"
	call("POST", templates, u.credential, planned, 409)
	repin := domain.ReleaseCommand{Action: "REPIN", Expected: &armed.Version, Reason: "采用单仓计划", TeamTasks: []domain.TeamTaskRef{second.Active.TeamTaskRef}}
	call("POST", flow, access, repin, 403)
	replaced := change(repin, "ARMED")
	if replaced.Template != nil || replaced.Reason != repin.Reason || replaced.Author != armed.Author || !reflect.DeepEqual(replaced.Graph.PlanTasks(), repin.TeamTasks) {
		t.Fatal("pinned task replacement")
	}
	call("POST", flow, u.credential, processMutation{command: repin, key: "stale-repin"}, 409)
	q.TeamTasks[0] = second.Latest.TeamTaskRef
	if first == run() {
		t.Fatal("changed definition not in input")
	}
	stop := domain.TeamTaskCommand{Action: "REVOKE", Expected: &second.Revision, ID: second.ID, Digest: second.Latest.DefinitionDigest, Reason: "停用本次联调"}
	call("POST", path, access, stop, 403)
	u.grantTo(string(reviewer.ID), "task-stop", statement(iamv1.ActionDevOpsTeamTaskRevoke))
	if stopped := post(access, stop); stopped.Active != nil || stopped.Latest.State != "REVOKED" {
		t.Fatal("retirement")
	}
	call("POST", base+"/plan-check", u.credential, q, 409)
	if retry := change(repin, "ARMED"); !reflect.DeepEqual(retry, replaced) {
		t.Fatal("retirement changed an accepted task replacement")
	}
	back := change(domain.ReleaseCommand{Action: "DEACTIVATE", Expected: &replaced.Version}, "DRAFT")
	call("POST", flow, u.credential, domain.ReleaseCommand{Action: "ACTIVATE", Expected: &back.Version}, 409)
	call("POST", flow, u.credential, domain.ReleaseCommand{Action: "SAVE", Expected: &back.Version, Graph: back.Graph}, 409)
	t.Log("project gate: pending and foreign versions denied, template adopted, armed, repinned, retired and fenced")
	var old domain.TeamTask
	if json.Unmarshal(call("GET", history, u.credential, nil, 200), &old) != nil || !reflect.DeepEqual(old, pending) {
		t.Fatal("immutable task history")
	}
	call("POST", iamAPI+"/v1/policy-attachments/"+string(author.ID)+":revoke", u.root, iamv1.RevokePolicyAttachmentRequest{ResourceVersion: author.ResourceVersion, RequestID: "task-remove-author"}, 200)
	call("POST", path, u.credential, create, 403)
	t.Log("project task versions: separate reviewer, two tenants, mixed checks, replacement, retirement and fresh retry permissions verified")
}

func (u sourceProcessUsers) verifySourceProcessChanges(t *testing.T, ctx context.Context, iamAPI, api string, run devopsv1.PipelineRun, repository *devopspostgres.ControlPlaneRepository, installation *poolInstallation) {
	t.Helper()
	if run.Scope.TenantID != sourceProcessTenantID {
		t.Fatal("run outside enrolled tenant")
	}
	call, login, activate, grantTo := u.call, u.login, u.activate, u.grantTo
	root, user, credential := u.root, u.user, u.credential
	readerName, readerPassword := u.readerName, u.readerPassword
	grant := func(label string, statements ...iamv1.PolicyStatement) iamv1.PolicyAttachment {
		return grantTo(string(user.ID), label, statements...)
	}
	grant("proof-list",
		iamv1.PolicyStatement{SID: "project", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsProjectRead},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsProject, Match: iamv1.PolicyResourceExact, ID: string(run.ProjectID)}}},
		iamv1.PolicyStatement{SID: "pipelines", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineRead},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceAnyInAuthority}}},
	)
	permissionsURL := api + "/v1/projects/" + string(run.ProjectID) + "/release-permissions"
	reviewURL := api + "/v1/projects/" + string(run.ProjectID) + "/release-review"
	readReview := func(wantVersion uint64, wantMode string) {
		t.Helper()
		var result mainline.ProjectReview
		raw := call(http.MethodGet, reviewURL, credential, nil, 200)
		if json.Unmarshal(raw, &result) != nil || result != (mainline.ProjectReview{Project: run.ProjectID, Version: wantVersion, Mode: wantMode, Status: "NONE"}) {
			t.Fatal("review task escaped empty or draft scope")
		}
	}
	call(http.MethodGet, reviewURL+"?reviewerId=other", credential, nil, 400)
	call(http.MethodPost, reviewURL, credential, map[string]string{}, 405)
	readReview(0, "PREVIEW")
	var version uint64
	var memberCount int
	currentAction := iamv1.ActionDevOpsProjectCreate
	preview := func(review bool) {
		t.Helper()
		start := time.Now()
		var result mainline.ReleasePermissionPreview
		raw := call(http.MethodGet, permissionsURL, credential, nil, http.StatusOK)
		if json.Unmarshal(raw, &result) != nil || result.Project != run.ProjectID || result.Mode != "PREVIEW" || result.Version != version ||
			result.PipelineCount != memberCount || result.CurrentGranted || result.CurrentAction != currentAction || len(result.Permissions) != 8 {
			t.Fatal("unexpected release permission preview for project reader")
		}
		seen := map[iamv1.Action]bool{}
		for _, item := range result.Permissions {
			if seen[item.Action] || item.Granted != (review && item.Action == iamv1.ActionDevOpsReleaseReview) {
				t.Fatal("release permissions expanded", item.Action)
			}
			seen[item.Action] = true
		}
		if !seen[iamv1.ActionDevOpsReleaseReview] {
			t.Fatal("missing review grant")
		}
		t.Logf("release preview review=%v duration=%s", review, time.Since(start))
	}
	preview(false)
	graph := &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{ID: "verify1", Kind: "VERIFY", Pipeline: run.PipelineID, X: 40, Y: 60}, {ID: "review", Kind: "APPROVAL", X: 310, Y: 60}, {ID: "ship", Kind: "RELEASE", X: 590, Y: 60}},
		Edges: []domain.ReleaseEdge{{From: "verify1", To: "review"}, {From: "review", To: "ship"}}}
	var draft mainline.ReleaseView
	if json.Unmarshal(call(http.MethodPost, api+"/v1/projects/"+string(run.ProjectID)+"/release-flow", root,
		domain.ReleaseCommand{Action: "SAVE", Expected: &version, Graph: graph}, http.StatusOK), &draft) != nil || draft.State != "DRAFT" || draft.Version != 1 {
		t.Fatal("save freight draft")
	}
	version = draft.Version
	readReview(version, "PREVIEW")
	memberCount = 1
	currentAction = iamv1.ActionDevOpsPipelineActivate
	exactProject := func(sid string, actions ...iamv1.Action) iamv1.PolicyStatement {
		return iamv1.PolicyStatement{SID: sid, Effect: iamv1.PolicyAllow, Actions: actions, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsProject, Match: iamv1.PolicyResourceExact, ID: string(run.ProjectID)}}}
	}
	var releaseUser iamv1.User
	password := "Release-3!" + rand.Text()
	if json.Unmarshal(call(http.MethodPost, iamAPI+"/v1/users", root, map[string]any{
		"loginName": "freight.release", "displayName": "Freight release", "initialPassword": password, "permissionBoundary": nil, "requestId": "proof-create-execution-user",
	}, 201), &releaseUser) != nil || releaseUser.AccountID != user.AccountID {
		t.Fatal("execution user")
	}
	shipper := activate(releaseUser.LoginName+"@"+string(user.AccountID), password, "proof-executor", "Test-8!"+rand.Text())
	grantTo(string(releaseUser.ID), "proof-execution", exactProject("execute", iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsReleaseExecute))
	reviewGrant := grant("proof-review", iamv1.PolicyStatement{SID: "review-only", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsReleaseReview},
		Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsProject, Match: iamv1.PolicyResourceExact, ID: string(run.ProjectID)}}})
	// Use the real internal IAM client. These are policy receipts, not a
	// simulated approval or a release of the unfinished freight draft.
	authority, err := iamhttp.NewClient(iamhttp.Config{Endpoint: iamAPI, ServiceCredential: sourceProcessSecret(t, sourceProcessServiceSecret)})
	if err != nil {
		t.Fatal(err)
	}
	decide := func(who string, action iamv1.Action, request string) string {
		t.Helper()
		d, e := authority.Authorize(ctx, port.AuthorizationRequest{Credential: "Bearer " + who, Action: action, Resource: iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsProject, ID: string(run.ProjectID)}, RequestID: request, CorrelationID: "proof-review-use"})
		if e != nil {
			t.Fatal(action, e)
		}
		return d.DecisionID
	}
	receipt := iamv1.VerifyProjectReviewRequest{ProjectID: string(run.ProjectID), ReviewDecisionID: decide(credential, iamv1.ActionDevOpsReleaseReview, "proof-real-review"),
		ViewerDecisionID: decide(shipper, iamv1.ActionDevOpsProjectRead, "proof-real-execute"), ExecuteDecisionID: decide(shipper, iamv1.ActionDevOpsReleaseExecute, "proof-real-execute")}
	verify := func(q iamv1.VerifyProjectReviewRequest, who string, allowed bool) {
		t.Helper()
		result, e := authority.VerifyProjectReview(ctx, "Bearer "+who, q)
		if allowed && (e != nil || !iamv1.MatchesProjectReview(q, string(user.AccountID), string(user.ID), result)) ||
			!allowed && (!errors.Is(e, port.ErrPermissionDenied) || result != (iamv1.ProjectReview{})) {
			t.Fatalf("review eligibility wanted %t: %v", allowed, e)
		}
	}
	verify(receipt, shipper, true)
	verify(receipt, credential, false)
	wrong := receipt
	wrong.ProjectID = "wrong-project"
	verify(wrong, shipper, false)
	wrong = receipt
	wrong.ExecuteDecisionID = decide(shipper, iamv1.ActionDevOpsReleaseExecute, "proof-different-request")
	verify(wrong, shipper, false)
	preview(true)
	call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(reviewGrant.ID)+":revoke", root, iamv1.RevokePolicyAttachmentRequest{
		ResourceVersion: reviewGrant.ResourceVersion, RequestID: "proof-revoke-review",
	}, http.StatusOK)
	verify(receipt, shipper, false)
	preview(false)
	changeURL := api + "/v1/projects/" + string(run.ProjectID) + "/changes"
	detail := changeURL + "/" + string(run.ID) + "?pipelineId=" + string(run.PipelineID)
	timingURL := changeURL + "/" + string(run.ID) + "/timing?pipelineId=" + string(run.PipelineID)
	metricsURL := projectMetricsURL(api, run)
	deniedReport := readProjectMetrics(t, metricsURL, credential, run, 0, call)
	call(http.MethodGet, changeURL, "", nil, http.StatusUnauthorized)
	call(http.MethodGet, changeURL+"?tenantId=other", credential, nil, http.StatusBadRequest)
	call(http.MethodGet, detail, credential, nil, http.StatusForbidden)
	call(http.MethodGet, timingURL, credential, nil, http.StatusForbidden)
	start := time.Now()
	page := call(http.MethodGet, changeURL+"?q=MR+%23"+strconv.FormatUint(run.Input.Change.Number, 10), credential, nil, http.StatusOK)
	listDuration := time.Since(start)
	permission := grant("proof-detail", iamv1.PolicyStatement{SID: "inspect", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRunRead},
		Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(run.ID)}}})
	start = time.Now()
	item := call(http.MethodGet, detail, credential, nil, http.StatusOK)
	detailDuration := time.Since(start)
	start = time.Now()
	timed := call(http.MethodGet, timingURL, credential, nil, http.StatusOK)
	var measured domain.CheckTiming
	if json.Unmarshal(timed, &measured) != nil || measured.RunID != run.ID || measured.InputDigest != run.InputDigest ||
		measured.ProjectID != run.ProjectID || measured.PipelineID != run.PipelineID || measured.Scope != run.Scope ||
		measured.CheckState != run.Status.State || !measured.StartedAt.Equal(run.CreatedAt) ||
		len(measured.Tasks) == 0 || measured.Tasks[0].Stage != "FETCH" || !measured.Tasks[0].Reclaimed ||
		measured.Tasks[0].Attempt != 1 || measured.Tasks[0].ElapsedUs == nil || measured.FirstClaimUs == nil ||
		*measured.FirstClaimUs != measured.Tasks[0].StartedAt.Sub(run.CreatedAt).Microseconds() ||
		measured.TaskUs != nil || measured.GapUs != nil {
		t.Fatal("timing did not preserve the first task across fetcher recovery")
	}
	if run.Status.CompletedAt == nil {
		if measured.Coverage != "OPEN" || measured.ElapsedUs != nil || len(measured.Tasks) != 1 {
			t.Fatal("open check reported invented work")
		}
	} else if measured.Coverage != "PARTIAL" || measured.ElapsedUs == nil || *measured.ElapsedUs != run.Status.CompletedAt.Sub(run.CreatedAt).Microseconds() {
		t.Fatal("reclaimed terminal check lost its admission or closure")
	}
	report := readProjectMetrics(t, metricsURL, credential, run, 1, call)
	row := report.Items[0]
	if row.RunID != run.ID || row.InputDigest != run.InputDigest || row.State != measured.CheckState || row.Coverage != measured.Coverage ||
		row.Attempts != len(measured.Tasks) || row.Reclaimed < 1 || report.Digest == deniedReport.Digest || report.Summary.FirstClaim.Samples != 1 ||
		report.Summary.Tasks.Samples != 0 || report.Summary.FirstClaim.P50 == nil || *report.Summary.FirstClaim.P50 != *measured.FirstClaimUs ||
		measured.Coverage == "OPEN" && (report.Summary.Elapsed.Samples != 0 || report.Summary.Open != 1) {
		t.Fatal("metrics lost the exact recovered run", measured.Coverage, row.Coverage)
	}
	t.Logf("real MR timing: %v including IAM, first claim %dus, recovered FETCH span %dus, coverage=%s",
		time.Since(start), *measured.FirstClaimUs, *measured.Tasks[0].ElapsedUs, measured.Coverage)

	streamURL := api + "/v1/runs/" + string(run.ID) + "/log-stream?afterSequence=0&lang=zh-CN"
	call(http.MethodGet, streamURL, credential, nil, http.StatusForbidden)
	if run.Status.State == devopsv1.PipelineRunVerifying {
		logAccess := grant("proof-follow", iamv1.PolicyStatement{SID: "logs", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsLogRead},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(run.ID)}}})
		streamCtx, stop := context.WithTimeout(ctx, 12*time.Second)
		defer stop()
		req, e := http.NewRequestWithContext(streamCtx, http.MethodGet, streamURL, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		started := time.Now()
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-ndjson" {
			t.Fatalf("log stream status %d", res.StatusCode)
		}
		decoder := json.NewDecoder(io.LimitReader(res.Body, 128<<10))
		var first struct {
			Type string
			Page devopsv1.PipelineRunLogPage
		}
		var insight struct {
			Type, Source, Markdown, Format string
			RunID                          devopsv1.ResourceID
			State                          devopsv1.PipelineRunState
			ObservedAt                     time.Time
		}
		readPair := func() {
			t.Helper()
			if decoder.Decode(&first) != nil || first.Type != "PAGE" || devopsv1.ValidatePipelineRunLogPage(first.Page) != nil ||
				first.Page.RunID != run.ID || first.Page.NextSequence != 0 || len(first.Page.Chunks) != 0 || decoder.Decode(&insight) != nil ||
				insight.Type != "INSIGHT" || insight.RunID != run.ID || insight.State != run.Status.State || insight.Source != "MATRIX" ||
				insight.Format != "MARKDOWN" || !strings.HasPrefix(insight.Markdown, "### MR") || !first.Page.ReadAt.Equal(insight.ObservedAt) {
				t.Fatal("open verification emitted invented or foreign evidence")
			}
		}
		readPair()
		firstPair := time.Since(started)
		initial := first.Page.ReadAt
		readPair()
		if !first.Page.ReadAt.After(initial) {
			t.Fatal("reused authorized page")
		}
		call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(logAccess.ID)+":revoke", root, iamv1.RevokePolicyAttachmentRequest{
			ResourceVersion: logAccess.ResourceVersion, RequestID: "proof-follow-revoke",
		}, http.StatusOK)
		var end struct {
			Type, Reason string
			RunID        devopsv1.ResourceID
		}
		if decoder.Decode(&end) != nil || end.Type != "END" || end.RunID != run.ID || end.Reason != "DENIED" || decoder.Decode(&first) != io.EOF {
			t.Fatal("open log stream continued past IAM revocation")
		}
		res.Body.Close()
		stop()
		call(http.MethodGet, streamURL, credential, nil, http.StatusForbidden)
		t.Logf("real MR log stream first pair in %s including IAM, two independent reads; in-flight revocation DENIED after %s", firstPair, time.Since(started))
	}

	var view mainline.ChangeDetail
	var result mainline.ChangePage
	if json.Unmarshal(page, &result) != nil || len(result.Items) != 1 || result.Items[0].RunID != run.ID || result.Items[0].Head != run.Input.Change.HeadCommit || result.Items[0].InputDigest != run.InputDigest ||
		json.Unmarshal(item, &view) != nil || view.Flow.RunID != run.ID || view.Flow.Head != run.Input.Change.HeadCommit || view.InputDigest != run.InputDigest || view.ProjectID != run.ProjectID || view.PipelineID != run.PipelineID || view.Flow.CheckState != run.Status.State || view.Flow.Stages[0].Key != "CHECK" || view.Flow.Stages[1].Key != "MERGE" || view.Delivery != nil || view.Target != nil {
		t.Fatal("change page and verified detail do not match the real MR")
	}
	call(http.MethodGet, detail+"-other", credential, nil, http.StatusForbidden)
	other := u.openPeerTenant(t, iamAPI)
	empty := call(http.MethodGet, changeURL, other, nil, http.StatusOK)
	var isolated mainline.ChangePage
	if json.Unmarshal(empty, &isolated) != nil || isolated.Scope.TenantID != peerTenant || len(isolated.Items) != 0 || isolated.NextAfter != "" {
		t.Fatal("project list crossed tenant scope")
	}
	call(http.MethodGet, permissionsURL, other, nil, http.StatusForbidden)
	call(http.MethodGet, reviewURL, other, nil, 403)
	verify(receipt, other, false)
	flowURL := api + "/v1/projects/" + string(run.ProjectID) + "/release-flow"
	switchPolicy := mainline.EnforceReleasePermissions{Action: "ENFORCE", Confirm: run.ProjectID, Expected: &version}
	call(http.MethodPost, permissionsURL, other, switchPolicy, 403)
	call(http.MethodPost, permissionsURL, root, switchPolicy, 403)
	call(http.MethodPost, permissionsURL, credential, switchPolicy, 403)
	activateProject := grant("release-cutover", exactProject("activate", iamv1.ActionDevOpsReleaseActivate))
	call(http.MethodPost, permissionsURL, credential, switchPolicy, 403)
	old := grant("release-existing", iamv1.PolicyStatement{SID: "pipeline", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineActivate}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(run.PipelineID)}}})
	invalid := switchPolicy
	invalid.Confirm = "different"
	call(http.MethodPost, permissionsURL, credential, invalid, 400)
	stale := uint64(0)
	invalid = switchPolicy
	invalid.Expected = &stale
	call(http.MethodPost, permissionsURL, credential, invalid, 409)
	started := time.Now()
	for range 2 {
		var result mainline.ReleaseEnforcement
		if json.Unmarshal(call(http.MethodPost, permissionsURL, credential, switchPolicy, 200), &result) != nil || result.Project != run.ProjectID || result.Version != version || result.Mode != "ENFORCED" {
			t.Fatal("cutover changed draft version")
		}
	}
	t.Logf("project split enforcement and retry %s", time.Since(started))
	call(http.MethodPost, permissionsURL, root, switchPolicy, 403)
	var mode mainline.ReleasePermissionPreview
	if json.Unmarshal(call(http.MethodGet, permissionsURL, credential, nil, 200), &mode) != nil || mode.Mode != "ENFORCED" || mode.Version != version || !mode.CurrentGranted {
		t.Fatal("cutover not visible")
	}
	edit := domain.ReleaseCommand{Action: "SAVE", Expected: &version, Graph: graph}
	call(http.MethodPost, flowURL, credential, edit, 403)
	revoke := func(a iamv1.PolicyAttachment, id string) {
		call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(a.ID)+":revoke", root, iamv1.RevokePolicyAttachmentRequest{ResourceVersion: a.ResourceVersion, RequestID: id}, 200)
	}
	revoke(old, "revoke-old-activation")
	revoke(activateProject, "revoke-new-activation")
	editor := grant("release-edit", exactProject("edit", iamv1.ActionDevOpsReleaseEdit))
	var saved mainline.ReleaseView
	for range 2 {
		if json.Unmarshal(call(http.MethodPost, flowURL, credential, edit, 200), &saved) != nil || saved.Author != string(user.ID) || saved.Version != version+1 || saved.State != "DRAFT" {
			t.Fatal("edit without activation or retry failed")
		}
	}
	call(http.MethodPost, flowURL, credential, domain.ReleaseCommand{Action: "ACTIVATE", Expected: &saved.Version}, 403)
	revoke(editor, "revoke-release-editor")
	call(http.MethodPost, flowURL, credential, edit, 403)
	call(http.MethodPost, flowURL, other, edit, 403)
	if json.Unmarshal(call(http.MethodGet, permissionsURL, credential, nil, 200), &mode) != nil || mode.Mode != "ENFORCED" || mode.Version != saved.Version || mode.CurrentGranted {
		t.Fatal("revocation downgraded project")
	}
	readReview(saved.Version, "ENFORCED")
	// Exercise the planning API on a real provider run. The active check
	// cannot approve design or substitute for a deployment receipt.
	reqRoot := api + "/v1/projects/" + string(run.ProjectID) + "/requirements"
	reqPath := reqRoot + "/freight-rate"
	byChange := reqRoot + "?pipelineId=" + string(run.PipelineID) + "&runId=" + string(run.ID)
	call(http.MethodGet, reqRoot, credential, nil, 403)
	call(http.MethodGet, reqPath, other, nil, 403)
	grant("freight-planning", exactProject("edit", iamv1.ActionDevOpsRequirementRead, iamv1.ActionDevOpsRequirementEdit, iamv1.ActionDevOpsRequirementReview))
	call(http.MethodGet, reqPath, credential, nil, 404)
	call(http.MethodGet, reqRoot+"?runId="+string(run.ID), credential, nil, 400)
	plan := map[string]any{"action": "SAVE", "expectedVersion": 0, "title": "运费阶梯定价", "release": "联运 1.0+华东", "plannedAt": "2027-01-15T12:00:00Z", "risk": "MEDIUM", "design": "按重量分段计算运费", "criteria": "整公斤边界验证报价", "changes": []domain.RequirementChange{{Pipeline: run.PipelineID, Run: run.ID, InputDigest: run.InputDigest}}}
	clock := time.Now()
	var draftPlan mainline.RequirementView
	if json.Unmarshal(call(http.MethodPost, reqPath, credential, plan, 200), &draftPlan) != nil || draftPlan.Version != 1 || draftPlan.State != "DRAFT" || len(draftPlan.Changes) != 1 || draftPlan.Changes[0].InputDigest != run.InputDigest || draftPlan.Owner != string(user.ID) || len(draftPlan.Actors) != 1 || draftPlan.Actors[0].Username != user.LoginName {
		t.Fatal("wrong requirement or actor")
	}
	saveDuration := time.Since(clock)
	var pageOfPlans mainline.RequirementPage
	if json.Unmarshal(call(http.MethodGet, byChange, credential, nil, 200), &pageOfPlans) != nil || len(pageOfPlans.Items) != 1 || pageOfPlans.Items[0].ID != draftPlan.ID || pageOfPlans.Next != "" {
		t.Fatal("wrong reverse change link")
	}
	approve := map[string]any{"action": "APPROVE", "expectedVersion": 1, "reason": "明确费用边界"}
	call(http.MethodPost, reqPath, credential, approve, 403)
	call(http.MethodPost, reqPath, shipper, approve, 403)
	grantTo(string(releaseUser.ID), "freight-design", exactProject("review", iamv1.ActionDevOpsRequirementRead, iamv1.ActionDevOpsRequirementReview, iamv1.ActionDevOpsRequirementAccept),
		iamv1.PolicyStatement{SID: "line", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineRead}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(run.PipelineID)}}},
		iamv1.PolicyStatement{SID: "change", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRunRead}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(run.ID)}}})
	clock = time.Now()
	var reviewed mainline.RequirementView
	if json.Unmarshal(call(http.MethodPost, reqPath, shipper, approve, 200), &reviewed) != nil || reviewed.State != "REVIEWED" || reviewed.Version != 2 || reviewed.Actor != string(releaseUser.ID) || len(reviewed.Actors) != 2 {
		t.Fatal("missing design approval")
	}
	reviewDuration := time.Since(clock)
	name := url.QueryEscape(reviewed.Release)
	for _, path := range []string{reqRoot + "?release=" + name, byChange + "&release=" + name} {
		var calendar mainline.RequirementPage
		if json.Unmarshal(call(http.MethodGet, path, shipper, nil, 200), &calendar) != nil || len(calendar.Items) != 1 || calendar.Items[0].ID != reviewed.ID || calendar.Items[0].State != "REVIEWED" || calendar.Items[0].Version != reviewed.Version {
			t.Fatal("calendar did not match reviewed change")
		}
		call(http.MethodGet, path, other, nil, 403)
	}
	for _, value := range []string{"", name + "&release=" + name, "%20" + name, "%0A", "%FF", strings.Repeat("x", 65)} {
		call(http.MethodGet, reqRoot+"?release="+value, credential, nil, 400)
	}
	call(http.MethodPost, reqPath, shipper, map[string]any{"action": "ACCEPT", "expectedVersion": 2, "reason": "不可提前验收", "deliveryDigest": domain.ContentDigest([]byte("not-deployed"))}, 409)
	call(http.MethodPost, reqPath, credential, map[string]any{"action": "DEFER", "expectedVersion": 1, "reason": "旧版"}, 409)
	for _, response := range [][]byte{call(http.MethodPost, reqPath, credential, plan, 200), call(http.MethodGet, reqPath+"?version=1", credential, nil, 200)} {
		var oldView mainline.RequirementView
		if json.Unmarshal(response, &oldView) != nil || oldView.Version != 1 || oldView.State != "DRAFT" || oldView.UpdatedAt != draftPlan.UpdatedAt {
			t.Fatal("history or replay followed the newer decision")
		}
	}
	call(http.MethodPost, reqPath, shipper, map[string]any{"action": "REPORT_DEFECT", "expectedVersion": 2, "reason": "边界报价仍需复核"}, 200)
	call(http.MethodGet, reqPath, other, nil, 403)
	t.Logf("linked real freight run to requirement: save=%s review=%s, premature acceptance denied", saveDuration, reviewDuration)
	call(http.MethodGet, detail, other, nil, http.StatusForbidden)
	call(http.MethodGet, timingURL, other, nil, http.StatusForbidden)
	call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(permission.ID)+":revoke", root, iamv1.RevokePolicyAttachmentRequest{
		ResourceVersion: permission.ResourceVersion, RequestID: "proof-revoke-detail",
	}, http.StatusOK)
	if current := readProjectMetrics(t, metricsURL, credential, run, 0, call); current.Digest != deniedReport.Digest {
		t.Fatal("revoked admission influenced empty report")
	}
	t.Log("metrics grant: empty, one recovered check, empty after revocation")
	call(http.MethodGet, detail, credential, nil, http.StatusForbidden)
	call(http.MethodGet, timingURL, credential, nil, http.StatusForbidden)
	call(http.MethodGet, changeURL, credential, nil, http.StatusOK)
	call(http.MethodGet, reqPath, credential, nil, 403)
	call(http.MethodGet, reqPath+"?version=1", credential, nil, 403)
	call(http.MethodPost, reqPath, credential, plan, 403)
	call(http.MethodGet, byChange, credential, nil, 403)
	call(http.MethodPost, iamAPI+"/v1/auth/logout", credential, map[string]string{"requestId": "logout-reader"}, http.StatusOK)
	call(http.MethodGet, permissionsURL, credential, nil, http.StatusUnauthorized)
	call(http.MethodGet, reviewURL, credential, nil, 401)
	call(http.MethodGet, detail, credential, nil, http.StatusUnauthorized)
	call(http.MethodGet, timingURL, credential, nil, http.StatusUnauthorized)
	call(http.MethodGet, metricsURL, credential, nil, http.StatusUnauthorized)
	u.verifySourceProcessPool(t, ctx, iamAPI, api, other, repository, grant, installation)
	if installation != nil && installation.signed != nil {
		if g := installation.signed; g.compete != nil {
			verifyTenantViews(t, ctx, api, changeURL, root, other, g.competingChecks, call)
		}
		installation.signed.readSettledNode = func(id devopsv1.ResourceID) {
			t.Helper()
			vet := devopsv1.VerificationLogNode{Task: "GO_VET", Attempt: 1}
			p, _, state := followProcessNode(t, ctx, api, root, id, vet, 0, true)
			if state != devopsv1.PipelineRunVerifying || len(p.Chunks) != 1 || p.NextSequence != 1 || p.Chunks[0].Content != "[stdout] GO_VET output\n" {
				t.Fatal("first verification did not close independently", state)
			}
			p, _, state = followProcessNode(t, ctx, api, root, id, vet, 1, true)
			if state != devopsv1.PipelineRunVerifying || len(p.Chunks) != 0 || p.NextSequence != 1 {
				t.Fatal("repeated sealed output")
			}
			t.Log("GO_VET drained independently at 1 while MR still verifying, resume from 1 empty and complete")
		}
		installation.signed.readLiveGraph = func(id devopsv1.ResourceID) {
			t.Helper()
			target := api + "/v1/runs/" + string(id)
			stream := target + "/log-stream?afterSequence=0&lang=en"
			reader := login(readerName, readerPassword, "preview-login")
			defer call(http.MethodPost, iamAPI+"/v1/auth/logout", reader, map[string]string{"requestId": "preview-exit"}, 200)
			call(http.MethodGet, stream, reader, nil, http.StatusForbidden)
			call(http.MethodGet, stream+"&node=GO_TEST&attempt=1", reader, nil, http.StatusForbidden)
			call(http.MethodGet, stream+"&node=GO_TEST&attempt=1", other, nil, http.StatusNotFound)
			access := grant("proof-live-output", iamv1.PolicyStatement{SID: "liveoutput", Effect: iamv1.PolicyAllow,
				Actions:   []iamv1.Action{iamv1.ActionDevOpsLogRead, iamv1.ActionDevOpsRunRead},
				Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(id)}}})
			var page devopsv1.PipelineRunLogPage
			if json.Unmarshal(call(http.MethodGet, target+"/logs?node=GO_TEST&attempt=1", reader, nil, 200), &page) != nil || len(page.Chunks) != 0 || page.NextSequence != 0 {
				t.Fatal("sample became evidence")
			}
			for _, node := range []devopsv1.VerificationLogNode{{Task: "GO_TEST", Attempt: 1}, {Task: "GO_VET", Attempt: 1}, {Task: "GO_TEST", Attempt: 2}} {
				p, samples, state := followProcessNode(t, ctx, api, reader, id, node, 0, false)
				if p.NextSequence != 0 || len(p.Chunks) != 0 || state != devopsv1.PipelineRunVerifying ||
					node.Attempt == 2 && len(samples) != 0 || node.Attempt == 1 && (len(samples) != 1 || samples[0].Node != node ||
					samples[0].Content != "[stdout] "+string(node.Task)+" output\n" || devopsv1.ValidateVerificationLogPreview(samples[0]) != nil) {
					t.Fatal("live node leaked a different preview or archive", node)
				}
			}
			t.Log("parallel live node streams: foreign tenant refused, test and vet each showed only the matching signed sample, attempt 2 empty")
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, stream, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+reader)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			dec := json.NewDecoder(io.LimitReader(res.Body, 128<<10))
			var frame struct {
				Type     string
				Page     devopsv1.PipelineRunLogPage
				Previews []devopsv1.VerificationLogPreview
			}
			var note struct {
				Type, Markdown, State string
				ThroughSequence       uint64
			}
			if res.StatusCode != 200 || dec.Decode(&frame) != nil || dec.Decode(&note) != nil || frame.Type != "PAGE" ||
				frame.Page.RunID != id || frame.Page.NextSequence != 0 || len(frame.Page.Chunks) != 0 || len(frame.Previews) != 2 ||
				note.Type != "INSIGHT" || note.ThroughSequence != 0 || note.State != "VERIFYING" || strings.Contains(note.Markdown, "[stdout]") {
				t.Fatalf("live stream status %d, %d previews", res.StatusCode, len(frame.Previews))
			}
			for i, p := range frame.Previews {
				if devopsv1.ValidateVerificationLogPreview(p) != nil || p.Node.Attempt != 1 || p.Node.Task != devopsv1.FixedVerificationSteps()[i].Kind ||
					p.Content != "[stdout] "+string(p.Node.Task)+" output\n" || p.ObservedAt.After(frame.Page.ReadAt) || !p.ExpiresAt.After(frame.Page.ReadAt) {
					t.Fatal("wrong preview", i)
				}
			}
			revoke(access, "revoke-preview")
			var end struct{ Type, Reason string }
			if dec.Decode(&end) != nil || end.Type != "END" || end.Reason != "DENIED" {
				t.Fatal("live stream survived revocation")
			}
			t.Log("two live signed task samples, no archived output, stream revoked at cursor zero")
		}
		installation.signed.readGraphLogs = func(id devopsv1.ResourceID) {
			t.Helper()
			target := api + "/v1/runs/" + string(id)
			reader := login(readerName, readerPassword, "node-logs-login")
			timingPath := changeURL + "/" + string(id) + "/timing?pipelineId=" + string(run.PipelineID)
			call(http.MethodGet, timingPath, reader, nil, http.StatusForbidden)
			defer call(http.MethodPost, iamAPI+"/v1/auth/logout", reader, map[string]string{"requestId": "node-logs-exit"}, 200)
			call(http.MethodGet, target+"/logs", reader, nil, http.StatusForbidden)
			nodeURL := target + "/logs?afterSequence=0&node=GO_TEST&attempt=1"
			call(http.MethodGet, nodeURL, reader, nil, http.StatusForbidden)
			access := grant("proof-node-output", iamv1.PolicyStatement{SID: "nodeoutput", Effect: iamv1.PolicyAllow,
				Actions:   []iamv1.Action{iamv1.ActionDevOpsLogRead, iamv1.ActionDevOpsRunRead},
				Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(id)}}})
			var page devopsv1.PipelineRunLogPage
			var timing domain.CheckTiming
			body := call(http.MethodGet, timingPath, reader, nil, http.StatusOK)
			if err := json.Unmarshal(body, &timing); err != nil || timing.RunID != id || timing.Coverage != "PARTIAL" ||
				timing.TaskUs != nil || timing.GapUs != nil || timing.ElapsedUs == nil || timing.FirstClaimUs == nil ||
				len(timing.Tasks) != 3 || !timing.Tasks[1].Reclaimed || timing.Tasks[1].Verification == nil ||
				bytes.Contains(body, []byte("receiptDigest")) || bytes.Contains(body, []byte("runnerProof")) ||
				bytes.Contains(body, []byte("fencingToken")) || bytes.Contains(body, []byte("executorId")) || bytes.Contains(body, []byte("commandId")) {
				t.Fatal("incorrect or unscoped graph timing", err, timing.Coverage, len(timing.Tasks))
			}
			v := timing.Tasks[1].Verification
			if v.Conclusion != "FAILED" || len(v.Waves) != 1 || !slices.Equal(v.Waves[0], []string{"GO_TEST", "GO_VET"}) ||
				len(v.Steps) != 2 || v.Steps[0].Conclusion != "FAILED" || v.Steps[1].Conclusion != "PASSED" {
				t.Fatal("incorrect verification graph timing")
			}
			t.Log("partial timing through IAM after VERIFY takeover, both independent results and no invented totals")
			nodes := timing.Tasks[1].NodeTimings
			if timing.Execution == nil || timing.Execution.RevisionDigest == "" ||
				!timing.Tasks[2].ReportConfirmed || timing.Tasks[1].NodeStates["GO_TEST"] != "FAILED" || timing.Tasks[1].NodeStates["GO_VET"] != "PASSED" {
				t.Fatal("lost admitted graph evidence")
			}
			receipts := timing.Tasks[1].NodeReceipts
			if len(receipts) != 2 || receipts["GO_TEST"].Task.ID != "GO_TEST" || receipts["GO_VET"].Task.ID != "GO_VET" ||
				receipts["GO_TEST"].PlanDigest != receipts["GO_VET"].PlanDigest || receipts["GO_TEST"].ContentDigest == receipts["GO_VET"].ContentDigest {
				t.Fatal("lost exact node receipts after takeover")
			}
			if len(nodes) != 2 {
				t.Fatal("missing independent node clocks after takeover")
			}
			for _, step := range v.Steps {
				clock, ok := nodes[string(step.Kind)]
				if !ok || clock.SettledAt == nil || clock.ElapsedUs == nil || *clock.ElapsedUs != clock.SettledAt.Sub(clock.ReservedAt).Microseconds() {
					t.Fatal("invalid interval on reclaimed check", step.Kind)
				}
			}
			raw := call(http.MethodGet, target+"/logs?afterSequence=1", reader, nil, http.StatusOK)
			if json.Unmarshal(raw, &page) != nil || devopsv1.ValidatePipelineRunLogPage(page) != nil ||
				page.RunID != id || page.AfterSequence != 1 || page.NextSequence != 2 || len(page.Chunks) != 1 ||
				page.Chunks[0].Step.Kind != devopsv1.VerificationStepGoTest ||
				page.Chunks[0].NodeSequence == nil || *page.Chunks[0].NodeSequence != 1 ||
				page.Chunks[0].Content != "[stdout] GO_TEST output\n" || bytes.Contains(raw, []byte("commandId")) {
				t.Fatal("incorrect resumed node output")
			}
			var selected devopsv1.PipelineRunLogPage
			body = call(http.MethodGet, nodeURL, reader, nil, http.StatusOK)
			if json.Unmarshal(body, &selected) != nil || devopsv1.ValidatePipelineRunLogPage(selected) != nil ||
				selected.Node == nil || selected.Node.Task != devopsv1.VerificationStepGoTest || selected.Node.Attempt != 1 ||
				selected.RunID != id || selected.NextSequence != 2 || selected.HasMore || selected.Truncated ||
				len(selected.Chunks) != 1 || selected.Chunks[0].Content != page.Chunks[0].Content ||
				bytes.Contains(body, []byte("GO_VET")) || bytes.Contains(body, []byte("commandId")) {
				t.Fatal("selection leaked or lost an independent result")
			}
			var missing devopsv1.PipelineRunLogPage
			if json.Unmarshal(call(http.MethodGet, target+"/logs?node=GO_TEST&attempt=2", reader, nil, http.StatusOK), &missing) != nil ||
				len(missing.Chunks) != 0 || missing.Node == nil || missing.Node.Attempt != 2 || missing.Truncated {
				t.Fatal("takeover duplicated the attempt")
			}
			for _, n := range []devopsv1.VerificationLogNode{{Task: "GO_TEST", Attempt: 1}, {Task: "GO_VET", Attempt: 1}, {Task: "GO_TEST", Attempt: 2}} {
				p, _, _ := followProcessNode(t, ctx, api, reader, id, n, 0, true)
				if n.Attempt == 2 {
					if len(p.Chunks) != 0 || p.NextSequence != 0 {
						t.Fatal("extra attempt copied an archive")
					}
					continue
				}
				want := uint64(2)
				if n.Task == "GO_VET" {
					want = 1
				}
				if p.NextSequence != want || len(p.Chunks) != 1 || *p.Chunks[0].NodeSequence != 1 || p.Chunks[0].Content != "[stdout] "+string(n.Task)+" output\n" {
					t.Fatal("node archive crossed scopes", n)
				}
			}
			stream := target + "/log-stream?afterSequence=0&lang=zh-CN"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, stream, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+reader)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(io.LimitReader(res.Body, 128<<10))
			var frame struct {
				Type     string
				Page     devopsv1.PipelineRunLogPage
				Previews []devopsv1.VerificationLogPreview
			}
			var note struct {
				Type, Source, Format, Markdown string
				ThroughSequence                uint64
				RunID                          devopsv1.ResourceID
			}
			err = errors.Join(dec.Decode(&frame), dec.Decode(&note))
			_ = res.Body.Close()
			if err != nil || res.StatusCode != http.StatusOK || frame.Type != "PAGE" || len(frame.Previews) != 0 || frame.Page.RunID != id ||
				devopsv1.ValidatePipelineRunLogPage(frame.Page) != nil || len(frame.Page.Chunks) != 2 ||
				frame.Page.Chunks[0].Step.Kind != devopsv1.VerificationStepGoVet ||
				frame.Page.Chunks[0].Content != "[stdout] GO_VET output\n" || frame.Page.Chunks[0].Sequence != 1 ||
				frame.Page.Chunks[1].Content != page.Chunks[0].Content || frame.Page.NextSequence != 2 ||
				note.Type != "INSIGHT" || note.Source != "MATRIX" || note.Format != "MARKDOWN" ||
				note.RunID != id || note.ThroughSequence != 2 || !strings.Contains(note.Markdown, "GO_TEST") || !strings.Contains(note.Markdown, "GO_VET") {
				t.Fatal("stream did not reconcile both nodes with the public cursor", err)
			}
			call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(access.ID)+":revoke", root, iamv1.RevokePolicyAttachmentRequest{
				ResourceVersion: access.ResourceVersion, RequestID: "revoke-node-output"}, http.StatusOK)
			call(http.MethodGet, stream, reader, nil, http.StatusForbidden)
			call(http.MethodGet, timingPath, reader, nil, http.StatusForbidden)
			call(http.MethodGet, stream+"&node=GO_TEST&attempt=1", reader, nil, http.StatusForbidden)
			call(http.MethodGet, nodeURL, reader, nil, http.StatusForbidden)
			t.Log("selected GO_TEST at attempt 1 through IAM after takeover, empty attempt 2, revoked")
			t.Log("independent node logs resumed at run cursor 1, paired at cursor 2, revoked")
		}
	}
	if installation != nil && installation.signed != nil && installation.signed.publication != nil {
		f := installation.signed.publication
		v := f.confirmed
		if v.RunID == run.ID || v.Destination.ProjectID != run.ProjectID || v.Destination.PipelineID != run.PipelineID || v.Destination.Scope != run.Scope {
			t.Fatal("unexpected publication source")
		}
		editor := login(readerName, readerPassword, "proof-edit-edition")
		base := api + "/v1/projects/" + string(run.ProjectID) + "/pipelines/" + string(run.PipelineID) + "/releases"
		call(http.MethodGet, base, editor, nil, 403)
		call(http.MethodGet, base, shipper, nil, 403)
		proof := iamv1.PolicyStatement{SID: "artifact-run", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRunRead}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(v.RunID)}}}
		grant("freight-edition-editor", exactProject("edit", iamv1.ActionDevOpsDistributionRead, iamv1.ActionDevOpsDistributionEdit), proof)
		publisher := grantTo(string(releaseUser.ID), "freight-edition-publisher", exactProject("publish", iamv1.ActionDevOpsDistributionRead, iamv1.ActionDevOpsDistributionPublish))
		f.verifyDistribution(t, api, base, editor, shipper, other, user, releaseUser, call, func() {
			grantTo(string(releaseUser.ID), "freight-edition-run", proof)
		}, func() {
			call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(publisher.ID)+":revoke", root, iamv1.RevokePolicyAttachmentRequest{ResourceVersion: publisher.ResourceVersion, RequestID: "proof-revoke-distribution"}, 200)
		})
	}
	t.Logf("real Gitea MR #%d head %.10s state %s -> list %s; detail %s (includes IAM)", view.Flow.Number, view.Flow.Head, view.Flow.CheckState, listDuration, detailDuration)
}

func currentProcessTemplate(action iamv1.Action, ref iamv1.ServiceRoleTemplateReference) bool {
	spec, ok := port.WorkloadRole(action)
	return ok && ref.ID == spec.Template && ref.Version == spec.CurrentVersion() && devopsv1.ValidateDigest("template", ref.ContentDigest) == nil
}

// A separate real-runtime gate keeps the observer-only age-out assertion
// independent. The installation has a Gitea repository read token but no
// human MATRIX credential, release authority, or working Docker engine.
func verifyRenewal(t *testing.T, ctx context.Context, live *nodeProbeProcesses, installation *poolInstallation, pool domain.PoolWorkload, policy domain.PoolPolicy, observation domain.CapacityObservation, repo *devopspostgres.ControlPlaneRepository, iamAPI, api, operator, foreign string,
	call func(string, string, string, any, int) []byte, grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment, loginAgain func() string, observer iamv1.WorkloadRoleBinding) {
	t.Helper()
	id, _ := pool.ID()
	path := func() string { return api + "/v1/source-connections/" + string(pool.Connection) }
	endpoint := func() string { return path() + "/pool-heartbeat" }
	plan := func(state string) mainline.PoolDelegationPlan {
		t.Helper()
		var plan mainline.PoolDelegationPlan
		raw := call(http.MethodGet, endpoint(), operator, nil, 200)
		if json.Unmarshal(raw, &plan) != nil || plan.Workload != id || plan.Permission != iamv1.ActionDevOpsExecutorPoolHeartbeat ||
			plan.Seconds != 60 || plan.Template.ID != "devops.executor-pool-heartbeat" || !currentProcessTemplate(plan.Permission, plan.Template) || plan.State != state ||
			plan.ObservedAt.IsZero() == (state == "CURRENT" || state == "STALE") || bytes.Contains(raw, []byte("credential")) {
			t.Fatalf("heartbeat expected %s got %s", state, plan.State)
		}
		return plan
	}
	status := func() mainline.HeartbeatStatus {
		t.Helper()
		s, e := repo.HeartbeatStatus(ctx, pool)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	first := plan("INACTIVE")
	bind := mainline.PoolDelegationCommand{Action: "BIND", Workload: id, TemplateDigest: first.Template.ContentDigest}
	call(http.MethodPost, endpoint(), operator, bind, 403)
	grant("grant-renewal", iamv1.PolicyStatement{SID: "renew", Effect: iamv1.PolicyAllow,
		Actions:   []iamv1.Action{iamv1.ActionDevOpsExecutorPoolHeartbeatBind, iamv1.ActionDevOpsExecutorPoolHeartbeatUnbind},
		Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsExecutorPool, Match: iamv1.PolicyResourceExact, ID: id}}})
	stale := bind
	stale.TemplateDigest = observer.Template.ContentDigest
	call(http.MethodPost, endpoint(), operator, stale, 409)
	call(http.MethodPost, endpoint(), foreign, bind, 409)
	call(http.MethodPost, endpoint(), operator, mainline.PoolDelegationCommand{Action: "CHECK", Workload: id, Binding: observer.ID}, 400)
	call(http.MethodPost, endpoint(), operator, mainline.PoolDelegationCommand{Action: "RESUME", Workload: id, Binding: observer.ID}, 409)
	var receipt mainline.PoolDelegationReceipt
	for range 2 {
		raw := call(http.MethodPost, endpoint(), operator, bind, 200)
		var got mainline.PoolDelegationReceipt
		if json.Unmarshal(raw, &got) != nil || got.Status != iamv1.WorkloadRoleBindingActive || got.Binding == "" || got.Binding == observer.ID ||
			got.Workload != id || got.Verification != "" || got.Observation != nil || receipt.Binding != "" && receipt.Binding != got.Binding {
			t.Fatal("heartbeat bind did not preserve single intent")
		}
		receipt = got
	}
	client, err := iamhttp.NewClient(iamhttp.Config{Endpoint: iamAPI, ServiceCredential: sourceProcessSecret(t, sourceProcessServiceSecret)})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := client.ResolveWorkloadBinding(ctx, "Bearer "+operator, iamv1.ResolveWorkloadRoleBindingRequest{Template: first.Template, Workload: observer.Workload})
	if err != nil || resolved.Binding == nil || resolved.Binding.ID != receipt.Binding || resolved.Binding.RoleID == observer.RoleID {
		t.Fatal("role separation failed", err)
	}
	role := *resolved.Binding
	for _, pair := range []struct {
		b      iamv1.WorkloadRoleBinding
		action iamv1.Action
	}{{observer, iamv1.ActionDevOpsExecutorPoolHeartbeat}, {role, iamv1.ActionDevOpsExecutorPoolDiscover}} {
		if d, e := client.AuthorizeWorkload(ctx, pair.b, pair.action); !errors.Is(e, port.ErrPermissionDenied) || d.Allowed {
			t.Fatal("mixed purpose granted", e)
		}
	}
	call(http.MethodPost, iamAPI+"/v1/auth/logout", operator, map[string]string{"requestId": "logout-for-heartbeat"}, 200)
	call(http.MethodGet, endpoint(), operator, nil, 401)
	wait := func(after time.Time) mainline.HeartbeatStatus {
		t.Helper()
		start := time.Now()
		for {
			s := status()
			if s.Binding == receipt.Binding && !s.Blocked && s.Current && s.ObservedAt.After(after) {
				t.Logf("signed renewal at %s, wait %s, generation %d", s.ObservedAt.Format(time.RFC3339Nano), time.Since(start), s.Generation)
				return s
			}
			if s.Blocked || time.Since(start) > 25*time.Second {
				t.Fatalf("renewal unavailable blocked=%t generation=%d", s.Blocked, s.Generation)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	start := time.Now()
	s := wait(observation.ObservedAt)
	// Two copies of the API use the same route and contend for the same
	// reservation while the original operator session is invalid.
	oldAPI := live.api
	api = installation.start(live)
	prior := s
	s = wait(s.ObservedAt)
	if s.Generation != prior.Generation+2 {
		t.Fatal("duplicate heartbeat across replicas")
	}
	oldAPI.crash(t)
	s = wait(s.ObservedAt)
	live.gateway.crash(t)
	time.Sleep(time.Until(s.ObservedAt.Add(46 * time.Second)))
	if stalled := status(); stalled.ObservedAt != s.ObservedAt || stalled.Current || stalled.Blocked {
		t.Fatal("unreachable gateway refreshed capacity")
	}
	live.gateway = live.startGateway()
	s = wait(s.ObservedAt)
	for time.Since(start) < 123*time.Second {
		s = wait(s.ObservedAt)
	}
	operator = loginAgain()
	if plan("CURRENT").Binding != receipt.Binding {
		t.Fatal("lost binding across restart")
	}
	// Inject the repository command produced by IAM denial. The binding
	// stays active in IAM, so every manual recovery rechecks real authority.
	var blockedAt time.Time
	checkRecoveryIntents(t, func() {
		blockedAt = time.Now()
		if e := repo.BlockHeartbeat(ctx, pool, mainline.HeartbeatClaim{Binding: role, Generation: status().Generation}); e != nil {
			t.Fatal(e)
		}
	}, func() { plan("BLOCKED") }, func(key string, code int) {
		c := mainline.PoolDelegationCommand{Action: "RESUME", Workload: id, Binding: role.ID}
		call(http.MethodPost, endpoint(), operator, processMutation{command: c, key: "recovery-" + key}, code)
	}, func() { s = wait(blockedAt) })
	policy.Version++
	policy.Paused = true
	call(http.MethodPost, path()+"/pool", operator, policy, 200)
	plan("PAUSED")
	paused := status()
	time.Sleep(time.Until(s.ObservedAt.Add(46 * time.Second)))
	if current := status(); current.Generation != paused.Generation || !current.Paused {
		t.Fatal("paused worker attempted renewal")
	}
	policy.Version++
	policy.Paused = false
	var expired mainline.Catalog
	if json.Unmarshal(call(http.MethodGet, path()+"/capacity", operator, nil, 200), &expired) != nil || expired.Online || !expired.CanVerifyResume || !expired.Policy.Paused {
		t.Fatal("missing verified resume path")
	}
	changed := policy
	changed.Parallelism = 1
	call(http.MethodPost, path()+"/pool", operator, changed, 409)
	live.gateway.crash(t)
	call(http.MethodPost, path()+"/pool", operator, policy, 503)
	plan("PAUSED")
	if current := status(); !current.Paused || current.Current {
		t.Fatal("unverified policy resumed")
	}
	live.gateway = live.startGateway()
	time.Sleep(11 * time.Second)
	call(http.MethodPost, path()+"/pool", operator, policy, 200)
	var resumed mainline.Catalog
	if json.Unmarshal(call(http.MethodGet, path()+"/capacity", operator, nil, 200), &resumed) != nil || !resumed.Online || resumed.Policy != policy || resumed.CanVerifyResume {
		t.Fatal("failed atomic resume")
	}
	t.Log("46s paused, resize and unreachable gateway denied; signed capacity and unpause committed together")
	s = wait(s.ObservedAt)
	revoke := mainline.PoolDelegationCommand{Action: "REVOKE", Workload: id, Binding: role.ID}
	// Pause the automatic replica so a test-controlled scheduler can
	// interleave revocation after a real signature, without any credential stub.
	live.api.stop()
	api = installation.plain
	time.Sleep(11 * time.Second)
	before := status()
	live.afterSignature = func() { call(http.MethodPost, endpoint(), operator, revoke, 200) }
	worker := mainline.Ledger{Delegations: client, Renewals: repo, Heartbeats: live}
	renewalErr := worker.RenewCapacity(ctx, pool)
	if live.afterSignature != nil || !(errors.Is(renewalErr, port.ErrPermissionDenied) || errors.Is(renewalErr, port.ErrUnauthenticated)) {
		t.Fatal("signature was not fenced by in-flight revocation", renewalErr)
	}
	call(http.MethodPost, endpoint(), operator, revoke, 200)
	if unbound := plan("UNCONFIGURED"); unbound.Status != "UNBOUND" {
		t.Fatal("revocation from recovery endpoint failed")
	}
	if current := status(); current.Generation != before.Generation+2 {
		t.Fatal("a revoked attempt mutated capacity")
	}
	t.Log("signed response discarded after concurrent revocation; no automatic worker on the recovery API")
	if d, e := client.AuthorizeWorkload(ctx, role, iamv1.ActionDevOpsExecutorPoolHeartbeat); e == nil || d.Allowed {
		t.Fatal("revoked renewal remained usable")
	}
	if d, e := client.AuthorizeWorkload(ctx, observer, iamv1.ActionDevOpsExecutorPoolDiscover); e != nil || !d.Allowed {
		t.Fatal("revoking renewal changed the observer", e)
	}
	if current := status(); current.Binding != "" || !current.ObservedAt.IsZero() {
		t.Fatal("local registration survived revoke")
	}
	t.Logf("reauthenticated capacity renewed without a user for %s, last generation %d; observer retained", time.Since(start), s.Generation)
}

// Keep the user, service, and second service client on real, separate IAM
// sessions. The caller logs the owner out and exercises slot takeover before
// using a fresh owner session to pause and revoke the route.
func verifyRouteDelegation(t *testing.T, ctx context.Context, iamAPI, pipelinePath, operator, foreign string, repo *devopspostgres.ControlPlaneRepository,
	call func(string, string, string, any, int) []byte, grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment,
	assignment domain.ExecutorCommand, target domain.DeliveryTarget, claim mainline.PoolDelegationPlan) func() func(string) {
	t.Helper()
	endpoint := pipelinePath + "/delivery-delegation"
	read := func(actor, state string, version uint64) mainline.RouteDelegationPlan {
		t.Helper()
		raw := call(http.MethodGet, endpoint, actor, nil, 200)
		var plan mainline.RouteDelegationPlan
		if json.Unmarshal(raw, &plan) != nil || plan.Status != state || plan.Pipeline != sourceProcessPipelineID || plan.RepositoryBinding != sourceProcessBindingID ||
			plan.Connection != sourceProcessConnectionID || plan.Executor != assignment.ExecutorID || plan.Profile != assignment.ProfileDigest ||
			plan.Revision != assignment.Revision || plan.Version != version || plan.Repository != "team/freight" || plan.Package != "" || !bytes.Contains(raw, []byte(`"package":""`)) ||
			plan.Target != target || target.Deployment == "" || plan.Seconds != 60 || plan.Permission != iamv1.ActionDevOpsRouteDiscover ||
			plan.Template.ID != "devops.delivery-route-observer" || !currentProcessTemplate(plan.Permission, plan.Template) || !strings.HasPrefix(plan.Workload, "route-") ||
			(state == "ACTIVE") != (plan.Binding != "") || bytes.Contains(raw, []byte("credential")) {
			t.Fatal("unexpected delivery plan", state, version)
		}
		return plan
	}
	plan := read(operator, "UNBOUND", 1)
	bind := mainline.RouteDelegationCommand{Action: "BIND", Version: 1, Workload: plan.Workload, TemplateDigest: plan.Template.ContentDigest}
	call(http.MethodPost, endpoint, operator, bind, 403)
	resource := iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsDeliveryRoute, ID: plan.Workload}
	grant("proof-route-reader", iamv1.PolicyStatement{SID: "route", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRouteBind, iamv1.ActionDevOpsRouteUnbind},
		Resources: []iamv1.PolicyResourceSelector{{Kind: resource.Kind, Match: iamv1.PolicyResourceExact, ID: resource.ID}}})
	call(http.MethodPost, endpoint, foreign, bind, 409)
	call(http.MethodPost, endpoint, operator, map[string]any{"action": "BIND", "expectedVersion": 1, "workloadId": plan.Workload, "templateDigest": bind.TemplateDigest, "bindingId": nil}, 400)
	bad := bind
	bad.Workload = claim.Workload
	call(http.MethodPost, endpoint, operator, bad, 400)
	bad = bind
	bad.Version++
	call(http.MethodPost, endpoint, operator, bad, 409)
	bad = bind
	bad.TemplateDigest = claim.Template.ContentDigest
	call(http.MethodPost, endpoint, operator, bad, 409)
	observe := func(actor string, command mainline.RouteDelegationCommand, paused bool) iamv1.WorkloadRoleBindingID {
		t.Helper()
		var result mainline.RouteDelegationReceipt
		raw := call(http.MethodPost, endpoint, actor, command, 200)
		if json.Unmarshal(raw, &result) != nil || result.Workload != plan.Workload || result.Status != iamv1.WorkloadRoleBindingActive || result.Binding == "" ||
			result.Binding == claim.Binding || result.Verification != "VERIFIED" || result.Observation == nil || result.Observation.Version != command.Version ||
			result.Observation.Paused != paused || result.Observation.Ready || bytes.Contains(raw, []byte("credential")) {
			t.Fatal("unverified delivery path", result.Status, result.Verification)
		}
		return result.Binding
	}
	id := observe(operator, bind, false)
	if observe(operator, bind, false) != id || read(operator, "ACTIVE", 1).Binding != id {
		t.Fatal("inconsistent delivery consent")
	}
	check := mainline.RouteDelegationCommand{Action: "CHECK", Version: 1, Workload: plan.Workload, Binding: claim.Binding}
	call(http.MethodPost, endpoint, operator, check, 409)
	check.Binding = id
	if observe(operator, check, false) != id {
		t.Fatal("check changed binding")
	}
	client, err := iamhttp.NewClient(iamhttp.Config{Endpoint: iamAPI, ServiceCredential: sourceProcessSecret(t, sourceProcessServiceSecret)})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := client.ResolveWorkloadBinding(ctx, "Bearer "+operator, iamv1.ResolveWorkloadRoleBindingRequest{Template: plan.Template, Workload: resource})
	if err != nil || resolved.Binding == nil || resolved.Binding.ID != id {
		t.Fatal("resolve delivery role", err)
	}
	binding := *resolved.Binding
	auth, err := client.Authorize(ctx, port.AuthorizationRequest{Credential: "Bearer " + operator, Action: iamv1.ActionDevOpsPipelineRead, Resource: iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: string(plan.Pipeline)}, RequestID: "route-inspection", CorrelationID: "route-acceptance"})
	if err != nil {
		t.Fatal(err)
	}
	var route domain.DeliveryRoute
	err = repo.WithinMainline(ctx, auth, func(tx mainline.Transaction, _ time.Time) error {
		var err error
		route, err = tx.DeliveryRoute(ctx)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ledger := mainline.Ledger{Delegations: client, RouteReader: repo}
	return func() func(string) {
		if _, err := client.AuthorizeWorkload(ctx, binding, iamv1.ActionDevOpsExecutorPoolDiscover); !errors.Is(err, port.ErrPermissionDenied) {
			t.Fatal("role crossed into pool", err)
		}
		changed := route
		changed.Assignment.Enrollment.Destination.Repository = "team/packing"
		if _, err := ledger.DiscoverDeliveryRoute(ctx, changed, binding); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatal("role changed destination", err)
		}
		changed = route
		changed.Assignment.Enrollment.Target.Generation++
		if _, err := ledger.DiscoverDeliveryRoute(ctx, changed, binding); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatal("role changed hosting generation", err)
		}
		if result, err := ledger.DiscoverDeliveryRoute(ctx, route, binding); err != nil || result.Version != 1 || result.Paused {
			t.Fatal("role required user session", err)
		}
		t.Log("exact delivery role verified after logout, independent of pool grants")
		return func(actor string) {
			assignment.Expected, assignment.Paused = 1, true
			call(http.MethodPost, pipelinePath+"/executor", actor, assignment, 200)
			call(http.MethodPost, endpoint, actor, check, 409)
			if _, err := ledger.DiscoverDeliveryRoute(ctx, route, binding); !errors.Is(err, mainline.ErrStale) {
				t.Fatal("stale route version was usable", err)
			}
			if current := read(actor, "ACTIVE", 2); current.Binding != id || current.Workload != plan.Workload {
				t.Fatal("pause changed route identity")
			}
			check.Version = 2
			if observe(actor, check, true) != id {
				t.Fatal("pause changed binding")
			}
			revoke := check
			revoke.Action = "REVOKE"
			for range 2 {
				raw := call(http.MethodPost, endpoint, actor, revoke, 200)
				var result mainline.RouteDelegationReceipt
				if json.Unmarshal(raw, &result) != nil || result.Binding != id || result.Status != iamv1.WorkloadRoleBindingRevoked || result.Verification != "" || result.Observation != nil {
					t.Fatal("route revoke granted access")
				}
			}
			route.Assignment.Version, route.Assignment.Command = 2, assignment
			if _, err := ledger.DiscoverDeliveryRoute(ctx, route, binding); !errors.Is(err, port.ErrPermissionDenied) {
				t.Fatal("cached observer survived revocation", err)
			}
			call(http.MethodPost, endpoint, actor, check, 409)
			bind.Version = 2
			call(http.MethodPost, endpoint, actor, bind, 409)
			read(actor, "UNBOUND", 2)
			t.Log("prior assignment refused, paused route verified, cached peer and revoked intent refused")
		}
	}
}

func awaitRouteReport(t *testing.T, ctx context.Context, repo *devopspostgres.ControlPlaneRepository, r domain.DeliveryRoute, since time.Time) {
	t.Helper()
	deadline := time.Now().Add(32 * time.Second)
	for {
		s, e := repo.RouteStatus(ctx, r)
		if e == nil && s.Binding != "" && !s.Blocked && !s.Paused && !s.WaitingPool && s.Current && s.ObservedAt.After(since) {
			t.Logf("independent signed route generation %d, latest observation after checkpoint %s", s.Generation, s.ObservedAt.Sub(since))
			return
		}
		if e != nil || s.Blocked || s.Paused || time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatalf("route renewal generation=%d blocked=%v paused=%v waiting=%v current=%v err=%v", s.Generation, s.Blocked, s.Paused, s.WaitingPool, s.Current, e)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func verifyTaskGrants(t *testing.T, path, actor, foreign string, route domain.DeliveryRoute, call func(string, string, string, any, int) []byte, grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment, family string) {
	t.Helper()
	id, _ := route.ID()
	var previous iamv1.WorkloadRoleBindingID
	type purpose struct {
		name                 string
		effect, bind, unbind iamv1.Action
	}
	roles := []purpose{
		{"claim", iamv1.ActionDevOpsRouteBuildClaim, iamv1.ActionDevOpsRouteBuildClaimBind, iamv1.ActionDevOpsRouteBuildClaimUnbind},
		{"receipt", iamv1.ActionDevOpsRouteBuildReceipt, iamv1.ActionDevOpsRouteBuildReceiptBind, iamv1.ActionDevOpsRouteBuildReceiptUnbind},
	}
	if family == "publication" {
		roles = []purpose{
			{"read", iamv1.ActionDevOpsRoutePublicationRead, iamv1.ActionDevOpsRoutePublicationReadBind, iamv1.ActionDevOpsRoutePublicationReadUnbind},
			{"write", iamv1.ActionDevOpsRoutePublicationWrite, iamv1.ActionDevOpsRoutePublicationWriteBind, iamv1.ActionDevOpsRoutePublicationWriteUnbind},
		}
	}
	for _, item := range roles {
		endpoint := path + "/delivery-" + family + "-" + item.name
		read := func(status string) mainline.RouteDelegationPlan {
			var plan mainline.RouteDelegationPlan
			raw := call(http.MethodGet, endpoint, actor, nil, 200)
			if json.Unmarshal(raw, &plan) != nil || plan.Status != status || plan.Workload != id || plan.Permission != item.effect || plan.Version != route.Assignment.Version ||
				plan.Pipeline != route.Assignment.Pipeline || !currentProcessTemplate(item.effect, plan.Template) || plan.Seconds != 60 || plan.State != "" || bytes.Contains(raw, []byte("credential")) {
				t.Fatal("unexpected task consent", family, item.name)
			}
			return plan
		}
		plan := read("UNBOUND")
		cmd := mainline.RouteDelegationCommand{Action: "BIND", Version: plan.Version, Workload: id, TemplateDigest: plan.Template.ContentDigest}
		call(http.MethodPost, endpoint, actor, cmd, 403)
		grant("proof-"+family+"-"+item.name, iamv1.PolicyStatement{SID: item.name, Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{item.bind, item.unbind}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsDeliveryRoute, Match: iamv1.PolicyResourceExact, ID: id}}})
		call(http.MethodPost, endpoint, foreign, cmd, 409)
		wrong := cmd
		wrong.Version++
		call(http.MethodPost, endpoint, actor, wrong, 409)
		for range 2 {
			var receipt mainline.RouteDelegationReceipt
			if json.Unmarshal(call(http.MethodPost, endpoint, actor, cmd, 200), &receipt) != nil || receipt.Status != iamv1.WorkloadRoleBindingActive || receipt.Workload != id || receipt.Observation != nil || receipt.Verification != "" || receipt.Binding == "" || receipt.Binding == previous || read("ACTIVE").Binding != receipt.Binding {
				t.Fatal("invalid task grant", family, item.name)
			}
		}
		bound := read("ACTIVE")
		previous = bound.Binding
		for _, action := range []string{"CHECK", "RESUME"} {
			call(http.MethodPost, endpoint, actor, mainline.RouteDelegationCommand{Action: action, Version: plan.Version, Workload: id, Binding: previous}, 400)
		}
	}
}

// The receipt can be revoked without also revoking claim, and the original
// bind retries must never restore either authority or discard signed history.
func verifyBuildRevocation(t *testing.T, path, actor string, call func(string, string, string, any, int) []byte) {
	t.Helper()
	read := func(purpose, want string) mainline.RouteDelegationPlan {
		t.Helper()
		var plan mainline.RouteDelegationPlan
		if json.Unmarshal(call(http.MethodGet, path+"/delivery-build-"+purpose, actor, nil, 200), &plan) != nil || plan.Status != want {
			t.Fatalf("expected %s %s", purpose, want)
		}
		return plan
	}
	first := read("claim", "ACTIVE")
	for _, purpose := range []string{"receipt", "claim"} {
		endpoint := path + "/delivery-build-" + purpose
		p := read(purpose, "ACTIVE")
		if purpose == "claim" && p.Binding != first.Binding {
			t.Fatal("receipt revocation changed claim")
		}
		revoke := mainline.RouteDelegationCommand{Action: "REVOKE", Version: p.Version, Workload: p.Workload, Binding: p.Binding}
		for range 2 {
			var reply mainline.RouteDelegationReceipt
			if json.Unmarshal(call(http.MethodPost, endpoint, actor, revoke, 200), &reply) != nil || reply.Binding != p.Binding || reply.Status != iamv1.WorkloadRoleBindingRevoked {
				t.Fatal("revocation not confirmed", purpose)
			}
		}
		call(http.MethodPost, endpoint, actor, mainline.RouteDelegationCommand{Action: "BIND", Version: p.Version, Workload: p.Workload, TemplateDigest: p.Template.ContentDigest}, 409)
		read(purpose, "UNBOUND")
	}
	verifyBuiltWorkbench(t, path, actor, call)
	t.Log("build roles independently revoked, original bind retries denied, unpublished evidence intact")
}

func verifyBuiltWorkbench(t *testing.T, path, actor string, call func(string, string, string, any, int) []byte) {
	t.Helper()
	var v mainline.Workbench
	if json.Unmarshal(call(http.MethodGet, path+"/delivery?view=workbench", actor, nil, 200), &v) != nil || len(v.Deliveries) != 1 || len(v.Artifacts) != 0 {
		t.Fatal("expected an unpublished build")
	}
	d := v.Deliveries[0]
	if d.Phase != domain.Built || d.Build == nil || !d.Build.Valid() || d.Artifact != nil || d.Version != 2 || d.Attempt != 1 {
		t.Fatal("build evidence unavailable")
	}
	for _, f := range v.Flows {
		if f.RunID != d.Candidate.RunID {
			continue
		}
		if f.Reason != "PUBLICATION_AUTHORIZATION_REQUIRED" || f.Stages[2].State != "SUCCEEDED" || f.Stages[3].State != "BLOCKED" || len(f.History) != 2 || f.History[0].Phase != domain.Building || f.History[1].Phase != domain.Built {
			t.Fatal("unexpected publish authority")
		}
		return
	}
	t.Fatal("missing delivery on workbench")
}

func exerciseRouteReadiness(t *testing.T, ctx context.Context, iamAPI, pipelinePath, operator, foreign string, repo *devopspostgres.ControlPlaneRepository,
	call func(string, string, string, any, int) []byte, grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment,
	pipelineID devopsv1.ResourceID, profile domain.ExecutorProfile, cmd domain.ExecutorCommand, live *nodeProbeProcesses, key ed25519.PrivateKey) (domain.DeliveryRoute, func(string)) {
	t.Helper()
	endpoint := pipelinePath + "/delivery-heartbeat"
	read := func(actor, state string, version uint64) mainline.RouteDelegationPlan {
		t.Helper()
		var plan mainline.RouteDelegationPlan
		raw := call(http.MethodGet, endpoint, actor, nil, 200)
		if json.Unmarshal(raw, &plan) != nil || plan.Version != version || plan.Pipeline != pipelineID || plan.Profile != profile.Digest() || plan.Repository != profile.Repository ||
			plan.Template.ID != "devops.delivery-route-heartbeat" || !currentProcessTemplate(plan.Permission, plan.Template) || plan.Seconds != 60 ||
			plan.Permission != iamv1.ActionDevOpsRouteHeartbeat || plan.State != state || plan.Status == "ACTIVE" != (state != "INACTIVE") ||
			(plan.Binding != "") != (plan.Status == "ACTIVE") || plan.ObservedAt.IsZero() == (state == "CURRENT" || state == "STALE") || bytes.Contains(raw, []byte("credential")) {
			t.Fatal("unexpected ready state", plan.Status, plan.State, plan.Version, state, version)
		}
		return plan
	}
	plan := read(operator, "INACTIVE", 1)
	request := mainline.RouteDelegationCommand{Action: "BIND", Version: 1, Workload: plan.Workload, TemplateDigest: plan.Template.ContentDigest}
	call(http.MethodPost, endpoint, operator, request, 403)
	grant("proof-route-readiness", iamv1.PolicyStatement{SID: "ready", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRouteHeartbeatBind, iamv1.ActionDevOpsRouteHeartbeatUnbind}, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsDeliveryRoute, Match: iamv1.PolicyResourceExact, ID: plan.Workload}}})
	call(http.MethodPost, endpoint, foreign, request, 409)
	call(http.MethodPost, pipelinePath+"/delivery-delegation", operator, request, 409)
	wrong := request
	wrong.Version++
	call(http.MethodPost, endpoint, operator, wrong, 409)
	write := func(actor string, c mainline.RouteDelegationCommand, status iamv1.WorkloadRoleBindingStatus) iamv1.WorkloadRoleBindingID {
		t.Helper()
		var receipt mainline.RouteDelegationReceipt
		raw := call(http.MethodPost, endpoint, actor, c, 200)
		if json.Unmarshal(raw, &receipt) != nil || receipt.Binding == "" || receipt.Workload != plan.Workload || receipt.Status != status || receipt.Observation != nil || receipt.Verification != "" {
			t.Fatal("invalid route acknowledgement", receipt.Status)
		}
		return receipt.Binding
	}
	binding := write(operator, request, iamv1.WorkloadRoleBindingActive)
	if write(operator, request, iamv1.WorkloadRoleBindingActive) != binding || read(operator, "WAITING_POOL", 1).Binding != binding {
		t.Fatal("changed route consent")
	}
	client, err := iamhttp.NewClient(iamhttp.Config{Endpoint: iamAPI, ServiceCredential: sourceProcessSecret(t, sourceProcessServiceSecret)})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := client.Authorize(ctx, port.AuthorizationRequest{Credential: "Bearer " + operator, Action: iamv1.ActionDevOpsPipelineRead, Resource: iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: string(plan.Pipeline)}, RequestID: "inspect-readiness", CorrelationID: "route-proof"})
	if err != nil {
		t.Fatal(err)
	}
	var route domain.DeliveryRoute
	if err := repo.WithinMainline(ctx, auth, func(tx mainline.Transaction, _ time.Time) error {
		var e error
		route, e = tx.DeliveryRoute(ctx)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	live.provisionRoute(profile, route.Assignment.Enrollment)
	change := mainline.RouteDelegationCommand{Action: "CHECK", Version: 1, Workload: plan.Workload, Binding: binding}
	call(http.MethodPost, endpoint, operator, change, 400)
	change.Action = "RESUME"
	call(http.MethodPost, endpoint, operator, change, 409)
	return route, func(actor string) {
		if !live.restartedAt.IsZero() {
			awaitRouteReport(t, ctx, repo, route, live.restartedAt)
			// Exercise the same block command as a denied decision, without
			// revoking the IAM binding. Only an authorized RESUME may rearm
			// this generation. A delayed block must lose to the new consent.
			ref := iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsDeliveryRoute, ID: plan.Workload}
			active, e := client.ResolveWorkloadBinding(ctx, "Bearer "+actor, iamv1.ResolveWorkloadRoleBindingRequest{Template: plan.Template, Workload: ref})
			if e != nil || active.Binding == nil || active.Binding.ID != binding {
				t.Fatal("missing current route authority", e)
			}
			awaitRouteReport(t, ctx, repo, route, time.Now())
			var denied mainline.RouteRenewal
			var since time.Time
			checkRecoveryIntents(t, func() {
				at, e := repo.RouteStatus(ctx, route)
				if e != nil || at.Blocked || !at.Current || at.Binding != binding {
					t.Fatal("not ready to block", e)
				}
				denied = mainline.RouteRenewal{Route: route, Binding: *active.Binding, Generation: at.Generation}
				if e = repo.BlockReadiness(ctx, denied); e != nil {
					t.Fatal(e)
				}
				if write(actor, request, iamv1.WorkloadRoleBindingActive) != binding {
					t.Fatal("replayed consent changed binding")
				}
			}, func() { read(actor, "BLOCKED", 1) }, func(key string, code int) {
				since = time.Now()
				call(http.MethodPost, endpoint, actor, processMutation{command: change, key: "recovery-" + key}, code)
			}, func() {
				if e = repo.BlockReadiness(ctx, denied); e != nil {
					t.Fatal(e)
				}
				awaitRouteReport(t, ctx, repo, route, since)
			})
			t.Log("bind replay left route blocked; authorized resume obtained a new signed report despite a stale denial")
		}
		if read(actor, "CURRENT", 1).Binding != binding {
			t.Fatal("lost readiness grant")
		}
		var current mainline.Timeline
		if json.Unmarshal(call(http.MethodGet, pipelinePath+"/delivery", actor, nil, 200), &current) != nil || current.Executor == nil || current.Executor.Online || current.Executor.Ready || !slices.Equal(current.Artifacts, live.confirmed) {
			t.Fatal("readiness changed the user path or the exact authorized artifact list")
		}
		cmd.Expected, cmd.Paused = 1, true
		call(http.MethodPost, pipelinePath+"/executor", actor, cmd, 200)
		read(actor, "PAUSED", 2)
		change.Action = "REVOKE"
		call(http.MethodPost, endpoint, actor, change, 409)
		change.Version = 2
		if write(actor, change, iamv1.WorkloadRoleBindingRevoked) != binding {
			t.Fatal("wrong revocation")
		}
		read(actor, "INACTIVE", 2)
		cmd.Expected, cmd.Paused = 2, false
		// A retired service grant cannot impersonate the original publisher.
		// A deliberately reconnected human-operated publisher must sign afresh.
		call(http.MethodPost, pipelinePath+"/executor", actor, cmd, 409)
		reconnected := domain.ExecutorHeartbeat{Profile: profile, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
		reconnected.Signature = hex.EncodeToString(ed25519.Sign(key, reconnected.SigningBytes()))
		call(http.MethodPost, strings.TrimSuffix(pipelinePath, "/pipelines/"+string(plan.Pipeline))+"/source-connections/"+string(profile.Binding.SourceConnectionID)+"/executors", actor, reconnected, 200)
		call(http.MethodPost, pipelinePath+"/executor", actor, cmd, 200)
		request.Version = 3
		call(http.MethodPost, endpoint, actor, request, 409)
		read(actor, "INACTIVE", 3)
		route.Assignment.Command, route.Assignment.Version = cmd, 3
		time.Sleep(14 * time.Second)
		status, e := repo.RouteStatus(ctx, route)
		if e != nil || status.Binding != "" || !status.ObservedAt.IsZero() {
			t.Fatal("revoked route rearmed", e)
		}
		t.Log("verified signed assignment, legacy session offline, paused and revoked path stayed inactive after resumption")
	}
}

func (u sourceProcessUsers) grantPoolRole(grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment) {
	user := u.user
	grant("proof-pool-role",
		iamv1.PolicyStatement{SID: "template", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionIAMServiceRoleTemplateList, iamv1.ActionIAMServiceLinkedRoleCreate},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceAccount, Match: iamv1.PolicyResourceExact, ID: string(user.AccountID)}}},
		iamv1.PolicyStatement{SID: "role", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionIAMServiceLinkedRoleRead, iamv1.ActionIAMRolePass},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceRole, Match: iamv1.PolicyResourceAnyInAuthority}}},
		iamv1.PolicyStatement{SID: "revoke", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionIAMWorkloadRoleBindingRevoke},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceWorkloadRoleBinding, Match: iamv1.PolicyResourceAnyInAuthority}}},
	)
}

func (u sourceProcessUsers) poolPermissions(t *testing.T, path, operator, foreign, id string, poolID devopsv1.ResourceID, grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment) (
	func(string, string, iamv1.Action, string) mainline.PoolDelegationPlan,
	func(string, string, iamv1.Action, iamv1.Action, iamv1.Action) mainline.PoolDelegationPlan) {
	t.Helper()
	call := u.call
	planFor := func(route, actor string, action iamv1.Action, state string) mainline.PoolDelegationPlan {
		t.Helper()
		var plan mainline.PoolDelegationPlan
		raw := call(http.MethodGet, path+route, actor, nil, 200)
		if json.Unmarshal(raw, &plan) != nil || plan.Status != state || plan.Workload != id || plan.Permission != action ||
			!currentProcessTemplate(action, plan.Template) || plan.Pool != poolID || plan.Seconds != 60 || (state == "ACTIVE") != (plan.Binding != "") || bytes.Contains(raw, []byte("credential")) {
			t.Fatal("unexpected task delegation plan", route, state)
		}
		return plan
	}
	bindOne := func(route, name string, action, bind, revoke iamv1.Action) mainline.PoolDelegationPlan {
		t.Helper()
		plan := planFor(route, operator, action, "UNBOUND")
		cmd := mainline.PoolDelegationCommand{Action: "BIND", Workload: id, TemplateDigest: plan.Template.ContentDigest}
		call(http.MethodPost, path+route, operator, cmd, 403)
		grant(name, iamv1.PolicyStatement{SID: "consent", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{bind, revoke},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsExecutorPool, Match: iamv1.PolicyResourceExact, ID: id}}})
		wrong := cmd
		wrong.TemplateDigest = domain.ContentDigest([]byte("wrong-template"))
		call(http.MethodPost, path+route, operator, wrong, 409)
		call(http.MethodPost, path+route, foreign, cmd, 409)
		for n := range 2 {
			var r mainline.PoolDelegationReceipt
			raw := call(http.MethodPost, path+route, operator, cmd, 200)
			if json.Unmarshal(raw, &r) != nil || r.Status != iamv1.WorkloadRoleBindingActive || r.Workload != id || r.Binding == "" ||
				r.Verification != "" || r.Observation != nil || n > 0 && plan.Binding != r.Binding || bytes.Contains(raw, []byte("credential")) {
				t.Fatal("non-idempotent or overly broad task grant", route)
			}
			plan.Binding = r.Binding
		}
		if action != iamv1.ActionDevOpsExecutorPoolHeartbeat {
			for _, invalid := range []string{"CHECK", "RESUME"} {
				call(http.MethodPost, path+route, operator, mainline.PoolDelegationCommand{Action: invalid, Workload: id, Binding: plan.Binding}, 400)
			}
		}
		active := planFor(route, operator, action, "ACTIVE")
		if active.Binding != plan.Binding || active.Template != plan.Template {
			t.Fatal("missing or substituted binding")
		}
		return active
	}
	return planFor, bindOne
}

func (u sourceProcessUsers) assignSource(t *testing.T, path, pipelinePath, operator string, registration domain.Registration, key ed25519.PrivateKey) (domain.ExecutorProfile, domain.ExecutorCommand) {
	t.Helper()
	call := u.call
	var profile domain.ExecutorProfile
	if json.Unmarshal(call(http.MethodPost, path+"/register", operator, registration, 200), &profile) != nil || profile.Validate(sourcev1.ManagedRepository) != nil {
		t.Fatal("register pooled executor")
	}
	heartbeat := domain.ExecutorHeartbeat{Profile: profile, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
	heartbeat.Signature = hex.EncodeToString(ed25519.Sign(key, heartbeat.SigningBytes()))
	call(http.MethodPost, path+"/executors", operator, heartbeat, 200)
	var pipeline devopsv1.Pipeline
	if json.Unmarshal(call(http.MethodGet, pipelinePath, operator, nil, 200), &pipeline) != nil || pipeline.ActiveRevision == nil {
		t.Fatal("load pipeline")
	}
	cmd := domain.ExecutorCommand{ExecutorID: profile.ID, ProfileDigest: profile.Digest(), Revision: pipeline.ActiveRevision.ContentDigest, Deploy: registration.Target.Deployment != ""}
	call(http.MethodPost, pipelinePath+"/executor", operator, cmd, 200)
	return profile, cmd
}

func (u sourceProcessUsers) verifySourceProcessPool(t *testing.T, ctx context.Context, iamAPI, api, foreign string, repo *devopspostgres.ControlPlaneRepository,
	grant func(string, ...iamv1.PolicyStatement) iamv1.PolicyAttachment, installation *poolInstallation, additional ...devopsv1.RepositoryBindingSpec) {
	t.Helper()
	user, call := u.user, u.call
	// The tenant operator manages this single connection. The bootstrap user
	// only provisions IAM policies and never acts as the executor owner.
	grant("proof-pool-operator",
		iamv1.PolicyStatement{SID: "connection", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsSourceConnectionRead, iamv1.ActionDevOpsSourceConnectionUpdate},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceSourceConnection, Match: iamv1.PolicyResourceExact, ID: string(sourceProcessConnectionID)}}},
		iamv1.PolicyStatement{SID: "repository", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRepositoryBindingRead},
			Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceRepositoryBinding, Match: iamv1.PolicyResourceExact, ID: string(sourceProcessBindingID)}}},
	)
	operator := u.login(u.readerName, u.readerPassword, "proof-operator")
	loginAgain := func() string { return u.login(u.readerName, u.readerPassword, "proof-login-for-unbind") }
	path := api + "/v1/source-connections/" + string(sourceProcessConnectionID)
	delegation := path + "/pool-delegation"
	var connection devopsv1.SourceConnection
	var source devopsv1.RepositoryBinding
	if json.Unmarshal(call(http.MethodGet, path, operator, nil, 200), &connection) != nil ||
		json.Unmarshal(call(http.MethodGet, api+"/v1/repository-bindings/"+string(sourceProcessBindingID), operator, nil, 200), &source) != nil {
		t.Fatal("load real Gitea binding")
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	observation := domain.CapacityObservation{Capacity: domain.Capacity{Scope: source.Metadata.Scope, Connection: sourceProcessConnectionID, PublicKey: hex.EncodeToString(public),
		Source: connection.Spec, RegistryPin: domain.ContentDigest(public), Repositories: []devopsv1.RepositoryBindingSpec{source.Spec}}}
	catalog := append(observation.Capacity.Repositories, additional...)
	slices.SortFunc(catalog, func(a, b devopsv1.RepositoryBindingSpec) int {
		return strings.Compare(a.RepositoryPath, b.RepositoryPath)
	})
	observation.Capacity.Repositories = catalog
	policy := domain.PoolPolicy{ID: "checkout-build", Parallelism: 2, Version: 1}
	owner := user.ID
	pool := domain.PoolWorkload{Tenant: sourceProcessTenantID, Connection: sourceProcessConnectionID, Owner: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: string(owner)}, Pool: policy.ID, Signer: observation.Capacity.PublicKey}
	var live *nodeProbeProcesses
	if installation != nil && installation.signed != nil && installation.signed.socket == "" {
		observation.Capacity.Hosting = true
		installation.signed.prepare(t, &observation.Capacity, &policy)
	} else if installation != nil {
		live = startPoolNodes(t, ctx, pool, key, &observation.Capacity, &policy, installation)
		api = installation.start(live)
		path = api + "/v1/source-connections/" + string(sourceProcessConnectionID)
		delegation = path + "/pool-delegation"
	}
	advertise := func() {
		t.Helper()
		observation.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
		observation.Signature = hex.EncodeToString(ed25519.Sign(key, observation.SigningBytes()))
		if err := observation.Verify(time.Now(), sourcev1.ManagedRepository); err != nil {
			t.Fatal("invalid pool capacity", err)
		}
		call(http.MethodPost, path+"/capacity", operator, observation, 200)
	}
	advertise()
	call(http.MethodPost, path+"/pool", operator, policy, 200)
	call(http.MethodGet, delegation, operator, nil, 403)
	u.grantPoolRole(grant)
	if installation != nil && installation.signed != nil {
		g := installation.signed
		id, err := pool.ID()
		if err != nil {
			t.Fatal(err)
		}
		planFor, bindOne := u.poolPermissions(t, path, operator, foreign, id, pool.Pool, grant)
		claim := bindOne("/pool-claim", "proof-slot-claim", iamv1.ActionDevOpsExecutorPoolClaim, iamv1.ActionDevOpsExecutorPoolClaimBind, iamv1.ActionDevOpsExecutorPoolClaimUnbind)
		receipt := bindOne("/pool-receipt", "proof-slot-receipt", iamv1.ActionDevOpsExecutorPoolReceipt, iamv1.ActionDevOpsExecutorPoolReceiptBind, iamv1.ActionDevOpsExecutorPoolReceiptUnbind)
		if claim.Binding == receipt.Binding {
			t.Fatal("purposes share a binding")
		}
		unbind := mainline.PoolDelegationCommand{Action: "REVOKE", Workload: id, Binding: claim.Binding}
		call(http.MethodPost, path+"/pool-receipt", operator, unbind, 409)
		permissions := []iamv1.PolicyStatement{
			{SID: "assign", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsPipelineActivate},
				Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(sourceProcessPipelineID)}}},
		}
		if g.run.ID != "" {
			permissions = append(permissions, iamv1.PolicyStatement{SID: "cancel", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsRunCancel, iamv1.ActionDevOpsRunRead},
				Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipelineRun, Match: iamv1.PolicyResourceExact, ID: string(g.run.ID)}}})
		}
		grant("proof-mr-slot", permissions...)
		// Setting up both IAM delegations can outlast a capacity observation.
		// Report again under the same signer before admitting a new executor.
		if live != nil {
			t.Logf("capacity age after task grants %s", time.Since(observation.ObservedAt))
			advertise()
		}
		registration := domain.Registration{PoolID: policy.ID, PoolVersion: policy.Version, CapacityDigest: observation.Capacity.Digest(), Executor: "freight-slot", RepositoryID: source.Spec.ExternalRepositoryID, Authorized: true, Repository: "team/freight"}
		if live == nil {
			// The assignment references a component. No hosting operation is granted.
			registration.Target = domain.DeliveryTarget{Application: "checkout", Deployment: "freight-canary", Component: "freight", Generation: 2, Version: 3}
		}
		pipelinePath := api + "/v1/pipelines/" + string(sourceProcessPipelineID)
		profile, cmd := u.assignSource(t, path, pipelinePath, operator, registration, key)
		var afterLogout func() func(string)
		if live == nil {
			afterLogout = verifyRouteDelegation(t, ctx, iamAPI, pipelinePath, operator, foreign, repo, call, grant, cmd, registration.Target, claim)
			// This fixture has no heartbeat worker. Sign after IAM setup so
			// the full 30s lease can expire inside the 45s capacity window.
			// Both claims must still pass the live checks after logout.
			advertise()
		}
		var signedPath domain.DeliveryRoute
		var endReadiness func(string)
		var renewal mainline.PoolDelegationPlan
		if live != nil {
			signedPath, endReadiness = exerciseRouteReadiness(t, ctx, iamAPI, pipelinePath, operator, foreign, repo, call, grant, sourceProcessPipelineID, profile, cmd, live, key)
			if g.delivery {
				verifyTaskGrants(t, pipelinePath, operator, foreign, signedPath, call, grant, "build")
			}
			renewal = bindOne("/pool-heartbeat", "proof-slot-renewal", iamv1.ActionDevOpsExecutorPoolHeartbeat, iamv1.ActionDevOpsExecutorPoolHeartbeatBind, iamv1.ActionDevOpsExecutorPoolHeartbeatUnbind)
			if renewal.Binding == claim.Binding || renewal.Binding == receipt.Binding {
				t.Fatal("capacity and task purposes share a role")
			}
		}
		delay := 2 * time.Minute
		if g.idle {
			var activity iamv1.SessionActivity
			raw := call(http.MethodPost, iamAPI+"/v1/auth/sessions/current:touch", operator, nil, 200)
			if json.Unmarshal(raw, &activity) != nil || iamv1.ValidateSessionActivity(activity) != nil || activity.UserID != user.ID || activity.AccountID != user.AccountID ||
				activity.IdleExpiresAt.Sub(activity.LastActivityAt) != 30*time.Minute || !activity.AbsoluteExpiresAt.After(activity.IdleExpiresAt) {
				t.Fatal("expected distinct default idle and absolute deadlines")
			}
			delay = activity.IdleExpiresAt.Sub(activity.LastActivityAt)
			t.Logf("final foreground activity, IAM idle window %s", delay)
		} else {
			call(http.MethodPost, iamAPI+"/v1/auth/logout", operator, map[string]string{"requestId": "slot-owner-exit"}, 200)
			call(http.MethodGet, pipelinePath, operator, nil, 401)
		}
		if live != nil {
			// Neither the test nor the agent refreshes a login. Monitor only
			// committed pool observations across multiple 60s service sessions.
			start := time.Now()
			var worker *executionProcessChild
			if g.compete == nil {
				// The idle-session gate must finish the first check inside
				// the original deadline, before the developer's next commit.
				worker = g.launchWorker()
				g.build(live, worker, true)
			}
			var last time.Time
			for {
				current, e := repo.HeartbeatStatus(ctx, pool)
				if e != nil || current.Binding != renewal.Binding || current.Blocked || time.Since(start) > delay+45*time.Second ||
					(!last.IsZero() && (!current.Current || current.ObservedAt.Before(last) || current.ObservedAt.Sub(last) > 45*time.Second)) {
					t.Fatalf("signed renewal unavailable: generation %d, blocked=%t err=%v", current.Generation, current.Blocked, e)
				}
				if current.ObservedAt.After(start.Add(delay)) && current.Current {
					t.Logf("signed generation %d after %s without foreground activity", current.Generation, time.Since(start))
					break
				}
				if current.ObservedAt.After(start) {
					last = current.ObservedAt
				}
				time.Sleep(time.Second)
			}
			awaitRouteReport(t, ctx, repo, signedPath, start.Add(delay))
			call(http.MethodGet, pipelinePath, operator, nil, 401)
			if g.compete != nil {
				// Both workers start only after the signed pool and route
				// have renewed without an interactive session.
				// This is the API process that accepts signed runner observations.
				g.readLiveGraph = func(id devopsv1.ResourceID) {
					u.checkTenantPreview(t, ctx, api, foreign, id)
				}
				g.compete(live)
			} else {
				g.build(live, worker, false)
			}
			if g.delivery {
				actor := loginAgain()
				verifyBuiltWorkbench(t, pipelinePath, actor, call)
				verifyBuildRevocation(t, pipelinePath, actor, call)
				if g.publication != nil {
					live.confirmed = []domain.ArtifactVersion{g.publication.exercise(t, ctx, live.root, signedPath, pipelinePath, actor, foreign, call, grant)}
				}
				endReadiness(actor)
				return
			}
			endReadiness(loginAgain())
			return
		}
		finishRoute := afterLogout()
		runPath := api + "/v1/runs/" + string(g.run.ID)
		var actor string
		g.takeover(t, ctx, policy, func() func() devopsv1.PipelineRun {
			actor = loginAgain()
			call(http.MethodPost, runPath+"/cancel", actor, processMutation{key: runPath + "/cancel", version: g.run.Status.ResourceVersion}, 200)
			return func() devopsv1.PipelineRun {
				var run devopsv1.PipelineRun
				if json.Unmarshal(call(http.MethodGet, runPath, actor, nil, 200), &run) != nil || run.ID != g.run.ID || run.InputDigest != g.run.InputDigest {
					t.Fatal("changed input")
				}
				return run
			}
		}, func() {
			call(http.MethodPost, path+"/pool-claim", actor, unbind, 200)
			planFor("/pool-claim", actor, iamv1.ActionDevOpsExecutorPoolClaim, "UNBOUND")
			if planFor("/pool-receipt", actor, iamv1.ActionDevOpsExecutorPoolReceipt, "ACTIVE").Binding != receipt.Binding {
				t.Fatal("revoking claim revoked receipt")
			}
		})
		// Inspect through the tenant route after the second runner has
		// confirmed cancellation and replayed its own receipt.
		timingPath := api + "/v1/projects/" + string(g.run.ProjectID) + "/changes/" + string(g.run.ID) + "/timing?pipelineId=" + string(g.run.PipelineID)
		raw := call(http.MethodGet, timingPath, actor, nil, http.StatusOK)
		var check domain.CheckTiming
		if err := json.Unmarshal(raw, &check); err != nil || check.CheckState != devopsv1.PipelineRunCancelled ||
			check.RunID != g.run.ID || check.InputDigest != g.run.InputDigest || bytes.Contains(raw, []byte("runnerProof")) ||
			bytes.Contains(raw, []byte("executorId")) || bytes.Contains(raw, []byte("commandId")) {
			t.Fatal("unexpected check evidence after signed takeover")
		}
		assertVerificationResult(t, check, "CANCELLED", "CANCELLED", "NOT_RUN")
		finishRoute(actor)
		// The previous grant was revoked in flight. Give the graph the same
		// pool but require a new exact authorization, then sign out again.
		operator = actor
		bindAgain := mainline.PoolDelegationCommand{Action: "BIND", Workload: id, TemplateDigest: claim.Template.ContentDigest}
		call(http.MethodPost, path+"/pool-claim", actor, bindAgain, 409)
		call(http.MethodPost, path+"/pool-claim", actor, processMutation{command: bindAgain, key: "recovery-new-graph-claim"}, 200)
		if rebound := planFor("/pool-claim", actor, iamv1.ActionDevOpsExecutorPoolClaim, "ACTIVE"); rebound.Binding == claim.Binding {
			t.Fatal("graph reused a revoked claim")
		}
		advertise()
		call(http.MethodPost, iamAPI+"/v1/auth/logout", actor, map[string]string{"requestId": "graph-owner-exit"}, 200)
		return
	}
	var plan mainline.PoolDelegationPlan
	id, err := pool.ID()
	if err != nil || json.Unmarshal(call(http.MethodGet, delegation, operator, nil, 200), &plan) != nil || plan.Pool != pool.Pool || plan.Workload != id ||
		plan.Status != "UNBOUND" || plan.Binding != "" || plan.Seconds != 60 || plan.Permission != iamv1.ActionDevOpsExecutorPoolDiscover || !currentProcessTemplate(plan.Permission, plan.Template) {
		t.Fatal("mismatched consent plan", err)
	}
	bind := mainline.PoolDelegationCommand{Action: "BIND", Workload: id, TemplateDigest: plan.Template.ContentDigest}
	for _, invalid := range []map[string]any{
		{"action": "BIND", "workloadId": id, "templateDigest": bind.TemplateDigest, "bindingId": nil},
		{"action": "BIND", "workloadId": id, "templateDigest": bind.TemplateDigest, "subject": "another-user"},
		{"action": "BIND", "workloadId": "pool-foreign", "templateDigest": bind.TemplateDigest},
		{"action": "REVOKE", "workloadId": id, "bindingId": "wrb-short"},
		{"action": "REVOKE", "workloadId": id, "templateDigest": bind.TemplateDigest},
	} {
		call(http.MethodPost, delegation, operator, invalid, 400)
	}
	call(http.MethodPost, delegation, operator, bind, 403)
	grant("grant-specific-pool", iamv1.PolicyStatement{
		SID: "consent", Effect: iamv1.PolicyAllow, Actions: []iamv1.Action{iamv1.ActionDevOpsExecutorPoolRoleBind, iamv1.ActionDevOpsExecutorPoolRoleUnbind},
		Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourceDevOpsExecutorPool, Match: iamv1.PolicyResourceExact, ID: id}},
	})
	stale := bind
	stale.TemplateDigest = domain.ContentDigest([]byte("other-template"))
	call(http.MethodPost, delegation, operator, stale, 409)
	call(http.MethodPost, delegation, foreign, bind, 409)
	// The caller may see an aggregate but never the selected IDs, challenge
	// or signed evidence. An installation without a probe keeps its contract.
	checkNodeVisibility := func(raw []byte, o *mainline.PoolObservation) {
		t.Helper()
		if bytes.Contains(raw, []byte(devopsv1.PoolRunnerPrefix(pool.Tenant))) || bytes.Contains(raw, []byte(`"nodeIds"`)) ||
			bytes.Contains(raw, []byte(`"nonce"`)) || bytes.Contains(raw, []byte(`"signature"`)) {
			t.Fatal("private observation data exposed")
		}
		if live == nil {
			if o.Nodes != nil || bytes.Contains(raw, []byte(`"nodes"`)) {
				t.Fatal("unconfigured probe exposed a node result")
			}
			return
		}
		n := o.Nodes
		if n == nil || n.Status != "VERIFIED" || n.Selected != 2 || n.Connected == nil || *n.Connected > 1 || n.ObservedAt.IsZero() {
			t.Fatal("missing connection evidence")
		}
	}
	var receipt mainline.PoolDelegationReceipt
	for attempt := range 2 {
		raw := call(http.MethodPost, delegation, operator, bind, 200)
		var result mainline.PoolDelegationReceipt
		if json.Unmarshal(raw, &result) != nil || result.Verification != "VERIFIED" || result.Status != iamv1.WorkloadRoleBindingActive ||
			result.Workload != id || result.Observation == nil || result.Observation.Pool != pool.Pool || result.Observation.Parallelism != 2 ||
			attempt > 0 && receipt.Binding != result.Binding || bytes.Contains(raw, []byte("credential")) || bytes.Contains(raw, []byte(source.Spec.RepositoryPath)) {
			t.Fatalf("observation failed or returned private data: %s", result.Verification)
		}
		checkNodeVisibility(raw, result.Observation)
		receipt = result
	}
	var saved mainline.PoolDelegationPlan
	rawPlan := call(http.MethodGet, delegation, operator, nil, 200)
	if json.Unmarshal(rawPlan, &saved) != nil || saved.Status != "ACTIVE" || saved.Binding != receipt.Binding || saved.Workload != id || saved.Template != plan.Template ||
		bytes.Contains(rawPlan, []byte("credential")) || bytes.Contains(rawPlan, []byte("accountId")) || bytes.Contains(rawPlan, []byte("roleId")) {
		t.Fatal("lost binding could not be recovered narrowly")
	}
	probe := mainline.PoolDelegationCommand{Action: "CHECK", Workload: id, Binding: saved.Binding}
	var checked mainline.PoolDelegationReceipt
	checkedRaw := call(http.MethodPost, delegation, operator, probe, 200)
	if json.Unmarshal(checkedRaw, &checked) != nil || checked.Verification != "VERIFIED" || checked.Binding != saved.Binding || checked.Observation == nil || checked.Observation.Pool != saved.Pool {
		t.Fatal("wrong verification")
	}
	checkNodeVisibility(checkedRaw, checked.Observation)
	staleProbe := probe
	staleProbe.Binding = "wrb-" + iamv1.WorkloadRoleBindingID(strings.Repeat("a", 64))
	call(http.MethodPost, delegation, operator, staleProbe, 409)
	call(http.MethodPost, delegation, foreign, probe, 409)
	// Even after binding, the operator cannot enumerate service roles.
	// A fresh service client can only recover the exact matching grant.
	call(http.MethodGet, iamAPI+"/v1/service-linked-roles", operator, nil, http.StatusForbidden)
	resolver, err := iamhttp.NewClient(iamhttp.Config{Endpoint: iamAPI, ServiceCredential: sourceProcessSecret(t, sourceProcessServiceSecret)})
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := resolver.ResolveWorkloadBinding(ctx, "Bearer "+operator, iamv1.ResolveWorkloadRoleBindingRequest{
		Template: plan.Template, Workload: iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsExecutorPool, ID: id},
	})
	if err != nil || resolution.Binding == nil || resolution.Binding.ID != receipt.Binding || resolution.AccountID != user.AccountID {
		t.Fatal("binding unavailable without directory access", err)
	}
	binding := *resolution.Binding
	if live != nil && live.heartbeats != "" {
		verifyRenewal(t, ctx, live, installation, pool, policy, observation, repo, iamAPI, api, operator, foreign, call, grant, loginAgain, binding)
		return
	}
	call(http.MethodPost, iamAPI+"/v1/auth/logout", operator, map[string]string{"requestId": "logout-pool-owner"}, 200)
	call(http.MethodGet, delegation, operator, nil, 401)
	// Interrupt only this observer's authorization after IAM issues a session.
	// The next observation must fetch fresh authority rather than cached capacity.
	target, err := url.Parse(iamAPI)
	if err != nil {
		t.Fatal("invalid IAM endpoint")
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	var interrupt atomic.Bool
	var sessions, decisions atomic.Int32
	fault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/internal/service-role-sessions":
			sessions.Add(1)
		case "/v1/authorize":
			decisions.Add(1)
		}
		if r.URL.Path == "/v1/authorize" && interrupt.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	defer fault.Close()
	client, err := iamhttp.NewClient(iamhttp.Config{Endpoint: fault.URL, ServiceCredential: sourceProcessSecret(t, sourceProcessServiceSecret)})
	if err != nil {
		t.Fatal(err)
	}
	ledger := mainline.Ledger{Delegations: client, PoolReader: repo}
	if live != nil {
		ledger.NodeReports = live
	}
	// Observe from the same service process for longer than two real IAM
	// session lifetimes. This gate is restricted to the dedicated Gitea and
	// IAM process scenario. The capacity record must age even as IAM renews.
	t.Run("natural pool session rotation", func(t *testing.T) {
		pollAt := []int{0, 1, 2, 10, 20, 30, 40, 50, 57, 62, 72, 82, 92, 100, 107, 115, 122}
		start := time.Now()
		var elapsed time.Duration
		for _, sec := range pollAt {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Until(start.Add(time.Duration(sec) * time.Second))):
			}
			if live != nil {
				live.advance(t, ctx, sec)
			}
			tick := time.Now()
			observation, err := ledger.DiscoverPool(ctx, pool, binding)
			duration := time.Since(tick)
			elapsed += duration
			if err != nil || observation.Pool != pool.Pool || observation.Version != 1 || observation.Paused || observation.Parallelism != 2 || sec >= 50 && observation.Online {
				t.Fatalf("pool state at %ds after logout, online=%t error=%v", sec, observation.Online, err)
			}
			if live != nil {
				live.verify(t, sec, observation)
			}
			t.Logf("pool poll %ds, issued=%d decisions=%d duration=%s", sec, sessions.Load(), decisions.Load(), duration)
		}
		t.Logf("pool after logout: %d polls, %d sessions, %d decisions, active total %s", len(pollAt), sessions.Load(), decisions.Load(), elapsed)
		if sessions.Load() != 3 {
			t.Fatalf("expected the initial session and two automatic rotations, got %d", sessions.Load())
		}
		expected := len(pollAt)
		if live != nil {
			expected *= 2
		}
		if int(decisions.Load()) != expected {
			t.Fatal("unexpected number of IAM authorizations", decisions.Load(), expected)
		}
	})
	started := time.Now()
	status, err := ledger.DiscoverPool(ctx, pool, binding)
	if err != nil || status.Pool != pool.Pool || status.Version != 1 || status.Paused || status.Parallelism != 2 {
		t.Fatal("service discovery after logout", err)
	}
	t.Logf("pool observation after logout %s", time.Since(started))
	beforeFailure := sessions.Load()
	interrupt.Store(true)
	if unavailable, err := ledger.DiscoverPool(ctx, pool, binding); !errors.Is(err, port.ErrAuthorizationUnavailable) || interrupt.Load() || unavailable != (mainline.PoolObservation{}) {
		t.Fatal("lost IAM decision was treated as a grant")
	}
	retryAt := time.Now()
	if restored, err := ledger.DiscoverPool(ctx, pool, binding); err != nil || restored.Pool != pool.Pool || restored.Version != status.Version {
		t.Fatal("fresh discovery did not recover after IAM was restored", err)
	}
	if sessions.Load() != beforeFailure+1 {
		t.Fatal("recovery did not obtain fresh authority")
	}
	t.Logf("pool observation after IAM restored %s", time.Since(retryAt))
	replacement, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*domain.PoolWorkload){
		func(p *domain.PoolWorkload) { p.Tenant = "tenant-proof-other" }, func(p *domain.PoolWorkload) { p.Owner.ID = "other" },
		func(p *domain.PoolWorkload) { p.Connection = "other" }, func(p *domain.PoolWorkload) { p.Pool = "other" },
		func(p *domain.PoolWorkload) { p.Signer = hex.EncodeToString(replacement) },
	} {
		changed := pool
		mutate(&changed)
		if _, err := ledger.DiscoverPool(ctx, changed, binding); !errors.Is(err, domain.ErrPublicationDenied) {
			t.Fatal("discovery crossed pool boundary", err)
		}
	}
	operator = loginAgain()
	unbind := mainline.PoolDelegationCommand{Action: "REVOKE", Workload: id, Binding: receipt.Binding}
	revoke := func() {
		var revoked mainline.PoolDelegationReceipt
		if json.Unmarshal(call(http.MethodPost, delegation, operator, unbind, 200), &revoked) != nil || revoked.Status != iamv1.WorkloadRoleBindingRevoked ||
			revoked.Observation != nil || revoked.Binding != receipt.Binding {
			t.Fatal("revoke was not terminal")
		}
	}
	if live != nil {
		duringRead := func(update func(), want error) {
			t.Helper()
			live.afterReport = func(q domain.NodeChallenge, r domain.NodeReport) {
				if r.Verify(pool, q, time.Now()) != nil || r.Connected != 1 {
					t.Fatal("expected signed live report before update")
				}
				update()
			}
			result, e := ledger.DiscoverPool(ctx, pool, binding)
			if live.afterReport != nil || !errors.Is(e, want) || result != (mainline.PoolObservation{}) {
				t.Fatal("in-flight update was not fenced", e)
			}
		}
		duringRead(func() {
			policy.Paused = true
			policy.Version++
			call(http.MethodPost, path+"/pool", operator, policy, 200)
		}, mainline.ErrStale)
		if fresh, e := ledger.DiscoverPool(ctx, pool, binding); e != nil || fresh.Version != policy.Version || !fresh.Paused || fresh.Nodes == nil || fresh.Nodes.Status != "VERIFIED" {
			t.Fatal("changed pool not reloaded", e)
		}
		duringRead(revoke, port.ErrPermissionDenied)
		t.Log("signed observations fenced by in-flight policy change and IAM revocation")
	} else {
		revoke()
	}
	revoke()
	call(http.MethodPost, delegation, operator, probe, 409)
	var cleared mainline.PoolDelegationPlan
	if json.Unmarshal(call(http.MethodGet, delegation, operator, nil, 200), &cleared) != nil || cleared.Status != "UNBOUND" || cleared.Binding != "" || cleared.Workload != id {
		t.Fatal("revoked binding visible as active")
	}
	if result, err := ledger.DiscoverPool(ctx, pool, binding); !errors.Is(err, port.ErrPermissionDenied) || result != (mainline.PoolObservation{}) {
		t.Fatal("discovery after revoke", err)
	}
}

type sourceProcessRepository struct {
	owner         string
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}

type sourceProcessChange struct {
	TrialAncestor string
	Number        uint64
	HeadCommit    string
	BaseCommit    string
}

type sourceProcessToken struct {
	value string
}

type sourceProcessProviderCalls struct {
	uploadPacks        atomic.Int64
	statusCreates      atomic.Int64
	statusReads        atomic.Int64
	dropStatusResponse atomic.Bool
}

func assertCleanSourceProcessDatabase(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
) {
	t.Helper()
	assertCleanExecutionProcessDatabase(t, ctx, admin)
	var clean bool
	err := admin.QueryRow(ctx, `SELECT
		to_regnamespace('iam') IS NULL
		AND to_regnamespace('audit') IS NULL
		AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN (
				'matrix_iam_api_login', 'matrix_iam_worker_login',
				'matrix_audit_runtime_login'
			)
		)`).Scan(&clean)
	if err != nil || !clean {
		t.Fatal("joined source process database is not clean")
	}
}

func sourceProcessSecret(t *testing.T, value string) iamv1.Secret {
	t.Helper()
	secret, err := iamv1.NewSecret(value)
	if err != nil {
		t.Fatal("create source process secret")
	}
	return secret
}

func sourceProcessBootstrap(t *testing.T) iamv1.BootstrapDocument {
	t.Helper()
	service := func(
		purpose iamv1.ServicePurpose,
		principalID iamv1.PrincipalID,
		credential string,
	) iamv1.BootstrapServiceCredential {
		return iamv1.BootstrapServiceCredential{
			Purpose: purpose, PrincipalID: principalID,
			Credential: sourceProcessSecret(t, credential),
		}
	}
	return iamv1.BootstrapDocument{
		APIVersion: iamv1.APIVersion, Kind: "IAMBootstrap",
		InstallationID: sourceProcessInstallationID,
		Organization: iamv1.InitialOrganization{
			ID:          iamv1.AccountID(sourceProcessTenantID),
			DisplayName: "Source Process Organization",
		},
		Administrator: iamv1.InitialAdministrator{
			ID: "principal-source-process-admin", LoginName: "source.admin",
			DisplayName: "Source Process Administrator",
			Password:    sourceProcessSecret(t, sourceProcessAdminPassword),
		},
		Services: []iamv1.BootstrapServiceCredential{
			service(iamv1.ServiceIAM, "service-iam", sourceProcessIAMSecret),
			service(iamv1.ServicePlatform, "service-platform", sourceProcessPlatformSecret),
			service(iamv1.ServicePaaS, "service-paas", sourceProcessPaaSSecret),
			service(iamv1.ServiceAudit, "service-audit", sourceProcessAuditSecret),
			service(
				iamv1.ServiceInstallationVerifier,
				"service-verifier",
				sourceProcessVerifierSecret,
			),
		},
	}
}

func enrollSourceProcessDevOpsService(
	t *testing.T,
	ctx context.Context,
	adminDSN string,
	iamAPIDSN string,
	iamWorkerDSN string,
) {
	t.Helper()
	bindings := []iammigration.ReleaseServiceBinding{
		{Purpose: iamv1.ServicePlatform, Credential: sourceProcessSecret(t, sourceProcessPlatformSecret)},
		{Purpose: iamv1.ServiceDevOps, Credential: sourceProcessSecret(t, sourceProcessServiceSecret)},
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if err := iammigration.ApplyForInstallation(
			ctx, adminDSN, iamAPIDSN, iamWorkerDSN,
			sourceProcessInstallationID, bindings,
		); err != nil {
			t.Fatalf("enroll source process DevOps service attempt %d: %v", attempt, err)
		}
	}
	if err := iammigration.VerifyInstalledForInstallation(
		ctx, adminDSN, iamAPIDSN, iamWorkerDSN,
		sourceProcessInstallationID, bindings,
	); err != nil {
		t.Fatalf("verify source process DevOps service: %v", err)
	}
}

func assertSourceProcessDevOpsIdentity(
	t *testing.T,
	ctx context.Context,
	iamEndpoint string,
	credential string,
) {
	t.Helper()
	request, err := http.NewRequestWithContext(
		ctx, http.MethodGet, iamEndpoint+"/v1/service-identity", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+credential)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("read physical IAM DevOps identity: %v", err)
	}
	defer response.Body.Close()
	var identity iamv1.ServiceIdentity
	if response.StatusCode != http.StatusOK ||
		!strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") ||
		iamv1.DecodeRequest(response.Body, &identity) != nil ||
		iamv1.ValidateServiceIdentity(identity) != nil ||
		identity.AccountID != iamv1.AccountID(sourceProcessTenantID) ||
		identity.PrincipalID != "service-devops" || identity.Purpose != iamv1.ServiceDevOps {
		t.Fatalf("physical IAM DevOps identity status=%d identity=%#v", response.StatusCode, identity)
	}

	// An authenticated service may still be incompatible with the selected
	// IAM release. Exercise the same endpoint used by product readiness.
	check := func(token string, ref iamv1.AuthorizationProfileReference, want int) {
		t.Helper()
		body, err := json.Marshal(ref)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, iamEndpoint+"/v1/internal/service-identity:verify-profile", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil || res.StatusCode != want {
			t.Fatalf("verify product profile: status %d want %d", res.StatusCode, want)
		}
		if want == http.StatusOK {
			var verified iamv1.ServiceIdentity
			if iamv1.DecodeRequest(bytes.NewReader(raw), &verified) != nil || verified != identity {
				t.Fatal("wrong profile identity")
			}
		} else if bytes.Contains(raw, []byte(identity.PrincipalID)) || bytes.Contains(raw, []byte(ref.ContentDigest)) {
			t.Fatal("profile mismatch disclosed identity or reference")
		}
	}
	reference := func(p iamv1.AuthorizationProfile) iamv1.AuthorizationProfileReference {
		t.Helper()
		_, digest, err := iamv1.CanonicalizeAuthorizationProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		return iamv1.AuthorizationProfileReference{Product: p.Product, Revision: p.Revision, ContentDigest: digest}
	}
	current, _ := iamv1.LookupAuthorizationProfile(iamv1.ProductDevOps)
	ref := reference(current)
	check(credential, ref, http.StatusOK)
	check(sourceProcessPaaSSecret, ref, http.StatusUnprocessableEntity)
	wrong := ref
	wrong.ContentDigest = domain.ContentDigest([]byte("other contract"))
	check(credential, wrong, http.StatusUnprocessableEntity)
	var archived bool
	for _, p := range iamv1.HistoricalAuthorizationProfiles() {
		if p.Product == ref.Product && p.Revision+1 == ref.Revision {
			archived = true
			check(credential, reference(p), http.StatusUnprocessableEntity)
		}
	}
	if !archived {
		t.Fatal("missing preceding DevOps contract")
	}
}

func postSourceProcessWebhook(
	t *testing.T,
	ctx context.Context,
	endpoint, deliveryID string,
	body []byte,
	signature string,
	wantStatus int,
) string {
	t.Helper()
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, endpoint, bytes.NewReader(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Gitea-Event", "pull_request")
	request.Header.Set("X-Gitea-Delivery", deliveryID)
	request.Header.Set("X-Gitea-Signature", signature)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	result, err := client.Do(request)
	if err != nil {
		t.Fatalf("invoke physical DevOps source ingress: %v", err)
	}
	defer result.Body.Close()
	document, err := io.ReadAll(io.LimitReader(result.Body, 64*1024+1))
	if err != nil || len(document) > 64*1024 {
		t.Fatalf("read physical DevOps source ingress response: %v", err)
	}
	requestID := result.Header.Get("Matrix-Request-ID")
	if devopsv1.ValidateID("requestId", requestID) != nil {
		t.Fatal("physical DevOps source ingress omitted its request identity")
	}
	if result.StatusCode != wantStatus {
		t.Fatalf(
			"physical DevOps source ingress status=%d want=%d body=%s",
			result.StatusCode, wantStatus, document,
		)
	}
	if wantStatus == http.StatusNoContent {
		if len(document) != 0 || result.Header.Get("Content-Type") != "" {
			t.Fatalf("physical DevOps source ingress success envelope is not empty")
		}
		return requestID
	}
	var problem devopsv1.Problem
	if result.Header.Get("Content-Type") != "application/problem+json" ||
		json.Unmarshal(document, &problem) != nil || devopsv1.ValidateProblem(problem) != nil {
		t.Fatalf("physical DevOps source ingress problem=%s", document)
	}
	wantCode := map[int]devopsv1.ErrorCode{
		http.StatusUnauthorized:       devopsv1.ErrorUnauthenticated,
		http.StatusConflict:           devopsv1.ErrorConflict,
		http.StatusPreconditionFailed: devopsv1.ErrorPreconditionFailed,
	}[wantStatus]
	if wantCode == "" || problem.Status != wantStatus || problem.Code != wantCode || problem.TraceID != requestID {
		t.Fatalf("source ingress HTTP %d: got %s, want %s, trace matches=%t", wantStatus, problem.Code, wantCode, problem.TraceID == requestID)
	}
	return requestID
}

func readSourceProcessRun(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	tenant devopsv1.TenantID,
) devopsv1.PipelineRun {
	t.Helper()
	var document []byte
	var count int
	if err := admin.QueryRow(
		ctx,
		`SELECT document, count(*) OVER ()
		   FROM delivery.pipeline_runs
		  WHERE tenant_id = $1
		  ORDER BY id
		  LIMIT 1`,
		tenant,
	).Scan(&document, &count); err != nil || count != 1 {
		t.Fatalf("read physical DevOps admitted run count=%d err=%v", count, err)
	}
	var run devopsv1.PipelineRun
	if json.Unmarshal(document, &run) != nil || devopsv1.ValidatePipelineRun(run) != nil {
		t.Fatalf("physical DevOps admitted run=%s", document)
	}
	return run
}

func requireSourceProcessUpstream(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil || parsed == nil {
		t.Fatalf("%s must be one canonical loopback HTTP origin", sourceProcessGiteaUpstreamEnvironment)
	}
	address := net.ParseIP(parsed.Hostname())
	if parsed.Scheme != "http" || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Port() == "" ||
		address == nil || !address.IsLoopback() || parsed.String() != value {
		t.Fatalf("%s must be one canonical loopback HTTP origin", sourceProcessGiteaUpstreamEnvironment)
	}
	return parsed
}

func requireSourceProcessEndpoint(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil || parsed == nil {
		t.Fatalf("%s must be one canonical loopback HTTPS origin", sourceProcessGiteaEndpointEnvironment)
	}
	address := net.ParseIP(parsed.Hostname())
	if parsed.Scheme != "https" || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Port() == "" ||
		address == nil || !address.IsLoopback() || parsed.String() != value {
		t.Fatalf("%s must be one canonical loopback HTTPS origin", sourceProcessGiteaEndpointEnvironment)
	}
	return parsed
}

func newSourceProcessProvider(
	t *testing.T,
	upstream *url.URL,
	endpoint *url.URL, managedHost string,
) (string, *httptest.Server, *sourceProcessProviderCalls) {
	t.Helper()
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	originalDirector := proxy.Director
	calls := &sourceProcessProviderCalls{}
	proxy.Director = func(request *http.Request) {
		incomingHost := request.Host
		originalDirector(request)
		request.Header.Set("X-Forwarded-Host", incomingHost)
		request.Header.Set("X-Forwarded-Proto", "https")
	}
	statusCreate := func(r *http.Request) bool {
		return r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/statuses/")
	}
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.StatusCode == http.StatusCreated && statusCreate(r.Request) && calls.dropStatusResponse.Swap(false) {
			// Gitea has committed the status. Terminate this exchange without
			// forwarding its headers or synthesizing a provider rejection.
			_ = r.Body.Close()
			panic(http.ErrAbortHandler)
		}
		return nil
	}
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/git-upload-pack") {
			calls.uploadPacks.Add(1)
		}
		if statusCreate(request) {
			defer calls.statusCreates.Add(1)
		}
		if request.Method == http.MethodGet && strings.Contains(request.URL.Path, "/statuses/") {
			defer calls.statusReads.Add(1)
		}
		proxy.ServeHTTP(response, request)
	})
	server := httptest.NewUnstartedServer(handler)
	if err := server.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", endpoint.Host)
	if err != nil {
		t.Fatalf("listen on source process provider endpoint: %v", err)
	}
	if managedHost != "" {
		// The installed source has two addresses. Both listeners terminate
		// on the same ephemeral leaf. Its digest-derived private DNS alias
		// is provisioned on the isolated fixture network, not by the app.
		dir := os.Getenv("MATRIX_DEVOPS_HEARTBEAT_PROCESS_TEST_TLS")
		if managedHost == "127.0.0.2" {
			dir = os.Getenv("MATRIX_DEVOPS_HEARTBEAT_PROCESS_TEST_SECOND_TLS")
		}
		if dir == "" {
			t.Fatal("provide the disposable managed source TLS directory")
		}
		cert, e := tls.LoadX509KeyPair(dir+"/tls.crt", dir+"/tls.key")
		if e != nil {
			t.Fatal(e)
		}
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		private, e := net.Listen("tcp", net.JoinHostPort(managedHost, "13306"))
		if e != nil {
			t.Fatal(e)
		}
		internal := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second}
		t.Cleanup(func() { _ = internal.Close() })
		go func() { _ = internal.Serve(tls.NewListener(private, server.TLS.Clone())) }()
	}
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	if server.URL != endpoint.String() {
		t.Fatalf("source process provider endpoint=%q want=%q", server.URL, endpoint)
	}
	if managedHost != "" {
		n, _ := strconv.Atoi(endpoint.Port())
		alias, e := sourcetrust.ManagedOrigin(n, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), time.Now().UTC())
		if e != nil {
			t.Fatal("use a managed Gitea HTTPS test endpoint on 127.0.0.1:20000-39999", e)
		}
		private, e := url.Parse(alias)
		if e != nil {
			t.Fatal(e)
		}
		ips, e := net.LookupIP(private.Hostname())
		if e != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP(managedHost)) {
			t.Fatal("map the managed test source alias to its loopback address in the disposable network", private.Hostname())
		}
		return alias, server, calls
	}
	return server.URL, server, calls
}

type sourceProcessAuditProxy struct {
	server         *httptest.Server
	upstream       string
	client         *http.Client
	firstCommitted chan auditv1.EventID
	mutex          sync.Mutex
	blocked        bool
	posts          int
	accepted       int
	duplicates     int
	failure        string
}

type sourceProcessAuditProxySnapshot struct {
	posts      int
	accepted   int
	duplicates int
	failure    string
}

func newSourceProcessAuditProxy(
	t *testing.T,
	upstream string,
) *sourceProcessAuditProxy {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	proxy := &sourceProcessAuditProxy{
		upstream: upstream,
		client: &http.Client{
			Transport: transport,
		},
		firstCommitted: make(chan auditv1.EventID, 1),
	}
	proxy.server = httptest.NewServer(http.HandlerFunc(proxy.serveHTTP))
	t.Cleanup(func() {
		proxy.server.Close()
		transport.CloseIdleConnections()
	})
	return proxy
}

func (proxy *sourceProcessAuditProxy) serveHTTP(
	response http.ResponseWriter,
	request *http.Request,
) {
	target := proxy.upstream + request.URL.RequestURI()
	forward, err := http.NewRequestWithContext(
		request.Context(), request.Method, target, request.Body,
	)
	if err != nil {
		proxy.recordFailure("Audit recovery proxy could not create its upstream request")
		http.Error(response, "unavailable", http.StatusServiceUnavailable)
		return
	}
	forward.Header = request.Header.Clone()
	upstreamResponse, err := proxy.client.Do(forward)
	if err != nil {
		proxy.recordFailure("Audit recovery proxy could not reach the physical Audit service")
		http.Error(response, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer upstreamResponse.Body.Close()
	document, err := io.ReadAll(io.LimitReader(upstreamResponse.Body, 2*1024*1024+1))
	if err != nil || len(document) > 2*1024*1024 {
		proxy.recordFailure("Audit recovery proxy received an invalid upstream response")
		http.Error(response, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer clear(document)

	block := false
	var eventID auditv1.EventID
	if request.Method == http.MethodPost && request.URL.Path == "/v1/events" &&
		request.URL.RawQuery == "" {
		var result auditv1.IngestionResult
		if auditv1.DecodeRequest(bytes.NewReader(document), &result) != nil ||
			auditv1.ValidateIngestionResult(result) != nil ||
			result.Record.Source != auditv1.SourceDevOps {
			proxy.recordFailure("physical Audit returned an invalid ingestion receipt")
		} else {
			eventID = result.Record.Event.EventID
			proxy.mutex.Lock()
			proxy.posts++
			switch {
			case upstreamResponse.StatusCode == http.StatusCreated &&
				result.Outcome == auditv1.IngestionAccepted:
				proxy.accepted++
				if !proxy.blocked {
					proxy.blocked = true
					block = true
				}
			case upstreamResponse.StatusCode == http.StatusOK &&
				result.Outcome == auditv1.IngestionDuplicate:
				proxy.duplicates++
			default:
				if proxy.failure == "" {
					proxy.failure = "physical Audit returned an unexpected ingestion outcome"
				}
			}
			proxy.mutex.Unlock()
		}
	}
	if block {
		select {
		case proxy.firstCommitted <- eventID:
		default:
		}
		<-request.Context().Done()
		return
	}
	for name, values := range upstreamResponse.Header {
		for _, value := range values {
			response.Header().Add(name, value)
		}
	}
	response.WriteHeader(upstreamResponse.StatusCode)
	_, _ = response.Write(document)
}

func (proxy *sourceProcessAuditProxy) recordFailure(value string) {
	proxy.mutex.Lock()
	defer proxy.mutex.Unlock()
	if proxy.failure == "" {
		proxy.failure = value
	}
}

func (proxy *sourceProcessAuditProxy) snapshot() sourceProcessAuditProxySnapshot {
	proxy.mutex.Lock()
	defer proxy.mutex.Unlock()
	return sourceProcessAuditProxySnapshot{
		posts: proxy.posts, accepted: proxy.accepted,
		duplicates: proxy.duplicates, failure: proxy.failure,
	}
}

func provisionSourceProcessRepository(
	t *testing.T,
	upstream *url.URL,
	owner string,
) sourceProcessRepository {
	t.Helper()
	return provisionNamedSourceProcessRepository(t, upstream, owner, "source-process-"+strconv.FormatInt(time.Now().UnixNano(), 36))
}

func provisionNamedSourceProcessRepository(t *testing.T, upstream *url.URL, owner, name string) sourceProcessRepository {
	t.Helper()
	var version struct {
		Version string `json:"version"`
	}
	sourceProcessFixtureRequestAs(
		t, upstream, owner, http.MethodGet, "/api/v1/version", nil, http.StatusOK, &version,
	)
	if version.Version != gitea.SupportedVersion {
		t.Fatalf("source process Gitea version=%q want=%q", version.Version, gitea.SupportedVersion)
	}
	var repository sourceProcessRepository
	sourceProcessFixtureRequestAs(
		t, upstream, owner, http.MethodPost, "/api/v1/user/repos",
		map[string]any{
			"name": name, "private": true, "auto_init": true, "default_branch": "main",
		},
		http.StatusCreated, &repository,
	)
	if repository.ID < 1 || repository.FullName != owner+"/"+name ||
		repository.DefaultBranch != "main" {
		t.Fatalf("source process Gitea repository=%#v", repository)
	}
	t.Cleanup(func() {
		sourceProcessFixtureRequestAs(
			t, upstream, owner, http.MethodDelete,
			"/api/v1/repos/"+owner+"/"+name,
			nil, http.StatusNoContent, nil,
		)
	})
	repository.owner = owner
	return repository
}

const sourceProcessFreight = `package processgate

func QuoteFreight(subtotalCents int) int {
	if subtotalCents >= 5000 {
		return 0
	}
	return 650
}
`

func checkoutProgram(freight string) string {
	return strings.Replace(freight, "package processgate", "package main\n\nimport (\n \"fmt\"\n \"os\"\n \"strconv\"\n)", 1) + `
func main(){
 if len(os.Args)!=2{os.Exit(2)}
 cents,err:=strconv.Atoi(os.Args[1])
 if err!=nil||cents<0{os.Exit(2)}
 fmt.Println(QuoteFreight(cents))
}
`
}

const sourceProcessFreightTest = `package processgate

import "testing"

func TestCheckoutFreight(t *testing.T) {
	for _, c := range []struct{ subtotal, fee int }{{4999, 650}, {5000, 0}, {5001, 0}} {
		if got := QuoteFreight(c.subtotal); got != c.fee {
			t.Fatalf("subtotal %d: fee %d, want %d", c.subtotal, got, c.fee)
		}
	}
}
`

func provisionSourceProcessChange(
	t *testing.T,
	upstream *url.URL,
	repository sourceProcessRepository, freight string, trial bool,
) sourceProcessChange {
	t.Helper()
	prefix := "/api/v1/repos/" + repository.FullName
	asPackage := func(content string) string {
		if strings.HasPrefix(freight, "package main") {
			return strings.Replace(content, "package processgate", "package main", 1)
		}
		return content
	}
	for _, file := range []struct {
		path    string
		content string
	}{
		{
			path: "calc.go",
			content: `package processgate

func Add(left, right int) int { return left + right }
`,
		},
		{
			path: "calc_test.go",
			content: `package processgate

import (
	"testing"
	"time"
)

func TestRestartBoundary(t *testing.T) {
	time.Sleep(8 * time.Second)
	if Add(19, 23) != 42 {
		t.Fatal("unexpected sum")
	}
}
`,
		},
		{
			path: "go.mod",
			content: `module example.invalid/matrixprocessgate

go 1.26.0
`,
		},
	} {
		sourceProcessFixtureRequestAs(
			t, upstream, repository.owner, http.MethodPost, prefix+"/contents/"+file.path,
			map[string]any{
				"branch":  "main",
				"content": base64.StdEncoding.EncodeToString([]byte(asPackage(file.content))),
				"message": "add " + file.path + " fixture",
			},
			http.StatusCreated, nil,
		)
	}
	var base struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	sourceProcessFixtureRequestAs(
		t, upstream, repository.owner, http.MethodGet, prefix+"/branches/main", nil, http.StatusOK, &base,
	)
	if !sourceProcessSHA1(base.Commit.ID) {
		t.Fatal("source process base commit is invalid")
	}
	var ancestor string
	if trial {
		// Only main provides the rate. Testing the MR head by itself cannot compile.
		freight = strings.Replace(freight, "return 650", "return standardFreight", 1)
		ancestor = base.Commit.ID
	}
	sourceProcessFixtureRequestAs(
		t, upstream, repository.owner, http.MethodPost, prefix+"/contents/freight.go",
		map[string]any{
			"branch": "main", "new_branch": "feature/source-process",
			"content": base64.StdEncoding.EncodeToString([]byte(freight)),
			"message": "waive checkout freight at 5000 cents",
		},
		http.StatusCreated, nil,
	)
	sourceProcessFixtureRequestAs(
		t, upstream, repository.owner, http.MethodPost, prefix+"/contents/freight_test.go",
		map[string]any{
			"branch":  "feature/source-process",
			"content": base64.StdEncoding.EncodeToString([]byte(asPackage(sourceProcessFreightTest))),
			"message": "check both sides of the free shipping threshold",
		}, http.StatusCreated, nil,
	)
	if trial {
		// Go flushes test results package by package. Complete freight while
		// the same invocation is still waiting for the warehouse package.
		sourceProcessFixtureRequestAs(t, upstream, repository.owner, http.MethodPost, prefix+"/contents/warehouse/reservation_test.go", map[string]any{
			"branch": "main", "message": "Check warehouse reservation delay", "content": base64.StdEncoding.EncodeToString([]byte(`package warehouse

import (
    "testing"
    "time"
)

func TestReservationWindow(t *testing.T) { time.Sleep(20*time.Second) }
`)),
		}, http.StatusCreated, nil)
		sourceProcessFixtureRequestAs(t, upstream, repository.owner, http.MethodPost, prefix+"/contents/rate.go", map[string]any{
			"branch": "main", "message": "Set the standard shipping rate", "content": base64.StdEncoding.EncodeToString([]byte("package processgate\nconst standardFreight = 650\n")),
		}, http.StatusCreated, nil)
		sourceProcessFixtureRequestAs(t, upstream, repository.owner, http.MethodGet, prefix+"/branches/main", nil, http.StatusOK, &base)
		if !sourceProcessSHA1(base.Commit.ID) || base.Commit.ID == ancestor {
			t.Fatal("target did not advance")
		}
	}
	var pull struct {
		Number int64 `json:"number"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	sourceProcessFixtureRequestAs(
		t, upstream, repository.owner, http.MethodPost, prefix+"/pulls",
		map[string]any{
			"base": "main", "head": "feature/source-process", "title": "Waive freight for orders of at least 5000 cents",
		},
		http.StatusCreated, &pull,
	)
	if pull.Number < 1 || uint64(pull.Number) > devopsv1.MaximumContractInteger ||
		!sourceProcessSHA1(pull.Head.SHA) || pull.Base.SHA != base.Commit.ID {
		t.Fatalf("source process Gitea pull=%#v", pull)
	}
	return sourceProcessChange{
		TrialAncestor: ancestor,
		Number:        uint64(pull.Number), HeadCommit: pull.Head.SHA, BaseCommit: pull.Base.SHA,
	}
}

// Only the owner of the disposable fixture creates a Git tag. A name collision
// and a subsequent move must not retarget the already issued MATRIX release.
func moveFreightTag(t *testing.T, upstream *url.URL, repo sourceProcessRepository, tag, released, rejected string) {
	t.Helper()
	if !sourceProcessSHA1(released) || !sourceProcessSHA1(rejected) || released == rejected || !domain.ValidReleaseTag(tag) {
		t.Fatal("invalid source tag fixture")
	}
	path := "/api/v1/repos/" + repo.FullName + "/tags"
	create := func(commit string) {
		t.Helper()
		sourceProcessFixtureRequest(t, upstream, http.MethodPost, path, map[string]string{"tag_name": tag, "target": commit}, http.StatusCreated, nil)
		var got struct {
			Name   string
			Commit struct{ SHA string }
		}
		sourceProcessFixtureRequest(t, upstream, http.MethodGet, path+"/"+tag, nil, http.StatusOK, &got)
		if got.Name != tag || got.Commit.SHA != commit {
			t.Fatal("unverified Gitea tag")
		}
	}
	create(released)
	sourceProcessFixtureRequest(t, upstream, http.MethodDelete, path+"/"+tag, nil, http.StatusNoContent, nil)
	create(rejected)
	t.Logf("moved independent Git tag %s from %.10s to rejected head %.10s", tag, released, rejected)
}

// The delivery gate observes the correction, protected merge and push through
// the same Gitea subscription and branch filter as a registered repository.
func installFreightHook(t *testing.T, upstream *url.URL, repo sourceProcessRepository, hook, secret string, events ...string) {
	t.Helper()
	sourceProcessFixtureRequestAs(t, upstream, repo.owner, http.MethodPost, "/api/v1/repos/"+repo.FullName+"/hooks", map[string]any{
		"type": "gitea", "active": true, "branch_filter": "main", "events": events,
		"config": map[string]string{"url": hook, "content_type": "json", "secret": secret},
	}, http.StatusCreated, nil)
}

func waitForCorrectedFreight(t *testing.T, ctx context.Context, admin *pgx.Conn, prior devopsv1.PipelineRun, head sourceProcessChange) devopsv1.ResourceID {
	t.Helper()
	start := time.Now()
	for {
		var id devopsv1.ResourceID
		var count int
		var commit string
		err := admin.QueryRow(ctx, `SELECT id,count(*) OVER(),document#>>'{input,change,headCommit}' FROM delivery.pipeline_runs WHERE tenant_id=$1 AND id<>$2`, prior.Scope.TenantID, prior.ID).Scan(&id, &count, &commit)
		if err == nil && count == 1 && commit == head.HeadCommit {
			t.Logf("corrected MR #%d %.10s observed once in %s", head.Number, commit, time.Since(start))
			return id
		}
		if !errors.Is(err, pgx.ErrNoRows) || time.Since(start) > 20*time.Second {
			t.Fatalf("expected one new run for corrected MR, got %d: %v", count, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Real independent Gitea review, protected two-parent merge and native
// push/closed deliveries. Unlike the MR redelivery exercises this does
// not construct any event, signature, candidate or result in the test.
func mergeReviewedFreight(t *testing.T, ctx context.Context, upstream *url.URL, repo sourceProcessRepository, head sourceProcessChange) string {
	t.Helper()
	prefix := "/api/v1/repos/" + repo.FullName
	call := func(method, path string, body any, code int, out any) {
		sourceProcessFixtureRequest(t, upstream, method, prefix+path, body, code, out)
	}
	call(http.MethodPut, "/collaborators/matrix_reviewer", map[string]string{"permission": "write"}, 204, nil)
	call(http.MethodPost, "/branch_protections", map[string]any{"rule_name": "main", "enable_push": false, "required_approvals": 1, "dismiss_stale_approvals": true}, 201, nil)
	pull := "/pulls/" + strconv.FormatUint(head.Number, 10)
	call(http.MethodPost, pull+"/reviews", map[string]any{"event": "APPROVED", "body": "Checked both sides of the freight threshold", "commit_id": head.HeadCommit}, 200, nil)
	var pr struct {
		Merged bool   `json:"merged"`
		Merge  string `json:"merge_commit_sha"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	data, _ := json.Marshal(map[string]string{"Do": "merge", "head_commit_id": head.HeadCommit})
	for range 15 {
		call(http.MethodGet, pull, nil, 200, &pr)
		if pr.Merged || pr.Head.SHA != head.HeadCommit {
			t.Fatal("refused changed MR head")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream.String()+prefix+pull+"/merge", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth(sourceProcessFixtureUsername, sourceProcessFixturePassword)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var info struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&info)
		res.Body.Close()
		if res.StatusCode == 200 || res.StatusCode == 204 {
			break
		}
		if res.StatusCode != 405 || info.Message != "Please try again later" {
			t.Fatalf("protected merge status %d", res.StatusCode)
		}
		time.Sleep(time.Second)
	}
	call(http.MethodGet, pull, nil, 200, &pr)
	if !pr.Merged || !sourceProcessSHA1(pr.Merge) || pr.Head.SHA != head.HeadCommit {
		t.Fatal("merge head not confirmed")
	}
	return pr.Merge
}

func awaitMainlineBuild(t *testing.T, ctx context.Context, admin *pgx.Conn, run devopsv1.PipelineRun, commit string, live *nodeProbeProcesses) {
	t.Helper()
	start := time.Now()
	var first time.Time
	var task string
	for {
		var events, n, artifacts int
		err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM delivery.mainline_events WHERE commit_id=$1),
 (SELECT count(*) FROM delivery.mainline_history),(SELECT count(*) FROM delivery.artifact_versions)`, commit).Scan(&events, &n, &artifacts)
		if err != nil || artifacts != 0 || n > 2 || events > 2 || time.Since(start) > 110*time.Second {
			t.Fatalf("mainline evidence: %d events, %d transitions, %d artifacts, err=%v", events, n, artifacts, err)
		}
		if n > 0 && first.IsZero() {
			first = time.Now()
			if events != 2 {
				t.Fatal("unmatched native deliveries")
			}
			t.Logf("matching push and merge %.10s, first lease after %s", commit, time.Since(start))
		}
		if n == 2 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	var doc []byte
	var matches, sessions int
	if err := admin.QueryRow(ctx, `SELECT count(*),count(DISTINCT d.document#>>'{subject,roleSession,sessionId}')
 FROM delivery.mainline_history h JOIN iam.authorization_decisions d ON h.tenant_id=d.tenant_id AND h.decision_id=d.id
 WHERE h.run_id=$1 AND d.allowed AND d.document->>'requestId'=h.request_id
 AND ((h.version=1 AND h.phase='BUILDING' AND d.action_name='devops.delivery-route.build.claim') OR
 (h.version=2 AND h.phase='BUILT' AND d.action_name='devops.delivery-route.build.receipt'))`, run.ID).Scan(&matches, &sessions); err != nil || matches != 2 || sessions != 2 {
		t.Fatalf("two independent lease decisions required, got %d/%d: %v", matches, sessions, err)
	}
	if err := admin.QueryRow(ctx, `SELECT document,receipt#>>'{change,buildTask}' FROM delivery.mainline_history WHERE run_id=$1 AND version=2`, run.ID).Scan(&doc, &task); err != nil {
		t.Fatal(err)
	}
	var d domain.Delivery
	if json.Unmarshal(doc, &d) != nil || d.Candidate.Commit != commit || d.Candidate.Input != run.InputDigest || d.Candidate.RunID != run.ID || d.Build == nil || !d.Build.Valid() || d.Artifact != nil || !d.LeaseUntil.IsZero() || devopsv1.ValidateDigest("task", task) != nil {
		t.Fatal("incomplete build receipt")
	}
	file := filepath.Join(live.root, "build-"+task[7:]+".bin")
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("invalid staged executable")
	}
	raw, err := os.ReadFile(file)
	if err != nil || domain.ContentDigest(raw) != d.Build.BinaryDigest {
		t.Fatal("retained executable differs")
	}
	clear(raw)
	t.Logf("signed mainline build %d bytes in %s, total %s, no publication", info.Size(), time.Since(first), time.Since(start))
}

func correctFreightThreshold(t *testing.T, upstream *url.URL, repo sourceProcessRepository, previous sourceProcessChange, delivery bool) sourceProcessChange {
	freight := sourceProcessFreight
	if delivery {
		freight = checkoutProgram(freight)
	}
	if previous.TrialAncestor != "" {
		freight = strings.Replace(freight, "return 650", "return standardFreight", 1)
	}
	t.Helper()
	prefix := "/api/v1/repos/" + repo.FullName
	path := prefix + "/contents/freight.go"
	const branch = "feature/source-process"
	var file struct {
		SHA string `json:"sha"`
	}
	sourceProcessFixtureRequest(t, upstream, http.MethodGet, path+"?ref="+url.QueryEscape(branch), nil, http.StatusOK, &file)
	if !sourceProcessSHA1(file.SHA) {
		t.Fatal("invalid freight blob")
	}
	var updated struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	sourceProcessFixtureRequest(t, upstream, http.MethodPut, path, map[string]any{
		"branch": branch, "sha": file.SHA, "message": "Include orders at exactly 5000 cents in free shipping",
		"content": base64.StdEncoding.EncodeToString([]byte(freight)),
	}, http.StatusOK, &updated)
	if !sourceProcessSHA1(updated.Commit.SHA) || updated.Commit.SHA == previous.HeadCommit {
		t.Fatal("expected a new commit on the same branch")
	}
	var pull struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	sourceProcessFixtureRequest(t, upstream, http.MethodGet, prefix+"/pulls/"+strconv.FormatUint(previous.Number, 10), nil, http.StatusOK, &pull)
	if pull.Head.SHA != updated.Commit.SHA || pull.Base.SHA != previous.BaseCommit {
		t.Fatal("MR did not advance to the repair commit")
	}
	previous.HeadCommit = pull.Head.SHA
	return previous
}

func provisionSourceProcessToken(
	t *testing.T,
	upstream *url.URL,
	owner, prefix string,
	scopes []string,
) sourceProcessToken {
	t.Helper()
	name := prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var document struct {
		Name string `json:"name"`
		SHA1 string `json:"sha1"`
	}
	sourceProcessFixtureRequestAs(
		t, upstream, owner, http.MethodPost,
		"/api/v1/users/"+owner+"/tokens",
		map[string]any{"name": name, "scopes": scopes}, http.StatusCreated, &document,
	)
	if document.Name != name || len(document.SHA1) < 32 || len(document.SHA1) > 256 {
		t.Fatal("source process Gitea token response is invalid")
	}
	t.Cleanup(func() {
		sourceProcessFixtureRequestAs(
			t, upstream, owner, http.MethodDelete,
			"/api/v1/users/"+owner+"/tokens/"+url.PathEscape(name),
			nil, http.StatusNoContent, nil,
		)
	})
	return sourceProcessToken{value: document.SHA1}
}

func sourceProcessFixtureRequest(
	t *testing.T,
	upstream *url.URL,
	method string,
	requestPath string,
	body any,
	wantStatus int,
	target any,
) {
	t.Helper()
	sourceProcessFixtureRequestAs(t, upstream, sourceProcessFixtureUsername, method, requestPath, body, wantStatus, target)
}
func sourceProcessFixtureRequestAs(t *testing.T, upstream *url.URL, user, method, requestPath string, body any, wantStatus int, target any) {
	t.Helper()
	pass := sourceProcessFixturePassword
	switch user {
	case sourceProcessFixtureUsername:
	case peerSourceOwner:
		pass = os.Getenv("MATRIX_DEVOPS_GRAPH_ROTATION_PEER_PASSWORD")
		if pass == "" {
			t.Fatal("separate private Gitea account required for peer tenant")
		}
	default:
		t.Fatal("unrecognized test repository owner")
	}
	if strings.HasSuffix(requestPath, "/reviews") && method == http.MethodPost {
		user, pass = "matrix_reviewer", os.Getenv("MATRIX_DEVOPS_DELIVERY_TEST_REVIEW_PASSWORD")
		if pass == "" {
			t.Fatal("an independent Gitea reviewer is required")
		}
	}
	var content []byte
	var err error
	if body != nil {
		content, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer clear(content)
	request, err := http.NewRequest(
		method, strings.TrimSuffix(upstream.String(), "/")+requestPath, bytes.NewReader(content),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(
		"Authorization", "Basic "+base64.StdEncoding.EncodeToString(
			[]byte(user+":"+pass),
		),
	)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("call source process Gitea fixture: %v", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil || len(responseBody) > 64*1024 || response.StatusCode != wantStatus {
		clear(responseBody)
		t.Fatalf("source process Gitea fixture status=%d want=%d", response.StatusCode, wantStatus)
	}
	defer clear(responseBody)
	if target != nil && json.Unmarshal(responseBody, target) != nil {
		t.Fatal("decode source process Gitea fixture response")
	}
}

func sourceProcessSHA1(value string) bool {
	if len(value) != 40 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

func writeSourceProcessTrust(t *testing.T, scope devopsv1.ResourceScope, endpoint string, provider *httptest.Server, trustRoot string) {
	t.Helper()
	trustDirectoryName, err := sourcetrust.DirectoryName(scope, endpoint)
	if err != nil {
		t.Fatalf("derive source process trust directory: %v", err)
	}
	trustDirectory := makeExecutionProcessDirectory(
		t, trustRoot, trustDirectoryName, 0o700,
	)
	trustBundle, err := sourcetrust.EndpointBundle(endpoint,
		pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: provider.Certificate().Raw,
		}),
		time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("canonicalize source process provider root: %v", err)
	}
	writeExecutionProcessFile(
		t, trustDirectory, sourcetrust.BundleFilename, trustBundle, 0o600,
	)
	clear(trustBundle)
}

func writeSourceProcessAccess(t *testing.T, scope devopsv1.ResourceScope, webhookRoot, fetchRoot, reportRoot, name, webhook, fetch, report string) {
	t.Helper()
	writeSourceProcessCredential(
		t, webhookRoot, sourcecredential.PurposeWebhook, scope,
		devopsv1.ResourceID(name+"-webhook"), webhook,
	)
	writeSourceProcessCredential(
		t, fetchRoot, sourcecredential.PurposeFetch, scope,
		devopsv1.ResourceID(name+"-fetch"), fetch,
	)
	writeSourceProcessCredential(
		t, reportRoot, sourcecredential.PurposeReport, scope,
		devopsv1.ResourceID(name+"-report"), report,
	)
}

func configurePeerSource(t *testing.T, ctx context.Context, upstream *url.URL, provider *httptest.Server, endpoint string, configuration *pipelineconfiguration.Usecase, observer *executionProcessChild, trustRoot, webhookRoot, fetchRoot, reportRoot string) (sourceProcessRepository, string) {
	t.Helper()
	scope := devopsv1.ResourceScope{TenantID: peerTenant}
	writeSourceProcessTrust(t, scope, endpoint, provider, trustRoot)
	repo := provisionSourceProcessRepository(t, upstream, peerSourceOwner)
	fetch := provisionSourceProcessToken(t, upstream, repo.owner, "peer-fetch", []string{"read:repository", "read:user"})
	report := provisionSourceProcessToken(t, upstream, repo.owner, "peer-report", []string{"write:repository", "read:user"})
	webhook := rand.Text() + rand.Text()
	writeSourceProcessAccess(t, scope, webhookRoot, fetchRoot, reportRoot, "source-process", webhook, fetch.value, report.value)
	configureSourceProcess(t, ctx, configuration, peerTenant, endpoint, repo)
	waitSourceProcessConfigurationReady(t, ctx, configuration, peerTenant, sourceProcessConnectionID, sourceProcessBindingID, observer)
	return repo, webhook
}

func writeSourceProcessCredential(
	t *testing.T,
	root string,
	purpose sourcecredential.Purpose,
	scope devopsv1.ResourceScope,
	reference devopsv1.ResourceID,
	value string,
) {
	t.Helper()
	directoryName, err := sourcecredential.DirectoryName(purpose, scope, reference)
	if err != nil {
		t.Fatal(err)
	}
	directory := makeExecutionProcessDirectory(t, root, directoryName, 0o700)
	material, err := sourcecredential.NewMaterial(purpose, []byte(value), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer material.Clear()
	content, err := sourcecredential.Encode(purpose, material)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(content)
	writeExecutionProcessFile(
		t, directory, sourcecredential.MaterialFilename, content, 0o600,
	)
}

func configureSourceProcess(
	t *testing.T,
	ctx context.Context,
	configuration *pipelineconfiguration.Usecase,
	tenant devopsv1.TenantID,
	endpoint string,
	repository sourceProcessRepository,
) devopsv1.PipelineActivation {
	t.Helper()
	configureProcessProject(t, ctx, configuration, tenant, sourceProcessProjectID, "source-process")
	configureProcessConnection(t, ctx, configuration, tenant, endpoint, "source-process")
	return configureProcessPipeline(t, ctx, configuration, tenant, sourceProcessProjectID, sourceProcessConnectionID, repository, "source-process")
}

func configureProcessProject(t *testing.T, ctx context.Context, configuration *pipelineconfiguration.Usecase, tenant devopsv1.TenantID, projectID devopsv1.ResourceID, name string) {
	t.Helper()
	if _, err := configuration.CreateProject(ctx, pipelineconfiguration.CreateProjectCommand{
		Authorization: authForTenant(
			tenant, iamv1.ActionDevOpsProjectCreate,
			iamv1.ResourceDevOpsProject, projectID,
		),
		Request:        devopsv1.CreateDevOpsProjectRequest{ID: projectID, Name: name},
		IdempotencyKey: "create-project-" + name,
	}); err != nil {
		t.Fatal(err)
	}
}

func configureProcessConnection(t *testing.T, ctx context.Context, configuration *pipelineconfiguration.Usecase, tenant devopsv1.TenantID, endpoint, name string) {
	t.Helper()
	connectionID := devopsv1.ResourceID("connection-" + name)
	if _, err := configuration.CreateSourceConnection(
		ctx,
		pipelineconfiguration.CreateSourceConnectionCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsSourceConnectionCreate,
				iamv1.ResourceSourceConnection, connectionID,
			),
			Request: devopsv1.CreateSourceConnectionRequest{
				ID: connectionID, Name: name,
				Spec: devopsv1.SourceConnectionSpec{
					AdapterID: gitea.AdapterID, EndpointOrigin: endpoint,
					WebhookSecretRef:    devopsv1.ResourceID(name + "-webhook"),
					FetchCredentialRef:  devopsv1.ResourceID(name + "-fetch"),
					ReportCredentialRef: devopsv1.ResourceID(name + "-report"),
				},
			},
			IdempotencyKey: "create-connection-" + name,
		},
	); err != nil {
		t.Fatal(err)
	}
}

func (repository sourceProcessRepository) bindingSpec(connectionID devopsv1.ResourceID) devopsv1.RepositoryBindingSpec {
	return devopsv1.RepositoryBindingSpec{SourceConnectionID: connectionID, ExternalRepositoryID: devopsv1.ResourceID(strconv.FormatInt(repository.ID, 10)),
		RepositoryPath: repository.FullName, TrustedDefaultBranch: repository.DefaultBranch}
}

func configureProcessPipeline(t *testing.T, ctx context.Context, configuration *pipelineconfiguration.Usecase, tenant devopsv1.TenantID, projectID, connectionID devopsv1.ResourceID, repository sourceProcessRepository, name string) devopsv1.PipelineActivation {
	t.Helper()
	bindingID := devopsv1.ResourceID("binding-" + name)
	pipelineID := devopsv1.ResourceID("pipeline-" + name)
	binding := devopsv1.CreateRepositoryBindingRequest{
		ID: bindingID, Name: name,
		ProjectID: projectID,
		Spec:      repository.bindingSpec(connectionID),
	}
	if _, err := configuration.CreateRepositoryBinding(
		ctx,
		pipelineconfiguration.CreateRepositoryBindingCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsRepositoryBindingCreate,
				iamv1.ResourceRepositoryBinding, bindingID,
			),
			Request: binding, IdempotencyKey: "create-binding-" + name,
		},
	); err != nil {
		t.Fatal(err)
	}
	pipeline, err := configuration.CreatePipeline(
		ctx,
		pipelineconfiguration.CreatePipelineCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsPipelineCreate,
				iamv1.ResourcePipeline, pipelineID,
			),
			Request: devopsv1.CreatePipelineRequest{
				ID: pipelineID, Name: name, ProjectID: projectID,
				Draft: draft(bindingID),
			},
			IdempotencyKey: "create-pipeline-" + name,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	active, err := configuration.ActivatePipeline(
		ctx,
		pipelineconfiguration.ActivatePipelineCommand{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsPipelineActivate,
				iamv1.ResourcePipeline, pipelineID,
			),
			PipelineID:              pipelineID,
			ExpectedResourceVersion: pipeline.Value.Metadata.ResourceVersion,
			IdempotencyKey:          "activate-pipeline-" + name,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return active.Value
}

// Exercise the public draft and activation routes with separate exact
// privileges. Neither permission survives into the subsequent MR gate.
func activateSourceProcessGraph(t *testing.T, u sourceProcessUsers, iam, api string, original devopsv1.PipelineActivation, serial, trial bool) devopsv1.PipelineActivation {
	t.Helper()
	line := original.Pipeline
	path := api + "/v1/pipelines/" + string(line.Metadata.ID)
	grant := func(label string, actions ...iamv1.Action) iamv1.PolicyAttachment {
		return u.grantTo(string(u.user.ID), label, iamv1.PolicyStatement{SID: "pipeline", Effect: iamv1.PolicyAllow, Actions: actions, Resources: []iamv1.PolicyResourceSelector{{Kind: iamv1.ResourcePipeline, Match: iamv1.PolicyResourceExact, ID: string(line.Metadata.ID)}}})
	}
	revoke := func(a iamv1.PolicyAttachment, id string) {
		u.call(http.MethodPost, iam+"/v1/policy-attachments/"+string(a.ID)+":revoke", u.root, iamv1.RevokePolicyAttachmentRequest{ResourceVersion: a.ResourceVersion, RequestID: id}, 200)
	}
	edit := grant("graph-edit", iamv1.ActionDevOpsPipelineRead, iamv1.ActionDevOpsPipelineUpdate)
	draft := line.Draft.Spec
	tasks := devopsv1.SourceTaskVersions()
	graph := devopsv1.VerificationGraph{MergeCandidate: trial, Nodes: []devopsv1.VerificationNode{
		{Task: tasks[1], Needs: []string{}}, {Task: tasks[0], Needs: []string{}},
	}}
	if serial {
		graph.Nodes[1].Needs = []string{tasks[1].ID}
	}
	if trial {
		// Both script instances consume the frozen archive independently of the test result.
		graph.Nodes = append(graph.Nodes,
			devopsv1.VerificationNode{NodeID: "script-1", Task: devopsv1.FileSizeTask(), Needs: []string{"GO_VET"},
				Script: &devopsv1.FileSizeParameters{ScriptDigest: devopsv1.FileSizeScriptDigest, FileSet: "GO", MaxFileKiB: 256}},
			devopsv1.VerificationNode{NodeID: "script-2", Task: devopsv1.FileSizeTask(), Needs: []string{"GO_VET"},
				Script: &devopsv1.FileSizeParameters{ScriptDigest: devopsv1.FileSizeScriptDigest, FileSet: "ALL", MaxFileKiB: 512}})
	}
	draft.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	draft.VerificationGraph = &graph
	save := processMutation{command: devopsv1.UpdatePipelineDraftRequest{Draft: draft}, key: "save-graph", version: line.Metadata.ResourceVersion}
	var saved devopsv1.Pipeline
	if json.Unmarshal(u.call(http.MethodPut, path+"/draft", u.credential, save, 200), &saved) != nil ||
		devopsv1.ValidatePipeline(saved) != nil || saved.Metadata.ResourceVersion != save.version+1 ||
		saved.Draft.ContentDigest != devopsv1.PipelineDraftSpecDigest(draft) ||
		saved.ActiveRevision == nil || *saved.ActiveRevision != *line.ActiveRevision {
		t.Fatal("saving dependencies changed the active revision")
	}
	promote := processMutation{key: "activate-graph", version: saved.Metadata.ResourceVersion}
	u.call(http.MethodPost, path+"/activate", u.credential, promote, 403)
	permit := grant("graph-activate", iamv1.ActionDevOpsPipelineActivate)
	u.call(http.MethodPost, path+"/activate", u.credential, processMutation{key: "stale-activation", version: save.version}, 412)
	var activated devopsv1.PipelineActivation
	for i := range 2 {
		var got devopsv1.PipelineActivation
		if json.Unmarshal(u.call(http.MethodPost, path+"/activate", u.credential, promote, 201), &got) != nil ||
			devopsv1.ValidatePipelineActivation(got) != nil || got.Pipeline.Draft.ContentDigest != saved.Draft.ContentDigest ||
			got.Pipeline.Metadata.ResourceVersion != promote.version+1 || got.Revision.Revision != original.Revision.Revision+1 ||
			got.Revision.Spec.RepositoryBindingDigest != original.Revision.Spec.RepositoryBindingDigest ||
			string(got.Revision.ActivatedBy.ID) != string(u.user.ID) || (i > 0 && !reflect.DeepEqual(got, activated)) {
			t.Fatal("invalid graph activation or replay")
		}
		activated = got
	}
	revoke(permit, "graph-revoke-activation")
	u.call(http.MethodPost, path+"/activate", u.credential, promote, 403)
	for _, want := range []devopsv1.PipelineRevision{original.Revision, activated.Revision} {
		var revision devopsv1.PipelineRevision
		if json.Unmarshal(u.call(http.MethodGet, path+"/revisions/"+string(want.ID), u.credential, nil, 200), &revision) != nil ||
			devopsv1.ValidatePipelineRevision(revision) != nil || revision.ID != want.ID || revision.ContentDigest != want.ContentDigest {
			t.Fatal("missing immutable revision", want.Revision)
		}
	}
	var current devopsv1.Pipeline
	if json.Unmarshal(u.call(http.MethodGet, path, u.credential, nil, 200), &current) != nil || !reflect.DeepEqual(current, activated.Pipeline) {
		t.Fatal("pipeline changed after replay or revocation")
	}
	revoke(edit, "graph-revoke-edit")
	t.Logf("activated graph revision %d over HTTP, exact permissions revoked before admission", activated.Revision.Revision)
	return activated
}

func waitSourceProcessConfigurationReady(
	t *testing.T,
	ctx context.Context,
	configuration *pipelineconfiguration.Usecase,
	tenant devopsv1.TenantID,
	connectionID, bindingID devopsv1.ResourceID,
	observer *executionProcessChild,
) {
	t.Helper()
	for {
		if exited, err := observer.poll(); exited {
			t.Fatalf("source observer exited before readiness: %v output=%q", err, observer.output())
		}
		connection, connectionErr := configuration.GetSourceConnection(
			ctx,
			pipelineconfiguration.GetSourceConnectionQuery{
				Authorization: authForTenant(
					tenant, iamv1.ActionDevOpsSourceConnectionRead,
					iamv1.ResourceSourceConnection, connectionID,
				),
				SourceConnectionID: connectionID,
			},
		)
		binding, bindingErr := configuration.GetRepositoryBinding(
			ctx,
			pipelineconfiguration.GetRepositoryBindingQuery{
				Authorization: authForTenant(
					tenant, iamv1.ActionDevOpsRepositoryBindingRead,
					iamv1.ResourceRepositoryBinding, bindingID,
				),
				RepositoryBindingID: bindingID,
			},
		)
		if connectionErr == nil && bindingErr == nil &&
			connection.Status.Health == devopsv1.SourceConnectionReady &&
			connection.Status.Reason == devopsv1.SourceConnectionReasonObserved &&
			binding.Status.Health == devopsv1.RepositoryBindingReady &&
			binding.Status.Reason == devopsv1.RepositoryBindingReasonObserved {
			return
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func sourceProcessWebhookBody(
	t *testing.T,
	endpoint string,
	repository sourceProcessRepository,
	change sourceProcessChange, action string,
) []byte {
	t.Helper()
	repositoryDocument := map[string]any{
		"id": repository.ID, "full_name": repository.FullName,
		"url":                endpoint + "/api/v1/repos/" + repository.FullName,
		"html_url":           endpoint + "/" + repository.FullName,
		"clone_url":          endpoint + "/" + repository.FullName + ".git",
		"object_format_name": "sha1",
	}
	document := map[string]any{
		"action": action, "number": change.Number,
		"repository": repositoryDocument,
		"pull_request": map[string]any{
			"number": change.Number,
			"base": map[string]any{
				"ref": repository.DefaultBranch, "sha": change.BaseCommit,
				"repo_id": repository.ID, "repo": repositoryDocument,
			},
			"head": map[string]any{
				"ref": "feature/source-process", "sha": change.HeadCommit,
				"repo_id": repository.ID,
			},
		},
	}
	body, err := json.Marshal(document)
	if err != nil || len(body) == 0 {
		t.Fatal("encode source process webhook")
	}
	return body
}

func sourceProcessSignature(body []byte, secret string) string {
	digest := hmac.New(sha256.New, []byte(secret))
	_, _ = digest.Write(body)
	return hex.EncodeToString(digest.Sum(nil))
}

func sourceProcessReporterEnvironmentValues(
	dsnPath string,
	reportRoot string,
	trustRoot string,
	workerID string,
	listenAddress string,
) []string {
	return []string{
		"MATRIX_DEVOPS_CHECK_REPORTER_DATABASE_DSN_FILE=" + dsnPath,
		"MATRIX_DEVOPS_CHECK_REPORTER_REPORT_ROOT=" + reportRoot,
		"MATRIX_DEVOPS_CHECK_REPORTER_TRUST_ROOT=" + trustRoot,
		"MATRIX_DEVOPS_CHECK_REPORTER_WORKER_ID=" + workerID,
		"MATRIX_DEVOPS_CHECK_REPORTER_LISTEN_ADDRESS=" + listenAddress,
	}
}

func sourceProcessFetcherEnvironmentValues(
	dsnPath string,
	fetchRoot string,
	archiveRoot string,
	trustRoot string,
	workerID string,
	listenAddress string,
) []string {
	return []string{
		"MATRIX_DEVOPS_SOURCE_FETCHER_DATABASE_DSN_FILE=" + dsnPath,
		"MATRIX_DEVOPS_SOURCE_FETCHER_FETCH_ROOT=" + fetchRoot,
		"MATRIX_DEVOPS_SOURCE_FETCHER_ARCHIVE_ROOT=" + archiveRoot,
		"MATRIX_DEVOPS_SOURCE_FETCHER_TRUST_ROOT=" + trustRoot,
		"MATRIX_DEVOPS_SOURCE_FETCHER_WORKER_ID=" + workerID,
		"MATRIX_DEVOPS_SOURCE_FETCHER_LISTEN_ADDRESS=" + listenAddress,
	}
}

func assertSourceProcessFetcherEnvironment(
	t *testing.T,
	environment []string,
	forbidden ...string,
) {
	t.Helper()
	joined := strings.Join(environment, "\n")
	for _, value := range forbidden {
		if value != "" && strings.Contains(joined, value) {
			t.Fatal("source fetcher process received forbidden authority")
		}
	}
}

func waitSourceProcessArchive(
	t *testing.T,
	ctx context.Context,
	root string,
	fetcher *executionProcessChild,
) {
	t.Helper()
	for {
		if exited, err := fetcher.poll(); exited {
			t.Fatalf("source fetcher exited before archive publication: %v output=%q", err, fetcher.output())
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		published := 0
		for _, entry := range entries {
			if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".staging-") {
				published++
			}
		}
		if published == 1 {
			return
		}
		if published > 1 {
			t.Fatalf("source process published %d archives", published)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func assertSourceProcessUnacknowledged(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	runID devopsv1.ResourceID,
) {
	t.Helper()
	var status, owner string
	var fence uint64
	var archives int
	err := admin.QueryRow(
		ctx,
		`SELECT task.status, task.lease_owner, task.fencing_token,
		        (SELECT count(*) FROM delivery.source_archives WHERE run_id = $1)
		   FROM delivery.pipeline_run_tasks AS task
		  WHERE task.run_id = $1 AND task.stage = 'FETCH'`,
		runID,
	).Scan(&status, &owner, &fence, &archives)
	if err != nil || status != "INTENT" || owner != "source-fetcher-process-first" ||
		fence != 1 || archives != 0 {
		t.Fatalf(
			"source process pre-recovery status=%q owner=%q fence=%d archives=%d err=%v",
			status, owner, fence, archives, err,
		)
	}
}

func expireSourceProcessLease(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	runID devopsv1.ResourceID,
) {
	t.Helper()
	result, err := admin.Exec(
		ctx,
		`UPDATE delivery.pipeline_run_tasks
		    SET lease_expires_at = GREATEST(
		            last_claimed_at + interval '1 microsecond',
		            transaction_timestamp() - interval '1 microsecond'
		        ),
		        updated_at = transaction_timestamp()
		  WHERE run_id = $1 AND stage = 'FETCH' AND status = 'INTENT'
		    AND fencing_token = 1`,
		runID,
	)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("expire source process lease rows=%d err=%v", result.RowsAffected(), err)
	}
}

func waitSourceProcessVerifying(
	t *testing.T,
	ctx context.Context,
	runs *runcontrol.Service,
	tenant devopsv1.TenantID,
	runID devopsv1.ResourceID,
	fetcher *executionProcessChild,
) devopsv1.PipelineRun {
	t.Helper()
	for {
		if exited, err := fetcher.poll(); exited {
			t.Fatalf("replacement source fetcher exited: %v output=%q", err, fetcher.output())
		}
		run, err := runs.Get(ctx, runcontrol.GetQuery{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsRunRead,
				iamv1.ResourcePipelineRun, runID,
			),
			RunID: runID,
		})
		if err == nil && run.Status.State == devopsv1.PipelineRunVerifying {
			return run
		}
		if err != nil {
			t.Fatalf("read source process run: %v", err)
		}
		if run.Status.State == devopsv1.PipelineRunFailed ||
			run.Status.State == devopsv1.PipelineRunCancelled ||
			run.Status.State == devopsv1.PipelineRunManualIntervention {
			t.Fatalf("source process run terminated before VERIFY: %#v", run)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func waitGraphReportUncertain(t *testing.T, ctx context.Context, admin *pgx.Conn, run devopsv1.PipelineRun, reporter *executionProcessChild) {
	t.Helper()
	for {
		if exited, err := reporter.poll(); exited {
			t.Fatalf("graph reporter exited before persisting uncertainty: %v", err)
		}
		var state string
		var retained bool
		err := admin.QueryRow(ctx, `SELECT r.state, r.state='RECONCILING' AND r.reason='EXTERNAL_EFFECT_UNCERTAIN' AND r.stage='REPORT'
			AND t.status='INTENT' AND t.command_id=r.id||':report:1' AND t.fencing_token=1 AND t.lease_owner IS NULL
			AND NOT EXISTS(SELECT FROM delivery.check_receipts WHERE tenant_id=r.tenant_id AND run_id=r.id)
			FROM delivery.pipeline_runs r LEFT JOIN delivery.pipeline_run_tasks t
			ON t.tenant_id=r.tenant_id AND t.run_id=r.id AND t.stage='REPORT'
			WHERE r.tenant_id=$1 AND r.id=$2`, run.Scope.TenantID, run.ID).Scan(&state, &retained)
		if err != nil || (state != "REPORTING" && (state != "RECONCILING" || !retained)) {
			t.Fatalf("expected pending graph reconciliation with no local receipt, state=%s retained=%t: %v", state, retained, err)
		}
		if state == "RECONCILING" {
			return
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func waitSourceProcessProviderStatusCreate(
	t *testing.T,
	ctx context.Context,
	reporter *executionProcessChild,
	calls *sourceProcessProviderCalls,
) {
	t.Helper()
	for {
		creates := calls.statusCreates.Load()
		if creates == 1 {
			return
		}
		if creates > 1 {
			t.Fatalf("source process provider status creates=%d want=1", creates)
		}
		if exited, err := reporter.poll(); exited {
			t.Fatalf(
				"first check reporter exited before provider status creation: %v output=%q",
				err, reporter.output(),
			)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func assertSourceProcessReportUnacknowledged(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	runID devopsv1.ResourceID,
) {
	t.Helper()
	var runState, runStage, taskStatus, owner string
	var fence uint64
	var receipts int
	err := admin.QueryRow(
		ctx,
		`SELECT run.state, run.stage, task.status, task.lease_owner,
		        task.fencing_token,
		        (SELECT count(*) FROM delivery.check_receipts
		          WHERE tenant_id = run.tenant_id AND run_id = run.id)
		   FROM delivery.pipeline_runs AS run
		   JOIN delivery.pipeline_run_tasks AS task
		     ON task.tenant_id = run.tenant_id AND task.run_id = run.id
		  WHERE run.tenant_id = $1 AND run.id = $2 AND task.stage = 'REPORT'`,
		sourceProcessTenantID,
		runID,
	).Scan(&runState, &runStage, &taskStatus, &owner, &fence, &receipts)
	if err != nil || runState != "REPORTING" || runStage != "REPORT" ||
		taskStatus != "INTENT" || owner != "source-reporter-process-first" ||
		fence != 1 || receipts != 0 {
		t.Fatalf(
			"source process unacknowledged report run=%s/%s task=%s/%s/%d receipts=%d err=%v",
			runState, runStage, taskStatus, owner, fence, receipts, err,
		)
	}
}

func expireSourceProcessReportLease(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	runID devopsv1.ResourceID,
) {
	t.Helper()
	result, err := admin.Exec(
		ctx,
		`UPDATE delivery.pipeline_run_tasks
		    SET lease_expires_at = GREATEST(
		            last_claimed_at + interval '1 microsecond',
		            transaction_timestamp() - interval '1 microsecond'
		        ),
		        updated_at = transaction_timestamp()
		  WHERE tenant_id = $1 AND run_id = $2 AND stage = 'REPORT'
		    AND status = 'INTENT' AND fencing_token = 1`,
		sourceProcessTenantID,
		runID,
	)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf(
			"expire source process report lease rows=%d err=%v",
			result.RowsAffected(), err,
		)
	}
}

func waitSourceProcessReported(
	t *testing.T,
	ctx context.Context,
	runs *runcontrol.Service,
	tenant devopsv1.TenantID,
	runID devopsv1.ResourceID,
	reporter *executionProcessChild, reject bool,
) devopsv1.PipelineRun {
	t.Helper()
	state, reason := devopsv1.PipelineRunSucceeded, devopsv1.PipelineRunReasonCompleted
	if reject {
		state, reason = devopsv1.PipelineRunFailed, devopsv1.PipelineRunReasonVerificationFailed
	}
	for {
		if exited, err := reporter.poll(); exited {
			t.Fatalf("check reporter exited before terminal status: %v output=%q", err, reporter.output())
		}
		run, err := runs.Get(ctx, runcontrol.GetQuery{
			Authorization: authForTenant(
				tenant, iamv1.ActionDevOpsRunRead,
				iamv1.ResourcePipelineRun, runID,
			),
			RunID: runID,
		})
		if err != nil {
			t.Fatalf("read source process terminal run: %v", err)
		}
		if run.Status.State == state {
			if run.Status.Stage != devopsv1.PipelineRunStageReport ||
				run.Status.Reason != reason ||
				run.Status.CompletedAt == nil {
				t.Fatalf("source process terminal run=%#v", run)
			}
			return run
		}
		if run.Status.State == devopsv1.PipelineRunSucceeded || run.Status.State == devopsv1.PipelineRunFailed ||
			run.Status.State == devopsv1.PipelineRunCancelled ||
			run.Status.State == devopsv1.PipelineRunManualIntervention {
			t.Fatalf("source process report terminated unexpectedly: %#v", run)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

type sourceProcessProviderStatus struct {
	ID          int64  `json:"id"`
	Status      string `json:"status"`
	TargetURL   string `json:"target_url"`
	Description string `json:"description"`
	Context     string `json:"context"`
}

// Capture durable progress before the backup connects. In particular, a
// fresh rerun with a second pair of valid signatures must not pass this gate.
type interruptedGraph struct {
	east       string
	vet        buildexecution.Reservation
	testDigest string
}

func awaitGraphMachineLoss(t *testing.T, ctx context.Context, admin *pgx.Conn, run devopsv1.PipelineRun, east *executionProcessChild, runner string) *interruptedGraph {
	t.Helper()
	for {
		exited, err := east.poll()
		if exited {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 86 {
				t.Fatalf("expected east VM power loss during GO_TEST, launcher exited: %v", err)
			}
			break
		}
		waitExecutionProcessPoll(t, ctx)
	}

	var nodes map[string]buildexecution.Reservation
	err := admin.QueryRow(ctx, `SELECT t.verification_nodes FROM delivery.pipeline_run_tasks t
        WHERE t.tenant_id=$1 AND t.run_id=$2 AND t.input_digest=$3 AND t.stage='VERIFY'
        AND t.verification_joined_at IS NULL
        AND NOT EXISTS (SELECT FROM delivery.build_receipts b WHERE b.tenant_id=t.tenant_id AND b.run_id=t.run_id)
        AND NOT EXISTS (SELECT FROM delivery.check_receipts c WHERE c.tenant_id=t.tenant_id AND c.run_id=t.run_id)`,
		run.Scope.TenantID, run.ID, run.InputDigest).Scan(&nodes)
	vet, test := nodes["GO_VET"], nodes["GO_TEST"]
	if err != nil || len(nodes) != 2 || vet.Observation == nil || vet.Observation.Receipt == nil ||
		vet.Observation.Receipt.Conclusion != devopsbuildv1.ConclusionPassed || vet.Observation.Receipt.ExecutorID != runner ||
		test.RequestDigest == "" || test.Observation != nil {
		t.Fatal("missing completed vet or unfinished test reservation at machine loss", err)
	}
	t.Logf("east VM lost with completed GO_VET, GO_TEST pending for %.19s", test.RequestDigest)
	return &interruptedGraph{east: runner, vet: vet, testDigest: test.RequestDigest}
}

func assertGraphSlotReport(t *testing.T, ctx context.Context, admin *pgx.Conn, run devopsv1.PipelineRun, winner string, status uint64, reject bool, interrupted *interruptedGraph) {
	t.Helper()
	var revision devopsv1.PipelineRevision
	var base devopsbuildv1.Request
	var join checkreporting.VerificationJoin
	var nodes map[string]buildexecution.Reservation
	var check []byte
	var output string
	err := admin.QueryRow(ctx, `SELECT r.document,a.archive_digest,a.archive_bytes,a.expanded_bytes,a.path_count,
        t.command_id,t.created_at,t.runner_set,t.verification_nodes,b.document,c.document,
        (SELECT coalesce(string_agg(chunk->>'content','' ORDER BY l.last_sequence,i),'')
         FROM delivery.pipeline_run_logs l CROSS JOIN LATERAL jsonb_array_elements(l.document->'chunks') WITH ORDINALITY parts(chunk,i)
         WHERE l.tenant_id=t.tenant_id AND l.run_id=t.run_id AND l.input_digest=t.input_digest AND l.step_kind='GO_TEST')
        FROM delivery.pipeline_run_tasks t JOIN delivery.source_archives a USING(tenant_id,run_id,input_digest)
        JOIN delivery.build_receipts b ON b.tenant_id=t.tenant_id AND b.run_id=t.run_id AND b.command_id=t.command_id
        JOIN delivery.pipeline_revisions r ON r.tenant_id=t.tenant_id AND r.id=$3
        JOIN delivery.check_receipts c ON c.tenant_id=t.tenant_id AND c.run_id=t.run_id
        WHERE t.tenant_id=$1 AND t.run_id=$2 AND t.stage='VERIFY' AND t.verification_joined_at IS NOT NULL
        AND b.executor_id IS NULL AND b.conclusion=t.verification_verdict`, run.Scope.TenantID, run.ID, run.Input.PipelineRevisionID).Scan(
		&revision, &base.SourceArchiveDigest, &base.SourceArchiveBytes, &base.SourceExpandedBytes, &base.SourcePathCount,
		&base.CommandID, &base.StartedAt, &base.RunnerSet, &nodes, &join, &check, &output)
	if err != nil || revision.Spec.VerificationGraph == nil || len(nodes) != len(revision.Spec.VerificationGraph.Nodes) || len(join.Steps) != len(nodes) || output == "" {
		t.Fatal("missing graph or incomplete evidence", err)
	}
	base.TenantID, base.RunID, base.InputDigest = run.Scope.TenantID, run.ID, run.InputDigest
	base.PipelineRevisionID, base.PipelineRevisionDigest = run.Input.PipelineRevisionID, run.Input.PipelineRevisionDigest
	spec := revision.Spec
	base.VerificationProfile, base.ExecutorProfile, base.ToolchainImageDigest = spec.VerificationProfile, spec.ExecutorProfile, spec.ToolchainImageDigest
	base.DependencyEgress, base.Limits = spec.DependencyEgress, spec.Limits
	base.StartedAt = base.StartedAt.UTC()
	base.DeadlineAt = base.StartedAt.Add(buildexecution.ExecutionDeadline)
	plan, commands, err := devopsbuildv1.NodeRequests(base, *spec.VerificationGraph)
	if err != nil {
		t.Fatal(err)
	}
	want := devopsbuildv1.ConclusionPassed
	if reject {
		want = devopsbuildv1.ConclusionFailed
		if !strings.Contains(output, "subtotal 5000: fee 650, want 0") {
			t.Fatal("unexpected regression")
		}
	}
	waves := [][]string{{"GO_TEST", "GO_VET"}}
	if len(spec.VerificationGraph.Nodes[0].Needs) > 0 {
		waves = [][]string{{"GO_VET"}, {"GO_TEST"}}
	}
	if spec.VerificationGraph.MergeCandidate {
		waves = [][]string{{"GO_VET"}, {"GO_TEST", "script-1", "script-2"}}
	}
	if join.Conclusion != want || join.SourceArchiveDigest != base.SourceArchiveDigest || !slices.EqualFunc(join.Waves, waves, slices.Equal[[]string]) {
		t.Fatal("invalid graph conclusion or source")
	}

	if interrupted != nil && (!reflect.DeepEqual(nodes["GO_VET"], interrupted.vet) || nodes["GO_TEST"].RequestDigest != interrupted.testDigest) {
		t.Fatal("machine recovery replaced the vet result or test request")
	}
	for i, task := range plan.Graph.Nodes {
		n, q := nodes[task.Key()], commands[task.Key()]
		owner, fence := winner, uint64(1)
		if interrupted != nil {
			if task.Key() == "GO_VET" {
				owner = interrupted.east
			} else {
				fence = 2
			}
		}
		if n.Observation == nil || n.Observation.Receipt == nil || devopsbuildv1.ValidateObservation(q, *n.Observation) != nil ||
			n.Approval == nil || !n.Approval.Valid() || n.Approval.Runner != owner || n.Approval.Request != n.RequestDigest {
			t.Fatal("missing signed command and approval", task.Key())
		}
		r := n.Observation.Receipt
		expected := devopsbuildv1.ConclusionPassed
		if i == 0 {
			expected = want
		}
		if r.Conclusion != expected || r.ExecutorID != owner || r.RunnerProof.FencingToken != fence || r.RunnerProof.RequestDigest != n.RequestDigest ||
			join.Steps[i].NodeID != task.NodeID || join.Steps[i].ReceiptDigest != r.ContentDigest || join.Steps[i].Conclusion != string(expected) {
			t.Fatal("unbound node evidence", task.Key())
		}
		t.Logf("%s -> %s (signed, fence %d, archive %.19s)", task.Key(), expected, r.RunnerProof.FencingToken, r.SourceArchiveDigest)
	}
	assertReportedChange(t, run, sourceProcessConnectionID, sourceProcessBindingID, join.ContentDigest, status, check)
}

func assertSlotReport(t *testing.T, ctx context.Context, admin *pgx.Conn, run devopsv1.PipelineRun, winner string, statusID uint64, reject bool, lost devopsbuildv1.Assignment) {
	t.Helper()
	result, checkDoc := readSlotExecution(t, ctx, admin, run, winner, reject, lost)
	assertReportedChange(t, run, sourceProcessConnectionID, sourceProcessBindingID, result.ContentDigest, statusID, checkDoc)
}

func readSlotExecution(t *testing.T, ctx context.Context, admin *pgx.Conn, run devopsv1.PipelineRun, winner string, reject bool, lost devopsbuildv1.Assignment) (devopsbuildv1.Receipt, []byte) {
	t.Helper()
	var buildDoc, checkDoc []byte
	var artifacts int
	var logs string
	err := admin.QueryRow(ctx, `SELECT b.document,c.document,
                        (SELECT count(*) FROM delivery.artifact_versions WHERE tenant_id=$1 AND run_id=$2),
                        (SELECT coalesce(string_agg(chunk->>'content','' ORDER BY last_sequence,i),'')
                           FROM delivery.pipeline_run_logs l CROSS JOIN LATERAL jsonb_array_elements(l.document->'chunks') WITH ORDINALITY parts(chunk,i)
                          WHERE l.tenant_id=$1 AND l.run_id=$2 AND l.input_digest=$3 AND step_kind='GO_TEST')
                        FROM delivery.build_receipts b JOIN delivery.check_receipts c USING(tenant_id,run_id)
                        WHERE b.tenant_id=$1 AND b.run_id=$2`, run.Scope.TenantID, run.ID, run.InputDigest).Scan(&buildDoc, &checkDoc, &artifacts, &logs)
	var result devopsbuildv1.Receipt
	if err != nil || artifacts != 0 || json.Unmarshal(buildDoc, &result) != nil || logs == "" {
		t.Fatalf("invalid MR-only evidence: artifacts=%d err=%v", artifacts, err)
	}
	want := devopsbuildv1.ConclusionPassed
	if reject {
		want = devopsbuildv1.ConclusionFailed
	}
	if devopsbuildv1.ValidateReceiptShape(result) != nil || result.RunID != run.ID || result.TenantID != run.Scope.TenantID || result.InputDigest != run.InputDigest ||
		result.ExecutorID != winner || result.Conclusion != want {
		t.Fatal("invalid build receipt")
	}
	if !devopsv1.IsPoolRunner(winner) {
		if result.RunnerProof != (devopsbuildv1.RunnerProof{}) || lost.FencingToken != 0 {
			t.Fatal("unexpected pool receipt for regular runner")
		}
	} else if result.RunnerProof.FencingToken != lost.FencingToken+1 {
		t.Fatal("invalid signed build receipt")
	}
	if lost.FencingToken != 0 {
		if result.SourceArchiveDigest != lost.Request.SourceArchiveDigest || result.CommandID != lost.Request.CommandID || result.PipelineRevisionDigest != lost.Request.PipelineRevisionDigest {
			t.Fatal("takeover changed the verified command or archive")
		}
		t.Logf("west confirmed the identical source and command at fence %d", result.RunnerProof.FencingToken)
	}
	if reject {
		if result.Steps[0].Conclusion != devopsbuildv1.StepConclusionFailed || result.Steps[1].Conclusion != devopsbuildv1.StepConclusionNotRun || !strings.Contains(logs, "subtotal 5000: fee 650, want 0") {
			t.Fatal("failure was not the checkout threshold regression")
		}
	} else if result.Steps[0].Conclusion != devopsbuildv1.StepConclusionPassed || result.Steps[1].Conclusion != devopsbuildv1.StepConclusionPassed {
		t.Fatal("both required checks must succeed")
	}
	return result, checkDoc
}

func assertReportedChange(t *testing.T, run devopsv1.PipelineRun, connection, binding devopsv1.ResourceID, buildDigest string, providerStatusID uint64, checkDocument []byte) {
	t.Helper()
	var checkReceipt checkreporting.Receipt
	if json.Unmarshal(checkDocument, &checkReceipt) != nil ||
		checkReceipt.TenantID != run.Scope.TenantID || checkReceipt.RunID != run.ID ||
		checkReceipt.CommandID != string(run.ID)+":report:1" ||
		checkReceipt.InputDigest != run.InputDigest || checkReceipt.AdapterID != gitea.AdapterID ||
		checkReceipt.SourceConnectionID != connection ||
		checkReceipt.RepositoryBindingID != binding ||
		checkReceipt.RepositoryBindingDigest != run.Input.RepositoryBindingDigest ||
		checkReceipt.HeadCommit != run.Input.Change.HeadCommit ||
		checkReceipt.PipelineRevisionID != run.Input.PipelineRevisionID ||
		checkReceipt.PipelineRevisionDigest != run.Input.PipelineRevisionDigest ||
		checkReceipt.BuildReceiptDigest != buildDigest ||
		checkReceipt.ProviderStatusID != providerStatusID ||
		devopsv1.ValidateDigest("checkReceipt.requestDigest", checkReceipt.RequestDigest) != nil ||
		checkReceipt.ContentDigest != checkreporting.DigestReceipt(checkReceipt) {
		t.Fatalf("source process check receipt=%s", checkDocument)
	}
}

func assertSourceProcessProviderStatus(
	t *testing.T,
	upstream *url.URL,
	repository sourceProcessRepository,
	change sourceProcessChange,
	run devopsv1.PipelineRun,
) uint64 {
	t.Helper()
	statuses := readSourceProcessStatuses(t, upstream, repository, change)
	if len(statuses) != 1 {
		t.Fatalf("source process returned %d statuses, want one", len(statuses))
	}
	return verifySourceProcessStatus(t, statuses[0], run)
}

func readSourceProcessStatuses(t *testing.T, upstream *url.URL, repository sourceProcessRepository, change sourceProcessChange) []sourceProcessProviderStatus {
	t.Helper()
	var statuses []sourceProcessProviderStatus
	sourceProcessFixtureRequestAs(
		t,
		upstream, repository.owner,
		http.MethodGet,
		"/api/v1/repos/"+repository.FullName+"/statuses/"+change.HeadCommit+
			"?limit=50&page=1&sort=leastindex",
		nil,
		http.StatusOK,
		&statuses,
	)
	return statuses
}

func verifySourceProcessStatus(t *testing.T, status sourceProcessProviderStatus, run devopsv1.PipelineRun) uint64 {
	t.Helper()
	state, description := checkreporting.CheckSuccess, checkreporting.PassedDescription
	if run.Status.State == devopsv1.PipelineRunFailed {
		state, description = checkreporting.CheckFailure, checkreporting.FailedDescription
	}
	wantContext := "matrix/" + string(run.PipelineID) + "/" + string(run.ID)
	if status.ID < 1 ||
		uint64(status.ID) > devopsv1.MaximumContractInteger ||
		status.Status != string(state) ||
		status.Description != description ||
		status.Context != wantContext || status.TargetURL != "" {
		t.Fatalf("source process provider status=%#v", status)
	}
	return uint64(status.ID)
}

func readSourceProcessPendingAudits(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
) map[auditv1.EventID]auditv1.Event {
	t.Helper()
	rows, err := admin.Query(
		ctx,
		`SELECT status, attempts, document
		   FROM delivery.audit_outbox
		  WHERE tenant_id = $1
		  ORDER BY event_id`,
		sourceProcessTenantID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	events := make(map[auditv1.EventID]auditv1.Event)
	for rows.Next() {
		var status string
		var attempts int
		var document []byte
		if err := rows.Scan(&status, &attempts, &document); err != nil {
			t.Fatal(err)
		}
		var event auditv1.Event
		if status != "PENDING" || attempts != 0 || json.Unmarshal(document, &event) != nil ||
			auditv1.ValidateEventForSource(auditv1.SourceDevOps, event) != nil {
			t.Fatalf("source process pending Audit status=%q attempts=%d document=%s", status, attempts, document)
		}
		if _, duplicate := events[event.EventID]; duplicate {
			t.Fatalf("source process duplicate Audit event %q", event.EventID)
		}
		events[event.EventID] = event
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(events) < 3 {
		t.Fatalf("source process pending Audit events=%d want at least 3", len(events))
	}
	return events
}

func waitSourceProcessAuditCommit(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	dispatcher *executionProcessChild,
	proxy *sourceProcessAuditProxy,
	expected map[auditv1.EventID]auditv1.Event,
) auditv1.EventID {
	t.Helper()
	for {
		select {
		case eventID := <-proxy.firstCommitted:
			want, found := expected[eventID]
			if !found {
				t.Fatalf("physical Audit committed unexpected event %q", eventID)
			}
			snapshot := proxy.snapshot()
			if snapshot.failure != "" || snapshot.posts != 1 ||
				snapshot.accepted != 1 || snapshot.duplicates != 0 {
				t.Fatalf("physical Audit first commit proxy=%#v", snapshot)
			}
			var status, owner string
			var attempts int
			var fence int64
			var storedDocument []byte
			err := admin.QueryRow(
				ctx,
				`SELECT outbox.status, outbox.lease_owner, outbox.attempts,
				        outbox.fencing_token, record.event_document
				   FROM delivery.audit_outbox AS outbox
				   JOIN audit.records AS record
				     ON record.tenant_id = outbox.tenant_id
				    AND record.source = 'DEVOPS'
				    AND record.event_id = outbox.event_id
				  WHERE outbox.tenant_id = $1 AND outbox.event_id = $2`,
				sourceProcessTenantID,
				eventID,
			).Scan(&status, &owner, &attempts, &fence, &storedDocument)
			var stored auditv1.Event
			if err != nil || status != "LEASED" ||
				owner != "source-audit-process-first" || attempts != 1 || fence != 1 ||
				json.Unmarshal(storedDocument, &stored) != nil || stored != want {
				t.Fatalf(
					"physical Audit unacknowledged commit event=%q status=%s owner=%s attempts=%d fence=%d stored=%#v err=%v",
					eventID, status, owner, attempts, fence, stored, err,
				)
			}
			return eventID
		default:
		}
		if exited, err := dispatcher.poll(); exited {
			t.Fatalf(
				"first Audit dispatcher exited before physical commit: %v output=%q",
				err, dispatcher.output(),
			)
		}
		if failure := proxy.snapshot().failure; failure != "" {
			t.Fatal(failure)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func expireSourceProcessAuditLease(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	eventID auditv1.EventID,
) {
	t.Helper()
	result, err := admin.Exec(
		ctx,
		`UPDATE delivery.audit_outbox
		    SET lease_expires_at = GREATEST(
		            created_at + interval '1 microsecond',
		            transaction_timestamp() - interval '1 microsecond'
		        ),
		        updated_at = transaction_timestamp()
		  WHERE tenant_id = $1 AND event_id = $2 AND status = 'LEASED'
		    AND lease_owner = 'source-audit-process-first'
		    AND attempts = 1 AND fencing_token = 1`,
		sourceProcessTenantID,
		eventID,
	)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("expire source process Audit lease rows=%d err=%v", result.RowsAffected(), err)
	}
}

func waitSourceProcessAuditDelivery(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	dispatcher *executionProcessChild,
	proxy *sourceProcessAuditProxy,
	expected map[auditv1.EventID]auditv1.Event,
	crashedEvent auditv1.EventID,
) []auditv1.Event {
	t.Helper()
	for {
		if exited, err := dispatcher.poll(); exited {
			t.Fatalf("Audit dispatcher exited before delivery: %v output=%q", err, dispatcher.output())
		}
		snapshot := proxy.snapshot()
		if snapshot.failure != "" {
			t.Fatal(snapshot.failure)
		}
		var total, delivered, attempts, deadLetters, leased int64
		err := admin.QueryRow(
			ctx,
			`SELECT count(*),
			        count(*) FILTER (WHERE status = 'DELIVERED'),
			        COALESCE(sum(attempts), 0),
			        count(*) FILTER (WHERE status = 'DEAD_LETTER'),
			        count(*) FILTER (WHERE status = 'LEASED')
			   FROM delivery.audit_outbox
			  WHERE tenant_id = $1`,
			sourceProcessTenantID,
		).Scan(&total, &delivered, &attempts, &deadLetters, &leased)
		if err != nil || total != int64(len(expected)) || deadLetters != 0 ||
			attempts > int64(len(expected)+1) {
			t.Fatalf(
				"source process Audit total=%d delivered=%d attempts=%d dead=%d leased=%d err=%v",
				total, delivered, attempts, deadLetters, leased, err,
			)
		}
		if delivered == total && leased == 0 && attempts == total+1 {
			if snapshot.posts != len(expected)+1 || snapshot.accepted != len(expected) ||
				snapshot.duplicates != 1 {
				t.Fatalf("source process Audit recovery proxy=%#v", snapshot)
			}
			events := readSourceProcessAuditRecords(t, ctx, admin)
			if len(events) != len(expected) {
				t.Fatalf("physical Audit records=%d want=%d", len(events), len(expected))
			}
			seen := make(map[auditv1.EventID]struct{}, len(events))
			for _, event := range events {
				want, found := expected[event.EventID]
				if !found || event != want {
					t.Fatalf("source process delivered unexpected Audit event=%#v", event)
				}
				if _, duplicate := seen[event.EventID]; duplicate {
					t.Fatalf("source process delivered duplicate Audit event %q", event.EventID)
				}
				seen[event.EventID] = struct{}{}
			}
			var crashedAttempts int
			var crashedFence int64
			if err := admin.QueryRow(
				ctx,
				`SELECT attempts, fencing_token FROM delivery.audit_outbox
				  WHERE tenant_id = $1 AND event_id = $2 AND status = 'DELIVERED'`,
				sourceProcessTenantID,
				crashedEvent,
			).Scan(&crashedAttempts, &crashedFence); err != nil ||
				crashedAttempts != 2 || crashedFence != 2 {
				t.Fatalf(
					"recovered Audit event=%q attempts=%d fence=%d err=%v",
					crashedEvent, crashedAttempts, crashedFence, err,
				)
			}
			return events
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func readSourceProcessAuditRecords(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
) []auditv1.Event {
	t.Helper()
	rows, err := admin.Query(
		ctx,
		`SELECT event_document
		   FROM audit.records
		  WHERE tenant_id = $1 AND source = 'DEVOPS'
		  ORDER BY sequence`,
		sourceProcessTenantID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []auditv1.Event
	for rows.Next() {
		var document []byte
		if err := rows.Scan(&document); err != nil {
			t.Fatal(err)
		}
		var event auditv1.Event
		if json.Unmarshal(document, &event) != nil ||
			auditv1.ValidateEventForSource(auditv1.SourceDevOps, event) != nil {
			t.Fatalf("physical Audit record=%s", document)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func assertSourceProcessRunAudits(
	t *testing.T,
	events []auditv1.Event,
	run devopsv1.PipelineRun,
	correlationID string,
) {
	t.Helper()
	counts := map[auditv1.Action]int{}
	for _, event := range events {
		if auditv1.ValidateEventForSource(auditv1.SourceDevOps, event) != nil {
			t.Fatalf("source process delivered invalid Audit event=%#v", event)
		}
		switch event.Action {
		case auditv1.ActionDevOpsSourceEventAdmitted:
			counts[event.Action]++
			if event.Target.ID != string(run.Input.SourceEventID) ||
				event.RequestID != correlationID || event.CorrelationID != correlationID {
				t.Fatalf("source process admitted Audit event=%#v", event)
			}
		case auditv1.ActionDevOpsPipelineRunCreated:
			counts[event.Action]++
			if event.Target.ID != string(run.ID) || event.RequestID != correlationID ||
				event.CorrelationID != correlationID {
				t.Fatalf("source process created Audit event=%#v", event)
			}
		case auditv1.ActionDevOpsPipelineRunCompleted:
			counts[event.Action]++
			if event.Target.ID != string(run.ID) ||
				event.Actor != (auditv1.ActorReference{
					Type: auditv1.ActorSystem, ID: "system-devops-run-worker",
				}) || event.IAMDecisionID != "" ||
				event.Result != auditv1.ResultSucceeded ||
				event.Outcome != auditv1.OutcomeSucceeded ||
				event.Reason != auditv1.ReasonCompleted ||
				event.CorrelationID != string(run.ID) {
				t.Fatalf("source process terminal Audit event=%#v", event)
			}
		}
	}
	if counts[auditv1.ActionDevOpsSourceEventAdmitted] != 1 ||
		counts[auditv1.ActionDevOpsPipelineRunCreated] != 1 ||
		counts[auditv1.ActionDevOpsPipelineRunCompleted] != 1 {
		t.Fatalf("source process run Audit action counts=%#v", counts)
	}
}

func assertSourceProcessEvidence(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	archiveRoot string,
	run devopsv1.PipelineRun,
	terminal devopsv1.PipelineRun,
	repository sourceProcessRepository,
	correlationID string,
	uploadPacks int64,
	statusCreates int64,
	statusReads int64,
	providerStatusID uint64,
	secrets []string,
) {
	t.Helper()
	if uploadPacks != 1 || statusCreates != 1 || statusReads != 1 {
		t.Fatalf(
			"source process provider upload-packs=%d status-creates=%d status-reads=%d want=1/1/1",
			uploadPacks, statusCreates, statusReads,
		)
	}
	if terminal.ID != run.ID || terminal.Input != run.Input ||
		terminal.InputDigest != run.InputDigest ||
		terminal.Status.State != devopsv1.PipelineRunSucceeded ||
		terminal.Status.Stage != devopsv1.PipelineRunStageReport ||
		terminal.Status.Reason != devopsv1.PipelineRunReasonCompleted ||
		terminal.Status.CompletedAt == nil {
		t.Fatalf("source process terminal evidence=%#v", terminal)
	}
	var status string
	var owner *string
	var fence uint64
	var archiveDocument []byte
	err := admin.QueryRow(
		ctx,
		`SELECT task.status, task.lease_owner, task.fencing_token,
		        jsonb_build_object(
		          'tenantId', archive.tenant_id,
		          'runId', archive.run_id,
		          'commandId', archive.command_id,
		          'inputDigest', archive.input_digest,
		          'headCommit', archive.head_commit,
		          'trustedBaseCommit', archive.trusted_base_commit,
		          'mediaType', archive.media_type,
		          'archiveDigest', archive.archive_digest,
		          'archiveBytes', archive.archive_bytes,
		          'expandedBytes', archive.expanded_bytes,
		          'pathCount', archive.path_count
		        )
		   FROM delivery.pipeline_run_tasks AS task
		   JOIN delivery.source_archives AS archive
		     ON archive.tenant_id = task.tenant_id AND archive.run_id = task.run_id
		  WHERE task.tenant_id = $1 AND task.run_id = $2 AND task.stage = 'FETCH'`,
		sourceProcessTenantID, run.ID,
	).Scan(&status, &owner, &fence, &archiveDocument)
	if err != nil || status != "COMPLETED" || owner != nil || fence != 2 {
		t.Fatalf(
			"source process task status=%q owner=%v fence=%d err=%v",
			status, owner, fence, err,
		)
	}
	var receipt sourcearchive.Receipt
	if json.Unmarshal(archiveDocument, &receipt) != nil || sourcearchive.ValidateReceipt(receipt) != nil ||
		receipt.RunID != run.ID || receipt.InputDigest != run.InputDigest ||
		receipt.HeadCommit != run.Input.Change.HeadCommit ||
		receipt.TrustedBaseCommit != run.Input.Change.TrustedBaseCommit {
		t.Fatalf("source process archive receipt=%s", archiveDocument)
	}
	files := sourceProcessArchiveFiles(t, ctx, archiveRoot, receipt)
	if string(files["freight.go"]) != sourceProcessFreight || string(files["freight_test.go"]) != sourceProcessFreightTest ||
		string(files["go.mod"]) != "module example.invalid/matrixprocessgate\n\ngo 1.26.0\n" ||
		len(files) != 6 {
		t.Fatalf("source process archive paths=%v", sourceProcessMapKeys(files))
	}
	for name := range files {
		if strings.Contains(strings.ToLower(name), ".git") {
			t.Fatalf("source process archive contains Git metadata path %q", name)
		}
	}
	if !strings.Contains(repository.FullName, "/source-process-") {
		t.Fatal("source process repository identity changed")
	}

	var verifyStatus, reportStatus string
	var verifyOwner, reportOwner *string
	var verifyFence, reportFence uint64
	var buildDocument, checkDocument []byte
	err = admin.QueryRow(
		ctx,
		`SELECT verify.status, verify.lease_owner, verify.fencing_token,
		        report.status, report.lease_owner, report.fencing_token,
		        build.document, check_receipt.document
		   FROM delivery.pipeline_run_tasks AS verify
		   JOIN delivery.pipeline_run_tasks AS report
		     ON report.tenant_id = verify.tenant_id AND report.run_id = verify.run_id
		    AND report.stage = 'REPORT'
		   JOIN delivery.build_receipts AS build
		     ON build.tenant_id = verify.tenant_id AND build.run_id = verify.run_id
		   JOIN delivery.check_receipts AS check_receipt
		     ON check_receipt.tenant_id = verify.tenant_id
		    AND check_receipt.run_id = verify.run_id
		  WHERE verify.tenant_id = $1 AND verify.run_id = $2
		    AND verify.stage = 'VERIFY'`,
		sourceProcessTenantID,
		run.ID,
	).Scan(
		&verifyStatus, &verifyOwner, &verifyFence,
		&reportStatus, &reportOwner, &reportFence,
		&buildDocument, &checkDocument,
	)
	if err != nil || verifyStatus != "COMPLETED" || verifyOwner != nil || verifyFence != 2 ||
		reportStatus != "COMPLETED" || reportOwner != nil || reportFence != 2 {
		t.Fatalf(
			"source process verify=%s/%v/%d report=%s/%v/%d err=%v",
			verifyStatus, verifyOwner, verifyFence, reportStatus, reportOwner, reportFence, err,
		)
	}
	runnerID, err := executorgatewayhttp.RunnerID(executionProcessRunnerIdentity)
	if err != nil {
		t.Fatal(err)
	}
	var buildReceipt devopsbuildv1.Receipt
	if json.Unmarshal(buildDocument, &buildReceipt) != nil ||
		devopsbuildv1.ValidateReceiptShape(buildReceipt) != nil ||
		buildReceipt.TenantID != sourceProcessTenantID || buildReceipt.RunID != run.ID ||
		buildReceipt.CommandID != string(run.ID)+":verify:1" ||
		buildReceipt.InputDigest != run.InputDigest ||
		buildReceipt.SourceArchiveDigest != receipt.ArchiveDigest ||
		buildReceipt.PipelineRevisionID != run.Input.PipelineRevisionID ||
		buildReceipt.PipelineRevisionDigest != run.Input.PipelineRevisionDigest ||
		buildReceipt.ExecutorID != runnerID ||
		buildReceipt.Conclusion != devopsbuildv1.ConclusionPassed {
		t.Fatalf("source process build receipt=%s", buildDocument)
	}
	assertReportedChange(t, run, sourceProcessConnectionID, sourceProcessBindingID, buildReceipt.ContentDigest, providerStatusID, checkDocument)

	var sourceEvents, pipelineRuns, admittedFacts, createdFacts, completedFacts, terminalOperations int
	err = admin.QueryRow(
		ctx,
		`SELECT
		   (SELECT count(*) FROM delivery.source_events WHERE tenant_id = $1),
		   (SELECT count(*) FROM delivery.pipeline_runs WHERE tenant_id = $1),
		   (SELECT count(*) FROM delivery.audit_outbox
		     WHERE tenant_id = $1 AND document->>'action' = $2
		       AND document->>'correlationId' = $4 AND status = 'DELIVERED'),
		   (SELECT count(*) FROM delivery.audit_outbox
		     WHERE tenant_id = $1 AND document->>'action' = $3
		       AND document->>'correlationId' = $4 AND status = 'DELIVERED'),
		   (SELECT count(*) FROM delivery.audit_outbox
		     WHERE tenant_id = $1 AND document->>'action' = $5
		       AND document->>'correlationId' = $6 AND status = 'DELIVERED'),
		   (SELECT count(*) FROM delivery.audit_operations
		     WHERE tenant_id = $1 AND operation_kind = 'PIPELINE_RUN_TERMINAL'
		       AND target_id = $6)`,
		sourceProcessTenantID,
		auditv1.ActionDevOpsSourceEventAdmitted,
		auditv1.ActionDevOpsPipelineRunCreated,
		correlationID,
		auditv1.ActionDevOpsPipelineRunCompleted,
		run.ID,
	).Scan(
		&sourceEvents, &pipelineRuns, &admittedFacts, &createdFacts,
		&completedFacts, &terminalOperations,
	)
	if err != nil || sourceEvents != 1 || pipelineRuns != 1 ||
		admittedFacts != 1 || createdFacts != 1 || completedFacts != 1 ||
		terminalOperations != 1 {
		t.Fatalf(
			"source process evidence events=%d runs=%d admitted=%d created=%d completed=%d terminal=%d err=%v",
			sourceEvents, pipelineRuns, admittedFacts, createdFacts, completedFacts,
			terminalOperations, err,
		)
	}
	assertSourceProcessDatabaseSafe(t, ctx, admin, secrets)
	for _, content := range files {
		for _, secret := range secrets {
			if strings.Contains(string(content), secret) {
				t.Fatal("source process archive leaked protected material")
			}
		}
	}
}

func sourceProcessArchiveFiles(t *testing.T, ctx context.Context, archiveRoot string, receipt sourcearchive.Receipt) map[string][]byte {
	t.Helper()
	store, err := sourcearchivefile.New(archiveRoot)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Open(ctx, receipt)
	if err != nil {
		t.Fatal(err)
	}
	archive, readErr := io.ReadAll(io.LimitReader(reader, sourcearchive.MaximumArchiveBytes+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || int64(len(archive)) != receipt.ArchiveBytes {
		t.Fatalf("read source process archive: read=%v close=%v", readErr, closeErr)
	}
	defer clear(archive)
	return readSourceProcessArchive(t, archive)
}

func readSourceProcessArchive(t *testing.T, document []byte) map[string][]byte {
	t.Helper()
	compressed, err := gzip.NewReader(bytes.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	files := make(map[string][]byte)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || header == nil || header.Typeflag != tar.TypeReg {
			t.Fatalf("read source process archive header=%#v err=%v", header, err)
		}
		content, err := io.ReadAll(io.LimitReader(reader, sourcearchive.MaximumExpandedBytes+1))
		if err != nil || int64(len(content)) != header.Size {
			t.Fatalf("read source process archive file %q err=%v", header.Name, err)
		}
		files[header.Name] = content
	}
	return files
}

func sourceProcessMapKeys(values map[string][]byte) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}

func assertSourceProcessDatabaseSafe(
	t *testing.T,
	ctx context.Context,
	admin *pgx.Conn,
	secrets []string,
) {
	t.Helper()
	rows, err := admin.Query(
		ctx,
		`WITH documents(document) AS (
		   SELECT document FROM delivery.projects
		   UNION ALL SELECT document FROM delivery.source_connections
		   UNION ALL SELECT document FROM delivery.repository_bindings
		   UNION ALL SELECT document FROM delivery.repository_binding_revisions
		   UNION ALL SELECT document FROM delivery.pipelines
		   UNION ALL SELECT document FROM delivery.pipeline_revisions
		   UNION ALL SELECT document FROM delivery.source_events
		   UNION ALL SELECT document FROM delivery.pipeline_runs
		   UNION ALL SELECT document FROM delivery.build_receipts
		   UNION ALL SELECT document FROM delivery.check_receipts
		   UNION ALL SELECT document FROM delivery.mutations
		   UNION ALL SELECT result_document FROM delivery.mutations
		   UNION ALL SELECT document FROM delivery.audit_outbox
		 )
		 SELECT document::text FROM documents`,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var document string
		if err := rows.Scan(&document); err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if strings.Contains(document, secret) {
				t.Fatal("source process database leaked protected material")
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func assertSourceProcessOutputSafe(
	t *testing.T,
	children []*executionProcessChild,
	protected []string,
) {
	t.Helper()
	for _, child := range children {
		output := child.output()
		for _, value := range protected {
			if value != "" && strings.Contains(output, value) {
				t.Errorf("source process output leaked protected input")
			}
		}
	}
}
