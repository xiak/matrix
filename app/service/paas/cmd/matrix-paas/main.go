package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/installation/nodeconfig"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
	"github.com/xiak/matrix/app/service/internal/processmtls"
	"github.com/xiak/matrix/app/service/paas/cmd/internal/managedcatalog"
	"github.com/xiak/matrix/app/service/paas/cmd/internal/nodeconnections"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/data/enrollmentissuer"
	iamhttp "github.com/xiak/matrix/app/service/paas/internal/apphosting/data/iamhttp"
	paaspostgres "github.com/xiak/matrix/app/service/paas/internal/apphosting/data/postgres"
	paashttp "github.com/xiak/matrix/app/service/paas/internal/apphosting/service/nethttp"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/executionadmission"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/nodeenrollment"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/terminalsession"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/verifyinstallation"
	centerauthority "github.com/xiak/matrix/app/service/paas/internal/composition/data/authority"
	centerpostgres "github.com/xiak/matrix/app/service/paas/internal/composition/data/postgres"
	centerhttp "github.com/xiak/matrix/app/service/paas/internal/composition/service/nethttp"
	managedserviceiam "github.com/xiak/matrix/app/service/paas/internal/managedservice/data/iamhttp"
	managedservicepostgres "github.com/xiak/matrix/app/service/paas/internal/managedservice/data/postgres"
	managedservicehttp "github.com/xiak/matrix/app/service/paas/internal/managedservice/service/nethttp"
	managedserviceusecase "github.com/xiak/matrix/app/service/paas/internal/managedservice/usecase"
)

const (
	databaseDSNFileEnvironment           = "MATRIX_PAAS_DATABASE_DSN_FILE"
	iamEndpointEnvironment               = "MATRIX_PAAS_IAM_ENDPOINT"
	serviceCredentialFileEnvironment     = "MATRIX_PAAS_SERVICE_CREDENTIAL_FILE"
	cursorKeyFileEnvironment             = "MATRIX_PAAS_CURSOR_KEY_FILE"
	listenAddressEnvironment             = "MATRIX_PAAS_LISTEN_ADDRESS"
	installationIDEnvironment            = "MATRIX_PAAS_INSTALLATION_ID"
	northboundOriginEnvironment          = "MATRIX_PAAS_NORTHBOUND_ORIGIN"
	edgeAssertionFileEnvironment         = "MATRIX_PAAS_EDGE_ASSERTION_FILE"
	releaseIDEnvironment                 = "MATRIX_PAAS_RELEASE_ID"
	verificationDigestEnvironment        = "MATRIX_PAAS_VERIFICATION_ARTIFACT_DIGEST"
	nodeConnectionsFileEnvironment       = "MATRIX_PAAS_NODE_CONNECTIONS_FILE"
	publicBasePathEnvironment            = "MATRIX_PAAS_PUBLIC_BASE_PATH"
	terminalCookieSecureEnvironment      = "MATRIX_PAAS_TERMINAL_COOKIE_SECURE"
	enrollmentIssuerCertEnvironment      = "MATRIX_PAAS_ENROLLMENT_ISSUER_CERTIFICATE_FILE"
	enrollmentIssuerKeyEnvironment       = "MATRIX_PAAS_ENROLLMENT_ISSUER_PRIVATE_KEY_FILE"
	enrollmentControllerCertEnvironment  = "MATRIX_PAAS_ENROLLMENT_CONTROLLER_CERTIFICATE_FILE"
	enrollmentControllerKeyEnvironment   = "MATRIX_PAAS_ENROLLMENT_CONTROLLER_PRIVATE_KEY_FILE"
	enrollmentControllerTrustEnvironment = "MATRIX_PAAS_ENROLLMENT_CONTROLLER_TRUST_FILE"
)

type configuration struct {
	managedOnly               bool
	databaseDSNFile           string
	iamEndpoint               string
	serviceCredentialFile     string
	cursorKeyFile             string
	listenAddress             string
	installationID            string
	northboundOrigin          string
	edgeAssertionFile         string
	releaseID                 string
	verificationDigest        string
	nodeConnectionsFile       string
	publicBasePath            string
	terminalCookieSecure      bool
	enrollmentIssuerCert      string
	enrollmentIssuerKey       string
	enrollmentControllerCert  string
	enrollmentControllerKey   string
	enrollmentControllerTrust string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "matrix PaaS process failed")
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	config, err := loadConfiguration()
	if err != nil {
		return err
	}
	dsn, err := processconfig.ReadText(config.databaseDSNFile, 16*1024, true)
	if err != nil {
		return err
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("PaaS database configuration is invalid")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return errors.New("PaaS database pool cannot start")
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return errors.New("PaaS database is unavailable")
	}
	credentialText, err := processconfig.ReadText(
		config.serviceCredentialFile,
		16*1024,
		true,
	)
	if err != nil {
		return err
	}
	credential, err := iamv1.NewSecret(credentialText)
	credentialText = ""
	if err != nil {
		return errors.New("PaaS service credential is invalid")
	}
	managedServiceAuthorizer, err := managedserviceiam.NewClient(managedserviceiam.Config{
		Endpoint: config.iamEndpoint, ServiceCredential: credential,
	})
	if err != nil {
		return err
	}
	installedCatalog, err := managedcatalog.FromRelease(os.Getenv(managedserviceadapterv1.BindingsEnvironment))
	if err != nil {
		return err
	}
	managedServiceRepository, err := managedservicepostgres.NewRepository(pool)
	if err != nil {
		return err
	}
	inspectedAt := time.Now().UTC().Truncate(time.Microsecond)
	managedServiceWorkflow, err := managedserviceusecase.NewService(
		managedServiceRepository,
		managedserviceusecase.Config{
			Authorizer:            managedServiceAuthorizer,
			Catalog:               installedCatalog,
			WorkloadRoleAuthority: managedServiceAuthorizer,
			WorkloadRoleRuntime:   managedServiceAuthorizer,
			Region: managedservicev1.Region{
				ID: "local-primary", DisplayName: "本机主区域",
				Profile: managedservicev1.RegionLocalMachine,
				State:   managedservicev1.RegionReady, InspectedAt: &inspectedAt,
				Capacity: managedservicev1.RegionCapacity{
					CPUMillicores: 4000, MemoryMiB: 8192, StorageGiB: 100,
				},
			},
		},
	)
	if err != nil {
		return err
	}
	managedServiceHandler, err := managedservicehttp.NewHandler(
		managedServiceAuthorizer, managedServiceWorkflow, managedservicehttp.Config{},
	)
	if err != nil {
		return err
	}
	handler := http.NewServeMux()
	handler.Handle("/managed-services/", managedServiceHandler)
	sources := &centerauthority.Sources{IAM: managedServiceAuthorizer, Products: managedServiceWorkflow}
	handler.Handle(centerhttp.Prefix, centerhttp.Handler(sources, centerpostgres.Store{Pool: pool}))
	if config.managedOnly {
		if len(installedCatalog.ListServices()) == 0 {
			return errors.New("managed service catalog is empty")
		}
		ready, err := processhttp.NewReadinessHandler(func(ctx context.Context) error {
			if err := pool.Ping(ctx); err != nil {
				return err
			}
			return managedServiceAuthorizer.Ready(ctx)
		})
		if err != nil {
			return err
		}
		handler.Handle("/ready", ready)
		return serve(ctx, config, handler)
	}
	return serveHosting(ctx, config, credential, pool, handler, sources)
}

func serveHosting(ctx context.Context, config configuration, credential iamv1.Secret, pool *pgxpool.Pool, handler *http.ServeMux, sources *centerauthority.Sources) error {
	cursorKey, err := readPaaSCursorKey(config.cursorKeyFile)
	if err != nil {
		return err
	}
	defer clear(cursorKey)
	edgeAssertion, err := processconfig.ReadFile(config.edgeAssertionFile, 64, true)
	if err != nil {
		return errors.New("PaaS edge assertion is unavailable")
	}
	defer clear(edgeAssertion)
	authorizer, err := iamhttp.NewClient(iamhttp.Config{
		Endpoint: config.iamEndpoint, ServiceCredential: credential, InstallationID: config.installationID,
	})
	if err != nil {
		return err
	}
	repository, err := paaspostgres.NewApplicationRepository(pool)
	if err != nil {
		return err
	}
	workflow, err := applicationlifecycle.NewUsecase(
		repository,
		applicationlifecycle.Config{SalesClosed: os.Getenv("MATRIX_PRODUCT_SALES_CLOSED") != "", MaxTransactionAttempts: 5},
	)
	if err != nil {
		return err
	}
	installationVerifier, err := verifyinstallation.NewService(
		authorizer,
		workflow,
		verifyinstallation.Config{
			InstallationID: config.installationID,
			ReleaseID:      config.releaseID,
			ArtifactDigest: config.verificationDigest,
		},
	)
	if err != nil {
		return err
	}
	bindings, closeBindings, err := loadNodeBindings(config.nodeConnectionsFile, config.installationID)
	if err != nil {
		return err
	}
	defer closeBindings()
	connectionRepository, err := paaspostgres.NewEnrolledNodeConnectionRepository(pool)
	if err != nil {
		return err
	}
	dynamicConnections, err := nodeconnections.NewDynamic(connectionRepository, nodeconnections.DynamicConfig{
		InstallationID: config.installationID, ControllerID: nodeconfig.DefaultControllerID,
		CertificateFile: config.enrollmentControllerCert,
		PrivateKeyFile:  config.enrollmentControllerKey,
		TrustFile:       config.enrollmentControllerTrust,
	})
	if err != nil {
		return err
	}
	terminalConnector, err := terminalRouter(config.installationID, bindings, dynamicConnections)
	if err != nil {
		return err
	}
	executionRepository, err := paaspostgres.NewExecutionAdmissionRepository(pool)
	if err != nil {
		return err
	}
	execution, err := executionadmission.New(executionRepository, executionadmission.Config{
		InstallationID: config.installationID, Bindings: bindings, DynamicBindings: dynamicConnections,
		ObservationTimeout: 5 * time.Second, MaximumObservationAge: 15 * time.Second,
		MaxTransactionAttempts: 5,
	})
	if err != nil {
		return err
	}
	issuerCertificate, err := processconfig.ReadFile(config.enrollmentIssuerCert, 64*1024, true)
	if err != nil {
		return err
	}
	defer clear(issuerCertificate)
	issuerPrivateKey, err := processconfig.ReadFile(config.enrollmentIssuerKey, 16*1024, true)
	if err != nil {
		return err
	}
	defer clear(issuerPrivateKey)
	enrollmentIssuer, err := enrollmentissuer.New(config.installationID, issuerCertificate, issuerPrivateKey)
	if err != nil {
		return err
	}
	enrollmentRepository, err := paaspostgres.NewNodeEnrollmentRepository(pool)
	if err != nil {
		return err
	}
	enrollmentWorkflow, err := nodeenrollment.New(enrollmentRepository, enrollmentIssuer, nodeenrollment.Config{
		InstallationID: config.installationID, Lifetime: 15 * time.Minute,
		CertificateLifetime: 30 * 24 * time.Hour, RecoveryChallengeLifetime: 2 * time.Minute,
		SupportedRuntimeContractDigest: nodeconfig.ContractDigest(), ControllerID: nodeconfig.DefaultControllerID,
		ManagementPort: nodeconfig.DefaultManagementPort, CollectorPort: nodeconfig.DefaultCollectorPort,
		CompletionProbeTimeout: 5 * time.Second, CompletionProbe: dynamicConnections,
		CompletionAdmission: execution, MaxTransactionAttempts: 5,
	})
	if err != nil {
		return err
	}
	terminalRepository, err := paaspostgres.NewTerminalSessionRepository(pool)
	if err != nil {
		return err
	}
	terminalWorkflow, err := terminalsession.New(terminalRepository, terminalsession.Config{MaxTransactionAttempts: 5})
	if err != nil {
		return err
	}
	refreshContext, stopRefresh := context.WithCancel(ctx)
	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			_ = execution.Refresh(refreshContext)
			select {
			case <-refreshContext.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() { stopRefresh(); <-refreshDone }()
	apphostingHandler, err := paashttp.NewHandler(
		authorizer, workflow, execution, enrollmentWorkflow, terminalWorkflow, terminalConnector, installationVerifier,
		paashttp.Config{
			NorthboundOrigin:       config.northboundOrigin,
			InstallationID:         config.installationID,
			EdgeAssertion:          edgeAssertion,
			CursorKey:              cursorKey,
			TerminalPublicBasePath: config.publicBasePath,
			TerminalCookieSecure:   config.terminalCookieSecure,
			Readiness: func(readinessContext context.Context) (paasv1.Readiness, error) {
				readiness, err := repository.Readiness(readinessContext)
				if err != nil || readiness.State != paasv1.ReadinessReady {
					return readiness, err
				}
				if err := authorizer.Ready(readinessContext); err != nil {
					readiness.State = paasv1.ReadinessNotReady
				}
				return readiness, nil
			},
		})
	clear(cursorKey)
	clear(edgeAssertion)
	if err != nil {
		return err
	}
	sources.Hosting = apphostingHandler
	handler.Handle("/", apphostingHandler)
	run := func(life context.Context) error { return serve(life, config, handler) }
	addEndpoint := func(dir, client, server string, private http.Handler) error {
		if paasv1.ValidateID("installation", config.installationID) != nil {
			return errors.New("invalid hosting installation")
		}
		address, security, e := processmtls.ServiceServer(dir, server, client)
		if e != nil {
			return e
		}
		next := run
		run = func(life context.Context) error {
			return processhttp.ServeTLSWithBackground(life, address, private, security, next)
		}
		return nil
	}
	if dir := os.Getenv("MATRIX_PAAS_DELIVERY_OBSERVER_DIRECTORY"); dir != "" {
		client, server := paasv1.DeliveryProbeIdentities(config.installationID)
		if e := addEndpoint(dir, client, server, paashttp.DeliveryObserverHandler(config.installationID, workflow, authorizer)); e != nil {
			return e
		}
	}
	if dir := os.Getenv("MATRIX_PAAS_DELIVERY_WRITER_DIRECTORY"); dir != "" {
		client, server := paasv1.DeliveryEffectIdentities(config.installationID)
		if e := addEndpoint(dir, client, server, paashttp.DeliveryEffectHandler(config.installationID, workflow, authorizer)); e != nil {
			return e
		}
	}
	return run(ctx)
}

func serve(ctx context.Context, config configuration, handler http.Handler) error {
	browserHandler, err := processhttp.BrowserSessionHandler(handler, os.Getenv("MATRIX_BROWSER_ORIGIN"))
	if err != nil {
		return err
	}
	return processhttp.Serve(ctx, config.listenAddress, browserHandler)
}

func loadConfiguration() (configuration, error) {
	only, err := managedserviceadapterv1.ManagedProcess(os.Getenv(managedserviceadapterv1.ExecutionEnvironment))
	if err != nil {
		return configuration{}, err
	}
	if only {
		c := configuration{managedOnly: true, databaseDSNFile: os.Getenv(databaseDSNFileEnvironment), iamEndpoint: os.Getenv(iamEndpointEnvironment), serviceCredentialFile: os.Getenv(serviceCredentialFileEnvironment), listenAddress: os.Getenv(listenAddressEnvironment)}
		if c.databaseDSNFile == "" || c.iamEndpoint == "" || c.serviceCredentialFile == "" || c.listenAddress == "" {
			return configuration{}, errors.New("managed API configuration is incomplete")
		}
		return c, nil
	}
	terminalCookieSecure := false
	switch os.Getenv(terminalCookieSecureEnvironment) {
	case "", "false":
	case "true":
		terminalCookieSecure = true
	default:
		return configuration{}, errors.New("PaaS terminal cookie security configuration is invalid")
	}
	config := configuration{
		databaseDSNFile:           os.Getenv(databaseDSNFileEnvironment),
		iamEndpoint:               os.Getenv(iamEndpointEnvironment),
		serviceCredentialFile:     os.Getenv(serviceCredentialFileEnvironment),
		cursorKeyFile:             os.Getenv(cursorKeyFileEnvironment),
		listenAddress:             os.Getenv(listenAddressEnvironment),
		installationID:            os.Getenv(installationIDEnvironment),
		northboundOrigin:          os.Getenv(northboundOriginEnvironment),
		edgeAssertionFile:         os.Getenv(edgeAssertionFileEnvironment),
		releaseID:                 os.Getenv(releaseIDEnvironment),
		verificationDigest:        os.Getenv(verificationDigestEnvironment),
		nodeConnectionsFile:       os.Getenv(nodeConnectionsFileEnvironment),
		publicBasePath:            os.Getenv(publicBasePathEnvironment),
		terminalCookieSecure:      terminalCookieSecure,
		enrollmentIssuerCert:      os.Getenv(enrollmentIssuerCertEnvironment),
		enrollmentIssuerKey:       os.Getenv(enrollmentIssuerKeyEnvironment),
		enrollmentControllerCert:  os.Getenv(enrollmentControllerCertEnvironment),
		enrollmentControllerKey:   os.Getenv(enrollmentControllerKeyEnvironment),
		enrollmentControllerTrust: os.Getenv(enrollmentControllerTrustEnvironment),
	}
	if config.databaseDSNFile == "" || config.iamEndpoint == "" ||
		config.serviceCredentialFile == "" || config.cursorKeyFile == "" || config.listenAddress == "" ||
		config.installationID == "" || config.northboundOrigin == "" || config.edgeAssertionFile == "" ||
		config.releaseID == "" || config.verificationDigest == "" ||
		config.nodeConnectionsFile == "" || config.enrollmentIssuerCert == "" ||
		config.enrollmentIssuerKey == "" || config.enrollmentControllerCert == "" ||
		config.enrollmentControllerKey == "" || config.enrollmentControllerTrust == "" {
		return configuration{}, errors.New("PaaS process configuration is incomplete")
	}
	return config, nil
}

func readPaaSCursorKey(path string) ([]byte, error) {
	encoded, err := processconfig.ReadFile(path, 64, true)
	if err != nil {
		return nil, errors.New("PaaS cursor key is unavailable")
	}
	defer clear(encoded)
	if len(encoded) != 64 {
		return nil, errors.New("PaaS cursor key is invalid")
	}
	for _, character := range encoded {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return nil, errors.New("PaaS cursor key is invalid")
		}
	}
	key := make([]byte, 32)
	if _, err := hex.Decode(key, encoded); err != nil {
		clear(key)
		return nil, errors.New("PaaS cursor key is invalid")
	}
	return key, nil
}
