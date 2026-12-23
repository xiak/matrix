package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	ledger "github.com/xiak/matrix/app/service/audit/internal/data/exchange"
	iamhttp "github.com/xiak/matrix/app/service/audit/internal/data/iamhttp"
	auditpostgres "github.com/xiak/matrix/app/service/audit/internal/data/postgres"
	sitedb "github.com/xiak/matrix/app/service/audit/internal/data/site"
	audithttp "github.com/xiak/matrix/app/service/audit/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/audit/internal/usecase/auditlog"
	exchange "github.com/xiak/matrix/app/service/audit/internal/usecase/exchange"
	site "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
)

const (
	databaseDSNFileEnvironment       = "MATRIX_AUDIT_DATABASE_DSN_FILE"
	iamEndpointEnvironment           = "MATRIX_AUDIT_IAM_ENDPOINT"
	serviceCredentialFileEnvironment = "MATRIX_AUDIT_SERVICE_CREDENTIAL_FILE"
	cursorKeyFileEnvironment         = "MATRIX_AUDIT_CURSOR_KEY_FILE"
	listenAddressEnvironment         = "MATRIX_AUDIT_LISTEN_ADDRESS"
	installationIDEnvironment        = "MATRIX_AUDIT_INSTALLATION_ID"
	northboundOriginEnvironment      = "MATRIX_AUDIT_NORTHBOUND_ORIGIN"
	edgeAssertionFileEnvironment     = "MATRIX_AUDIT_EDGE_ASSERTION_FILE"
)

type configuration struct {
	databaseDSNFile       string
	iamEndpoint           string
	serviceCredentialFile string
	cursorKeyFile         string
	listenAddress         string
	installationID        string
	northboundOrigin      string
	edgeAssertionFile     string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "matrix Audit process failed")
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
		return errors.New("Audit database configuration is invalid")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return errors.New("Audit database pool cannot start")
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return errors.New("Audit database is unavailable")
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
		return errors.New("Audit service credential is invalid")
	}
	cursorText, err := processconfig.ReadText(config.cursorKeyFile, 64, true)
	if err != nil {
		return err
	}
	cursorKey, err := hex.DecodeString(cursorText)
	cursorText = ""
	if err != nil || len(cursorKey) != 32 {
		clear(cursorKey)
		return errors.New("Audit cursor key is invalid")
	}
	var edgeAssertion []byte
	if config.edgeAssertionFile != "" {
		edgeAssertion, err = processconfig.ReadFile(config.edgeAssertionFile, 64, true)
		if err != nil {
			clear(cursorKey)
			return errors.New("Audit edge assertion is unavailable")
		}
	}
	defer clear(edgeAssertion)
	iamClient, err := iamhttp.NewClient(iamhttp.Config{
		Endpoint: config.iamEndpoint, ServiceCredential: credential,
	})
	if err != nil {
		clear(cursorKey)
		return err
	}
	repository, err := auditpostgres.NewRepository(pool)
	if err != nil {
		clear(cursorKey)
		return err
	}
	workflow, err := auditlog.NewService(repository, iamClient, auditlog.Config{CursorKey: cursorKey, InstallationID: config.installationID})
	clear(cursorKey)
	if err != nil {
		return err
	}
	// An optional projection cannot make mandatory evidence ingestion depend
	// on the availability of the exchange pool.
	var sites *site.Control
	var pilot *exchange.Service
	if path := os.Getenv("MATRIX_AUDIT_EXCHANGE_DSN_FILE"); path != "" {
		if pool, err := exchangePool(ctx, path); err == nil && config.installationID != "" {
			defer pool.Close()
			if os.Getenv("MATRIX_AUDIT_SITES") == "1" {
				sites = &site.Control{Identity: workflow, Registry: sitedb.Registry{Pool: pool}}
			}
			pilot = &exchange.Service{Outlet: workflow, Ledger: &ledger.Ledger{Pool: pool}, Routes: []exchange.Route{exchange.Bind("direct", 1, "local-transaction-v1", nil)}}
			if secret := os.Getenv("MATRIX_AUDIT_JETSTREAM_PASSWORD_FILE"); secret != "" {
				if password, readErr := processconfig.ReadText(secret, 256, true); readErr == nil && len(password) >= 32 {
					broker := ledger.NewBroker(password)
					defer broker.Close()
					pilot.Routes = append(pilot.Routes, exchange.Bind("relay", 1, "internal-stream-inbox-v1", broker))
				} else {
					fmt.Fprintln(os.Stderr, "Optional event handoff configuration unavailable")
				}
			}
		} else {
			if pool != nil {
				pool.Close()
			}
			fmt.Fprintln(os.Stderr, "Restricted event exchange configuration unavailable")
		}
	}
	handler, err := audithttp.NewHandler(workflow, audithttp.Config{
		Sites:            sites,
		Exchange:         pilot,
		NorthboundOrigin: config.northboundOrigin,
		InstallationID:   config.installationID,
		EdgeAssertion:    edgeAssertion,
	})
	clear(edgeAssertion)
	if err != nil {
		return err
	}
	handler, err = processhttp.BrowserSessionHandler(handler, os.Getenv("MATRIX_BROWSER_ORIGIN"))
	if err != nil {
		return err
	}
	return processhttp.Serve(ctx, config.listenAddress, handler)
}

func loadConfiguration() (configuration, error) {
	config := configuration{
		databaseDSNFile:       os.Getenv(databaseDSNFileEnvironment),
		iamEndpoint:           os.Getenv(iamEndpointEnvironment),
		serviceCredentialFile: os.Getenv(serviceCredentialFileEnvironment),
		cursorKeyFile:         os.Getenv(cursorKeyFileEnvironment),
		listenAddress:         os.Getenv(listenAddressEnvironment),
		installationID:        os.Getenv(installationIDEnvironment),
		northboundOrigin:      os.Getenv(northboundOriginEnvironment),
		edgeAssertionFile:     os.Getenv(edgeAssertionFileEnvironment),
	}
	if config.databaseDSNFile == "" || config.iamEndpoint == "" ||
		config.serviceCredentialFile == "" || config.cursorKeyFile == "" ||
		config.listenAddress == "" {
		return configuration{}, errors.New("Audit process configuration is incomplete")
	}
	accessKeyFields := 0
	for _, value := range []string{config.installationID, config.northboundOrigin, config.edgeAssertionFile} {
		if value != "" {
			accessKeyFields++
		}
	}
	if accessKeyFields != 0 && accessKeyFields != 3 {
		return configuration{}, errors.New("Audit AccessKey configuration is incomplete")
	}
	return config, nil
}

func exchangePool(ctx context.Context, path string) (*pgxpool.Pool, error) {
	dsn, err := processconfig.ReadText(path, 16*1024, true)
	if err != nil {
		return nil, err
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	config.MaxConns = 3
	config.MinConns = 0
	config.ConnConfig.RuntimeParams["application_name"] = "matrix-evidence-exchange"
	return pgxpool.NewWithConfig(ctx, config)
}
