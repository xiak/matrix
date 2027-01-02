package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitlab"
	iamhttp "github.com/xiak/matrix/app/service/devops/internal/delivery/data/iamhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/jira"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/paashttp"
	devopspostgres "github.com/xiak/matrix/app/service/devops/internal/delivery/data/postgres"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcecredentialfile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/sourcetrustfile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	devopshttp "github.com/xiak/matrix/app/service/devops/internal/delivery/service/nethttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceingress"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
)

const (
	projectLimitEnvironment          = "MATRIX_DEVOPS_PROJECT_LIMIT_PER_TENANT"
	databaseDSNFileEnvironment       = "MATRIX_DEVOPS_DATABASE_DSN_FILE"
	iamEndpointEnvironment           = "MATRIX_DEVOPS_IAM_ENDPOINT"
	serviceCredentialFileEnvironment = "MATRIX_DEVOPS_SERVICE_CREDENTIAL_FILE"
	webhookSecretRootEnvironment     = "MATRIX_DEVOPS_WEBHOOK_SECRET_ROOT"
	listenAddressEnvironment         = "MATRIX_DEVOPS_LISTEN_ADDRESS"
)

type configuration struct {
	projectLimitPerTenant uint32
	databaseDSNFile       string
	iamEndpoint           string
	serviceCredentialFile string
	webhookSecretRoot     string
	listenAddress         string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "matrix DevOps process failed")
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if len(os.Args) == 4 && os.Args[1] == "webhook-relay" {
		relay, err := devopshttp.NewWebhookRelay(devopsv1.TenantID(os.Args[2]), devopsv1.ResourceID(os.Args[3]), gitea.AdapterID)
		if err != nil {
			return err
		}
		return processhttp.Serve(ctx, "0.0.0.0:8181", relay)
	}
	config, err := loadConfiguration()
	if err != nil {
		return err
	}
	dsn, err := processconfig.ReadText(config.databaseDSNFile, 16*1024, true)
	if err != nil {
		return err
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	dsn = ""
	if err != nil {
		return errors.New("DevOps database configuration is invalid")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return errors.New("DevOps database pool cannot start")
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return errors.New("DevOps database is unavailable")
	}
	credentialText, err := processconfig.ReadText(config.serviceCredentialFile, 16*1024, true)
	if err != nil {
		return err
	}
	credential, err := iamv1.NewSecret(credentialText)
	credentialText = ""
	if err != nil {
		return errors.New("DevOps service credential is invalid")
	}
	authorizer, err := iamhttp.NewClient(iamhttp.Config{
		Endpoint: config.iamEndpoint, ServiceCredential: credential,
	})
	if err != nil {
		return err
	}
	repository, err := devopspostgres.NewControlPlaneRepository(pool)
	if err != nil {
		return err
	}
	closed := os.Getenv("MATRIX_PRODUCT_SALES_CLOSED") != ""
	var sites []pipelineconfiguration.GitLabSite
	if path := os.Getenv("MATRIX_DEVOPS_GITLAB_WEB_FILE"); path != "" {
		data, err := processconfig.ReadFile(path, devopsv1.MaxDocumentBytes, true)
		if err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if !json.Valid(data) || decoder.Decode(&sites) != nil || len(sites) == 0 {
			return errors.New("invalid GitLab browser sites")
		}
	}
	workflow, err := pipelineconfiguration.NewUsecase(
		repository, pipelineconfiguration.Config{Discoveries: repository, GitLabSites: sites,
			SalesClosed: closed, MaxTransactionAttempts: 5, ProjectLimitPerTenant: config.projectLimitPerTenant,
		},
	)
	if err != nil {
		return err
	}
	runController, err := runcontrol.NewService(
		repository, runcontrol.Config{SalesClosed: closed, MaxTransactionAttempts: 5},
	)
	if err != nil {
		return err
	}
	admission, err := runadmission.NewUsecase(
		repository, runadmission.Config{SalesClosed: closed, MaxTransactionAttempts: 5},
	)
	if err != nil {
		return err
	}
	var jiraClient *jira.Client
	if path := os.Getenv("MATRIX_DEVOPS_JIRA_APPLICATIONS_FILE"); path != "" {
		b, e := processconfig.ReadFile(path, devopsv1.MaxDocumentBytes, true)
		if e != nil {
			return errors.New("cannot read Jira application settings")
		}
		jiraClient, e = jira.New(repository, b)
		clear(b)
		if e != nil {
			return errors.New("invalid Jira project application")
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "watch-jira-workflow" {
		args := os.Args[2:]
		if jiraClient == nil || (len(args) != 7 && len(args) != 10) {
			return runadmission.ErrInvalidArgument
		}
		w := runadmission.WorkflowSubscription{Tenant: devopsv1.TenantID(args[0]), Project: devopsv1.ResourceID(args[1]), IssueKey: args[2], IssueID: args[3], StatusID: args[4], Workflow: args[5], Digest: args[6]}
		if len(args) == 10 {
			w.Source = devopsv1.ResourceID(args[7])
			w.Repository = devopsv1.ResourceID(args[8])
			w.Branch = args[9]
		}
		return watchWorkflow(ctx, func(tick context.Context) ([]domain.WorkflowInstance, error) {
			return admission.PollJiraWorkflow(tick, jiraClient, repository, w)
		})
	}
	if len(os.Args) > 1 && os.Args[1] == "watch-gitlab-workflow" {
		return watchGitLabWorkflow(ctx, admission, repository, os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "workflow-instance" {
		if len(os.Args) != 5 {
			return runadmission.ErrInvalidArgument
		}
		i, err := admission.WorkflowInstance(ctx, devopsv1.TenantID(os.Args[2]), devopsv1.ResourceID(os.Args[3]), os.Args[4])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(i)
	}
	if len(os.Args) > 1 && os.Args[1] == "sync-gitlab-mr" {
		return syncGitLabMR(ctx, admission, repository, os.Args[2:])
	}
	secretResolver, err := sourcecredentialfile.NewResolver(
		sourcecredential.PurposeWebhook, config.webhookSecretRoot,
	)
	if err != nil {
		return err
	}
	ingress, err := sourceingress.NewUsecase(
		repository, secretResolver, admission, gitea.NewAdapter(),
	)
	if err != nil {
		return err
	}
	ingress.SalesClosed = closed
	probes, _, err := loadPoolRoutes("MATRIX_DEVOPS_POOL_PROBE_DIRECTORY", false)
	if err != nil {
		return err
	}
	heartbeats, pools, err := loadPoolRoutes("MATRIX_DEVOPS_POOL_HEARTBEAT_DIRECTORY", true)
	if err != nil {
		return err
	}
	windows, scheduled, err := loadPoolRoutes("MATRIX_DEVOPS_MR_SCHEDULE_DIRECTORY", true)
	if err != nil {
		return err
	}
	for _, p := range scheduled {
		id, _ := p.ID()
		if !heartbeats.Configured(id) || os.Getenv("MATRIX_DEVOPS_MR_AUTHORITY_DIRECTORY") == "" {
			return errors.New("MR scheduling requires the same installed renewal pool and slot authority")
		}
	}
	builders, buildPools, err := loadPoolRoutes("MATRIX_DEVOPS_DELIVERY_BUILD_DIRECTORY", true)
	if err != nil {
		return err
	}
	for _, pool := range buildPools {
		id, _ := pool.ID()
		if !windows.Configured(id) || !heartbeats.Configured(id) {
			return errors.New("mainline builds require installed renewal and worker scheduling for the same pool")
		}
	}
	publishers, publicationPools, err := loadPoolRoutes("MATRIX_DEVOPS_DELIVERY_PUBLICATION_DIRECTORY", true)
	if err != nil {
		return err
	}
	for _, pool := range publicationPools {
		id, _ := pool.ID()
		if !builders.Configured(id) {
			return errors.New("publication requires the installed build authority for the same pool")
		}
	}
	ledger := &mainline.Ledger{Store: repository, Actors: authorizer, Reviews: authorizer, Delegations: authorizer, PoolReader: repository, RouteReader: repository, NodeReports: probes, SalesClosed: closed,
		Heartbeats: heartbeats, Renewals: repository, Readiness: repository, Builder: builders, BuildRoutes: repository, Publisher: publishers, Publications: repository, Attestations: heartbeats, Verifications: repository, Previews: &mainline.VerificationPreviews{}, Windows: windows}
	readers, readerPools, err := loadPoolRoutes("MATRIX_DEVOPS_INTEGRATION_READER_DIRECTORY", true)
	if err != nil {
		return err
	}
	if len(readerPools) > 0 {
		ledger.IntegrationReader, err = readers.IntegrationRoutes(readerPools)
		if err != nil {
			return err
		}
	}
	signers, hostingPools, err := loadPoolRoutes("MATRIX_DEVOPS_DELIVERY_SIGNING_DIRECTORY", true)
	if err != nil {
		return err
	}
	for _, pool := range hostingPools {
		id, err := pool.ID()
		if err != nil || !publishers.Configured(id) {
			return errors.New("hosting signing requires publication for the same pool")
		}
	}
	if jiraClient != nil {
		ledger.Jira = jiraClient
	}
	ledger.Effects = repository
	ledger.HostingStore = repository
	if dir := os.Getenv("MATRIX_DEVOPS_HOSTING_OBSERVER_DIRECTORY"); dir != "" {
		ledger.Installation = os.Getenv("MATRIX_DEVOPS_INSTALLATION_ID")
		observer, err := paashttp.NewObserver(dir, ledger.Installation)
		if err != nil {
			return err
		}
		ledger.Hosting = observer
	}
	if dir := os.Getenv("MATRIX_DEVOPS_HOSTING_WRITER_DIRECTORY"); dir != "" {
		if ledger.Hosting == nil || len(hostingPools) == 0 {
			return errors.New("hosting writer requires the independent observer and signing authorities")
		}
		writer, err := paashttp.NewWriter(dir, ledger.Installation)
		if err != nil {
			return err
		}
		ledger.Writer = writer
		ledger.Signer = signers
	} else if len(hostingPools) != 0 {
		return errors.New("hosting signer configured without writer")
	}

	var development *runadmission.Development
	if path := os.Getenv("MATRIX_DEVOPS_TASK_ROUTES_FILE"); path != "" {
		data, err := processconfig.ReadFile(path, devopsv1.MaxDocumentBytes, true)
		if err != nil {
			return err
		}
		var routes []domain.DevelopmentRoute
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if !json.Valid(data) || decoder.Decode(&routes) != nil {
			return errors.New("invalid task development routes")
		}
		keys, err := sourcecredentialfile.NewResolver(sourcecredential.PurposeGitLabDevelopment, os.Getenv("MATRIX_DEVOPS_TASK_GITLAB_ROOT"))
		if err != nil {
			return err
		}
		trust, err := sourcetrustfile.NewResolver(os.Getenv("MATRIX_DEVOPS_TASK_TRUST_ROOT"))
		if err != nil {
			return err
		}
		development, err = runadmission.NewDevelopment(admission, routes, gitlab.TaskWriter{Credentials: keys, Trust: trust}, repository)
		if err != nil {
			return err
		}
		life, stop := context.WithCancel(ctx)
		defer stop()
		go development.Watch(life, 15*time.Second, func(error) { fmt.Fprintln(os.Stderr, "development task reconciliation pending") })
	}
	handler, err := devopshttp.NewHandler(authorizer, workflow, devopshttp.Config{
		Development:   development,
		Mainline:      ledger,
		SourceIngress: ingress, RunControl: runController,
		Readiness: func(readinessContext context.Context) (devopsv1.Readiness, error) {
			readiness, checkErr := repository.Readiness(readinessContext)
			if checkErr != nil || readiness.State != devopsv1.ReadinessReady {
				return readiness, checkErr
			}
			if checkErr := authorizer.Ready(readinessContext); checkErr != nil {
				readiness.State = devopsv1.ReadinessNotReady
			}
			return readiness, nil
		},
	})
	if err != nil {
		return err
	}
	handler, err = processhttp.BrowserSessionHandler(handler, os.Getenv("MATRIX_BROWSER_ORIGIN"))
	if err != nil {
		return err
	}
	if len(pools) > 0 && !closed {
		life, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); ledger.RunHeartbeats(life, pools) }()
		defer func() { stop(); <-done }()
	}
	if dir, configured := os.LookupEnv("MATRIX_DEVOPS_MR_AUTHORITY_DIRECTORY"); configured {
		addr, security, private, err := executorgatewayhttp.VerificationListener(dir, ledger.VerifySlot)
		if err != nil {
			return err
		}
		return processhttp.ServeTLSWithBackground(ctx, addr, private, security, func(life context.Context) error { return processhttp.Serve(life, config.listenAddress, handler) })
	}
	return processhttp.Serve(ctx, config.listenAddress, handler)
}

func loadConfiguration() (configuration, error) {
	config := configuration{
		databaseDSNFile:       os.Getenv(databaseDSNFileEnvironment),
		iamEndpoint:           os.Getenv(iamEndpointEnvironment),
		serviceCredentialFile: os.Getenv(serviceCredentialFileEnvironment),
		webhookSecretRoot:     os.Getenv(webhookSecretRootEnvironment),
		listenAddress:         os.Getenv(listenAddressEnvironment),
	}
	if config.databaseDSNFile == "" || config.iamEndpoint == "" ||
		config.serviceCredentialFile == "" || config.webhookSecretRoot == "" ||
		config.listenAddress == "" {
		return configuration{}, errors.New("DevOps process configuration is incomplete")
	}
	if raw, configured := os.LookupEnv(projectLimitEnvironment); configured {
		limit, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || limit == 0 || strconv.FormatUint(limit, 10) != raw {
			return configuration{}, errors.New("DevOps tenant project limit is invalid")
		}
		config.projectLimitPerTenant = uint32(limit)
	}
	return config, nil
}

// Each route has its own CA and client credential. Changing an endpoint or a
// trust root requires changing the private installation, never the UI request.
func loadPoolRoutes(env string, heartbeat bool) (*executorgatewayhttp.PoolRoutes, []domain.PoolWorkload, error) {
	probes := &executorgatewayhttp.PoolRoutes{}
	var pools []domain.PoolWorkload
	dir, set := os.LookupEnv(env)
	if !set {
		return probes, nil, nil
	}
	bad := errors.New("invalid DevOps private pool route configuration")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, nil, bad
	}
	raw, err := processconfig.ReadFile(filepath.Join(dir, "routes.json"), 256<<10, true)
	var spec struct {
		Routes []struct {
			Pool *struct {
				Tenant     devopsv1.TenantID   `json:"tenantId"`
				Owner      string              `json:"ownerId"`
				Connection devopsv1.ResourceID `json:"connectionId"`
				ID         devopsv1.ResourceID `json:"poolId"`
				Key        string              `json:"publicKey"`
			} `json:"pool,omitempty"`
			Workload string `json:"workloadId"`
			Origin   string `json:"origin"`
		} `json:"routes"`
	}
	if err != nil || devopsv1.Decode(bytes.NewReader(raw), &spec) != nil || len(spec.Routes) == 0 || len(spec.Routes) > 1024 {
		return nil, nil, bad
	}

	for _, route := range spec.Routes {
		if devopsv1.ValidateID("workload", route.Workload) != nil || !filepath.IsLocal(route.Workload) || filepath.Base(route.Workload) != route.Workload {
			return nil, nil, bad
		}
		if (route.Pool != nil) != heartbeat {
			return nil, nil, bad
		}
		if v := route.Pool; v != nil {
			pool := domain.PoolWorkload{Tenant: v.Tenant, Connection: v.Connection, Owner: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: v.Owner}, Pool: v.ID, Signer: v.Key}
			if id, e := pool.ID(); e != nil || id != route.Workload {
				return nil, nil, bad
			}
			pools = append(pools, pool)
		}
		read := func(name string) ([]byte, error) {
			return processconfig.ReadFile(filepath.Join(dir, route.Workload, name), 16384, true)
		}
		ca, c := read("ca.pem")
		crt, t := read("client.crt")
		key, k := read("client.key")
		roots := x509.NewCertPool()
		pair, err := tls.X509KeyPair(crt, key)
		clear(key)
		if c != nil || t != nil || k != nil || !roots.AppendCertsFromPEM(ca) || err != nil || probes.Register(route.Workload, route.Origin, pair, roots) != nil {
			return nil, nil, bad
		}
	}
	return probes, pools, nil
}

func syncGitLabMR(ctx context.Context, admission *runadmission.Usecase, reader runadmission.MergeRequestReader, args []string) error {
	if len(args) != 5 {
		return runadmission.ErrInvalidArgument
	}
	iid, err := strconv.ParseUint(args[4], 10, 64)
	if err != nil || strconv.FormatUint(iid, 10) != args[4] {
		return runadmission.ErrInvalidArgument
	}
	result, err := admission.SyncGitLabMR(ctx, reader, devopsv1.TenantID(args[0]), devopsv1.ResourceID(args[1]), devopsv1.ResourceID(args[2]), devopsv1.ResourceID(args[3]), iid)
	if err != nil {
		return err
	}
	runs := make([]devopsv1.ResourceID, len(result.Admission.Runs))
	for i, r := range result.Admission.Runs {
		runs[i] = r.ID
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Event    devopsv1.ResourceID   `json:"eventId"`
		Runs     []devopsv1.ResourceID `json:"runIds"`
		Replayed bool                  `json:"replayed"`
	}{result.Admission.Event.ID, runs, result.Replayed})
}

func watchGitLabWorkflow(ctx context.Context, u *runadmission.Usecase, reader runadmission.MergeRequestReader, args []string) error {
	if len(args) != 7 {
		return runadmission.ErrInvalidArgument
	}
	w := runadmission.WorkflowSubscription{Tenant: devopsv1.TenantID(args[0]), Project: devopsv1.ResourceID(args[1]), Source: devopsv1.ResourceID(args[2]), Repository: devopsv1.ResourceID(args[3]), Branch: args[4], Workflow: args[5], Digest: args[6]}
	return watchWorkflow(ctx, func(tick context.Context) ([]domain.WorkflowInstance, error) {
		return u.PollGitLabWorkflow(tick, reader, w)
	})
}
func watchWorkflow(ctx context.Context, poll func(context.Context) ([]domain.WorkflowInstance, error)) error {
	encode := json.NewEncoder(os.Stdout)
	const interval = 15 * time.Second
	delay := interval
	for ctx.Err() == nil {
		tick, cancel := context.WithTimeout(ctx, time.Minute)
		updates, err := poll(tick)
		cancel()
		for _, i := range updates {
			// Do not duplicate issue contents in process logs.
			var output any = i
			if i.Start.Trigger.Ticket.ID != "" {
				output = map[string]any{"instanceId": i.Start.ID, "state": i.State, "sequence": len(i.Events)}
			}
			if err := encode.Encode(output); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, runadmission.ErrInvalidArgument) || errors.Is(err, domain.ErrInvalidFlow) {
			return err
		}
		if err != nil {
			delay = min(time.Minute, delay*2)
			// Never put a provider response or access material in worker logs.
			fmt.Fprintln(os.Stderr, "workflow poll deferred")
		} else {
			delay = interval
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}
