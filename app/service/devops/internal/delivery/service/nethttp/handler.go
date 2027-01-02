// Package nethttp exposes the strict Matrix DevOps delivery v1 HTTP boundary.
package nethttp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceingress"
)

type Workflow interface {
	GitLabWeb(context.Context, pipelineconfiguration.DiscoverRepositoriesQuery, devopsv1.ResourceID, string) *devopsv1.GitLabWeb
	GetProject(context.Context, pipelineconfiguration.GetProjectQuery) (devopsv1.DevOpsProject, error)
	GetSourceConnection(context.Context, pipelineconfiguration.GetSourceConnectionQuery) (devopsv1.SourceConnection, error)
	GitLabAccount(context.Context, pipelineconfiguration.DiscoverRepositoriesQuery, devopsv1.GitLabAccountRequest) (devopsv1.GitLabAccountView, error)
	DiscoverRepositories(context.Context, pipelineconfiguration.DiscoverRepositoriesQuery) (devopsv1.RepositoryCandidates, error)
	ListRepositoryConnections(context.Context, pipelineconfiguration.RepositoryDirectoryQuery) (devopsv1.RepositoryConnectionPage, error)
	ListRepositorySources(context.Context, pipelineconfiguration.RepositoryDirectoryQuery) (devopsv1.RepositorySourcePage, error)
	ListRepositoryBindings(context.Context, pipelineconfiguration.RepositoryDirectoryQuery) (devopsv1.RepositoryBindingPage, error)
	GetRepositoryBinding(context.Context, pipelineconfiguration.GetRepositoryBindingQuery) (devopsv1.RepositoryBinding, error)
	GetPipeline(context.Context, pipelineconfiguration.GetPipelineQuery) (devopsv1.Pipeline, error)
	GetPipelineRevision(context.Context, pipelineconfiguration.GetPipelineRevisionQuery) (devopsv1.PipelineRevision, error)
	CreateProject(context.Context, pipelineconfiguration.CreateProjectCommand) (pipelineconfiguration.Result[devopsv1.DevOpsProject], error)
	CreateSourceConnection(context.Context, pipelineconfiguration.CreateSourceConnectionCommand) (pipelineconfiguration.Result[devopsv1.SourceConnection], error)
	UpdateSourceConnection(context.Context, pipelineconfiguration.UpdateSourceConnectionCommand) (pipelineconfiguration.Result[devopsv1.SourceConnection], error)
	RecheckSourceConnection(context.Context, pipelineconfiguration.RecheckSourceConnectionCommand) (pipelineconfiguration.Result[devopsv1.SourceConnection], error)
	CreateRepositoryBinding(context.Context, pipelineconfiguration.CreateRepositoryBindingCommand) (pipelineconfiguration.Result[devopsv1.RepositoryBinding], error)
	UpdateRepositoryBinding(context.Context, pipelineconfiguration.UpdateRepositoryBindingCommand) (pipelineconfiguration.Result[devopsv1.RepositoryBinding], error)
	RecheckRepositoryBinding(context.Context, pipelineconfiguration.RecheckRepositoryBindingCommand) (pipelineconfiguration.Result[devopsv1.RepositoryBinding], error)
	CreatePipeline(context.Context, pipelineconfiguration.CreatePipelineCommand) (pipelineconfiguration.Result[devopsv1.Pipeline], error)
	UpdatePipelineDraft(context.Context, pipelineconfiguration.UpdatePipelineDraftCommand) (pipelineconfiguration.Result[devopsv1.Pipeline], error)
	ActivatePipeline(context.Context, pipelineconfiguration.ActivatePipelineCommand) (pipelineconfiguration.Result[devopsv1.PipelineActivation], error)
}

type Config struct {
	Readiness     func(context.Context) (devopsv1.Readiness, error)
	NewRequestID  func() (string, error)
	Mainline      *mainline.Ledger
	Development   *runadmission.Development
	SourceIngress SourceIngress
	RunControl    RunControl
}

type SourceIngress interface {
	Receive(context.Context, sourceingress.Command) (sourceingress.Receipt, error)
}

type RunControl interface {
	Get(context.Context, runcontrol.GetQuery) (devopsv1.PipelineRun, error)
	Logs(context.Context, runcontrol.LogQuery) (devopsv1.PipelineRunLogPage, error)
	ObserveLogs(context.Context, runcontrol.LogQuery, port.Authorization) (runcontrol.LogSnapshot, error)
	Cancel(context.Context, runcontrol.CancelCommand) (runcontrol.Result, error)
	Replay(context.Context, runcontrol.ReplayCommand) (runcontrol.Result, error)
}

type handler struct {
	authorizer port.Authorizer
	workflow   Workflow
	ingress    SourceIngress
	runControl RunControl
	config     Config
	routes     *http.ServeMux
}

type requestIDContextKey struct{}

func NewHandler(authorizer port.Authorizer, workflow Workflow, config Config) (http.Handler, error) {
	if authorizer == nil || workflow == nil {
		return nil, errors.New("DevOps HTTP Authorizer and workflow are required")
	}
	if config.Readiness == nil || config.SourceIngress == nil || config.RunControl == nil {
		return nil, errors.New("DevOps HTTP readiness, source ingress, and run control are required")
	}
	if config.NewRequestID == nil {
		config.NewRequestID = newRequestID
	}
	value := &handler{
		authorizer: authorizer, workflow: workflow, ingress: config.SourceIngress,
		runControl: config.RunControl, config: config,
	}
	routes := http.NewServeMux()
	routes.HandleFunc("/ready", value.ready)
	routes.HandleFunc("/v1/my-work", value.personalWork)
	routes.HandleFunc("/v1/risk-subscriptions", value.riskSubscriptions)
	routes.HandleFunc("/v1/projects/{projectId}/workspace", value.projectWorkspace)
	routes.HandleFunc("/v1/projects/{projectId}/risk-register", value.riskRegister)
	routes.HandleFunc("/v1/projects/{projectId}/risk-inbox", value.riskInbox)
	routes.HandleFunc("/v1/projects/{projectId}/risk-follow-ups", value.riskFollowUp)
	routes.HandleFunc("/v1/check-history", value.checkHistory)
	routes.HandleFunc("/v1/projects", value.projects)
	routes.HandleFunc("/v1/projects/{projectId}", value.project)
	routes.HandleFunc("/v1/projects/{projectId}/pipelines/{pipelineId}/releases", value.softwareReleases)
	routes.HandleFunc("/v1/projects/{projectId}/pipelines/{pipelineId}/releases/{tag}", value.softwareReleases)
	routes.HandleFunc("/v1/projects/{projectId}/requirements", value.requirements)
	routes.HandleFunc("/v1/projects/{projectId}/requirements/{requirementId}", value.requirements)
	routes.HandleFunc("/v1/projects/{projectId}/requirements/{requirementId}/integration", value.integration)
	routes.HandleFunc("/v1/projects/{projectId}/requirements/{requirementId}/verifications", value.workflowVerification)
	routes.HandleFunc("/v1/projects/{projectId}/release-baseline", value.releaseBaseline)
	routes.HandleFunc("/v1/projects/{projectId}/release-duty", value.releaseDuty)
	routes.HandleFunc("/v1/projects/{projectId}/release-integration", value.integration)
	routes.HandleFunc("/v1/projects/{projectId}/source-connections/{sourceConnectionId}/creation-access", value.sourceCreationAccess)
	routes.HandleFunc("/v1/projects/{projectId}/source-connections/{sourceConnectionId}/gitlab-account", value.gitLabAccount)
	routes.HandleFunc("/v1/projects/{projectId}/jira", value.jira)
	routes.HandleFunc("/v1/projects/{projectId}/source-connections/{sourceConnectionId}/repositories", value.discoverRepositories)
	routes.HandleFunc("/v1/projects/{projectId}/repository-bindings", repositoryDirectory(value, "sourceConnectionId", value.workflow.ListRepositoryBindings))
	routes.HandleFunc("/v1/projects/{projectId}/repository-connections", repositoryDirectory(value, "", value.workflow.ListRepositoryConnections))
	routes.HandleFunc("/v1/projects/{projectId}/source-connections", repositoryDirectory(value, "origin", value.workflow.ListRepositorySources))
	routes.HandleFunc("/v1/projects/{projectId}/go-module-usage", value.moduleUsage)
	routes.HandleFunc("/v1/projects/{projectId}/check-metrics", value.checkMetrics)
	routes.HandleFunc("/v1/projects/{projectId}/changes", value.changes)
	routes.HandleFunc("/v1/projects/{projectId}/changes/{runId}", value.changes)
	routes.HandleFunc("/v1/projects/{projectId}/changes/{runId}/original", value.changes)
	routes.HandleFunc("/v1/projects/{projectId}/changes/{runId}/timing", value.changes)
	routes.HandleFunc("/v1/projects/{projectId}/changes/{runId}/supply-chain", value.changes)
	routes.HandleFunc("/v1/projects/{projectId}/changes/{runId}/sbom", value.changes)
	routes.HandleFunc("/v1/projects/{projectId}/release-review", value.releaseReview)
	routes.HandleFunc("/v1/projects/{projectId}/task-catalog", value.taskCatalog)
	routes.HandleFunc("/v1/projects/{projectId}/verification-plan", value.verificationPlan)
	routes.HandleFunc("/v1/projects/{projectId}/team-tasks", value.teamTasks)
	routes.HandleFunc("/v1/projects/{projectId}/plan-check", value.planCheck)
	routes.HandleFunc("/v1/projects/{projectId}/plan-policy", value.planPolicy)
	routes.HandleFunc("/v1/projects/{projectId}/release-permissions", value.releasePermissions)
	routes.HandleFunc("/v1/projects/{projectId}/workflow-models", value.workflowDefinitions)
	routes.HandleFunc("/v1/projects/{projectId}/workflow-instances", value.workflowInstances)
	routes.HandleFunc("/v1/projects/{projectId}/development-tasks", value.developmentTasks)
	routes.HandleFunc("/v1/projects/{projectId}/test-requests", value.testRequests)
	routes.HandleFunc("/v1/projects/{projectId}/workflow-node-types", value.workflowNodeTypes)
	routes.HandleFunc("/v1/projects/{projectId}/workflow-node-types/pipelines/{pipelineId}", value.workflowNodeTypes)
	routes.HandleFunc("/v1/projects/{projectId}/release-templates", value.releaseTemplates)
	routes.HandleFunc("/v1/projects/{projectId}/release-plans", value.releasePlans)
	routes.HandleFunc("/v1/projects/{projectId}/release-progress", value.releaseProgress)
	routes.HandleFunc("/v1/projects/{projectId}/release-flow", value.releaseFlow)
	routes.HandleFunc("/v1/source-connections", value.sourceConnections)
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}", value.sourceConnection)
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/recheck", value.sourceConnectionRecheck)
	routes.HandleFunc("/v1/source-ingress/{tenantId}/{sourceConnectionId}", value.sourceWebhook)
	routes.HandleFunc("/v1/repository-bindings", value.repositoryBindings)
	routes.HandleFunc("/v1/repository-bindings/{repositoryBindingId}", value.repositoryBinding)
	routes.HandleFunc("/v1/repository-bindings/{repositoryBindingId}/recheck", value.repositoryBindingRecheck)
	routes.HandleFunc("/v1/pipelines", value.pipelines)
	routes.HandleFunc("/v1/pipelines/{pipelineId}", value.pipeline)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/draft", value.pipelineDraft)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/activate", value.pipelineActivation)
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/pool", value.configurePool)
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/pool-claim", value.poolRole(iamv1.ActionDevOpsExecutorPoolClaim))
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/pool-receipt", value.poolRole(iamv1.ActionDevOpsExecutorPoolReceipt))
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/pool-delegation", value.poolRole(iamv1.ActionDevOpsExecutorPoolDiscover))
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/pool-heartbeat", value.poolRole(iamv1.ActionDevOpsExecutorPoolHeartbeat))
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/capacity", value.capacity)
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/register", value.register)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery/rollback", value.rollback)
	routes.HandleFunc("/v1/source-connections/{sourceConnectionId}/executors", value.executors)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-delegation", value.manageRouteRole(iamv1.ActionDevOpsRouteDiscover))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-publication-read", value.manageRouteRole(iamv1.ActionDevOpsRoutePublicationRead))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-publication-write", value.manageRouteRole(iamv1.ActionDevOpsRoutePublicationWrite))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-hosting-observer", value.manageRouteRole(iamv1.ActionDevOpsRouteHostingObserve))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-hosting-rollback", value.manageRouteRole(iamv1.ActionDevOpsRouteHostingRollback))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-hosting-release", value.manageRouteRole(iamv1.ActionDevOpsRouteHostingRelease))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-build-claim", value.manageRouteRole(iamv1.ActionDevOpsRouteBuildClaim))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-build-receipt", value.manageRouteRole(iamv1.ActionDevOpsRouteBuildReceipt))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery-heartbeat", value.manageRouteRole(iamv1.ActionDevOpsRouteHeartbeat))
	routes.HandleFunc("/v1/pipelines/{pipelineId}/executor", value.assignExecutor)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery", value.delivery)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery/activate", value.activateDelivery)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/delivery/transitions", value.transition)
	routes.HandleFunc("/v1/pipelines/{pipelineId}/revisions/{pipelineRevisionId}", value.pipelineRevision)
	routes.HandleFunc("/v1/runs/{runId}", value.pipelineRun)
	routes.HandleFunc("/v1/runs/{runId}/logs", value.pipelineRunLogs)
	routes.HandleFunc("/v1/runs/{runId}/log-stream", value.pipelineRunLogStream)
	routes.HandleFunc("/v1/runs/{runId}/cancel", value.pipelineRunCancellation)
	routes.HandleFunc("/v1/runs/{runId}/replay", value.pipelineRunReplay)
	routes.HandleFunc("/", value.notFound)
	value.routes = routes
	return value, nil
}

func (value *handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	requestID, err := value.config.NewRequestID()
	if err != nil || devopsv1.ValidateID("requestId", requestID) != nil {
		writeProblem(response, "request-unavailable", http.StatusInternalServerError,
			devopsv1.ErrorInternal, "Internal error", "request identity could not be established", false)
		return
	}
	response.Header().Set("Matrix-Request-ID", requestID)
	request = request.WithContext(context.WithValue(request.Context(), requestIDContextKey{}, requestID))
	value.routes.ServeHTTP(response, request)
}

func (value *handler) ready(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	readiness, err := value.config.Readiness(request.Context())
	if err != nil || readiness.State != devopsv1.ReadinessReady || devopsv1.ValidateReadiness(readiness) != nil {
		writeProblem(response, requestID(request), http.StatusServiceUnavailable,
			devopsv1.ErrorUnavailable, "DevOps unavailable", "DevOps readiness checks failed", true)
		return
	}
	writeJSON(response, http.StatusOK, readiness)
}

func (value *handler) projects(response http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodGet {
		value.workspace(response, request, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject)
		return
	}
	if !value.acceptEnvelope(response, request, http.MethodPost, true) {
		return
	}
	body, ok := decodeJSON[devopsv1.CreateDevOpsProjectRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateCreateDevOpsProjectRequest(body)) {
		return
	}
	idempotencyKey, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, body.ID)
	if !ok {
		return
	}
	result, err := value.workflow.CreateProject(request.Context(), pipelineconfiguration.CreateProjectCommand{
		Authorization: authorization, Request: body, IdempotencyKey: idempotencyKey,
	})
	writeMutation(response, request, http.StatusCreated, "/v1/projects/"+string(body.ID),
		result.Value.Metadata.ResourceVersion, result.Value, devopsv1.ValidateDevOpsProject, err)
}

func (v *handler) readWorkspaceProject(w http.ResponseWriter, r *http.Request) (devopsv1.ResourceID, port.Authorization, bool) {
	if !v.acceptEnvelope(w, r, http.MethodGet, false) {
		return "", port.Authorization{}, false
	}
	id, ok := pathID(w, r, "projectId")
	if !ok {
		return "", port.Authorization{}, false
	}
	a, ok := v.authorize(w, r, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, id)
	if !ok {
		return "", port.Authorization{}, false
	}
	project, err := v.workflow.GetProject(r.Context(), pipelineconfiguration.GetProjectQuery{Authorization: a, ProjectID: id})
	if err != nil {
		writeResource(w, r, project.Metadata.ResourceVersion, project, devopsv1.ValidateDevOpsProject, err)
		return "", port.Authorization{}, false
	}
	if project.Metadata.ID != id || project.Metadata.Scope.TenantID != a.TenantID || devopsv1.ValidateDevOpsProject(project) != nil {
		writeAuthorizationError(w, requestID(r), port.ErrAuthorizationUnavailable)
		return "", port.Authorization{}, false
	}
	return id, a, true
}

func (v *handler) sourceCreationAccess(w http.ResponseWriter, r *http.Request) {
	project, read, ok := v.readWorkspaceProject(w, r)
	if !ok {
		return
	}
	source, ok := pathID(w, r, "sourceConnectionId")
	if !ok {
		return
	}
	if read.Subject.Kind != devopsv1.SubjectUser || read.List {
		writeAuthorizationError(w, requestID(r), port.ErrPermissionDenied)
		return
	}
	if _, err := v.authorizeRelated(r, read, iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, project); err != nil {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	// Never load an existing connection, inspect its secrets or contact GitLab.
	if _, err := v.authorizeRelated(r, read, iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, source); err != nil {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, devopsv1.SourceCreationAccess{
		Scope: devopsv1.ResourceScope{TenantID: read.TenantID}, ProjectID: project, SourceConnectionID: source, CanCreate: true,
	})
}

func (v *handler) projectWorkspace(w http.ResponseWriter, r *http.Request) {
	id, a, ok := v.readWorkspaceProject(w, r)
	if !ok {
		return
	}
	inspect := mainline.ProjectAuthorization(func(action iamv1.Action, kind iamv1.ResourceKind, target devopsv1.ResourceID) (port.Authorization, error) {
		return v.authorizeRelated(r, a, action, kind, target)
	})
	page, err := inspect.Workspace(a, id)
	if err != nil {
		writeAuthorizationError(w, requestID(r), err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeDelivery(w, r, page, nil)
}

func (value *handler) project(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	id, ok := pathID(response, request, "projectId")
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, id)
	if !ok {
		return
	}
	resource, err := value.workflow.GetProject(request.Context(), pipelineconfiguration.GetProjectQuery{
		Authorization: authorization, ProjectID: id,
	})
	writeResource(response, request, resource.Metadata.ResourceVersion, resource, devopsv1.ValidateDevOpsProject, err)
}

func (value *handler) sourceConnections(response http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodGet {
		value.workspace(response, request, iamv1.ActionDevOpsSourceConnectionRead, iamv1.ResourceSourceConnection)
		return
	}
	if !value.acceptEnvelope(response, request, http.MethodPost, true) {
		return
	}
	body, ok := decodeJSON[devopsv1.CreateSourceConnectionRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateCreateSourceConnectionRequest(body)) {
		return
	}
	idempotencyKey, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, body.ID)
	if !ok {
		return
	}
	result, err := value.workflow.CreateSourceConnection(request.Context(), pipelineconfiguration.CreateSourceConnectionCommand{
		Authorization: authorization, Request: body, IdempotencyKey: idempotencyKey,
	})
	writeMutation(response, request, http.StatusCreated, "/v1/source-connections/"+string(body.ID),
		result.Value.Metadata.ResourceVersion, result.Value, devopsv1.ValidateSourceConnection, err)
}

func (value *handler) sourceConnection(response http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		value.getSourceConnection(response, request)
	case http.MethodPut:
		value.updateSourceConnection(response, request)
	default:
		methodNotAllowed(response, request, http.MethodGet+", "+http.MethodPut)
	}
}

func (value *handler) getSourceConnection(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	id, ok := pathID(response, request, "sourceConnectionId")
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsSourceConnectionRead, iamv1.ResourceSourceConnection, id)
	if !ok {
		return
	}
	resource, err := value.workflow.GetSourceConnection(request.Context(), pipelineconfiguration.GetSourceConnectionQuery{
		Authorization: authorization, SourceConnectionID: id,
	})
	writeResource(response, request, resource.Metadata.ResourceVersion, resource, devopsv1.ValidateSourceConnection, err)
}

func (value *handler) updateSourceConnection(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPut, true) {
		return
	}
	id, ok := pathID(response, request, "sourceConnectionId")
	if !ok {
		return
	}
	body, ok := decodeJSON[devopsv1.UpdateSourceConnectionRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateUpdateSourceConnectionRequest(body)) {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, id)
	if !ok {
		return
	}
	result, err := value.workflow.UpdateSourceConnection(request.Context(), pipelineconfiguration.UpdateSourceConnectionCommand{
		Authorization: authorization, SourceConnectionID: id, ExpectedResourceVersion: version,
		Request: body, IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusOK, "", result.Value.Metadata.ResourceVersion,
		result.Value, devopsv1.ValidateSourceConnection, err)
}

func (value *handler) sourceConnectionRecheck(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPost, false) {
		return
	}
	id, ok := pathID(response, request, "sourceConnectionId")
	if !ok {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsSourceConnectionRecheck, iamv1.ResourceSourceConnection, id)
	if !ok {
		return
	}
	result, err := value.workflow.RecheckSourceConnection(request.Context(), pipelineconfiguration.RecheckSourceConnectionCommand{
		Authorization: authorization, SourceConnectionID: id, ExpectedResourceVersion: version,
		IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusAccepted, "/v1/source-connections/"+string(id),
		result.Value.Metadata.ResourceVersion, result.Value, devopsv1.ValidateSourceConnection, err)
}

func (value *handler) repositoryAccess(r *http.Request, owner port.Authorization) pipelineconfiguration.RepositoryAuthorization {
	return func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		return value.authorizeRelated(r, owner, action, kind, id)
	}
}
func (value *handler) gitLabAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !value.acceptEnvelope(w, r, http.MethodPost, true) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	source, ok := pathID(w, r, "sourceConnectionId")
	if !ok {
		return
	}
	request, ok := decodeJSON[devopsv1.GitLabAccountRequest](w, r)
	if !ok {
		return
	}
	if !request.Valid() {
		writeWorkflowError(w, requestID(r), pipelineconfiguration.ErrInvalidArgument)
		return
	}
	read, ok := value.authorize(w, r, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	result, err := value.workflow.GitLabAccount(r.Context(), pipelineconfiguration.DiscoverRepositoriesQuery{
		ProjectID: project, SourceID: source, ProjectRead: read, Authorize: value.repositoryAccess(r, read),
	}, request)
	if err != nil {
		writeWorkflowError(w, requestID(r), err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (value *handler) discoverRepositories(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var address *devopsv1.RepositoryAddress
	if r.Method == http.MethodPost {
		if !value.acceptEnvelope(w, r, http.MethodPost, true) {
			return
		}
		a, ok := decodeJSON[devopsv1.RepositoryAddress](w, r)
		if !ok {
			return
		}
		if !a.Valid() {
			writeWorkflowError(w, requestID(r), pipelineconfiguration.ErrInvalidArgument)
			return
		}
		address = &a
	} else if !value.acceptQueryEnvelope(w, r, http.MethodGet) {
		return
	}
	project, ok := pathID(w, r, "projectId")
	if !ok {
		return
	}
	source, ok := pathID(w, r, "sourceConnectionId")
	if !ok {
		return
	}
	page := uint64(1)
	if address == nil {
		var err error
		page, err = strconv.ParseUint(r.URL.Query().Get("page"), 10, 32)
		if err != nil || page < 1 || page > devopsv1.MaxRepositoryPage || r.URL.RawQuery != "page="+strconv.FormatUint(page, 10) {
			writeProblem(w, requestID(r), 400, devopsv1.ErrorInvalidArgument, "Invalid argument", "a single positive repository page is required", false)
			return
		}
	}
	read, ok := value.authorize(w, r, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
	if !ok {
		return
	}
	result, err := value.workflow.DiscoverRepositories(r.Context(), pipelineconfiguration.DiscoverRepositoriesQuery{
		ProjectID: project, SourceID: source, ProjectRead: read, Address: address, Page: page, Authorize: value.repositoryAccess(r, read),
	})
	if err != nil {
		writeWorkflowError(w, requestID(r), err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func repositoryDirectory[T any](value *handler, filter string, load func(context.Context, pipelineconfiguration.RepositoryDirectoryQuery) (T, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !value.acceptQueryEnvelope(w, r, http.MethodGet) {
			return
		}
		project, ok := pathID(w, r, "projectId")
		if !ok {
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		after := query.Get("after")
		source := query.Get("sourceConnectionId")
		origin := query.Get("origin")
		valid := err == nil && !r.URL.ForceQuery && (r.URL.RawQuery == "" || len(query) == 1+strings.Count(r.URL.RawQuery, "&"))
		for key, values := range query {
			switch key {
			case "after":
				valid = valid && len(values) == 1 && devopsv1.ValidateID("after", after) == nil
			case "origin":
				valid = valid && filter == key && len(values) == 1 && devopsv1.ValidateEndpointOrigin(origin) == nil
			case "sourceConnectionId":
				valid = valid && filter == key && len(values) == 1 && devopsv1.ValidateID(key, source) == nil
			default:
				valid = false
			}
		}
		if !valid {
			writeProblem(w, requestID(r), 400, devopsv1.ErrorInvalidArgument, "Invalid argument", "invalid project repository cursor", false)
			return
		}
		read, ok := value.authorize(w, r, iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
		if !ok {
			return
		}
		list, err := value.authorizeRelated(r, read, iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, project)
		if err != nil {
			writeAuthorizationError(w, requestID(r), err)
			return
		}
		page, err := load(r.Context(), pipelineconfiguration.RepositoryDirectoryQuery{
			ProjectID: project, After: devopsv1.ResourceID(after), Origin: origin, SourceID: devopsv1.ResourceID(source), ProjectRead: read, Directory: list,
			Authorize: value.repositoryAccess(r, read),
		})
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, page)
		case errors.Is(err, pipelineconfiguration.ErrRepositoryCursor):
			writeProblem(w, requestID(r), 409, devopsv1.ErrorConflict, "Directory changed", "reload the first page of this directory", false)
		default:
			writeWorkflowError(w, requestID(r), err)
		}
	}
}

func (v *handler) gitLabWeb(r *http.Request, a port.Authorization, project, binding devopsv1.ResourceID, digest string) *devopsv1.GitLabWeb {
	return v.workflow.GitLabWeb(r.Context(), pipelineconfiguration.DiscoverRepositoriesQuery{ProjectID: project, ProjectRead: a, Authorize: v.repositoryAccess(r, a)}, binding, digest)
}

func (value *handler) repositoryBindings(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPost, true) {
		return
	}
	body, ok := decodeJSON[devopsv1.CreateRepositoryBindingRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateCreateRepositoryBindingRequest(body)) {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, body.ID)
	if !ok {
		return
	}
	result, err := value.workflow.CreateRepositoryBinding(request.Context(), pipelineconfiguration.CreateRepositoryBindingCommand{
		Authorize:     value.repositoryAccess(request, authorization),
		Authorization: authorization, Request: body, IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusCreated, "/v1/repository-bindings/"+string(body.ID),
		result.Value.Metadata.ResourceVersion, result.Value, devopsv1.ValidateRepositoryBinding, err)
}

func (value *handler) repositoryBinding(response http.ResponseWriter, request *http.Request) {
	switch request.Method {
	case http.MethodGet:
		value.getRepositoryBinding(response, request)
	case http.MethodPut:
		value.updateRepositoryBinding(response, request)
	default:
		methodNotAllowed(response, request, http.MethodGet+", "+http.MethodPut)
	}
}

func (value *handler) getRepositoryBinding(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	id, ok := pathID(response, request, "repositoryBindingId")
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, id)
	if !ok {
		return
	}
	resource, err := value.workflow.GetRepositoryBinding(request.Context(), pipelineconfiguration.GetRepositoryBindingQuery{
		Authorization: authorization, RepositoryBindingID: id,
	})
	writeResource(response, request, resource.Metadata.ResourceVersion, resource, devopsv1.ValidateRepositoryBinding, err)
}

func (value *handler) updateRepositoryBinding(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPut, true) {
		return
	}
	id, ok := pathID(response, request, "repositoryBindingId")
	if !ok {
		return
	}
	body, ok := decodeJSON[devopsv1.UpdateRepositoryBindingRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateUpdateRepositoryBindingRequest(body)) {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsRepositoryBindingUpdate, iamv1.ResourceRepositoryBinding, id)
	if !ok {
		return
	}
	result, err := value.workflow.UpdateRepositoryBinding(request.Context(), pipelineconfiguration.UpdateRepositoryBindingCommand{
		Authorization: authorization, RepositoryBindingID: id, ExpectedResourceVersion: version,
		Request: body, IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusOK, "", result.Value.Metadata.ResourceVersion,
		result.Value, devopsv1.ValidateRepositoryBinding, err)
}

func (value *handler) repositoryBindingRecheck(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPost, false) {
		return
	}
	id, ok := pathID(response, request, "repositoryBindingId")
	if !ok {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsRepositoryBindingRecheck, iamv1.ResourceRepositoryBinding, id)
	if !ok {
		return
	}
	result, err := value.workflow.RecheckRepositoryBinding(request.Context(), pipelineconfiguration.RecheckRepositoryBindingCommand{
		Authorization: authorization, RepositoryBindingID: id, ExpectedResourceVersion: version,
		IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusAccepted, "/v1/repository-bindings/"+string(id),
		result.Value.Metadata.ResourceVersion, result.Value, devopsv1.ValidateRepositoryBinding, err)
}

func (value *handler) pipelines(response http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodGet {
		value.workspace(response, request, iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline)
		return
	}
	if !value.acceptEnvelope(response, request, http.MethodPost, true) {
		return
	}
	body, ok := decodeJSON[devopsv1.CreatePipelineRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateCreatePipelineRequest(body)) {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsPipelineCreate, iamv1.ResourcePipeline, body.ID)
	if !ok {
		return
	}
	result, err := value.workflow.CreatePipeline(request.Context(), pipelineconfiguration.CreatePipelineCommand{
		Authorization: authorization, Request: body, IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusCreated, "/v1/pipelines/"+string(body.ID),
		result.Value.Metadata.ResourceVersion, result.Value, devopsv1.ValidatePipeline, err)
}

func (value *handler) pipeline(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	id, ok := pathID(response, request, "pipelineId")
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, id)
	if !ok {
		return
	}
	resource, err := value.workflow.GetPipeline(request.Context(), pipelineconfiguration.GetPipelineQuery{
		Authorization: authorization, PipelineID: id,
	})
	writeResource(response, request, resource.Metadata.ResourceVersion, resource, devopsv1.ValidatePipeline, err)
}

func (value *handler) pipelineDraft(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPut, true) {
		return
	}
	id, ok := pathID(response, request, "pipelineId")
	if !ok {
		return
	}
	body, ok := decodeJSON[devopsv1.UpdatePipelineDraftRequest](response, request)
	if !ok || !validateRequest(response, request, devopsv1.ValidateUpdatePipelineDraftRequest(body)) {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, id)
	if !ok {
		return
	}
	result, err := value.workflow.UpdatePipelineDraft(request.Context(), pipelineconfiguration.UpdatePipelineDraftCommand{
		Authorization: authorization, PipelineID: id, ExpectedResourceVersion: version,
		Request: body, IdempotencyKey: key,
	})
	writeMutation(response, request, http.StatusOK, "", result.Value.Metadata.ResourceVersion,
		result.Value, devopsv1.ValidatePipeline, err)
}

func (value *handler) pipelineActivation(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodPost, false) {
		return
	}
	id, ok := pathID(response, request, "pipelineId")
	if !ok {
		return
	}
	version, ok := ifMatch(response, request)
	if !ok {
		return
	}
	key, ok := idempotencyKey(response, request)
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, id)
	if !ok {
		return
	}
	result, err := value.workflow.ActivatePipeline(request.Context(), pipelineconfiguration.ActivatePipelineCommand{
		Authorization: authorization, PipelineID: id, ExpectedResourceVersion: version, IdempotencyKey: key,
	})
	location := ""
	if err == nil {
		location = "/v1/pipelines/" + string(id) + "/revisions/" + string(result.Value.Revision.ID)
	}
	writeMutation(response, request, http.StatusCreated, location, result.Value.Pipeline.Metadata.ResourceVersion,
		result.Value, devopsv1.ValidatePipelineActivation, err)
}

func (value *handler) pipelineRevision(response http.ResponseWriter, request *http.Request) {
	if !value.acceptEnvelope(response, request, http.MethodGet, false) {
		return
	}
	pipelineID, ok := pathID(response, request, "pipelineId")
	if !ok {
		return
	}
	revisionID, ok := pathID(response, request, "pipelineRevisionId")
	if !ok {
		return
	}
	authorization, ok := value.authorize(response, request, iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineID)
	if !ok {
		return
	}
	revision, err := value.workflow.GetPipelineRevision(request.Context(), pipelineconfiguration.GetPipelineRevisionQuery{
		Authorization: authorization, PipelineID: pipelineID, PipelineRevisionID: revisionID,
	})
	writeResourceWithETag(response, request, quotedETag(revision.ContentDigest), revision,
		devopsv1.ValidatePipelineRevision, err)
}

func (value *handler) notFound(response http.ResponseWriter, request *http.Request) {
	writeProblem(response, requestID(request), http.StatusNotFound,
		devopsv1.ErrorNotFound, "Not found", "the requested DevOps route does not exist", false)
}
