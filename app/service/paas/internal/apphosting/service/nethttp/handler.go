// Package nethttp exposes the minimal authenticated Phase 1 apphosting HTTP
// workflow on the standard library HTTP stack.
package nethttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/externalrequest"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/executionadmission"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/nodeenrollment"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/terminalsession"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/verifyinstallation"
)

const (
	defaultMaximumBodyBytes = int64(16 * 1024 * 1024)
	terminalTicketCookie    = "matrix_terminal_ticket"
	defaultTerminalBasePath = "/v1"
)

type Workflow interface {
	CreateApplication(
		context.Context,
		applicationlifecycle.CreateApplicationCommand,
	) (paasv1.Application, paasv1.Operation, bool, error)
	SetApplicationLabel(context.Context, applicationlifecycle.SetApplicationLabelCommand) (applicationlifecycle.ApplicationLabelResult, error)
	DeleteApplicationLabel(context.Context, applicationlifecycle.DeleteApplicationLabelCommand) (applicationlifecycle.ApplicationLabelResult, error)
	CreateConfiguration(
		context.Context,
		applicationlifecycle.CreateConfigurationCommand,
	) (paasv1.Configuration, paasv1.Operation, bool, error)
	CreateConfigurationRevision(
		context.Context,
		applicationlifecycle.CreateConfigurationRevisionCommand,
	) (paasv1.ConfigurationRevision, paasv1.Operation, bool, error)
	CreateApplicationRevision(
		context.Context,
		applicationlifecycle.CreateApplicationRevisionCommand,
	) (paasv1.ApplicationRevision, paasv1.Operation, bool, error)
	Submit(context.Context, applicationlifecycle.SubmitCommand) (applicationlifecycle.Result, error)
	ReleaseArtifact(context.Context, applicationlifecycle.ReleaseArtifactCommand) (applicationlifecycle.Result, error)
	Rollback(context.Context, applicationlifecycle.RollbackCommand) (applicationlifecycle.Result, error)
	InspectApplicationAuthorization(context.Context, port.AuthorizationSubjectContext, paasv1.ResourceID) (applicationlifecycle.ApplicationAuthorizationSnapshot, error)
	InspectApplicationDirectory(context.Context, port.AuthorizationSubjectContext, paasv1.ResourceID) (applicationlifecycle.ApplicationDirectorySnapshot, error)
	ReadApplicationDirectory(context.Context, applicationlifecycle.ReadApplicationDirectoryCommand) ([]paasv1.Application, error)
	GetApplication(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.Application, error)
	GetConfiguration(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.Configuration, error)
	GetConfigurationRevision(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.ConfigurationRevision, error)
	GetApplicationRevision(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.ApplicationRevision, error)
	ListDeployments(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.DeploymentList, error)
	GetDeployment(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.Deployment, error)
	GetDeploymentRuntime(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.DeploymentRuntimeSnapshot, error)
	GetDeploymentReleaseImpact(context.Context, port.Authorization, port.Authorization, paasv1.Deployment) (paasv1.DeploymentReleaseImpact, error)
	GetDeploymentGeneration(context.Context, port.Authorization, paasv1.ResourceID, uint64) (paasv1.DeploymentGeneration, error)
	GetOperation(context.Context, port.Authorization, paasv1.OperationID) (paasv1.Operation, error)
}

type Config struct {
	MaximumBodyBytes       int64
	NorthboundOrigin       string
	InstallationID         string
	TerminalPublicBasePath string
	TerminalCookieSecure   bool
	EdgeAssertion          []byte
	CursorKey              []byte
	NewRequestID           func() (string, error)
	NewTerminalTicket      func() (string, string, error)
	Now                    func() time.Time
	Readiness              func(context.Context) (paasv1.Readiness, error)
}

type TerminalWorkflow interface {
	Create(context.Context, terminalsession.CreateCommand) (terminalsession.CreateResult, error)
	Consume(context.Context, paasv1.ResourceID, string) (terminalsession.StoredSession, error)
	Activate(context.Context, terminalsession.StoredSession) (terminalsession.StoredSession, error)
	End(context.Context, paasv1.TenantID, paasv1.ResourceID, paasv1.TerminalSessionOutcome) (terminalsession.StoredSession, bool, error)
	Close(context.Context, terminalsession.CloseCommand) (terminalsession.StoredSession, bool, error)
}

type InstallationVerifier interface {
	VerifyInstallation(
		context.Context,
		verifyinstallation.Command,
	) (paasv1.InstallationVerification, error)
}

type handler struct {
	authorizer           port.Authorizer
	workflow             Workflow
	execution            ExecutionWorkflow
	enrollment           EnrollmentWorkflow
	terminal             TerminalWorkflow
	terminalConnector    port.TerminalConnector
	installationVerifier InstallationVerifier
	accessKeyBoundary    *externalrequest.Boundary
	applicationCursors   applicationCursorCodec
	config               Config
	routes               *http.ServeMux
	terminalRegistry     *terminalRegistry
}

func NewHandler(
	authorizer port.Authorizer,
	workflow Workflow,
	execution ExecutionWorkflow,
	enrollment EnrollmentWorkflow,
	terminal TerminalWorkflow,
	terminalConnector port.TerminalConnector,
	installationVerifier InstallationVerifier,
	config Config,
) (http.Handler, error) {
	if authorizer == nil || workflow == nil || execution == nil || enrollment == nil || terminal == nil ||
		terminalConnector == nil || installationVerifier == nil {
		return nil, errors.New("HTTP Authorizer, application, execution, enrollment, terminal, and installation verifier dependencies are required")
	}
	if config.Readiness == nil {
		return nil, errors.New("HTTP readiness check is required")
	}
	if config.MaximumBodyBytes == 0 {
		config.MaximumBodyBytes = defaultMaximumBodyBytes
	}
	if config.MaximumBodyBytes < 1024 || config.MaximumBodyBytes > 64*1024*1024 {
		return nil, errors.New("HTTP maximum body size must be between 1 KiB and 64 MiB")
	}
	if config.NewRequestID == nil {
		config.NewRequestID = newRequestID
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.TerminalPublicBasePath == "" {
		config.TerminalPublicBasePath = defaultTerminalBasePath
	}
	if !validTerminalPublicBasePath(config.TerminalPublicBasePath) {
		return nil, errors.New("terminal public base path is invalid")
	}
	if config.NewTerminalTicket == nil {
		config.NewTerminalTicket = newTerminalTicket
	}
	if paasv1.ValidateID("installationId", config.InstallationID) != nil {
		return nil, errors.New("PaaS installation identity is required")
	}
	applicationCursors, err := newApplicationCursorCodec(config.CursorKey)
	if err != nil {
		return nil, errors.New("PaaS application cursor key is invalid")
	}
	config.CursorKey = nil
	var accessKeyBoundary *externalrequest.Boundary
	if config.NorthboundOrigin != "" || len(config.EdgeAssertion) != 0 {
		var err error
		accessKeyBoundary, err = externalrequest.NewBoundary(
			config.NorthboundOrigin, "/api/paas", config.InstallationID,
			iamv1.ProductPaaS, config.EdgeAssertion,
		)
		if err != nil {
			return nil, errors.New("AccessKey northbound boundary is invalid")
		}
	}
	config.EdgeAssertion = nil
	value := &handler{
		authorizer: authorizer, workflow: workflow, execution: execution, enrollment: enrollment,
		terminal: terminal, terminalConnector: terminalConnector,
		installationVerifier: installationVerifier, accessKeyBoundary: accessKeyBoundary,
		applicationCursors: applicationCursors, config: config, terminalRegistry: newTerminalRegistry(),
	}
	routes := http.NewServeMux()
	routes.HandleFunc("GET /ready", value.ready)
	routes.HandleFunc("POST /v1/execution-pools", value.createExecutionPool)
	routes.HandleFunc("GET /v1/execution-pools", value.listExecutionPools)
	routes.HandleFunc("GET /v1/execution-pools/{executionPoolId}", value.getExecutionPool)
	routes.HandleFunc("POST /v1/node-enrollments", value.createNodeEnrollment)
	routes.HandleFunc("GET /v1/node-enrollments", value.listNodeEnrollments)
	routes.HandleFunc("GET /v1/node-enrollments/{nodeEnrollmentId}", value.getNodeEnrollment)
	routes.HandleFunc("POST /v1/node-enrollments/{nodeEnrollmentId}/exchange", value.exchangeNodeEnrollment)
	routes.HandleFunc("POST /v1/node-enrollments/{nodeEnrollmentId}/complete", value.completeNodeEnrollment)
	routes.HandleFunc("POST /v1/node-enrollments/{nodeEnrollmentId}/recovery-challenge", value.createNodeEnrollmentRecoveryChallenge)
	routes.HandleFunc("POST /v1/node-enrollments/{nodeEnrollmentId}/recover", value.recoverNodeEnrollmentExchange)
	routes.HandleFunc("POST /v1/node-enrollments/{nodeEnrollmentId}/revoke", value.revokeNodeEnrollment)
	routes.HandleFunc("POST /v1/node-enrollments/{nodeEnrollmentId}/regenerate", value.regenerateNodeEnrollment)
	routes.HandleFunc("POST /v1/execution-targets", value.registerExecutionTarget)
	routes.HandleFunc("GET /v1/execution-targets", value.listExecutionTargets)
	routes.HandleFunc("GET /v1/execution-targets/{executionTargetId}", value.getExecutionTarget)
	routes.HandleFunc("POST /v1/execution-targets/{executionTargetId}/drain", value.drainExecutionTarget)
	routes.HandleFunc("POST /v1/execution-targets/{executionTargetId}/activate", value.activateExecutionTarget)
	routes.HandleFunc("POST /v1/execution-targets/{executionTargetId}/remove", value.removeExecutionTarget)
	routes.HandleFunc("GET /v1/platform/operations/{operationId}", value.getPlatformOperation)
	routes.HandleFunc("POST /v1/applications", value.createApplication)
	routes.HandleFunc("GET /v1/applications", value.listApplications)
	routes.HandleFunc("GET /v1/applications/{applicationId}", value.getApplication)
	routes.HandleFunc("PUT /v1/applications/{applicationId}/labels/{labelKey}", value.setApplicationLabel)
	routes.HandleFunc("DELETE /v1/applications/{applicationId}/labels/{labelKey}", value.deleteApplicationLabel)
	routes.HandleFunc("POST /v1/configurations", value.createConfiguration)
	routes.HandleFunc("GET /v1/configurations/{configurationId}", value.getConfiguration)
	routes.HandleFunc("POST /v1/configuration-revisions", value.createConfigurationRevision)
	routes.HandleFunc("GET /v1/configuration-revisions/{configurationRevisionId}", value.getConfigurationRevision)
	routes.HandleFunc("POST /v1/application-revisions", value.createApplicationRevision)
	routes.HandleFunc("GET /v1/application-revisions/{applicationRevisionId}", value.getApplicationRevision)
	routes.HandleFunc("POST /v1/deployments", value.createDeployment)
	routes.HandleFunc("GET /v1/deployments", value.listDeployments)
	routes.HandleFunc("GET /v1/deployments/{deploymentId}", value.getDeployment)
	routes.HandleFunc("GET /v1/deployments/{deploymentId}/delivery-observer", value.deploymentObserver)
	routes.HandleFunc("POST /v1/deployments/{deploymentId}/delivery-observer", value.deploymentObserver)
	for name, purpose := range map[string]string{"release": paasv1.DeliveryRelease, "rollback": paasv1.DeliveryRollback} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			routes.HandleFunc(method+" /v1/deployments/{deploymentId}/delivery-"+name, func(w http.ResponseWriter, r *http.Request) { value.deliveryAccess(w, r, purpose) })
		}
	}
	routes.HandleFunc("GET /v1/deployments/{deploymentId}/release-impact", value.getDeploymentReleaseImpact)
	routes.HandleFunc("GET /v1/deployments/{deploymentId}/runtime", value.getDeploymentRuntime)
	routes.HandleFunc("GET /v1/deployments/{deploymentId}/binding-access", value.bindingAccess)
	routes.HandleFunc("POST /v1/deployments/{deploymentId}/terminal-sessions", value.createTerminalSession)
	routes.HandleFunc("PUT /v1/deployments/{deploymentId}", value.updateDeployment)
	routes.HandleFunc("POST /v1/deployments/{deploymentId}/release-artifact", value.releaseArtifact)
	routes.HandleFunc("POST /v1/deployments/{deploymentId}/rollback", value.rollbackDeployment)
	routes.HandleFunc("GET /v1/deployments/{deploymentId}/generations/{generation}", value.getDeploymentGeneration)
	routes.HandleFunc("GET /v1/operations/{operationId}", value.getOperation)
	routes.HandleFunc("DELETE /v1/terminal-sessions/{terminalSessionId}", value.closeTerminalSession)
	routes.HandleFunc("GET /v1/terminal-sessions/{terminalSessionId}/connect", value.connectTerminalSession)
	routes.HandleFunc("POST /v1/installation:verify", value.verifyInstallation)
	value.routes = routes
	return value, nil
}

func (value *handler) verifyInstallation(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "installation verification accepts no query", false)
		return
	}
	if len(request.Header.Values("Matrix-Subject-Credential")) != 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "installation verification accepts no subject credential", false)
		return
	}
	credential := request.Header.Get("Authorization")
	if credential == "" {
		writeProblem(response, requestID, http.StatusUnauthorized, paasv1.ErrorUnauthenticated, "Unauthenticated", "a verifier service credential is required", false)
		return
	}
	body, ok := decodeJSON[paasv1.VerifyInstallationRequest](value, response, request, requestID)
	if !ok {
		return
	}
	verification, err := value.installationVerifier.VerifyInstallation(
		request.Context(),
		verifyinstallation.Command{
			Credential: credential, RequestID: requestID,
			IdempotencyKey: request.Header.Get("Idempotency-Key"), Request: body,
		},
	)
	if err != nil {
		value.writeInstallationVerificationError(response, requestID, err)
		return
	}
	if paasv1.ValidateInstallationVerification(verification) != nil {
		writeProblem(response, requestID, http.StatusInternalServerError, paasv1.ErrorInternal, "Internal error", "installation verification returned an invalid result", true)
		return
	}
	writeJSON(response, http.StatusOK, verification)
}

func (*handler) writeInstallationVerificationError(
	response http.ResponseWriter,
	requestID string,
	err error,
) {
	switch {
	case errors.Is(err, port.ErrUnauthenticated):
		writeProblem(response, requestID, http.StatusUnauthorized, paasv1.ErrorUnauthenticated, "Unauthenticated", "verifier authentication failed", false)
	case errors.Is(err, port.ErrPermissionDenied):
		writeProblem(response, requestID, http.StatusForbidden, paasv1.ErrorPermissionDenied, "Permission denied", "IAM denied installation verification", false)
	case errors.Is(err, port.ErrAuthorizationUnavailable):
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorIdentityUnavailable, "Identity unavailable", "IAM installation verification is unavailable", true)
	case errors.Is(err, verifyinstallation.ErrInvalidArgument):
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "installation verification request is invalid", false)
	case errors.Is(err, verifyinstallation.ErrConflict):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Verification conflict", "installation verification does not match the running release", false)
	case errors.Is(err, context.DeadlineExceeded):
		writeProblem(response, requestID, http.StatusGatewayTimeout, paasv1.ErrorDeadlineExceeded, "Deadline exceeded", "installation verification deadline was exceeded", true)
	default:
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorInternal, "PaaS unavailable", "installation verification is unavailable", true)
	}
}

func (value *handler) ready(response http.ResponseWriter, request *http.Request) {
	requestID, err := value.config.NewRequestID()
	if err != nil || paasv1.ValidateID("requestId", requestID) != nil {
		writeProblem(response, "request-unavailable", http.StatusServiceUnavailable, paasv1.ErrorInternal, "PaaS unavailable", "PaaS readiness could not be established", true)
		return
	}
	response.Header().Set("X-Request-ID", requestID)
	if request.URL.RawQuery != "" || request.ContentLength > 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "readiness accepts no query or body", false)
		return
	}
	readiness, err := value.config.Readiness(request.Context())
	if err != nil || readiness.State != paasv1.ReadinessReady ||
		paasv1.ValidateReadiness(readiness) != nil {
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorInternal, "PaaS unavailable", "PaaS readiness checks failed", true)
		return
	}
	writeJSON(response, http.StatusOK, readiness)
}

func (value *handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	if externalrequest.IsAccessKeyAuthorization(request) {
		if !value.prepareAccessKeyRequest(response, request) {
			return
		}
	}
	value.routes.ServeHTTP(response, request)
}

type accessKeyContextKey struct{}

type accessKeyRequestContext struct {
	SignedRequest iamv1.AccessKeySignedRequest
	SourceIP      string
	Actions       []iamv1.Action
}

func accessKeyActionsForRoute(method, path string) ([]iamv1.Action, bool) {
	if method == http.MethodGet {
		if path == "/v1/applications" {
			return []iamv1.Action{port.AuthorizeApplicationRead}, true
		}
		if path == "/v1/deployments" {
			return []iamv1.Action{port.AuthorizeDeploymentRead}, true
		}
		for _, route := range []struct {
			prefix string
			idName string
			action iamv1.Action
		}{
			{"/v1/applications/", "applicationId", port.AuthorizeApplicationRead},
			{"/v1/configurations/", "configurationId", port.AuthorizeConfigurationRead},
			{"/v1/configuration-revisions/", "configurationRevisionId", port.AuthorizeConfigurationRevisionRead},
			{"/v1/application-revisions/", "applicationRevisionId", port.AuthorizeApplicationRevisionRead},
			{"/v1/deployments/", "deploymentId", port.AuthorizeDeploymentRead},
			{"/v1/operations/", "operationId", port.AuthorizeOperationRead},
		} {
			id := strings.TrimPrefix(path, route.prefix)
			if id != path && !strings.Contains(id, "/") && paasv1.ValidateID(route.idName, id) == nil {
				return []iamv1.Action{route.action}, true
			}
		}
		const deploymentPrefix = "/v1/deployments/"
		parts := strings.Split(strings.TrimPrefix(path, deploymentPrefix), "/")
		if strings.HasPrefix(path, deploymentPrefix) && len(parts) == 2 && parts[1] == "release-impact" && paasv1.ValidateID("deploymentId", parts[0]) == nil {
			return []iamv1.Action{port.AuthorizeDeploymentRead, port.AuthorizeApplicationRevisionRead}, true
		}
		if len(parts) == 2 && parts[1] == "runtime" &&
			paasv1.ValidateID("deploymentId", parts[0]) == nil {
			return []iamv1.Action{port.AuthorizeDeploymentRead}, true
		}
		if len(parts) == 3 && parts[1] == "generations" &&
			paasv1.ValidateID("deploymentId", parts[0]) == nil {
			generation, err := strconv.ParseUint(parts[2], 10, 64)
			if err == nil && generation > 0 && generation <= 9007199254740991 {
				return []iamv1.Action{port.AuthorizeDeploymentRead}, true
			}
		}
		return nil, false
	}
	if method == http.MethodPut {
		const applicationPrefix = "/v1/applications/"
		applicationPath := strings.TrimPrefix(path, applicationPrefix)
		parts := strings.Split(applicationPath, "/")
		if applicationPath != path && len(parts) == 3 && parts[1] == "labels" &&
			paasv1.ValidateID("applicationId", parts[0]) == nil &&
			port.ValidateApplicationLabelKeyForAction(port.AuthorizeApplicationLabelSet, parts[2]) == nil {
			return []iamv1.Action{port.AuthorizeApplicationLabelSet}, true
		}
		const deploymentPrefix = "/v1/deployments/"
		id := strings.TrimPrefix(path, deploymentPrefix)
		if id != path && !strings.Contains(id, "/") && paasv1.ValidateID("deploymentId", id) == nil {
			return []iamv1.Action{port.AuthorizeDeploymentUpdate, port.AuthorizeDeploymentStop}, true
		}
		return nil, false
	}
	if method == http.MethodDelete {
		const applicationPrefix = "/v1/applications/"
		applicationPath := strings.TrimPrefix(path, applicationPrefix)
		parts := strings.Split(applicationPath, "/")
		if applicationPath != path && len(parts) == 3 && parts[1] == "labels" &&
			paasv1.ValidateID("applicationId", parts[0]) == nil &&
			port.ValidateApplicationLabelKeyForAction(port.AuthorizeApplicationLabelDelete, parts[2]) == nil {
			return []iamv1.Action{port.AuthorizeApplicationLabelDelete}, true
		}
		return nil, false
	}
	if method != http.MethodPost {
		return nil, false
	}
	const deploymentPrefix = "/v1/deployments/"
	const releaseSuffix = "/release-artifact"
	if strings.HasPrefix(path, deploymentPrefix) && strings.HasSuffix(path, releaseSuffix) {
		id := strings.TrimSuffix(strings.TrimPrefix(path, deploymentPrefix), releaseSuffix)
		if paasv1.ValidateID("deploymentId", id) == nil {
			return []iamv1.Action{port.AuthorizeDeploymentUpdate, port.AuthorizeApplicationRevisionCreate}, true
		}
		return nil, false
	}
	const rollbackSuffix = "/rollback"
	if strings.HasPrefix(path, deploymentPrefix) && strings.HasSuffix(path, rollbackSuffix) {
		id := strings.TrimSuffix(strings.TrimPrefix(path, deploymentPrefix), rollbackSuffix)
		if !strings.Contains(id, "/") && paasv1.ValidateID("deploymentId", id) == nil {
			return []iamv1.Action{port.AuthorizeDeploymentRollback}, true
		}
		return nil, false
	}
	switch path {
	case "/v1/applications":
		return []iamv1.Action{port.AuthorizeApplicationCreate}, true
	case "/v1/configurations":
		return []iamv1.Action{port.AuthorizeConfigurationCreate}, true
	case "/v1/configuration-revisions":
		return []iamv1.Action{port.AuthorizeConfigurationRevisionCreate}, true
	case "/v1/application-revisions":
		return []iamv1.Action{port.AuthorizeApplicationRevisionCreate}, true
	case "/v1/deployments":
		return []iamv1.Action{port.AuthorizeDeploymentCreate}, true
	default:
		return nil, false
	}
}

func (value *handler) prepareAccessKeyRequest(response http.ResponseWriter, request *http.Request) bool {
	var expectedActions []iamv1.Action
	var accepted bool
	if request.URL != nil {
		expectedActions, accepted = accessKeyActionsForRoute(request.Method, request.URL.Path)
	}
	queryAllowed := request.Method == http.MethodGet &&
		(request.URL.Path == "/v1/applications" || request.URL.Path == "/v1/deployments")
	if value.accessKeyBoundary == nil || !accepted || request.URL.RawQuery != "" && !queryAllowed {
		requestID, ok := value.beginRequest(response)
		if !ok {
			return false
		}
		writeProblem(response, requestID, http.StatusUnauthorized, paasv1.ErrorUnauthenticated,
			"Unauthenticated", "access keys are not accepted for this route", false)
		return false
	}
	bodyReader := http.MaxBytesReader(response, request.Body, value.config.MaximumBodyBytes)
	body, err := io.ReadAll(bodyReader)
	_ = bodyReader.Close()
	if err != nil {
		requestID, ok := value.beginRequest(response)
		if !ok {
			return false
		}
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument,
			"Invalid argument", "signed request body is invalid or too large", false)
		return false
	}
	if request.Method == http.MethodGet && len(body) != 0 {
		clear(body)
		requestID, ok := value.beginRequest(response)
		if !ok {
			return false
		}
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument,
			"Invalid argument", "signed resource reads accept no request body", false)
		return false
	}
	external, err := value.accessKeyBoundary.AccessKeyRequest(request, body)
	if err != nil {
		clear(body)
		requestID, ok := value.beginRequest(response)
		if !ok {
			return false
		}
		writeProblem(response, requestID, http.StatusUnauthorized, paasv1.ErrorUnauthenticated,
			"Unauthenticated", "signed request authentication is invalid", false)
		return false
	}
	request.Body = io.NopCloser(bytes.NewReader(bytes.Clone(body)))
	accessKeyContext := accessKeyRequestContext{
		SignedRequest: external.SignedRequest,
		SourceIP:      external.SourceIP,
		Actions:       expectedActions,
	}
	*request = *request.WithContext(context.WithValue(request.Context(), accessKeyContextKey{}, accessKeyContext))
	clear(body)
	return true
}

func (value *handler) listApplications(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	afterToken, err := parseApplicationAfter(request.URL.RawQuery)
	if err != nil {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument,
			"Invalid argument", "application directory accepts only one opaque after cursor", false)
		return
	}
	subject, ok := value.resolveRequestSubject(response, request, requestID, port.AuthorizeApplicationRead)
	if !ok {
		return
	}
	after := paasv1.ResourceID("")
	if afterToken != "" {
		after, err = value.applicationCursors.decode(afterToken, value.config.InstallationID, subject, value.config.Now().UTC())
		if err != nil {
			writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument,
				"Invalid argument", "application directory cursor is invalid or expired", false)
			return
		}
	}

	signedContext, signed := request.Context().Value(accessKeyContextKey{}).(accessKeyRequestContext)
	var collection port.Authorization
	if !signed {
		collection, ok = value.authorizeRequestWithLabels(response, request, requestID,
			port.AuthorizeApplicationRead, port.ResourceApplication, "collection",
			iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionList, nil, nil)
		if !ok {
			return
		}
		if port.ValidateAuthorizationForSubjectContext(collection, subject) != nil {
			writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
			return
		}
	}
	snapshot, err := value.workflow.InspectApplicationDirectory(request.Context(), subject, after)
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}

	decisions, ok := value.authorizeApplicationDirectory(response, request, requestID, subject, collection, snapshot, signedContext, signed)
	if !ok {
		return
	}
	items, err := value.workflow.ReadApplicationDirectory(request.Context(), applicationlifecycle.ReadApplicationDirectoryCommand{
		Subject: subject, Snapshot: snapshot, Decisions: decisions,
	})
	if errors.Is(err, applicationlifecycle.ErrAuthorizationSnapshotChanged) {
		writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}
	nextAfter := ""
	if snapshot.HasMore {
		last := snapshot.Candidates[len(snapshot.Candidates)-1].ID
		nextAfter, err = value.applicationCursors.encode(value.config.InstallationID, subject, last, value.config.Now().UTC())
		if err != nil {
			writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
			return
		}
	}
	result := paasv1.ApplicationList{APIVersion: paasv1.APIVersion, Kind: "ApplicationList", Items: items, NextAfter: nextAfter}
	if paasv1.ValidateApplicationList(result) != nil {
		writeWorkflowError(response, requestID, errors.New("application directory result is invalid"))
		return
	}
	writeJSON(response, http.StatusOK, result)
}

func (value *handler) authorizeApplicationDirectory(
	response http.ResponseWriter,
	request *http.Request,
	correlationID string,
	subject port.AuthorizationSubjectContext,
	collection port.Authorization,
	snapshot applicationlifecycle.ApplicationDirectorySnapshot,
	signedContext accessKeyRequestContext,
	signed bool,
) (port.AuthorizationBatch, bool) {
	sourceIP := signedContext.SourceIP
	if !signed {
		var err error
		sourceIP, err = authorizationSourceIP(request.RemoteAddr)
		if err != nil {
			writeAuthorizationError(response, correlationID, port.ErrAuthorizationUnavailable)
			return port.AuthorizationBatch{}, false
		}
	}
	instanceRequests := make([]port.AuthorizationRequest, len(snapshot.Candidates))
	for index, candidate := range snapshot.Candidates {
		itemRequestID, err := value.config.NewRequestID()
		if err != nil || paasv1.ValidateID("requestId", itemRequestID) != nil {
			writeAuthorizationError(response, correlationID, port.ErrAuthorizationUnavailable)
			return port.AuthorizationBatch{}, false
		}
		instanceRequests[index] = port.AuthorizationRequest{
			Credential: request.Header.Get("Authorization"), Action: port.AuthorizeApplicationRead,
			Resource:     paasv1.ResourceRef{Kind: port.ResourceApplication, ID: candidate.ID},
			ResourceMode: iamv1.AuthorizationResourceInstance, SourceIP: sourceIP,
			ResourceLabels: maps.Clone(candidate.Labels), RequestID: itemRequestID, CorrelationID: correlationID,
		}
	}
	if signed {
		authorizer, supported := value.authorizer.(port.AccessKeyListAuthorizer)
		if !supported || !slices.Contains(signedContext.Actions, port.AuthorizeApplicationRead) {
			writeAuthorizationError(response, correlationID, port.ErrAuthorizationUnavailable)
			return port.AuthorizationBatch{}, false
		}
		collectionRequest := port.AccessKeyAuthorizationRequest{
			Action:       port.AuthorizeApplicationRead,
			Resource:     paasv1.ResourceRef{Kind: port.ResourceApplication, ID: "collection"},
			ResourceMode: iamv1.AuthorizationResourceCollection, CollectionUsage: iamv1.AuthorizationCollectionList,
			SourceIP: sourceIP, RequestID: correlationID, CorrelationID: correlationID,
			SignedRequest: signedContext.SignedRequest,
		}
		instances := make([]port.AccessKeyAuthorizationRequest, len(instanceRequests))
		for index, item := range instanceRequests {
			instances[index] = port.AccessKeyAuthorizationRequest{
				Action: item.Action, Resource: item.Resource, ResourceMode: item.ResourceMode,
				SourceIP: item.SourceIP, ResourceLabels: maps.Clone(item.ResourceLabels),
				RequestID: item.RequestID, CorrelationID: item.CorrelationID, SignedRequest: signedContext.SignedRequest,
			}
		}
		input := port.AccessKeyListAuthorizationRequest{Collection: collectionRequest, Instances: instances}
		result, err := authorizer.AuthorizeAccessKeyList(request.Context(), input)
		if err != nil {
			writeAuthorizationError(response, correlationID, err)
			return port.AuthorizationBatch{}, false
		}
		if port.ValidateAccessKeyListAuthorizationForRequest(result, input) != nil ||
			port.ValidateAuthorizationForSubjectContext(result.Collection, subject) != nil ||
			result.Instances.TenantID != subject.TenantID || !result.Instances.Subject.Equal(subject.Subject) {
			writeAuthorizationError(response, correlationID, port.ErrAuthorizationUnavailable)
			return port.AuthorizationBatch{}, false
		}
		return result.Instances, true
	}
	if len(instanceRequests) == 0 {
		return port.AuthorizationBatch{TenantID: collection.TenantID, Subject: collection.Subject, Items: []port.AuthorizationBatchItem{}}, true
	}
	authorizer, supported := value.authorizer.(port.BatchAuthorizer)
	if !supported {
		writeAuthorizationError(response, correlationID, port.ErrAuthorizationUnavailable)
		return port.AuthorizationBatch{}, false
	}
	input := port.AuthorizationBatchRequest{Credential: request.Header.Get("Authorization"), Requests: instanceRequests}
	result, err := authorizer.AuthorizeBatch(request.Context(), input)
	if err != nil {
		writeAuthorizationError(response, correlationID, err)
		return port.AuthorizationBatch{}, false
	}
	if port.ValidateAuthorizationBatchForRequest(result, input) != nil ||
		result.TenantID != collection.TenantID || !result.Subject.Equal(collection.Subject) {
		writeAuthorizationError(response, correlationID, port.ErrAuthorizationUnavailable)
		return port.AuthorizationBatch{}, false
	}
	return result, true
}

func parseApplicationAfter(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query) != 1 {
		return "", errors.New("application directory query is invalid")
	}
	values, found := query["after"]
	if !found || len(values) != 1 || paasv1.ValidateApplicationCursor(values[0]) != nil {
		return "", errors.New("application directory query is invalid")
	}
	// Cursor characters are already restricted to the unreserved wire set.
	// Requiring the exact representation keeps bearer and signed requests on
	// one query shape instead of accepting percent-encoded aliases.
	if rawQuery != "after="+values[0] {
		return "", errors.New("application directory query is invalid")
	}
	return values[0], nil
}

func (value *handler) createApplication(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.CreateApplicationRequest](value, response, request, requestID)
	if !ok {
		return
	}
	if err := paasv1.ValidateLabels(body.Labels); err != nil {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "application labels are invalid", false)
		return
	}
	authorization, ok := value.authorizeRequestWithLabels(response, request, requestID,
		port.AuthorizeApplicationCreate, port.ResourceApplication, "collection",
		iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionCreate, body.Labels, nil)
	if !ok {
		return
	}
	resource, operation, replayed, err := value.workflow.CreateApplication(request.Context(), applicationlifecycle.CreateApplicationCommand{
		Authorization: authorization, Request: body, IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeCreation(response, requestID, replayed, resource.Metadata.ResourceVersion,
		"/v1/applications/"+string(resource.Metadata.ID), operation, err)
}

func (value *handler) setApplicationLabel(response http.ResponseWriter, request *http.Request) {
	applicationID, ok := pathResourceID(response, request, "applicationId")
	if !ok {
		return
	}
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "application label mutation does not accept query parameters", false)
		return
	}
	body, ok := decodeJSON[paasv1.SetApplicationLabelRequest](value, response, request, requestID)
	if !ok {
		return
	}
	if err := paasv1.ValidateSetApplicationLabelRequest(body); err != nil {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "application label value is invalid", false)
		return
	}
	expected, ok := parseIfMatch(response, request, requestID)
	if !ok {
		return
	}
	value.mutateApplicationLabel(response, request, requestID, applicationID,
		port.AuthorizeApplicationLabelSet, &body.Value, expected)
}

func (value *handler) deleteApplicationLabel(response http.ResponseWriter, request *http.Request) {
	applicationID, ok := pathResourceID(response, request, "applicationId")
	if !ok {
		return
	}
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" || request.ContentLength > 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "application label deletion does not accept query parameters or a request body", false)
		return
	}
	expected, ok := parseIfMatch(response, request, requestID)
	if !ok {
		return
	}
	value.mutateApplicationLabel(response, request, requestID, applicationID,
		port.AuthorizeApplicationLabelDelete, nil, expected)
}

func (value *handler) mutateApplicationLabel(
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
	applicationID paasv1.ResourceID,
	action iamv1.Action,
	targetValue *string,
	expectedResourceVersion uint64,
) {
	labelKey := request.PathValue("labelKey")
	if port.ValidateApplicationLabelKeyForAction(action, labelKey) != nil {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "application label key is not declared by the current PaaS Profile", false)
		return
	}
	subject, ok := value.resolveRequestSubject(response, request, requestID, action)
	if !ok {
		return
	}
	snapshot, inspectErr := value.workflow.InspectApplicationAuthorization(request.Context(), subject, applicationID)
	found := inspectErr == nil
	if inspectErr != nil && !errors.Is(inspectErr, applicationlifecycle.ErrNotFound) {
		writeWorkflowError(response, requestID, inspectErr)
		return
	}
	var currentLabels map[string]string
	if found {
		currentLabels = snapshot.Labels
	}
	var requestedLabels map[string]string
	if targetValue != nil {
		requestedLabels = map[string]string{labelKey: *targetValue}
	} else if currentValue, present := currentLabels[labelKey]; present {
		requestedLabels = map[string]string{labelKey: currentValue}
	}
	authorization, ok := value.authorizeRequestWithLabels(response, request, requestID,
		action, port.ResourceApplication, applicationID, iamv1.AuthorizationResourceInstance, "",
		requestedLabels, currentLabels)
	if !ok {
		return
	}
	if port.ValidateAuthorizationForSubjectContext(authorization, subject) != nil {
		writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	if !found {
		writeWorkflowError(response, requestID, applicationlifecycle.ErrNotFound)
		return
	}
	var result applicationlifecycle.ApplicationLabelResult
	var err error
	if targetValue == nil {
		result, err = value.workflow.DeleteApplicationLabel(request.Context(), applicationlifecycle.DeleteApplicationLabelCommand{
			Authorization: authorization, ApplicationID: applicationID, LabelKey: labelKey,
			ExpectedResourceVersion: expectedResourceVersion, IdempotencyKey: request.Header.Get("Idempotency-Key"),
		})
	} else {
		result, err = value.workflow.SetApplicationLabel(request.Context(), applicationlifecycle.SetApplicationLabelCommand{
			Authorization: authorization, ApplicationID: applicationID, LabelKey: labelKey, Value: *targetValue,
			ExpectedResourceVersion: expectedResourceVersion, IdempotencyKey: request.Header.Get("Idempotency-Key"),
		})
	}
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}
	writeOperation(response, http.StatusOK, "/v1/applications/"+string(applicationID), result.ResourceVersion, result.Operation)
}

func (value *handler) createConfiguration(response http.ResponseWriter, request *http.Request) {
	requestID, authorization, ok := value.authorizeCreationCollection(response, request, port.AuthorizeConfigurationCreate, port.ResourceConfiguration)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.CreateConfigurationRequest](value, response, request, requestID)
	if !ok {
		return
	}
	resource, operation, replayed, err := value.workflow.CreateConfiguration(request.Context(), applicationlifecycle.CreateConfigurationCommand{
		Authorization: authorization, Request: body, IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeCreation(response, requestID, replayed, resource.Metadata.ResourceVersion,
		"/v1/configurations/"+string(resource.Metadata.ID), operation, err)
}

func (value *handler) createConfigurationRevision(response http.ResponseWriter, request *http.Request) {
	requestID, authorization, ok := value.authorizeCreationCollection(response, request, port.AuthorizeConfigurationRevisionCreate, port.ResourceConfigurationRevision)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.CreateConfigurationRevisionRequest](value, response, request, requestID)
	if !ok {
		return
	}
	resource, operation, replayed, err := value.workflow.CreateConfigurationRevision(request.Context(), applicationlifecycle.CreateConfigurationRevisionCommand{
		Authorization: authorization, Request: body, IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeCreation(response, requestID, replayed, resource.Metadata.ResourceVersion,
		"/v1/configuration-revisions/"+string(resource.Metadata.ID), operation, err)
}

func (value *handler) createApplicationRevision(response http.ResponseWriter, request *http.Request) {
	requestID, authorization, ok := value.authorizeCreationCollection(response, request, port.AuthorizeApplicationRevisionCreate, port.ResourceApplicationRevision)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.CreateApplicationRevisionRequest](value, response, request, requestID)
	if !ok {
		return
	}
	resource, operation, replayed, err := value.workflow.CreateApplicationRevision(request.Context(), applicationlifecycle.CreateApplicationRevisionCommand{
		Authorization: authorization, Request: body, IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeCreation(response, requestID, replayed, resource.Metadata.ResourceVersion,
		"/v1/application-revisions/"+string(resource.Metadata.ID), operation, err)
}

func (value *handler) createDeployment(response http.ResponseWriter, request *http.Request) {
	requestID, authorization, ok := value.authorizeCreationCollection(response, request, port.AuthorizeDeploymentCreate, port.ResourceDeployment)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.CreateDeploymentRequest](value, response, request, requestID)
	if !ok {
		return
	}
	result, err := value.workflow.Submit(request.Context(), applicationlifecycle.SubmitCommand{
		Authorization: authorization, DeploymentID: body.ID, Name: body.Name, Spec: body.Spec,
		IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeDeploymentMutation(response, requestID, result, err)
}

func (value *handler) updateDeployment(response http.ResponseWriter, request *http.Request) {
	deploymentID, ok := pathResourceID(response, request, "deploymentId")
	if !ok {
		return
	}
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.DeploymentSpec](value, response, request, requestID)
	if !ok {
		return
	}
	action := port.AuthorizeDeploymentUpdate
	if body.DesiredState == paasv1.DeploymentDesiredStopped {
		action = port.AuthorizeDeploymentStop
	}
	authorization, ok := value.authorizeRequest(
		response,
		request,
		requestID,
		action,
		port.ResourceDeployment,
		deploymentID,
		iamv1.AuthorizationResourceInstance, "",
	)
	if !ok {
		return
	}
	expected, ok := parseIfMatch(response, request, requestID)
	if !ok {
		return
	}
	result, err := value.workflow.Submit(request.Context(), applicationlifecycle.SubmitCommand{
		Authorization: authorization, DeploymentID: deploymentID, Spec: body,
		ExpectedResourceVersion: expected, IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeDeploymentMutation(response, requestID, result, err)
}

func (value *handler) releaseArtifact(response http.ResponseWriter, request *http.Request) {
	id, ok := pathResourceID(response, request, "deploymentId")
	if !ok {
		return
	}
	requestID, auth, ok := value.authorize(response, request, port.AuthorizeDeploymentUpdate, port.ResourceDeployment, id, iamv1.AuthorizationResourceInstance, "")
	if !ok {
		return
	}
	expected, ok := parseIfMatch(response, request, requestID)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.ReleaseArtifactRequest](value, response, request, requestID)
	if !ok {
		return
	}
	revisionID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	revisionAuth, ok := value.authorizeCollectionRequest(response, request, revisionID, port.AuthorizeApplicationRevisionCreate, port.ResourceApplicationRevision, iamv1.AuthorizationCollectionCreate)
	if !ok {
		return
	}
	response.Header().Set("X-Request-ID", requestID)
	result, err := value.workflow.ReleaseArtifact(request.Context(), applicationlifecycle.ReleaseArtifactCommand{
		Authorization: auth, RevisionAuthorization: revisionAuth, DeploymentID: id, ExpectedResourceVersion: expected, Request: body, IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeDeploymentMutation(response, requestID, result, err)
}

func (value *handler) rollbackDeployment(response http.ResponseWriter, request *http.Request) {
	deploymentID, ok := pathResourceID(response, request, "deploymentId")
	if !ok {
		return
	}
	requestID, authorization, ok := value.authorize(response, request, port.AuthorizeDeploymentRollback, port.ResourceDeployment, deploymentID, iamv1.AuthorizationResourceInstance, "")
	if !ok {
		return
	}
	expected, ok := parseIfMatch(response, request, requestID)
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.RollbackDeploymentRequest](value, response, request, requestID)
	if !ok {
		return
	}
	result, err := value.workflow.Rollback(request.Context(), applicationlifecycle.RollbackCommand{
		Authorization: authorization, DeploymentID: deploymentID,
		SourceGeneration: body.SourceGeneration, ExpectedResourceVersion: expected,
		IdempotencyKey: request.Header.Get("Idempotency-Key"),
	})
	value.writeDeploymentMutation(response, requestID, result, err)
}

func (value *handler) getApplication(response http.ResponseWriter, request *http.Request) {
	id, ok := pathResourceID(response, request, "applicationId")
	if !ok {
		return
	}
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	subject, ok := value.resolveRequestSubject(response, request, requestID, port.AuthorizeApplicationRead)
	if !ok {
		return
	}
	snapshot, inspectErr := value.workflow.InspectApplicationAuthorization(request.Context(), subject, id)
	found := inspectErr == nil
	if inspectErr != nil && !errors.Is(inspectErr, applicationlifecycle.ErrNotFound) {
		writeWorkflowError(response, requestID, inspectErr)
		return
	}
	var labels map[string]string
	if found {
		labels = snapshot.Labels
	}
	authorization, ok := value.authorizeRequestWithLabels(response, request, requestID,
		port.AuthorizeApplicationRead, port.ResourceApplication, id,
		iamv1.AuthorizationResourceInstance, "", nil, labels)
	if !ok {
		return
	}
	if port.ValidateAuthorizationForSubjectContext(authorization, subject) != nil {
		writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	resource, err := value.workflow.GetApplication(request.Context(), authorization, id)
	if err == nil && (!found || resource.Metadata.ID != snapshot.ID ||
		resource.Metadata.ResourceVersion != snapshot.ResourceVersion ||
		port.ValidateAuthorizationResourceTagsForAction(authorization, port.AuthorizeApplicationRead, resource.Metadata.Labels) != nil) {
		writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	writeResource(response, requestID, resource, resourceVersionETag(resource.Metadata.ResourceVersion), err)
}

func (value *handler) resolveRequestSubject(
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
	expectedAction iamv1.Action,
) (port.AuthorizationSubjectContext, bool) {
	var subject port.AuthorizationSubjectContext
	var err error
	if signedContext, present := request.Context().Value(accessKeyContextKey{}).(accessKeyRequestContext); present {
		accessKeyAuthorizer, ok := value.authorizer.(port.AccessKeyAuthorizer)
		if !ok || !slices.Contains(signedContext.Actions, expectedAction) {
			writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
			return port.AuthorizationSubjectContext{}, false
		}
		subject, err = accessKeyAuthorizer.ResolveAccessKeySubject(request.Context(), signedContext.SignedRequest)
	} else {
		subjectRequest := port.SubjectResolutionRequest{Credential: request.Header.Get("Authorization")}
		if port.ValidateSubjectResolutionRequest(subjectRequest) != nil {
			writeAuthorizationError(response, requestID, port.ErrUnauthenticated)
			return port.AuthorizationSubjectContext{}, false
		}
		subject, err = value.authorizer.ResolveSubject(request.Context(), subjectRequest)
	}
	if err != nil {
		writeAuthorizationError(response, requestID, err)
		return port.AuthorizationSubjectContext{}, false
	}
	if port.ValidateAuthorizationSubjectContext(subject) != nil {
		writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
		return port.AuthorizationSubjectContext{}, false
	}
	return subject, true
}

func (value *handler) getConfiguration(response http.ResponseWriter, request *http.Request) {
	id, authorization, requestID, ok := value.authorizePath(response, request, "configurationId", port.AuthorizeConfigurationRead, port.ResourceConfiguration)
	if !ok {
		return
	}
	resource, err := value.workflow.GetConfiguration(request.Context(), authorization, id)
	writeResource(response, requestID, resource, resourceVersionETag(resource.Metadata.ResourceVersion), err)
}

func (value *handler) getConfigurationRevision(response http.ResponseWriter, request *http.Request) {
	id, authorization, requestID, ok := value.authorizePath(response, request, "configurationRevisionId", port.AuthorizeConfigurationRevisionRead, port.ResourceConfigurationRevision)
	if !ok {
		return
	}
	resource, err := value.workflow.GetConfigurationRevision(request.Context(), authorization, id)
	writeResource(response, requestID, resource, resourceVersionETag(resource.Metadata.ResourceVersion), err)
}

func (value *handler) getApplicationRevision(response http.ResponseWriter, request *http.Request) {
	id, authorization, requestID, ok := value.authorizePath(response, request, "applicationRevisionId", port.AuthorizeApplicationRevisionRead, port.ResourceApplicationRevision)
	if !ok {
		return
	}
	resource, err := value.workflow.GetApplicationRevision(request.Context(), authorization, id)
	writeResource(response, requestID, resource, resourceVersionETag(resource.Metadata.ResourceVersion), err)
}

func (value *handler) listDeployments(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.ContentLength > 0 || len(request.TransferEncoding) > 0 || request.URL.ForceQuery {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "Deployment list query or body is invalid", false)
		return
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(query) > 1 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "Deployment list query is invalid", false)
		return
	}
	var after paasv1.ResourceID
	if values, present := query["after"]; present {
		if len(values) != 1 || values[0] == "" || paasv1.ValidateID("after", values[0]) != nil ||
			request.URL.RawQuery != "after="+url.QueryEscape(values[0]) {
			writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "Deployment list cursor is invalid", false)
			return
		}
		after = paasv1.ResourceID(values[0])
	} else if len(query) != 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "Deployment list query is invalid", false)
		return
	}
	authorization, ok := value.authorizeCollectionRequest(
		response, request, requestID, port.AuthorizeDeploymentRead,
		port.ResourceDeployment, iamv1.AuthorizationCollectionList,
	)
	if !ok {
		return
	}
	// A collection grant does not supersede an instance denial. The list
	// endpoint accepts a user session only, never replay a signed single read.
	ip, err := authorizationSourceIP(request.RemoteAddr)
	if err != nil {
		writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	for {
		resources, readErr := value.workflow.ListDeployments(request.Context(), authorization, after)
		if readErr != nil {
			writeResource(response, requestID, paasv1.DeploymentList{}, "", readErr)
			return
		}
		if resources.Scope.TenantID != authorization.TenantID || paasv1.ValidateDeploymentList(resources) != nil {
			writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
			return
		}
		visible := make([]paasv1.Deployment, 0, len(resources.Items))
		for _, d := range resources.Items {
			check := port.AuthorizationRequest{Credential: request.Header.Get("Authorization"), Action: port.AuthorizeDeploymentRead,
				Resource:     paasv1.ResourceRef{Kind: port.ResourceDeployment, ID: d.Metadata.ID},
				ResourceMode: iamv1.AuthorizationResourceInstance, SourceIP: ip, RequestID: requestID}
			decision, err := value.authorizer.Authorize(request.Context(), check)
			if errors.Is(err, port.ErrPermissionDenied) {
				continue
			}
			if err != nil || port.ValidateAuthorizationForRequest(decision, check) != nil || decision.TenantID != authorization.TenantID || decision.Subject != authorization.Subject {
				writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
				return
			}
			visible = append(visible, d)
		}
		resources.Items = visible
		if resources.NextAfter != "" {
			if resources.NextAfter <= after {
				writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
				return
			}
			if len(visible) == 0 {
				after = resources.NextAfter
				continue
			}
			resources.NextAfter = visible[len(visible)-1].Metadata.ID
		}
		writeResource(response, requestID, resources, "", nil)
		return
	}
}

func (value *handler) getDeployment(response http.ResponseWriter, request *http.Request) {
	id, authorization, requestID, ok := value.authorizePath(response, request, "deploymentId", port.AuthorizeDeploymentRead, port.ResourceDeployment)
	if !ok {
		return
	}
	resource, err := value.workflow.GetDeployment(request.Context(), authorization, id)
	writeResource(response, requestID, resource, resourceVersionETag(resource.Metadata.ResourceVersion), err)
}

// A read of deployment status is not authorization to attach a new identity
// to the workload. Check the current deployment writer, without mutating it.
func (value *handler) bindingAccess(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	_, auth, _, ok := value.authorizePath(response, request, "deploymentId", port.AuthorizeDeploymentUpdate, port.ResourceDeployment)
	if ok {
		writeJSON(response, http.StatusOK, map[string]string{"account": string(auth.TenantID), "subject": auth.Subject.ID, "type": string(auth.Subject.Type)})
	}
}

func (value *handler) deploymentObserver(w http.ResponseWriter, r *http.Request) {
	value.deliveryAccess(w, r, port.ObserveDelivery)
}

func (value *handler) deliveryAccess(w http.ResponseWriter, r *http.Request, purpose string) {
	w.Header().Set("Cache-Control", "no-store")
	requestID, ok := value.beginRequest(w)
	if !ok {
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(keys) > 1 || len(keys) == 1 && keys[0] == "" ||
		r.Method != http.MethodPost && (r.ContentLength != 0 || len(r.TransferEncoding) > 0 || len(keys) != 0) {
		writeWorkflowError(w, requestID, applicationlifecycle.ErrInvalidArgument)
		return
	}
	id, ok := pathResourceID(w, r, "deploymentId")
	if !ok {
		return
	}
	reader, ok := value.authorizeRequest(w, r, requestID, port.AuthorizeDeploymentRead, port.ResourceDeployment, id, iamv1.AuthorizationResourceInstance, "")
	if !ok {
		return
	}
	roles, enabled := value.authorizer.(port.DeploymentRoleAuthority)
	if !enabled {
		writeAuthorizationError(w, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	sourceIP, err := authorizationSourceIP(r.RemoteAddr)
	if err != nil {
		writeAuthorizationError(w, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	if purpose != port.ObserveDelivery {
		value.manageDeliveryPermission(w, r, roles, applicationlifecycle.DeliveryPermissionAccess{
			Reader: reader, Installation: value.config.InstallationID, Purpose: purpose, Deployment: id, Credential: r.Header.Get("Authorization"), SourceIP: sourceIP, Key: r.Header.Get("Idempotency-Key"),
		}, requestID)
		return
	}
	service, supported := value.workflow.(interface {
		DeliveryObserver(context.Context, port.DeploymentRoleAuthority, applicationlifecycle.ObserverAccess) (paasv1.DeliveryObserver, error)
	})
	if !supported {
		writeAuthorizationError(w, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	a := applicationlifecycle.ObserverAccess{
		SourceIP: sourceIP, Reader: reader, Credential: r.Header.Get("Authorization"),
		Installation: value.config.InstallationID, Deployment: id, Key: r.Header.Get("Idempotency-Key"),
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		command, ok := decodeJSON[paasv1.DeliveryObserverCommand](value, w, r, requestID)
		if !ok {
			return
		}
		a.Change = &command
	}
	result, err := service.DeliveryObserver(r.Context(), roles, a)
	writeDeliveryConsentResponse(w, requestID, result, err)
}

func (value *handler) manageDeliveryPermission(w http.ResponseWriter, r *http.Request, roles port.DeploymentRoleAuthority, a applicationlifecycle.DeliveryPermissionAccess, requestID string) {
	service, ok := value.workflow.(interface {
		DeliveryPermission(context.Context, port.DeploymentRoleAuthority, applicationlifecycle.DeliveryPermissionAccess) (paasv1.DeliveryPermit, error)
	})
	if !ok {
		writeAuthorizationError(w, requestID, port.ErrAuthorizationUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		if paasv1.ValidateID("idempotencyKey", a.Key) != nil {
			writeWorkflowError(w, requestID, applicationlifecycle.ErrInvalidArgument)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		cmd, ok := decodeJSON[paasv1.DeliveryPermitCommand](value, w, r, requestID)
		if !ok {
			return
		}
		a.Change = &cmd
		if cmd.Action == "BIND" {
			// The role binding is additional consent. It must not allow a reader
			// to delegate deployment powers they cannot exercise themselves.
			action := port.AuthorizeDeploymentUpdate
			if a.Purpose == paasv1.DeliveryRollback {
				action = port.AuthorizeDeploymentRollback
			}
			_, a.Writer, ok = value.authorize(w, r, action, port.ResourceDeployment, a.Deployment, iamv1.AuthorizationResourceInstance, "")
			if !ok {
				return
			}
			if a.Purpose == paasv1.DeliveryRelease {
				id, ok := value.beginRequest(w)
				if !ok {
					return
				}
				a.Creator, ok = value.authorizeCollectionRequest(w, r, id, port.AuthorizeApplicationRevisionCreate, port.ResourceApplicationRevision, iamv1.AuthorizationCollectionCreate)
				if !ok {
					return
				}
			}
			w.Header().Set("X-Request-ID", requestID)
		}
	}
	result, err := service.DeliveryPermission(r.Context(), roles, a)
	writeDeliveryConsentResponse(w, requestID, result, err)
}

func writeDeliveryConsentResponse[T any](w http.ResponseWriter, requestID string, result T, err error) {
	switch {
	case errors.Is(err, port.ErrUnauthenticated), errors.Is(err, port.ErrPermissionDenied), errors.Is(err, port.ErrAuthorizationUnavailable):
		writeAuthorizationError(w, requestID, err)
	case errors.Is(err, applicationlifecycle.ErrResourceVersionConflict):
		writeProblem(w, requestID, http.StatusConflict, paasv1.ErrorResourceVersionConflict, "Consent or target changed", "Inspect the current Deployment and consent again", false)
	case errors.Is(err, port.ErrAuthorizationReplay):
		writeWorkflowError(w, requestID, applicationlifecycle.ErrIdempotencyConflict)
	default:
		writeResource(w, requestID, result, "", err)
	}
}

func (value *handler) getDeploymentReleaseImpact(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" || request.URL.ForceQuery || request.ContentLength != 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "Release impact accepts no selector or body", false)
		return
	}
	id, ok := pathResourceID(response, request, "deploymentId")
	if !ok {
		return
	}
	target, ok := value.authorizeRequest(response, request, requestID, port.AuthorizeDeploymentRead, port.ResourceDeployment, id, iamv1.AuthorizationResourceInstance, "")
	if !ok {
		return
	}
	d, err := value.workflow.GetDeployment(request.Context(), target, id)
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}
	if d.Metadata.ID != id || d.Metadata.Scope.TenantID != target.TenantID {
		writeAuthorizationError(response, requestID, port.ErrPermissionDenied)
		return
	}
	revision, ok := value.authorizeRequest(response, request, requestID, port.AuthorizeApplicationRevisionRead, port.ResourceApplicationRevision, d.Spec.ApplicationRevisionID, iamv1.AuthorizationResourceInstance, "")
	if !ok {
		return
	}
	impact, err := value.workflow.GetDeploymentReleaseImpact(request.Context(), target, revision, d)
	if errors.Is(err, applicationlifecycle.ErrResourceVersionConflict) {
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorResourceVersionConflict, "Target changed", "Inspect the current Deployment again", false)
		return
	}
	writeResource(response, requestID, impact, "", err)
}

func (value *handler) getDeploymentRuntime(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" || request.URL.ForceQuery ||
		request.ContentLength > 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "Deployment runtime accepts no selector or body", false)
		return
	}
	id, ok := pathResourceID(response, request, "deploymentId")
	if !ok {
		return
	}
	authorization, ok := value.authorizeRequest(
		response, request, requestID, port.AuthorizeDeploymentRead,
		port.ResourceDeployment, id, iamv1.AuthorizationResourceInstance, "",
	)
	if !ok {
		return
	}
	resource, err := value.workflow.GetDeploymentRuntime(request.Context(), authorization, id)
	writeResource(response, requestID, resource, "", err)
}

func (value *handler) createTerminalSession(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" || request.URL.ForceQuery {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "terminal session creation accepts no query", false)
		return
	}
	deploymentID, ok := pathResourceID(response, request, "deploymentId")
	if !ok {
		return
	}
	body, ok := decodeJSON[paasv1.CreateTerminalSessionRequest](value, response, request, requestID)
	if !ok {
		return
	}
	if paasv1.ValidateCreateTerminalSessionRequest(body) != nil {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "terminal session request is invalid", false)
		return
	}
	idempotencyValues := request.Header.Values("Idempotency-Key")
	if len(idempotencyValues) != 1 || idempotencyValues[0] == "" {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "one Idempotency-Key is required", false)
		return
	}
	authorization, ok := value.authorizeCollectionRequest(
		response, request, requestID, port.AuthorizeTerminalSessionCreate,
		port.ResourceTerminalSession, iamv1.AuthorizationCollectionCreate,
	)
	if !ok {
		return
	}
	rawTicket, ticketDigest, err := value.config.NewTerminalTicket()
	if err != nil || !validTerminalTicket(rawTicket, ticketDigest) {
		writeProblem(response, requestID, http.StatusInternalServerError, paasv1.ErrorInternal, "Internal error", "terminal ticket could not be generated", false)
		return
	}
	result, err := value.terminal.Create(request.Context(), terminalsession.CreateCommand{
		Authorization: authorization, DeploymentID: deploymentID, Request: body,
		IdempotencyKey: idempotencyValues[0], TicketDigest: ticketDigest,
	})
	if err != nil {
		writeTerminalError(response, requestID, err)
		return
	}
	if terminalsession.ValidateStoredSession(result.Stored) != nil ||
		result.Stored.Session.State != paasv1.TerminalSessionPending {
		writeProblem(response, requestID, http.StatusInternalServerError, paasv1.ErrorInternal, "Internal error", "terminal workflow returned an invalid session", false)
		return
	}
	if result.ReplacedID != "" {
		value.terminalRegistry.revoke(result.ReplacedID, paasv1.TerminalSessionReplaced)
	}
	path := value.terminalConnectPath(result.Stored.Session.ID)
	http.SetCookie(response, &http.Cookie{
		Name: terminalTicketCookie, Value: rawTicket, Path: path,
		Expires: result.Stored.Session.ConnectBefore, MaxAge: int(paasv1.TerminalSessionConnectTimeout.Seconds()),
		HttpOnly: true, Secure: request.TLS != nil || value.config.TerminalCookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
	response.Header().Set("Location", value.config.TerminalPublicBasePath+"/terminal-sessions/"+string(result.Stored.Session.ID))
	status := http.StatusCreated
	if result.Replayed {
		status = http.StatusOK
	}
	writeJSON(response, status, result.Stored.Session)
}

func (value *handler) closeTerminalSession(response http.ResponseWriter, request *http.Request) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return
	}
	if request.URL.RawQuery != "" || request.URL.ForceQuery ||
		request.ContentLength > 0 || len(request.TransferEncoding) > 0 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "terminal close accepts no query or body", false)
		return
	}
	sessionID, ok := pathTerminalSessionID(response, request, "terminalSessionId")
	if !ok {
		return
	}
	authorization, ok := value.authorizeRequest(
		response, request, requestID, port.AuthorizeTerminalSessionClose,
		port.ResourceTerminalSession, sessionID, iamv1.AuthorizationResourceInstance, "",
	)
	if !ok {
		return
	}
	_, changed, err := value.terminal.Close(request.Context(), terminalsession.CloseCommand{
		Authorization: authorization, SessionID: sessionID,
	})
	if err != nil {
		writeTerminalError(response, requestID, err)
		return
	}
	if changed {
		value.terminalRegistry.revoke(sessionID, paasv1.TerminalSessionRevoked)
	}
	response.WriteHeader(http.StatusNoContent)
}

func (value *handler) getDeploymentGeneration(response http.ResponseWriter, request *http.Request) {
	id, authorization, requestID, ok := value.authorizePath(response, request, "deploymentId", port.AuthorizeDeploymentRead, port.ResourceDeployment)
	if !ok {
		return
	}
	generation, err := strconv.ParseUint(request.PathValue("generation"), 10, 64)
	if err != nil || generation == 0 || generation > 9007199254740991 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "generation is invalid", false)
		return
	}
	resource, readErr := value.workflow.GetDeploymentGeneration(request.Context(), authorization, id, generation)
	etag := ""
	if readErr == nil {
		etag = quotedETag(resource.ContentDigest + ":" + strconv.FormatUint(resource.Generation, 10))
	}
	writeResource(response, requestID, resource, etag, readErr)
}

func (value *handler) getOperation(response http.ResponseWriter, request *http.Request) {
	id, ok := pathOperationID(response, request, "operationId")
	if !ok {
		return
	}
	requestID, authorization, ok := value.authorize(response, request, port.AuthorizeOperationRead, port.ResourceOperation, paasv1.ResourceID(id), iamv1.AuthorizationResourceInstance, "")
	if !ok {
		return
	}
	resource, err := value.workflow.GetOperation(request.Context(), authorization, id)
	etag := ""
	if err == nil {
		etag = quotedETag("updated-" + strconv.FormatInt(resource.UpdatedAt.UnixMicro(), 10))
	}
	writeResource(response, requestID, resource, etag, err)
}

func (value *handler) authorizeCreationCollection(
	response http.ResponseWriter,
	request *http.Request,
	action iamv1.Action,
	kind string,
) (string, port.Authorization, bool) {
	return value.authorize(response, request, action, kind, "collection", iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionCreate)
}

func (value *handler) authorizePath(
	response http.ResponseWriter,
	request *http.Request,
	pathName string,
	action iamv1.Action,
	kind string,
) (paasv1.ResourceID, port.Authorization, string, bool) {
	id, ok := pathResourceID(response, request, pathName)
	if !ok {
		return "", port.Authorization{}, "", false
	}
	requestID, authorization, ok := value.authorize(response, request, action, kind, id, iamv1.AuthorizationResourceInstance, "")
	return id, authorization, requestID, ok
}

func (value *handler) authorize(
	response http.ResponseWriter,
	request *http.Request,
	action iamv1.Action,
	kind string,
	id paasv1.ResourceID,
	mode iamv1.AuthorizationResourceMode,
	usage iamv1.AuthorizationCollectionUsage,
) (string, port.Authorization, bool) {
	requestID, ok := value.beginRequest(response)
	if !ok {
		return "", port.Authorization{}, false
	}
	authorization, ok := value.authorizeRequest(response, request, requestID, action, kind, id, mode, usage)
	return requestID, authorization, ok
}

func (value *handler) beginRequest(response http.ResponseWriter) (string, bool) {
	requestID, err := value.config.NewRequestID()
	if err != nil || paasv1.ValidateID("requestId", requestID) != nil {
		writeProblem(response, "request-unavailable", http.StatusInternalServerError, paasv1.ErrorInternal, "Internal error", "request identity could not be established", false)
		return "", false
	}
	response.Header().Set("X-Request-ID", requestID)
	return requestID, true
}

func (value *handler) authorizeRequest(
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
	action iamv1.Action,
	kind string,
	id paasv1.ResourceID,
	mode iamv1.AuthorizationResourceMode,
	usage iamv1.AuthorizationCollectionUsage,
) (port.Authorization, bool) {
	return value.authorizeRequestWithLabels(response, request, requestID, action, kind, id, mode, usage, nil, nil)
}

func (value *handler) authorizeCollectionRequest(
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
	action iamv1.Action,
	kind string,
	usage iamv1.AuthorizationCollectionUsage,
) (port.Authorization, bool) {
	return value.authorizeRequest(
		response, request, requestID, action, kind, "collection",
		iamv1.AuthorizationResourceCollection, usage,
	)
}

func (value *handler) authorizeRequestWithLabels(
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
	action iamv1.Action,
	kind string,
	id paasv1.ResourceID,
	mode iamv1.AuthorizationResourceMode,
	usage iamv1.AuthorizationCollectionUsage,
	requestLabels map[string]string,
	resourceLabels map[string]string,
) (port.Authorization, bool) {
	signedContext, signed := request.Context().Value(accessKeyContextKey{}).(accessKeyRequestContext)
	var sourceIP string
	var err error
	if signed {
		sourceIP = signedContext.SourceIP
	} else {
		sourceIP, err = authorizationSourceIP(request.RemoteAddr)
		if err != nil {
			writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorIdentityUnavailable, "Identity unavailable", "request network authority could not be established", true)
			return port.Authorization{}, false
		}
	}
	authorizationRequest := port.AuthorizationRequest{
		Credential:   request.Header.Get("Authorization"),
		Action:       action,
		Resource:     paasv1.ResourceRef{Kind: kind, ID: id},
		ResourceMode: mode, CollectionUsage: usage,
		SourceIP:       sourceIP,
		RequestLabels:  maps.Clone(requestLabels),
		ResourceLabels: maps.Clone(resourceLabels),
		RequestID:      requestID,
	}
	if signed {
		if !slices.Contains(signedContext.Actions, action) {
			writeAuthorizationError(response, requestID, port.ErrUnauthenticated)
			return port.Authorization{}, false
		}
		accessKeyAuthorizer, ok := value.authorizer.(port.AccessKeyAuthorizer)
		if !ok {
			writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
			return port.Authorization{}, false
		}
		accessKeyRequest := port.AccessKeyAuthorizationRequest{
			Action: action, Resource: authorizationRequest.Resource,
			ResourceMode: mode, CollectionUsage: usage, SourceIP: sourceIP,
			RequestLabels: maps.Clone(requestLabels), ResourceLabels: maps.Clone(resourceLabels),
			RequestID: requestID, SignedRequest: signedContext.SignedRequest,
		}
		if port.ValidateAccessKeyAuthorizationRequest(accessKeyRequest) != nil {
			writeAuthorizationError(response, requestID, port.ErrUnauthenticated)
			return port.Authorization{}, false
		}
		authorization, err := accessKeyAuthorizer.AuthorizeAccessKey(request.Context(), accessKeyRequest)
		if err != nil {
			writeAuthorizationError(response, requestID, err)
			return port.Authorization{}, false
		}
		if port.ValidateAccessKeyAuthorizationForRequest(authorization, accessKeyRequest) != nil {
			writeAuthorizationError(response, requestID, port.ErrAuthorizationUnavailable)
			return port.Authorization{}, false
		}
		return authorization, true
	}
	if err := port.ValidateAuthorizationRequest(authorizationRequest); err != nil {
		writeProblem(response, requestID, http.StatusUnauthorized, paasv1.ErrorUnauthenticated, "Unauthenticated", "a valid IAM credential is required", false)
		return port.Authorization{}, false
	}
	authorization, err := value.authorizer.Authorize(request.Context(), authorizationRequest)
	if err != nil {
		writeAuthorizationError(response, requestID, err)
		return port.Authorization{}, false
	}
	if err := port.ValidateAuthorizationForRequest(authorization, authorizationRequest); err != nil {
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorIdentityUnavailable, "Identity unavailable", "IAM returned an invalid authorization decision", true)
		return port.Authorization{}, false
	}
	return authorization, true
}

func authorizationSourceIP(remoteAddress string) (string, error) {
	host, port, err := net.SplitHostPort(remoteAddress)
	if err != nil || host == "" {
		return "", errors.New("request remote address is invalid")
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", errors.New("request remote port is invalid")
	}
	address, err := iamv1.ParseAuthorizationSourceIP(host)
	if err != nil {
		return "", err
	}
	return address.String(), nil
}

func (value *handler) writeCreation(
	response http.ResponseWriter,
	requestID string,
	replayed bool,
	resourceVersion uint64,
	location string,
	operation paasv1.Operation,
	err error,
) {
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}
	status := http.StatusCreated
	if replayed {
		status = http.StatusOK
	}
	writeOperation(response, status, location, resourceVersion, operation)
}

func (value *handler) writeDeploymentMutation(
	response http.ResponseWriter,
	requestID string,
	result applicationlifecycle.Result,
	err error,
) {
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}
	status := http.StatusAccepted
	if terminalOperation(result.Operation.State) {
		status = http.StatusOK
	}
	writeOperation(
		response,
		status,
		"/v1/deployments/"+string(result.Deployment.Metadata.ID),
		result.Deployment.Metadata.ResourceVersion,
		result.Operation,
	)
}

func decodeJSON[T any](
	handler *handler,
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
) (T, bool) {
	var zero T
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeProblem(response, requestID, http.StatusUnsupportedMediaType, paasv1.ErrorInvalidArgument, "Unsupported media type", "Content-Type must be application/json", false)
		return zero, false
	}
	request.Body = http.MaxBytesReader(response, request.Body, handler.config.MaximumBodyBytes)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var value T
	if err := decoder.Decode(&value); err != nil {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "request body is not valid JSON", false)
		return zero, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "request body must contain one JSON document", false)
		return zero, false
	}
	return value, true
}

func parseIfMatch(
	response http.ResponseWriter,
	request *http.Request,
	requestID string,
) (uint64, bool) {
	value := request.Header.Get("If-Match")
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' ||
		strings.HasPrefix(value, "W/") {
		writeProblem(response, requestID, http.StatusPreconditionRequired, paasv1.ErrorResourceVersionConflict, "Precondition required", "If-Match must contain the current resource ETag", false)
		return 0, false
	}
	parsed, err := strconv.ParseUint(value[1:len(value)-1], 10, 64)
	if err != nil || parsed == 0 || parsed > 9007199254740991 {
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "If-Match is invalid", false)
		return 0, false
	}
	return parsed, true
}

func pathResourceID(
	response http.ResponseWriter,
	request *http.Request,
	name string,
) (paasv1.ResourceID, bool) {
	id := paasv1.ResourceID(request.PathValue(name))
	if err := paasv1.ValidateID(name, string(id)); err != nil {
		writeProblem(response, "request-invalid", http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", name+" is invalid", false)
		return "", false
	}
	return id, true
}

func pathOperationID(
	response http.ResponseWriter,
	request *http.Request,
	name string,
) (paasv1.OperationID, bool) {
	id, ok := pathResourceID(response, request, name)
	return paasv1.OperationID(id), ok
}

func pathTerminalSessionID(
	response http.ResponseWriter,
	request *http.Request,
	name string,
) (paasv1.ResourceID, bool) {
	id := paasv1.ResourceID(request.PathValue(name))
	if paasv1.ValidateTerminalSessionID(id) != nil {
		writeProblem(response, "request-invalid", http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", name+" is invalid", false)
		return "", false
	}
	return id, true
}

func writeOperation(
	response http.ResponseWriter,
	status int,
	location string,
	resourceVersion uint64,
	operation paasv1.Operation,
) {
	response.Header().Set("Location", location)
	response.Header().Set("Operation-Location", "/v1/operations/"+string(operation.ID))
	if operation.Scope.Kind == paasv1.AuthorityPlatform {
		response.Header().Set("Operation-Location", "/v1/platform/operations/"+string(operation.ID))
	}
	response.Header().Set("ETag", resourceVersionETag(resourceVersion))
	writeJSON(response, status, operation)
}

func writeResource[T any](
	response http.ResponseWriter,
	requestID string,
	resource T,
	etag string,
	err error,
) {
	if err != nil {
		writeWorkflowError(response, requestID, err)
		return
	}
	if etag != "" {
		response.Header().Set("ETag", etag)
	}
	writeJSON(response, http.StatusOK, resource)
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}

func writeAuthorizationError(response http.ResponseWriter, requestID string, err error) {
	switch {
	case errors.Is(err, port.ErrUnauthenticated):
		writeProblem(response, requestID, http.StatusUnauthorized, paasv1.ErrorUnauthenticated, "Unauthenticated", "IAM authentication failed", false)
	case errors.Is(err, port.ErrPermissionDenied):
		writeProblem(response, requestID, http.StatusForbidden, paasv1.ErrorPermissionDenied, "Permission denied", "IAM denied this action", false)
	case errors.Is(err, port.ErrAuthorizationReplay):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Signed request conflict", "the signed request nonce was already consumed", false)
	default:
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorIdentityUnavailable, "Identity unavailable", "IAM authorization is unavailable", true)
	}
}

func writeWorkflowError(response http.ResponseWriter, requestID string, err error) {
	switch {
	case errors.Is(err, port.ErrPermissionDenied):
		writeAuthorizationError(response, requestID, err)
	case errors.Is(err, executionadmission.ErrUnavailable), errors.Is(err, executionadmission.ErrRetryableTransaction):
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorExecutionTargetUnavailable, "Execution target unavailable", "the execution target cannot be observed or admitted now", true)
	case errors.Is(err, executionadmission.ErrConflict):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Execution admission conflict", "the request conflicts with the registered execution authority", false)
	case errors.Is(err, executionadmission.ErrInvalidTransition):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Execution target transition conflict", "the execution target is not in the required lifecycle state", false)
	case errors.Is(err, executionadmission.ErrTargetInUse):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Execution target is in use", "live or unresolved work must be completed before removal", true)
	case errors.Is(err, executionadmission.ErrNotFound), errors.Is(err, nodeenrollment.ErrNotFound):
		writeProblem(response, requestID, http.StatusNotFound, paasv1.ErrorNotFound, "Not found", "the requested installation resource does not exist", false)
	case errors.Is(err, nodeenrollment.ErrUnavailable), errors.Is(err, nodeenrollment.ErrRetryableTransaction):
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorInternal, "Enrollment unavailable", "node enrollment is temporarily unavailable", true)
	case errors.Is(err, nodeenrollment.ErrConflict):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Enrollment conflict", "node enrollment conflicts with current installation authority", false)
	case errors.Is(err, nodeenrollment.ErrInvalidTransition):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Invalid enrollment transition", "node enrollment cannot make the requested transition", false)
	case errors.Is(err, nodeenrollment.ErrExpired), errors.Is(err, nodeenrollment.ErrRevoked), errors.Is(err, nodeenrollment.ErrCredentialConsumed):
		writeProblem(response, requestID, http.StatusGone, paasv1.ErrorConflict, "Enrollment unavailable", "node enrollment can no longer issue its join document", false)
	case errors.Is(err, applicationlifecycle.ErrInvalidArgument), errors.Is(err, executionadmission.ErrInvalidArgument), errors.Is(err, nodeenrollment.ErrInvalidArgument):
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "request violates the apphosting contract", false)
	case errors.Is(err, applicationlifecycle.ErrNotFound):
		writeProblem(response, requestID, http.StatusNotFound, paasv1.ErrorNotFound, "Not found", "the requested tenant resource does not exist", false)
	case errors.Is(err, applicationlifecycle.ErrSalesClosed):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Sales closed", "new work is not available for this product", false)
	case errors.Is(err, applicationlifecycle.ErrAlreadyExists):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorAlreadyExists, "Already exists", "the resource already exists", false)
	case errors.Is(err, applicationlifecycle.ErrIdempotencyConflict), errors.Is(err, executionadmission.ErrIdempotencyConflict), errors.Is(err, nodeenrollment.ErrIdempotencyConflict):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorIdempotencyConflict, "Idempotency conflict", "Idempotency-Key was already used for different content", false)
	case errors.Is(err, applicationlifecycle.ErrResourceVersionConflict), errors.Is(err, executionadmission.ErrResourceVersionConflict), errors.Is(err, nodeenrollment.ErrResourceVersion):
		writeProblem(response, requestID, http.StatusPreconditionFailed, paasv1.ErrorResourceVersionConflict, "Resource version conflict", "If-Match does not identify the current resource version", false)
	case errors.Is(err, applicationlifecycle.ErrNoDesiredChange):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "No desired change", "the requested desired state is unchanged", false)
	case errors.Is(err, applicationlifecycle.ErrOperationInProgress):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Operation in progress", "Deployment already has an active Operation", true)
	case errors.Is(err, context.DeadlineExceeded):
		writeProblem(response, requestID, http.StatusGatewayTimeout, paasv1.ErrorDeadlineExceeded, "Deadline exceeded", "request deadline was exceeded", true)
	default:
		writeProblem(response, requestID, http.StatusInternalServerError, paasv1.ErrorInternal, "Internal error", "the apphosting request could not be completed", true)
	}
}

func writeTerminalError(response http.ResponseWriter, requestID string, err error) {
	switch {
	case errors.Is(err, terminalsession.ErrInvalidArgument):
		writeProblem(response, requestID, http.StatusBadRequest, paasv1.ErrorInvalidArgument, "Invalid argument", "terminal session request is invalid", false)
	case errors.Is(err, terminalsession.ErrNotFound):
		writeProblem(response, requestID, http.StatusNotFound, paasv1.ErrorNotFound, "Not found", "terminal session or current runtime instance does not exist", false)
	case errors.Is(err, terminalsession.ErrPermissionDenied):
		writeProblem(response, requestID, http.StatusForbidden, paasv1.ErrorPermissionDenied, "Permission denied", "terminal session belongs to another subject", false)
	case errors.Is(err, terminalsession.ErrIdempotencyConflict):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorIdempotencyConflict, "Idempotency conflict", "Idempotency-Key was already used for different terminal content", false)
	case errors.Is(err, terminalsession.ErrExpired):
		writeProblem(response, requestID, http.StatusGone, paasv1.ErrorConflict, "Terminal expired", "terminal connection ticket has expired", false)
	case errors.Is(err, terminalsession.ErrConflict):
		writeProblem(response, requestID, http.StatusConflict, paasv1.ErrorConflict, "Terminal conflict", "terminal session conflicts with current runtime or lifecycle", false)
	case errors.Is(err, terminalsession.ErrRetryableTransaction):
		writeProblem(response, requestID, http.StatusServiceUnavailable, paasv1.ErrorInternal, "PaaS unavailable", "terminal session could not be committed safely", true)
	case errors.Is(err, context.DeadlineExceeded):
		writeProblem(response, requestID, http.StatusGatewayTimeout, paasv1.ErrorDeadlineExceeded, "Deadline exceeded", "terminal session deadline was exceeded", true)
	default:
		writeProblem(response, requestID, http.StatusInternalServerError, paasv1.ErrorInternal, "Internal error", "terminal session could not be completed", true)
	}
}

func writeProblem(
	response http.ResponseWriter,
	requestID string,
	status int,
	code paasv1.ErrorCode,
	title string,
	detail string,
	retryable bool,
) {
	problem := paasv1.Problem{
		Type:  "https://xiak.com/problems/" + strings.ToLower(strings.ReplaceAll(string(code), "_", "-")),
		Title: title, Status: status, Code: code, Detail: detail,
		TraceID: requestID, Retryable: retryable,
	}
	if err := paasv1.ValidateProblem(problem); err != nil {
		problem = paasv1.Problem{
			Type: "https://xiak.com/problems/internal", Title: "Internal error",
			Status: http.StatusInternalServerError, Code: paasv1.ErrorInternal,
			Detail:  "the error response could not be normalized",
			TraceID: "request-unavailable", Retryable: false,
		}
		status = http.StatusInternalServerError
	}
	response.Header().Set("Content-Type", "application/problem+json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(problem)
}

func resourceVersionETag(resourceVersion uint64) string {
	if resourceVersion == 0 {
		return ""
	}
	return quotedETag(strconv.FormatUint(resourceVersion, 10))
}

func quotedETag(value string) string {
	return `"` + value + `"`
}

func terminalOperation(state paasv1.OperationState) bool {
	return state == paasv1.OperationSucceeded ||
		state == paasv1.OperationFailed ||
		state == paasv1.OperationCancelled ||
		state == paasv1.OperationManualIntervention
}

func validTerminalPublicBasePath(value string) bool {
	if len(value) < 2 || len(value) > 128 || value[0] != '/' ||
		strings.HasSuffix(value, "/") || pathpkg.Clean(value) != value {
		return false
	}
	for _, character := range value[1:] {
		if character != '/' && character != '-' && character != '_' && character != '.' &&
			(character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func (value *handler) terminalConnectPath(sessionID paasv1.ResourceID) string {
	return value.config.TerminalPublicBasePath + "/terminal-sessions/" + string(sessionID) + "/connect"
}

func newRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate request ID: %w", err)
	}
	return "request-" + hex.EncodeToString(raw[:]), nil
}

func newTerminalTicket() (string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", errors.New("generate terminal ticket")
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(ticket))
	return ticket, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func validTerminalTicket(ticket string, digest string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(decoded) != 32 || len(ticket) != 43 ||
		paasv1.ValidateDigest("ticketDigest", digest) != nil {
		return false
	}
	calculated := sha256.Sum256([]byte(ticket))
	return digest == "sha256:"+hex.EncodeToString(calculated[:])
}
