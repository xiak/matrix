// Command contractgen deterministically generates the committed Matrix DevOps
// OpenAPI 3.1 document from executable Go contracts and semantic overlays.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/api/internal/openapi31"
)

type object = openapi31.Object

var output = flag.String("output", "openapi.json", "generated OpenAPI output path")

func main() {
	flag.Parse()
	encoded, err := json.MarshalIndent(buildDocument(), "", "  ")
	if err != nil {
		fatalf("encode DevOps OpenAPI: %v", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*output, encoded, 0o644); err != nil {
		fatalf("write %s: %v", *output, err)
	}
}

func buildDocument() object {
	return openapi31.Build(openapi31.Options{
		Title:    "Matrix DevOps v1 contracts",
		Version:  "0.1.0",
		Security: []any{object{"MatrixIAM": []string{}}},
		Paths:    buildPaths(),
		SecuritySchemes: object{
			"MatrixIAM": object{
				"type": "http", "scheme": "bearer",
				"description": "Matrix IAM credential resolved by the server-side DevOps Authorizer.",
			},
		},
		Parameters: object{
			"IdempotencyKey": object{
				"name": "Idempotency-Key", "in": "header", "required": true,
				"schema": object{"type": "string", "minLength": 1, "maxLength": 128},
			},
			"IfMatch": object{
				"name": "If-Match", "in": "header", "required": true,
				"description": "Strong ETag containing the current positive resourceVersion.",
				"schema": object{
					"type": "string", "minLength": 3, "maxLength": 22,
					"pattern": `^"[1-9][0-9]*"$`,
				},
			},
		},
		Headers: object{
			"ETag": object{
				"description": "Strong validator for the returned resource representation.",
				"schema":      object{"type": "string"},
			},
			"Location": object{
				"description": "Canonical URI of the created resource.",
				"schema":      object{"type": "string"},
			},
			"RetryAfter": object{
				"description": "Seconds the caller should wait before retrying the command.",
				"schema": object{
					"type": "string", "pattern": `^[1-9][0-9]*$`,
				},
			},
		},
		Responses: object{
			"ProblemResponse": object{
				"description": "Normalized RFC 9457-style DevOps problem.",
				"content": object{
					"application/problem+json": object{"schema": openapi31.Ref("Problem")},
				},
			},
		},
		Scalars: object{
			"Timestamp": object{
				"type": "string", "format": "date-time",
				"pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$`,
			},
			"TenantID":   opaqueIDSchema(),
			"ResourceID": opaqueIDSchema(),
		},
		Enums: map[string][]string{
			"TriggerPolicy":                 openapi31.StringValues(devopsv1.TriggerPolicies()),
			"VerificationProfile":           openapi31.StringValues(devopsv1.VerificationProfiles()),
			"ExecutorProfile":               openapi31.StringValues(devopsv1.ExecutorProfiles()),
			"DependencyEgressPolicy":        openapi31.StringValues(devopsv1.DependencyEgressPolicies()),
			"ReporterPolicy":                openapi31.StringValues(devopsv1.ReporterPolicies()),
			"VerificationStepKind":          openapi31.StringValues(devopsv1.VerificationStepKinds()),
			"SubjectKind":                   openapi31.StringValues(devopsv1.SubjectKinds()),
			"SourceConnectionHealth":        openapi31.StringValues(devopsv1.SourceConnectionHealthStates()),
			"SourceConnectionHealthReason":  openapi31.StringValues(devopsv1.SourceConnectionHealthReasons()),
			"RepositoryBindingHealth":       openapi31.StringValues(devopsv1.RepositoryBindingHealthStates()),
			"RepositoryBindingHealthReason": openapi31.StringValues(devopsv1.RepositoryBindingHealthReasons()),
			"ReadinessState":                openapi31.StringValues(devopsv1.ReadinessStates()),
			"ChangeAction":                  openapi31.StringValues(devopsv1.ChangeActions()),
			"PipelineRunState":              openapi31.StringValues(devopsv1.PipelineRunStates()),
			"PipelineRunStage":              openapi31.StringValues(devopsv1.PipelineRunStages()),
			"PipelineRunReason":             openapi31.StringValues(devopsv1.PipelineRunReasons()),
			"ErrorCode":                     openapi31.StringValues(devopsv1.ErrorCodes()),
		},
		Structs: map[string]reflect.Type{
			"ResourceScope":                  openapi31.StructType[devopsv1.ResourceScope](),
			"ResourceMetadata":               openapi31.StructType[devopsv1.ResourceMetadata](),
			"DevOpsProject":                  openapi31.StructType[devopsv1.DevOpsProject](),
			"CreateDevOpsProjectRequest":     openapi31.StructType[devopsv1.CreateDevOpsProjectRequest](),
			"GitLabAccountRequest":           openapi31.StructType[devopsv1.GitLabAccountRequest](),
			"GitLabAccount":                  openapi31.StructType[devopsv1.GitLabAccount](),
			"GitLabAccountView":              openapi31.StructType[devopsv1.GitLabAccountView](),
			"SourceConnectionSpec":           openapi31.StructType[devopsv1.SourceConnectionSpec](),
			"SourceConnectionStatus":         openapi31.StructType[devopsv1.SourceConnectionStatus](),
			"SourceConnection":               openapi31.StructType[devopsv1.SourceConnection](),
			"CreateSourceConnectionRequest":  openapi31.StructType[devopsv1.CreateSourceConnectionRequest](),
			"UpdateSourceConnectionRequest":  openapi31.StructType[devopsv1.UpdateSourceConnectionRequest](),
			"RepositoryBindingSpec":          openapi31.StructType[devopsv1.RepositoryBindingSpec](),
			"RepositoryBindingStatus":        openapi31.StructType[devopsv1.RepositoryBindingStatus](),
			"RepositoryBinding":              openapi31.StructType[devopsv1.RepositoryBinding](),
			"RepositoryAddress":              openapi31.StructType[devopsv1.RepositoryAddress](),
			"RepositoryCandidates":           openapi31.StructType[devopsv1.RepositoryCandidates](),
			"RepositoryConnection":           openapi31.StructType[devopsv1.RepositoryConnection](),
			"RepositoryConnectionPage":       openapi31.StructType[devopsv1.RepositoryConnectionPage](),
			"RepositorySource":               openapi31.StructType[devopsv1.RepositorySource](),
			"RepositorySourcePage":           openapi31.StructType[devopsv1.RepositorySourcePage](),
			"GitLabWeb":                      openapi31.StructType[devopsv1.GitLabWeb](),
			"RepositoryDirectoryAccess":      openapi31.StructType[devopsv1.RepositoryDirectoryAccess](),
			"SourceCreationAccess":           openapi31.StructType[devopsv1.SourceCreationAccess](),
			"RepositoryBindingPage":          openapi31.StructType[devopsv1.RepositoryBindingPage](),
			"CreateRepositoryBindingRequest": openapi31.StructType[devopsv1.CreateRepositoryBindingRequest](),
			"UpdateRepositoryBindingRequest": openapi31.StructType[devopsv1.UpdateRepositoryBindingRequest](),
			"VerificationGraph":              openapi31.StructType[devopsv1.VerificationGraph](),
			"FileSizeParameters":             openapi31.StructType[devopsv1.FileSizeParameters](),
			"VerificationNode":               openapi31.StructType[devopsv1.VerificationNode](),
			"TaskVersion":                    openapi31.StructType[devopsv1.TaskVersion](),
			"PipelineDraftSpec":              openapi31.StructType[devopsv1.PipelineDraftSpec](),
			"PipelineDraft":                  openapi31.StructType[devopsv1.PipelineDraft](),
			"PipelineRevisionReference":      openapi31.StructType[devopsv1.PipelineRevisionReference](),
			"Pipeline":                       openapi31.StructType[devopsv1.Pipeline](),
			"CreatePipelineRequest":          openapi31.StructType[devopsv1.CreatePipelineRequest](),
			"UpdatePipelineDraftRequest":     openapi31.StructType[devopsv1.UpdatePipelineDraftRequest](),
			"VerificationStep":               openapi31.StructType[devopsv1.VerificationStep](),
			"VerificationLimits":             openapi31.StructType[devopsv1.VerificationLimits](),
			"PipelineRevisionSpec":           openapi31.StructType[devopsv1.PipelineRevisionSpec](),
			"SubjectRef":                     openapi31.StructType[devopsv1.SubjectRef](),
			"PipelineRevision":               openapi31.StructType[devopsv1.PipelineRevision](),
			"PipelineActivation":             openapi31.StructType[devopsv1.PipelineActivation](),
			"ChangeIdentity":                 openapi31.StructType[devopsv1.ChangeIdentity](),
			"SourceEventSpec":                openapi31.StructType[devopsv1.SourceEventSpec](),
			"SourceEvent":                    openapi31.StructType[devopsv1.SourceEvent](),
			"PipelineRunInput":               openapi31.StructType[devopsv1.PipelineRunInput](),
			"PipelineRunReplay":              openapi31.StructType[devopsv1.PipelineRunReplay](),
			"PipelineRunStatus":              openapi31.StructType[devopsv1.PipelineRunStatus](),
			"MergeTrial":                     openapi31.StructType[devopsv1.MergeTrial](),
			"PipelineRun":                    openapi31.StructType[devopsv1.PipelineRun](),
			"PipelineRunLogChunk":            openapi31.StructType[devopsv1.PipelineRunLogChunk](),
			"VerificationLogPreview":         openapi31.StructType[devopsv1.VerificationLogPreview](),
			"VerificationLogNode":            openapi31.StructType[devopsv1.VerificationLogNode](),
			"PipelineRunLogPage":             openapi31.StructType[devopsv1.PipelineRunLogPage](),
			"WorkspacePage":                  openapi31.StructType[devopsv1.WorkspacePage](),
			"WorkspaceResource":              openapi31.StructType[devopsv1.WorkspaceResource](),
			"Readiness":                      openapi31.StructType[devopsv1.Readiness](),
			"FieldViolation":                 openapi31.StructType[devopsv1.FieldViolation](),
			"Problem":                        openapi31.StructType[devopsv1.Problem](),
		},
		FieldOverlay:  fieldOverlay,
		SchemaOverlay: applySemanticOverlays,
	})
}

func buildPaths() object {
	return object{
		"/v1/projects/{projectId}/pipelines/{pipelineId}/releases":                         object{"get": softwareReleaseOperation(false, false)},
		"/v1/projects/{projectId}/pipelines/{pipelineId}/releases/{tag}":                   object{"get": softwareReleaseOperation(true, false), "post": softwareReleaseOperation(true, true)},
		"/v1/projects/{projectId}/requirements":                                            object{"get": requirementOperation(false, false)},
		"/v1/projects/{projectId}/release-integration":                                     object{"get": releaseIntegrationOperation(), "post": jointOperation()},
		"/v1/projects/{projectId}/requirements/{requirementId}/verifications":              workflowVerifications(),
		"/v1/projects/{projectId}/requirements/{requirementId}/integration":                object{"get": integrationOperation(), "post": integrationDecisionOperation()},
		"/v1/projects/{projectId}/requirements/{requirementId}":                            object{"get": requirementOperation(true, false), "post": requirementOperation(true, true)},
		"/v1/projects/{projectId}/repository-connections":                                  object{"get": repositoryDirectoryOperation("listProjectRepositoryConnections", "List discoverable connections and sources used by readable project repositories. Counts exclude unreadable repositories. Source labels require read and discovery access.", "RepositoryConnectionPage")},
		"/v1/projects/{projectId}/source-connections":                                      object{"get": repositoryDirectoryOperation("listProjectRepositorySources", "List connections authorized for repository discovery without contacting the remote or requiring an executor", "RepositorySourcePage")},
		"/v1/projects/{projectId}/jira":                                                    object{"post": jiraOperation()},
		"/v1/projects/{projectId}/source-connections/{sourceConnectionId}/creation-access": object{"get": sourceCreationAccessOperation()},
		"/v1/projects/{projectId}/source-connections/{sourceConnectionId}/gitlab-account":  object{"post": gitLabAccountOperation()},
		"/v1/projects/{projectId}/source-connections/{sourceConnectionId}/repositories":    object{"get": repositoryCandidatesOperation(), "post": repositoryAddressOperation()},
		"/v1/projects/{projectId}/repository-bindings":                                     object{"get": repositoryDirectoryOperation("listProjectRepositoryBindings", "List authorized repository bindings independently of pipelines and executors", "RepositoryBindingPage")},
		"/v1/projects/{projectId}/go-module-usage":                                         object{"get": moduleUsageOperation()},
		"/v1/projects/{projectId}/check-metrics":                                           object{"get": checkMetricsOperation()},
		"/v1/projects/{projectId}/changes":                                                 object{"get": projectChangesOperation(false)},
		"/v1/projects/{projectId}/changes/{runId}/supply-chain":                            object{"get": supplyOperation(false)},
		"/v1/projects/{projectId}/changes/{runId}/original":                                object{"get": originalChangeOperation()},
		"/v1/projects/{projectId}/changes/{runId}/timing":                                  object{"get": timingOperation()},
		"/v1/projects/{projectId}/changes/{runId}/sbom":                                    object{"get": supplyOperation(true)},
		"/v1/projects/{projectId}/changes/{runId}":                                         object{"get": projectChangesOperation(true)},
		"/v1/source-connections/{sourceConnectionId}/pool-claim": object{
			"get":  deliveryOperation("planPoolClaim", "Read IAM delegation for claiming MR verification tasks in this pool", "", "PoolClaimPlan"),
			"post": deliveryOperation("delegatePoolClaim", "Bind or revoke consent for claiming MR verification tasks", "PoolVerificationCommand", "PoolVerificationReceipt")},
		"/v1/source-connections/{sourceConnectionId}/pool-receipt": object{
			"get":  deliveryOperation("planPoolReceipt", "Read IAM delegation for submitting signed MR verification receipts in this pool", "", "PoolReceiptPlan"),
			"post": deliveryOperation("delegatePoolReceipt", "Bind or revoke consent for submitting signed MR verification receipts", "PoolVerificationCommand", "PoolVerificationReceipt")},
		"/v1/source-connections/{sourceConnectionId}/pool-heartbeat": object{
			"get":  deliveryOperation("planPoolHeartbeat", "Read current consent and signed capacity renewal freshness", "", "PoolHeartbeatPlan"),
			"post": deliveryOperation("delegatePoolHeartbeat", "Manage background capacity renewal for one registered pool", "PoolHeartbeatCommand", "PoolHeartbeatReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-build-claim": object{
			"get":  deliveryOperation("planRouteBuildClaim", "Inspect one delegated mainline build claim permission", "", "RouteBuildClaimPlan"),
			"post": deliveryOperation("delegateRouteBuildClaim", "Manage authorization for a mainline build claim only", "RouteTaskCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-build-receipt": object{
			"get":  deliveryOperation("planRouteBuildReceipt", "Inspect one delegated mainline build receipt permission", "", "RouteBuildReceiptPlan"),
			"post": deliveryOperation("delegateRouteBuildReceipt", "Manage authorization for a mainline build receipt only", "RouteTaskCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-publication-read": object{
			"get":  deliveryOperation("planRoutePublicationRead", "Inspect publication read permission on one delivery route", "", "RoutePublicationReadPlan"),
			"post": deliveryOperation("delegateRoutePublicationRead", "Manage only the publication read grant", "RouteTaskCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-hosting-release": object{
			"get":  deliveryOperation("planRouteHostingRelease", "Inspect the route's release pairing", "", "RouteHostingReleasePlan"),
			"post": deliveryOperation("delegateRouteHostingRelease", "Pair or revoke this route's release authorization", "RouteHostingReleaseCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-hosting-rollback": object{
			"get":  deliveryOperation("planRouteHostingRollback", "Inspect the route's rollback pairing", "", "RouteHostingRollbackPlan"),
			"post": deliveryOperation("delegateRouteHostingRollback", "Pair or revoke this route's rollback authorization", "RouteHostingRollbackCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-hosting-observer": object{
			"get":  deliveryOperation("planRouteHostingObserver", "Inspect the DevOps grant paired with a specific hosting approval", "", "RouteHostingPlan"),
			"post": deliveryOperation("delegateRouteHostingObserver", "Pair or revoke a read-only delivery route grant", "RouteHostingCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-publication-write": object{
			"get":  deliveryOperation("planRoutePublicationWrite", "Inspect publication write permission on one delivery route", "", "RoutePublicationWritePlan"),
			"post": deliveryOperation("delegateRoutePublicationWrite", "Manage only the publication write grant", "RouteTaskCommand", "RouteTaskReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-heartbeat": object{
			"get":  deliveryOperation("planRouteHeartbeat", "Read signed readiness for one registered mainline assignment", "", "RouteHeartbeatPlan"),
			"post": deliveryOperation("delegateRouteHeartbeat", "Manage renewal of an existing assignment's signed readiness", "RouteHeartbeatCommand", "RouteHeartbeatReceipt")},
		"/v1/pipelines/{pipelineId}/delivery-delegation": object{
			"get":  deliveryOperation("planDeliveryObserver", "Inspect read-only consent for the assigned delivery route", "", "RouteDelegationPlan"),
			"post": deliveryOperation("delegateDeliveryObserver", "Bind, check or revoke one read-only delivery observer", "RouteDelegationCommand", "RouteDelegationReceipt")},
		"/v1/source-connections/{sourceConnectionId}/pool-delegation": object{
			"get":  deliveryOperation("planPoolObserver", "Inspect the signed template and current consent for the configured pool", "", "PoolDelegationPlan"),
			"post": deliveryOperation("delegatePoolObserver", "Bind, check or revoke one read-only pool observer", "PoolDelegationCommand", "PoolDelegationReceipt")},
		"/v1/projects/{projectId}/release-review":    object{"get": deliveryOperation("getProjectReview", "Inspect the authenticated user's pending review for one project. No approval or grant is issued.", "", "ProjectReview")},
		"/v1/projects/{projectId}/verification-plan": object{"post": deliveryOperation("previewVerificationGraph", "Compile versioned checks and their dependencies without starting any tasks", "VerificationGraph", "ProjectVerificationPlan")},
		"/v1/projects/{projectId}/task-catalog":      object{"get": deliveryOperation("listProjectTasks", "Inspect official task versions without probing repositories or executors", "", "TaskCatalog")},
		"/v1/projects/{projectId}/team-tasks": object{
			"get":  deliveryOperation("getTeamTasks", "List current team tasks or inspect an immutable project decision", "", "TeamTaskRead"),
			"post": deliveryOperation("decideTeamTask", "Submit a plan predicate, review an exact version or retire the active version", "TeamTaskCommand", "TeamTask"),
		},
		"/v1/projects/{projectId}/plan-check": object{"post": deliveryOperation("checkReleasePlan", "Evaluate selected task versions on a single project requirement snapshot", "PlanCheckRequest", "PlanCheckResult")},
		"/v1/projects/{projectId}/release-baseline": object{
			"get":  deliveryOperation("readSourceBaseline", "Read the latest sealed source snapshot or a specific revision, with fresh authorization on all original sources", "", "BaselineView"),
			"post": deliveryOperation("sealSourceBaseline", "Recheck and seal exact merged source commits without merging, publishing or deploying", "SealCommand", "SourceBaseline"),
		},
		"/v1/projects/{projectId}/release-duty": object{
			"get":  deliveryOperation("getReleaseDuty", "Inspect integration duty for an exact release and channel, optionally at a past revision", "", "DutyView"),
			"post": deliveryOperation("decideReleaseDuty", "Request, assign, accept or close integration duty", "DutyCommand", "DutyDecision"),
		},
		"/v1/projects/{projectId}/plan-policy": object{
			"get":  deliveryOperation("getPlanPolicy", "Read release plan limits for an authorized project or a specific revision", "", "PlanPolicyRevision"),
			"post": deliveryOperation("revisePlanPolicy", "Activate or restore the project's release plan limits", "PlanPolicyCommand", "PlanPolicyRevision"),
		},
		"/v1/projects/{projectId}/release-permissions": object{"get": deliveryOperation("previewReleasePermissions", "Compare the current viewer's IAM grants on a saved flow. A preview cannot authorize any command.", "", "ReleasePermissionPreview"),
			"post": deliveryOperation("enforceReleasePermissions", "Adopt project permissions once on an empty flow or saved draft. Requires both current control and project release activation.", "EnforceReleasePermissions", "ReleaseEnforcement")},
		"/v1/projects/{projectId}/workflow-node-types": object{
			"get": deliveryOperation("getWorkflowNodeTypes", "List workflow node types and readable active project pipelines", "", "WorkflowNodeCatalog"),
		},
		"/v1/projects/{projectId}/workflow-node-types/pipelines/{pipelineId}": object{
			"get": deliveryOperation("getPipelineInvocations", "List up to six authorized calls of a pinned pipeline in the latest 64 project runs", "", "InvocationHistory"),
		},
		"/v1/projects/{projectId}/workflow-instances": object{
			"get": deliveryOperation("readWorkflowInstances", "List visible executions in the latest 20 starts for the project or an activation, or replay one exact instance without external issue data", "", "WorkflowHistory"),
		},
		"/v1/projects/{projectId}/workflow-models": object{
			"get":  deliveryOperation("getWorkflowDefinitions", "List visible workflow models, read a revision or compare its graph against an authorized earlier version", "", "WorkflowRead"),
			"post": deliveryOperation("reviseWorkflow", "Save or activate a workflow definition without executing it", "WorkflowCommand", "WorkflowDefinition"),
		},
		"/v1/projects/{projectId}/release-templates": object{
			"get":  deliveryOperation("getReleaseTemplates", "List visible project templates or read one immutable revision", "", "ReleaseTemplateRead"),
			"post": deliveryOperation("saveReleaseTemplate", "Create a named project graph or append a revision", "SaveReleaseTemplate", "ReleaseTemplate"),
		},
		"/v1/projects/{projectId}/release-plans":          object{"get": deliveryOperation("listReleasePlans", "Group current requirements by exact business release across all pages", "", "ReleaseSchedules")},
		"/v1/projects/{projectId}/release-progress":       object{"get": deliveryOperation("getReleaseProgress", "Reconcile a business release with the latest recorded batch, current deployment checks and signed acceptance receipts", "", "ReleaseProgress")},
		"/v1/projects/{projectId}/release-flow":           object{"get": deliveryOperation("getReleaseFlow", "Inspect a project release and its verified multi-repository candidates", "", "ReleaseView"), "post": deliveryOperation("executeReleaseCommand", "Edit or advance a versioned project release", "ReleaseCommand", "ReleaseView")},
		"/v1/pipelines/{pipelineId}/delivery":             object{"get": deliveryOperation("getDeliveryTimeline", "Read recent verification, publication and artifact history", "", "DeliveryRead")},
		"/v1/pipelines/{pipelineId}/delivery/activate":    object{"post": deliveryOperation("activateDelivery", "Bind a destination and receipt signing key to the current revision", "DeliveryEnrollment", "DeliveryEnrollment")},
		"/v1/pipelines/{pipelineId}/delivery/transitions": object{"post": deliveryOperation("recordDeliveryTransition", "Record an authorized signed change at one delivery version", "SignedTransition", "MainlineDelivery")},
		"/ready": object{
			"get": object{
				"operationId": "getDevOpsReadiness",
				"summary":     "Get DevOps readiness",
				"security":    []any{},
				"responses": object{
					"200": response("DevOps is ready.", "Readiness", nil),
					"400": openapi31.ComponentRef("#/components/responses/ProblemResponse"),
					"405": openapi31.ComponentRef("#/components/responses/ProblemResponse"),
					"503": openapi31.ComponentRef("#/components/responses/ProblemResponse"),
				},
			},
		},
		"/v1/risk-subscriptions": object{
			"get":  deliveryOperation("listRiskSubscriptions", "Read my project risk subscriptions", "", "RiskSubscriptions"),
			"post": deliveryOperation("changeRiskSubscriptions", "Subscribe to one project or retire one of my subscriptions", "RiskSubscriptionChange", "RiskSubscriptions"),
		},
		"/v1/projects/{projectId}/workspace": object{
			"get": deliveryOperation("getProjectWorkspace", "Inspect the current user's project responsibilities", "", "ProjectWorkspace"),
		},
		"/v1/projects/{projectId}/risk-register": object{
			"get": deliveryOperation("getRiskRegister", "List outstanding project risks and their current owners", "", "RiskRegister"),
		},
		"/v1/projects/{projectId}/risk-inbox": object{
			"get":  deliveryOperation("getRiskInbox", "List my actionable risks and unresolved prior follow-ups in this project", "", "RiskInbox"),
			"post": deliveryOperation("readRiskReminder", "Acknowledge one current personal reminder", "RiskReceipt", "RiskInbox"),
		},
		"/v1/projects/{projectId}/risk-follow-ups": object{
			"get":  deliveryOperation("getRiskFollowUp", "Read the disposition of one visible project risk", "", "RiskView"),
			"post": deliveryOperation("followRisk", "Claim, report or independently review a delivery risk", "RiskCommand", "RiskView"),
		},
		"/v1/check-history": object{"get": checkHistoryOperation()},
		"/v1/my-work":       object{"get": personalWorkOperation()},
		"/v1/projects": object{
			"get": workspaceOperation("listDevOpsProjects", "List authorized projects"),
			"post": createOperation(
				"createDevOpsProject", "Create a DevOps project",
				"CreateDevOpsProjectRequest", "DevOpsProject",
			),
		},
		"/v1/projects/{projectId}": object{
			"get": readOperation(
				"getDevOpsProject", "Get a DevOps project", "projectId", "DevOpsProject",
			),
		},
		"/v1/source-connections": object{
			"get": workspaceOperation("listDeliveryConnections", "List authorized signed delivery connections for the current principal"),
			"post": createOperation(
				"createSourceConnection", "Create a source connection",
				"CreateSourceConnectionRequest", "SourceConnection",
			),
		},
		"/v1/source-connections/{sourceConnectionId}": object{
			"get": readOperation(
				"getSourceConnection", "Get a source connection",
				"sourceConnectionId", "SourceConnection",
			),
			"put": updateResourceOperation(
				"updateSourceConnection", "Replace source connection credential references",
				"sourceConnectionId", "UpdateSourceConnectionRequest", "SourceConnection",
			),
		},
		"/v1/source-connections/{sourceConnectionId}/recheck": object{
			"post": recheckOperation(
				"recheckSourceConnection", "Schedule a source connection recheck",
				"sourceConnectionId", "SourceConnection",
			),
		},
		"/v1/repository-bindings": object{
			"post": createOperation(
				"createRepositoryBinding", "Create a repository binding",
				"CreateRepositoryBindingRequest", "RepositoryBinding",
			),
		},
		"/v1/repository-bindings/{repositoryBindingId}": object{
			"get": readOperation(
				"getRepositoryBinding", "Get a repository binding",
				"repositoryBindingId", "RepositoryBinding",
			),
			"put": updateResourceOperation(
				"updateRepositoryBinding", "Update the path or trusted branch of the same remote repository and connection",
				"repositoryBindingId", "UpdateRepositoryBindingRequest", "RepositoryBinding",
			),
		},
		"/v1/repository-bindings/{repositoryBindingId}/recheck": object{
			"post": recheckOperation(
				"recheckRepositoryBinding", "Schedule a repository binding recheck",
				"repositoryBindingId", "RepositoryBinding",
			),
		},
		"/v1/pipelines": object{
			"get": workspaceOperation("listPipelines", "List authorized pipelines"),
			"post": createOperation(
				"createPipeline", "Create a Pipeline with a mutable draft",
				"CreatePipelineRequest", "Pipeline",
			),
		},
		"/v1/pipelines/{pipelineId}": object{
			"get": readOperation("getPipeline", "Get a Pipeline", "pipelineId", "Pipeline"),
		},
		"/v1/pipelines/{pipelineId}/draft": object{
			"put": updateDraftOperation(),
		},
		"/v1/pipelines/{pipelineId}/activate": object{
			"post": activateOperation(),
		},
		"/v1/pipelines/{pipelineId}/revisions/{pipelineRevisionId}": object{
			"get": readPipelineRevisionOperation(),
		},
		"/v1/runs/{runId}": object{
			"get": readPipelineRunOperation(),
		},
		"/v1/runs/{runId}/logs": object{
			"get": readPipelineRunLogsOperation(),
		},
		"/v1/runs/{runId}/log-stream": object{"get": streamPipelineRunLogsOperation()},
		"/v1/runs/{runId}/cancel": object{
			"post": cancelPipelineRunOperation(),
		},
		"/v1/runs/{runId}/replay": object{
			"post": replayPipelineRunOperation(),
		},
	}
}

func createOperation(operationID, summary, requestSchema, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "412", "413", "415", "422", "500", "503")
	if operationID == "createRepositoryBinding" {
		responses["429"] = openapi31.ProblemResponses("429")["429"]
	}
	if operationID == "createDevOpsProject" {
		responses["429"] = object{
			"description": "Tenant project capacity is exhausted. A quota change is required before retrying.",
			"content":     object{"application/problem+json": object{"schema": openapi31.Ref("Problem")}},
		}
	}
	responses["201"] = response(
		"Created resource.", responseSchema,
		object{"ETag": openapi31.ComponentRef("#/components/headers/ETag"), "Location": openapi31.ComponentRef("#/components/headers/Location")},
	)
	return object{
		"operationId": operationID,
		"summary":     summary,
		"parameters":  []any{openapi31.ComponentRef("#/components/parameters/IdempotencyKey")},
		"requestBody": openapi31.JSONRequestBody(requestSchema),
		"responses":   responses,
	}
}

func personalWorkOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "500", "503")
	responses["200"] = response("Up to eight visible projects with personal tasks, pending reviews, participation in a started release or recent manual replays requested by the current user. Open the original project for a fresh decision.", "PersonalWorkPage", nil)
	return object{"operationId": "listMyWork", "summary": "Read the current user's project work", "parameters": []any{object{"name": "after", "in": "query", "schema": object{"type": "string", "minLength": 1, "maxLength": 128}}}, "responses": responses}
}

func workspaceOperation(operationID, summary string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "503")
	responses["200"] = response("One page of accessible resources.", "WorkspacePage", nil)
	return object{"operationId": operationID, "summary": summary, "parameters": []any{object{
		"name": "after", "in": "query", "schema": object{"type": "string", "maxLength": 128, "minLength": 1},
	}}, "responses": responses}
}

func readOperation(operationID, summary, pathParameter, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "500", "503")
	responses["200"] = response(
		"Current authorized resource.", responseSchema,
		object{"ETag": openapi31.ComponentRef("#/components/headers/ETag")},
	)
	return object{
		"operationId": operationID,
		"summary":     summary,
		"parameters":  []any{openapi31.PathIDParameter(pathParameter)},
		"responses":   responses,
	}
}

func readPipelineRevisionOperation() object {
	operation := readOperation(
		"getPipelineRevision", "Get an immutable Pipeline revision",
		"pipelineRevisionId", "PipelineRevision",
	)
	operation["parameters"] = []any{
		openapi31.PathIDParameter("pipelineId"),
		openapi31.PathIDParameter("pipelineRevisionId"),
	}
	return operation
}

func readPipelineRunOperation() object {
	operation := readOperation(
		"getPipelineRun", "Get a PipelineRun", "runId", "PipelineRun",
	)
	operation["parameters"] = []any{pipelineRunIDParameter()}
	return operation
}

func readPipelineRunLogsOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "500", "503")
	responses["200"] = response(
		"One authorized, fixed-size page of retained normalized log chunks.",
		"PipelineRunLogPage", nil,
	)
	return object{
		"operationId": "getPipelineRunLogs",
		"summary":     "Read retained normalized PipelineRun logs",
		"description": "Authorization is evaluated against the exact PipelineRun. Supply node and attempt together to read one independent VERIFY node. Paging and expiration apply only to its batch and retain the original run sequence. The fixed page contains no executor identity, native output, command, environment, credential, digest, or host path; each successful read commits one sanitized Audit fact.",
		"parameters": []any{
			pipelineRunIDParameter(),
			object{
				"name": "afterSequence", "in": "query", "required": false,
				"description": "Exclusive normalized-log sequence cursor; omitted means zero.",
				"schema": object{
					"type": "integer", "format": "int64", "minimum": 0,
					"maximum": devopsv1.FixedMaxLogBytes, "default": 0,
				},
			},
			logNodeParameter(), logAttemptParameter(),
		},
		"responses": responses,
	}
}

func logNodeParameter() object {
	return object{"name": "node", "in": "query", "required": false, "description": "Independent instance. Requires attempt.", "schema": openapi31.Ref("VerificationNodeKey")}
}

func logAttemptParameter() object {
	return object{"name": "attempt", "in": "query", "required": false, "description": "VERIFY attempt. Requires node.", "schema": object{"type": "integer", "minimum": 1, "maximum": 100}}
}

func streamPipelineRunLogsOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "500", "503")
	seq := object{"type": "integer", "minimum": 0, "maximum": devopsv1.FixedMaxLogBytes}
	id := object{"type": "string", "pattern": "^pipeline-run-[a-f0-9]{48}$"}
	frame := func(kind string, fields object) object {
		fields["type"] = object{"type": "string", "const": kind}
		names := make([]string, 0, len(fields))
		for n := range fields {
			names = append(names, n)
		}
		sort.Strings(names)
		if kind != "PAGE" {
			fields["node"] = openapi31.Ref("VerificationLogNode")
		}
		return object{"type": "object", "additionalProperties": false, "properties": fields, "required": names}
	}
	page := frame("PAGE", object{"page": openapi31.Ref("PipelineRunLogPage")})
	page["properties"].(object)["previews"] = object{"type": "array", "minItems": 1, "maxItems": devopsv1.MaxVerificationNodes, "items": openapi31.Ref("VerificationLogPreview"),
		"description": "Optional complete set of signed live VERIFY samples, one per task. Absence clears the set. Replace by node, expire locally, never append to confirmed output or advance the cursor."}
	responses["200"] = object{"description": "UTF-8 NDJSON. One to four PAGE and INSIGHT pairs followed by END. For a selected node, page.node, INSIGHT.node and END.node echo the task and attempt and at most one matching preview is allowed. For a whole run the selectors are absent. Each LF-terminated line has the indicated schema. Discard an incomplete pair. A missing END is an interruption.",
		"content": object{"application/x-ndjson": object{"schema": object{"oneOf": []any{
			page,
			frame("INSIGHT", object{"runId": id, "stage": object{"const": "VERIFY"}, "format": object{"const": "MARKDOWN"}, "source": object{"const": "MATRIX"},
				"throughSequence": seq, "observedAt": openapi31.Ref("Timestamp"), "state": openapi31.Ref("PipelineRunState"),
				"markdown": object{"type": "string", "minLength": 1, "maxLength": 8192, "description": "Bounded plain Markdown from verified fields. No HTML, actions or embedded resources."}}),
			frame("END", object{"runId": id, "nextSequence": seq, "reason": object{"type": "string", "enum": []string{"CONTINUE", "COMPLETE", "DENIED", "UNAVAILABLE"}}}),
		}}}}}
	return object{"operationId": "streamPipelineRunLogs", "summary": "Follow confirmed MR verification output and independent Markdown observations",
		"description": "Both run and log reads are authorized for each page. A committed log read is audited before its PAGE frame. Supply afterSequence then lang, optionally followed by node then attempt. Only that task and attempt contribute previews and archived chunks. Resume CONTINUE with the same selection and nextSequence, a run-wide cursor. An empty page may still be waiting. COMPLETE means the selection is closed and drained, even when a sibling is still running. INSIGHT.state is the MR state, not a node verdict. DENIED invalidates prior content.",
		"parameters":  []any{pipelineRunIDParameter(), object{"name": "afterSequence", "in": "query", "required": true, "schema": seq}, object{"name": "lang", "in": "query", "required": true, "schema": object{"type": "string", "enum": []string{"zh-CN", "en"}}}, logNodeParameter(), logAttemptParameter()},
		"responses":   responses}
}

func updateDraftOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "412", "413", "415", "422", "428", "500", "503")
	responses["200"] = response(
		"Pipeline with the updated mutable draft.", "Pipeline",
		object{"ETag": openapi31.ComponentRef("#/components/headers/ETag")},
	)
	return object{
		"operationId": "updatePipelineDraft",
		"summary":     "Replace a Pipeline draft",
		"parameters": []any{
			openapi31.PathIDParameter("pipelineId"),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
			openapi31.ComponentRef("#/components/parameters/IfMatch"),
		},
		"requestBody": openapi31.JSONRequestBody("UpdatePipelineDraftRequest"),
		"responses":   responses,
	}
}

func updateResourceOperation(
	operationID, summary, pathParameter, requestSchema, responseSchema string,
) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "412", "413", "415", "422", "428", "500", "503")
	responses["200"] = response(
		"Updated resource.", responseSchema,
		object{"ETag": openapi31.ComponentRef("#/components/headers/ETag")},
	)
	return object{
		"operationId": operationID,
		"summary":     summary,
		"parameters": []any{
			openapi31.PathIDParameter(pathParameter),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
			openapi31.ComponentRef("#/components/parameters/IfMatch"),
		},
		"requestBody": openapi31.JSONRequestBody(requestSchema),
		"responses":   responses,
	}
}

func activateOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "412", "422", "428", "500", "503")
	responses["201"] = response(
		"Atomic Pipeline and immutable revision result.", "PipelineActivation",
		object{"ETag": openapi31.ComponentRef("#/components/headers/ETag"), "Location": openapi31.ComponentRef("#/components/headers/Location")},
	)
	return object{
		"operationId": "activatePipeline",
		"summary":     "Activate the current Pipeline draft",
		"description": "No request body. IAM supplies the actor. If-Match selects the exact saved draft. Activation freezes the repository binding and the fixed checks or graph dependencies in one immutable revision. Existing runs keep their original revision.",
		"parameters": []any{
			openapi31.PathIDParameter("pipelineId"),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
			openapi31.ComponentRef("#/components/parameters/IfMatch"),
		},
		"responses": responses,
	}
}

func recheckOperation(operationID, summary, pathParameter, responseSchema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "412", "422", "428", "500", "503")
	responses["202"] = response(
		"Reconciliation was scheduled without changing resource state.", responseSchema,
		object{
			"ETag":     openapi31.ComponentRef("#/components/headers/ETag"),
			"Location": openapi31.ComponentRef("#/components/headers/Location"),
		},
	)
	return object{
		"operationId": operationID,
		"summary":     summary,
		"description": "No caller body or health observation is accepted. If-Match selects the exact current resource version; the observer remains the only authority that can change health, reason, and observedAt.",
		"parameters": []any{
			openapi31.PathIDParameter(pathParameter),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
			openapi31.ComponentRef("#/components/parameters/IfMatch"),
		},
		"responses": responses,
	}
}

func cancelPipelineRunOperation() object {
	responses := openapi31.ProblemResponses(
		"400", "401", "403", "404", "405", "409", "412", "422", "428", "500", "503",
	)
	responses["200"] = response(
		"PipelineRun with its durable cancellation request.", "PipelineRun",
		object{"ETag": openapi31.ComponentRef("#/components/headers/ETag")},
	)
	return object{
		"operationId": "cancelPipelineRun",
		"summary":     "Request PipelineRun cancellation",
		"description": "No caller body is accepted. A run with a possible external effect remains nonterminal with cancellationRequestedAt until the fenced worker observes the same intent.",
		"parameters": []any{
			pipelineRunIDParameter(),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
			openapi31.ComponentRef("#/components/parameters/IfMatch"),
		},
		"responses": responses,
	}
}

func replayPipelineRunOperation() object {
	responses := openapi31.ProblemResponses(
		"400", "401", "403", "404", "405", "409", "412", "422", "428", "429", "500", "503",
	)
	responses["429"] = object{
		"description": "Queued PipelineRun capacity is exhausted.",
		"headers": object{
			"Retry-After": openapi31.ComponentRef("#/components/headers/RetryAfter"),
		},
		"content": object{
			"application/problem+json": object{"schema": openapi31.Ref("Problem")},
		},
	}
	responses["201"] = response(
		"New queued PipelineRun with the selected run's immutable input.", "PipelineRun",
		object{
			"ETag":     openapi31.ComponentRef("#/components/headers/ETag"),
			"Location": openapi31.ComponentRef("#/components/headers/Location"),
		},
	)
	return object{
		"operationId": "replayPipelineRun",
		"summary":     "Replay a terminal PipelineRun",
		"description": "No caller body is accepted. If-Match selects the exact terminal source version; the new run copies its immutable executor input without consulting mutable configuration.",
		"parameters": []any{
			pipelineRunIDParameter(),
			openapi31.ComponentRef("#/components/parameters/IdempotencyKey"),
			openapi31.ComponentRef("#/components/parameters/IfMatch"),
		},
		"responses": responses,
	}
}

func response(description, schemaName string, headers object) object {
	result := object{
		"description": description,
		"content": object{
			"application/json": object{"schema": openapi31.Ref(schemaName)},
		},
	}
	if headers != nil {
		result["headers"] = headers
	}
	return result
}

func opaqueIDSchema() object {
	return object{
		"type": "string", "minLength": 1, "maxLength": 128,
		"pattern": `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`,
	}
}

func pipelineRunIDParameter() object {
	return object{
		"name": "runId", "in": "path", "required": true,
		"schema": object{
			"type": "string", "pattern": `^pipeline-run-[0-9a-f]{48}$`,
		},
	}
}

func fieldOverlay(owner string, field reflect.StructField, jsonName string, base object) object {
	switch jsonName {
	case "sourceRunId":
		if owner == "PipelineRunReplay" {
			base = object{"type": "string", "pattern": `^pipeline-run-[0-9a-f]{48}$`}
		}
	case "commandId":
		if owner == "PipelineRunReplay" {
			base = object{"type": "string", "pattern": `^operation-[0-9a-f]{64}$`}
		}
	case "name":
		base = object{
			"type": "string", "minLength": 1, "maxLength": 63,
			"pattern": `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`,
		}
	case "resourceVersion", "revision", "schemaVersion", "number":
		base["minimum"] = 1
		base["maximum"] = devopsv1.MaximumContractInteger
	case "attempt":
		if owner == "VerificationLogNode" || owner == "PipelineRunLogChunk" {
			base["minimum"] = 1
			base["maximum"] = 100
		}
	case "throughBytes":
		base["minimum"] = 1
		base["maximum"] = devopsv1.FixedMaxLogBytes
	case "nodeSequence":
		base["minimum"] = 1
		base["maximum"] = devopsv1.FixedMaxLogChunksPerBatch
		base["description"] = "One-based position within an independent verification node. Use sequence for paging and resuming the run."
	case "sequence":
		base["minimum"] = 1
		base["maximum"] = devopsv1.FixedMaxLogBytes
	case "afterSequence", "nextSequence":
		base["minimum"] = 0
		base["maximum"] = devopsv1.FixedMaxLogBytes
	case "ordinal":
		base["minimum"] = 1
		base["maximum"] = 2
	case "contentDigest", "repositoryBindingDigest", "toolchainImageDigest",
		"canonicalPayloadDigest", "sourceEventDigest", "pipelineRevisionDigest", "inputDigest":
		base = object{"type": "string", "pattern": `^sha256:[0-9a-f]{64}$`}
	case "deliveryId":
		base = object{
			"type": "string", "format": "uuid",
			"pattern": `^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
			"not":     object{"const": "00000000-0000-0000-0000-000000000000"},
		}
	case "headCommit", "trustedBaseCommit":
		base = object{
			"type": "string", "pattern": `^(?:[0-9a-f]{40}|[0-9a-f]{64})$`,
		}
	case "endpointOrigin":
		base = object{
			"type": "string", "format": "uri", "minLength": 1, "maxLength": 512,
			"pattern": `^https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?$`,
			"not":     object{"pattern": `^https://(?:[a-z0-9-]+\.)*localhost(?::|$)`},
		}
	case "repositoryPath":
		base = object{
			"type": "string", "minLength": 3, "maxLength": 257,
			"not":     object{"pattern": `\.\.`},
			"pattern": `^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?(?:/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?)+$`,
		}
	case "trustedDefaultBranch":
		base = object{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern": `^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`,
			"not": object{
				"pattern": `(?:\.\.|//|@\{|(?:^|/)\.|\.lock(?:/|$)|[/.]$)`,
			},
		}
	case "status":
		if owner == "Problem" {
			base["minimum"] = 400
			base["maximum"] = 599
		}
	case "type":
		if owner == "Problem" {
			base["format"] = "uri"
			base["pattern"] = `^https://errors\.matrix\.xiak\.com/`
		}
	case "title":
		base["minLength"] = 1
		base["maxLength"] = 160
	case "detail":
		base["minLength"] = 1
		base["maxLength"] = 512
	case "instance":
		base["minLength"] = 1
		base["maxLength"] = 256
		base["pattern"] = `^/`
	case "traceId":
		base = opaqueIDSchema()
	case "field":
		base["minLength"] = 1
		base["maxLength"] = 128
		base["pattern"] = `^[A-Za-z][A-Za-z0-9.\[\]-]{0,127}$`
	case "description":
		if owner == "FieldViolation" {
			base["minLength"] = 1
			base["maxLength"] = 256
		}
	case "violations":
		base["maxItems"] = 32
		base["uniqueItems"] = true
	case "content":
		if owner == "VerificationLogPreview" {
			base["minLength"] = 1
			base["maxLength"] = devopsv1.FixedMaxLogPreviewBytes
		}
		if owner == "PipelineRunLogChunk" {
			base["minLength"] = 1
			base["maxLength"] = devopsv1.FixedMaxLogChunkBytes
		}
	case "chunks":
		if owner == "PipelineRunLogPage" {
			base["maxItems"] = devopsv1.FixedLogPageChunkCount
		}
	}
	return base
}

func workflowVerifications() object {
	project := openapi31.PathIDParameter("projectId")
	requirement := object{"name": "requirementId", "in": "path", "required": true, "schema": openapi31.Ref("RequirementID")}
	get := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "500", "503")
	get["200"] = response("Latest invocation or entry zero before the first call. An explicit entry is read only. Eligibility does not confer permission.", "WorkflowVerification", nil)
	post := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "429", "500", "503")
	post["200"] = response("Immutable receipt. Read this exact entry with separate child read permission to inspect its progress.", "WorkflowReceipt", nil)
	return object{
		"get": object{"operationId": "getWorkflowVerification", "summary": "Inspect one reviewed item and its independent pipeline call", "parameters": []any{project, requirement,
			object{"name": "version", "in": "query", "required": true, "schema": openapi31.Ref("RequirementVersion")},
			object{"name": "item", "in": "query", "required": true, "schema": openapi31.Ref("VerificationOrdinal")},
			object{"name": "entry", "in": "query", "schema": openapi31.Ref("RequirementVersion")}}, "responses": get},
		"post": object{"operationId": "startWorkflowVerification", "summary": "Verify the pinned input for a reviewed requirement and return results only to its workflow", "parameters": []any{project, requirement, openapi31.ComponentRef("#/components/parameters/IdempotencyKey")}, "requestBody": openapi31.JSONRequestBody("WorkflowVerificationCommand"), "responses": post},
	}
}

func integrationDecisionOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "500", "503")
	responses["200"] = response("Immutable project decision. Re-read integration for the current stage and repository observations.", "IntegrationDecision", nil)
	return object{"operationId": "decideRequirementIntegration", "summary": "Submit, review or withdraw one project integration request without modifying a repository",
		"parameters":  []any{openapi31.PathIDParameter("projectId"), object{"name": "requirementId", "in": "path", "required": true, "schema": openapi31.Ref("RequirementID")}, openapi31.ComponentRef("#/components/parameters/IdempotencyKey")},
		"requestBody": openapi31.JSONRequestBody("IntegrationCommand"), "responses": responses}
}

func jointOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "500", "503")
	responses["200"] = response("Latest status of the requested check. Only PASSED means the host tests and vet passed. No repository or release mutation.", "ReleaseIntegration", nil)
	return object{"operationId": "startJointCheck", "summary": "Test one host against every other trial module of the same ready release in its dedicated pool",
		"parameters":  []any{openapi31.PathIDParameter("projectId"), openapi31.ComponentRef("#/components/parameters/IdempotencyKey")},
		"requestBody": openapi31.JSONRequestBody("JointCommand"), "responses": responses}
}

func releaseIntegrationOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "500", "503")
	responses["200"] = response("Current complete version, or empty lists without a digest when empty or over limit. Read only, never a merge or release grant.", "ReleaseIntegration", nil)
	return object{"operationId": "reviewReleaseIntegration", "summary": "Check the current requirements, distinct trial inputs and competing targets for one release",
		"parameters": []any{openapi31.PathIDParameter("projectId"), object{"name": "release", "in": "query", "required": true, "schema": object{"type": "string", "minLength": 1, "maxLength": 64}},
			object{"name": "reconcile", "in": "query", "description": "Supply the current PARTIAL or MERGED report digest to re-read the merged source and compare it to the tested trials. No mutation. A changed selection returns 409.", "schema": object{"type": "string", "pattern": "^sha256:[a-f0-9]{64}$"}}}, "responses": responses}
}

func integrationOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "500", "503")
	responses["200"] = response("Read-only assessment of the exact current inputs. No merge or release is authorized.", "IntegrationReview", nil)
	return object{"operationId": "reviewRequirementIntegration", "summary": "Check the MR heads, protected baselines and recorded merges for this requirement",
		"parameters": []any{openapi31.PathIDParameter("projectId"), object{"name": "requirementId", "in": "path", "required": true, "schema": openapi31.Ref("RequirementID")}, object{"name": "version", "in": "query", "required": true, "schema": openapi31.Ref("RequirementVersion")}}, "responses": responses}
}

func softwareReleaseOperation(detail, write bool) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "500", "503")
	params := []any{openapi31.PathIDParameter("projectId"), openapi31.PathIDParameter("pipelineId")}
	op := object{"responses": responses}
	schema := "SoftwareReleasePage"
	if detail {
		schema = "SoftwareReleaseView"
		params = append(params, object{"name": "tag", "in": "path", "required": true, "schema": openapi31.Ref("SoftwareReleaseTag")})
		if write {
			op["operationId"] = "recordSoftwareRelease"
			op["summary"] = "Save a draft or publish its frozen release notes and OCI reference without deploying"
			op["description"] = "Use version zero for a new draft. The first save fixes the run and artifact. Repeating an identical key and command returns the original receipt subject to current access."
			params = append(params, openapi31.ComponentRef("#/components/parameters/IdempotencyKey"))
			op["requestBody"] = openapi31.JSONRequestBody("SoftwareReleaseCommand")
		} else {
			op["operationId"] = "getSoftwareRelease"
			op["summary"] = "Read the current authorized release and its verified source"
		}
	} else {
		op["operationId"] = "listSoftwareReleases"
		op["summary"] = "List software releases and drafts by descending creation time and tag"
		params = append(params, object{"name": "after", "in": "query", "schema": openapi31.Ref("SoftwareReleaseCursor")})
	}
	responses["200"] = response("Software distribution only. No deployment status is implied.", schema, nil)
	op["parameters"] = params
	return op
}

func requirementOperation(detail, write bool) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "500", "503")
	params := []any{openapi31.PathIDParameter("projectId")}
	query := func(name string, schema object) object { return object{"name": name, "in": "query", "schema": schema} }
	op := object{"responses": responses}
	schema := "RequirementPage"
	if detail {
		schema = "RequirementView"
		params = append(params, object{"name": "requirementId", "in": "path", "required": true, "schema": openapi31.Ref("RequirementID")})
		if write {
			op["operationId"] = "recordRequirementDecision"
			op["summary"] = "Create or revise a requirement, review its design or record explicit business acceptance"
			op["description"] = "Supply the current version or zero for a new requirement. Repeat the same key and document to read that decision again, subject to current access."
			params = append(params, openapi31.ComponentRef("#/components/parameters/IdempotencyKey"))
			op["requestBody"] = openapi31.JSONRequestBody("RequirementCommand")
		} else {
			op["operationId"] = "getRequirement"
			op["summary"] = "Read the selected immutable requirement revision or its current head"
			params = append(params, query("version", openapi31.Ref("RequirementVersion")))
		}
	} else {
		op["operationId"] = "listRequirements"
		op["summary"] = "List current project requirements by ID. Specify both pipelineId and runId to look up one exact change."
		params = append(params, query("after", openapi31.Ref("RequirementCursor")), query("release", object{"type": "string", "minLength": 1, "maxLength": 64, "description": "Exact, case-sensitive release name on the current revision."}), query("pipelineId", openapi31.Ref("ResourceID")), query("runId", object{"type": "string", "pattern": "^pipeline-run-[a-f0-9]{48}$"}))
	}
	responses["200"] = response("Authorized project requirements.", schema, nil)
	op["parameters"] = params
	return op
}

func jiraOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "429", "500", "503")
	responses["200"] = response("Account state or a project-bound issue snapshot. No credentials.", "JiraView", nil)
	return object{"operationId": "jiraAccess", "summary": "Authorize a personal or project Jira account or preview an issue", "parameters": []any{openapi31.PathIDParameter("projectId")}, "requestBody": openapi31.JSONRequestBody("JiraCommand"), "responses": responses}
}

func sourceCreationAccessOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "429", "500", "503")
	responses["200"] = response("IAM permits creating this source ID. The ID may be occupied. Creation checks permission again.", "SourceCreationAccess", nil)
	return object{"operationId": "checkSourceCreationAccess", "summary": "Check creation access without reading a connection or contacting the provider",
		"parameters": []any{openapi31.PathIDParameter("projectId"), openapi31.PathIDParameter("sourceConnectionId")}, "responses": responses}
}

func gitLabAccountOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "429", "500", "503")
	responses["200"] = response("Personal GitLab authorization in this Matrix project. Credentials never appear in this view.", "GitLabAccountView", nil)
	return object{"operationId": "gitLabAccount", "summary": "Inspect, authorize, exchange or disconnect the signed-in user's GitLab account",
		"parameters":  []any{openapi31.PathIDParameter("projectId"), openapi31.PathIDParameter("sourceConnectionId")},
		"requestBody": openapi31.JSONRequestBody("GitLabAccountRequest"), "responses": responses}
}

func repositoryAddressOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "413", "415", "429", "500", "503")
	responses["200"] = response("The exact verified repository, as one candidate on page one. No binding is written.", "RepositoryCandidates", nil)
	return object{"operationId": "resolveRepositoryAddress", "summary": "Verify one path on a matching authorized source. The endpoint is an equality constraint only.", "parameters": []any{openapi31.PathIDParameter("projectId"), openapi31.PathIDParameter("sourceConnectionId")}, "requestBody": openapi31.JSONRequestBody("RepositoryAddress"), "responses": responses}
}

func repositoryCandidatesOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "429", "500", "503")
	responses["200"] = response("Repositories visible through this connection's read identity. Some entries can be filtered out. Check hasMore even on empty pages.", "RepositoryCandidates", nil)
	return object{"operationId": "discoverRepositories", "summary": "Discover readable sources within one authorized project and connection", "parameters": []any{openapi31.PathIDParameter("projectId"), openapi31.PathIDParameter("sourceConnectionId"), object{"name": "page", "in": "query", "required": true, "schema": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaxRepositoryPage}}}, "responses": responses}
}

func repositoryDirectoryOperation(id, summary, schema string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "404", "405", "409", "500", "503")
	responses["200"] = response("Resources visible to the caller in ascending ID order.", schema, nil)
	params := []any{openapi31.PathIDParameter("projectId"), object{"name": "after", "in": "query", "schema": openapi31.Ref("ResourceID"), "description": "Last visible ID from this directory in the selected project. Restart on 409."}}
	if schema == "RepositoryBindingPage" {
		params = append(params, object{"name": "sourceConnectionId", "in": "query", "schema": openapi31.Ref("ResourceID"), "description": "Limit readable repositories to this source connection within the project."})
	}
	if schema == "RepositorySourcePage" {
		params = append(params, object{"name": "origin", "in": "query", "schema": object{"type": "string", "maxLength": 512, "pattern": "^https://"}, "description": "Only authorized connections with this exact HTTPS origin. No provider request."})
	}
	return object{"operationId": id, "summary": summary, "parameters": params, "responses": responses}
}

func projectChangesOperation(detail bool) object {
	id, summary, schema := "listProjectChanges", "List project checks in descending creation time and run ID order", "ProjectChangePage"
	params := []any{openapi31.PathIDParameter("projectId"), object{"name": "pipelineId", "in": "query", "required": detail, "schema": openapi31.Ref("ResourceID")}}
	if detail {
		id, summary, schema = "getProjectChange", "Read the exact authorized run, verified receipts and optional independently authorized calling workflow", "ProjectChangeDetail"
		params = append(params, pipelineRunIDParameter())
	} else {
		params = append(params,
			object{"name": "repositoryBindingId", "in": "query", "schema": openapi31.Ref("ResourceID"), "description": "Restrict the search and its cursor to one repository binding."},
			object{"name": "changeNumber", "in": "query", "schema": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}, "description": "Exact positive MR number in decimal without leading zeros. Mutually exclusive with q."},
			object{"name": "bindingDigest", "in": "query", "schema": object{"type": "string", "pattern": "^sha256:[a-f0-9]{64}$"}, "description": "Resolve a GitLab MR only against its readable current binding and the same frozen binding in each run. Requires repositoryBindingId and changeNumber."},
			object{"name": "after", "in": "query", "schema": projectCursor(), "description": "Use nextAfter from the same authorized search. Restart on 409."},
			object{"name": "status", "in": "query", "schema": openapi31.Ref("PipelineRunState"), "description": "Filter the check, independently of deployment."},
			object{"name": "q", "in": "query", "schema": object{"type": "string", "maxLength": 96, "pattern": "^[!-~]([ -~]*[!-~])?$"}, "description": "Literal case-insensitive match on MR number, head commit, run, pipeline or binding ID."})
	}
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "500", "503")
	responses["200"] = response("Authorized project changes.", schema, nil)
	return object{"operationId": id, "summary": summary, "parameters": params, "responses": responses}
}

func checkSecond() object {
	return object{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
}

func moduleUsageOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "500", "503")
	responses["200"] = response("Up to eight readable signed publications by ledger time and artifact ID descending. Target is the enrolled destination, not a runtime observation.", "GoModuleUsagePage", nil)
	return object{"operationId": "getProjectGoModuleUsage", "summary": "Inspect linked Go modules in authorized project artifacts",
		"parameters": []any{openapi31.PathIDParameter("projectId"), object{"name": "after", "in": "query", "schema": object{"type": "string", "pattern": "^artifact-[a-f0-9]{64}$"}, "description": "Exclusive last visible artifact ID from this project. Access is rechecked."}}, "responses": responses}
}

func historyProjects() object {
	return object{"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": true, "items": openapi31.Ref("ResourceID")}
}

func checkHistoryOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "500", "503")
	responses["200"] = response("Visible terminal MR checks in descending admission order with reconciled delivery receipts through observation time. GAP reports contiguous progress only. Above 64 visible checks LIMIT requires a narrower window. No partial totals.", "CheckHistory", nil)
	return object{"operationId": "getCheckHistory", "summary": "Reconcile checks and subsequent delivery by authorized MR admission window of up to 31 days",
		"parameters": []any{
			object{"name": "projectId", "in": "query", "required": true, "style": "form", "explode": true, "schema": historyProjects()},
			object{"name": "from", "in": "query", "required": true, "schema": checkSecond(), "description": "Inclusive UTC admission time."},
			object{"name": "until", "in": "query", "required": true, "schema": checkSecond(), "description": "Exclusive UTC admission time."}},
		"responses": responses}
}

func checkMetricsOperation() object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "500", "503")
	responses["200"] = response("One authorized snapshot ordered by admission and run ID descending. Above 64 visible runs LIMIT returns no samples or estimates. Narrow the window and read again.", "CheckMetrics", nil)
	return object{"operationId": "getProjectCheckMetrics", "summary": "Recompute project MR check durations for a UTC admission window of at most 31 days",
		"parameters": []any{openapi31.PathIDParameter("projectId"),
			object{"name": "from", "in": "query", "required": true, "schema": checkSecond(), "description": "Inclusive UTC admission time."},
			object{"name": "until", "in": "query", "required": true, "schema": checkSecond(), "description": "Exclusive UTC admission time."},
			object{"name": "pipelineId", "in": "query", "schema": openapi31.Ref("ResourceID")}},
		"responses": responses}
}

func originalChangeOperation() object {
	op := projectChangesOperation(true)
	op["operationId"] = "getOriginalProjectChange"
	op["summary"] = "Read the original check of a direct replay after verifying both runs and their identical frozen inputs"
	op["responses"].(object)["200"] = response("The independently authorized original check. The path identifies the replay. This operation never traverses a chain of replays.", "ProjectChangeDetail", nil)
	return op
}

func timingOperation() object {
	op := projectChangesOperation(true)
	op["operationId"] = "getChangeTiming"
	op["summary"] = "Read check timing for the exact authorized run, independently of mainline delivery"
	op["responses"].(object)["200"] = response("UTC evidence at microsecond precision. Command spans include waits and are not executor slot usage.", "ChangeTiming", nil)
	return op
}

func supplyOperation(download bool) object {
	op := projectChangesOperation(true)
	responses := op["responses"].(object)
	op["operationId"] = "getChangeSupplyChain"
	op["summary"] = "Reverify the signed publication of one exact authorized change"
	responses["200"] = response("Source, artifact and inventory of the verified receipt. A missing inventory cannot demonstrate dependency coverage.", "ChangeSupplyChain", nil)
	if download {
		op["operationId"] = "getChangeSBOM"
		op["summary"] = "Reauthorize and export the exact linked Go inventory as CycloneDX 1.6 JSON"
		responses["200"] = object{"description": "SHA-256 over these exact bytes matches sbomDigest. Uncollected inventory returns 409.", "content": object{
			"application/vnd.cyclonedx+json": object{"schema": object{"type": "object", "required": []string{"bomFormat", "specVersion", "version", "metadata", "components", "compositions"},
				"properties": object{"bomFormat": object{"const": "CycloneDX"}, "specVersion": object{"const": "1.6"}, "version": object{"const": 1}}}}}}
	}
	return op
}

func projectCursor() object {
	return object{"type": "string", "pattern": "^pipeline-run-[0-9a-f]{48}[.][0-9a-f]{64}$"}
}

func deliveryOperation(name, summary, input, output string) object {
	responses := openapi31.ProblemResponses("400", "401", "403", "405", "409", "413", "415", "500", "503")
	responses["200"] = response("Authorized delivery state.", output, nil)
	params := []any{openapi31.PathIDParameter("pipelineId")}
	if output == "ProjectWorkspace" {
		params = []any{openapi31.PathIDParameter("projectId")}
		responses["404"] = openapi31.ProblemResponses("404")["404"]
	}
	if output == "RiskSubscriptions" {
		params = []any{}
	}
	if output == "RiskInbox" || output == "RiskRegister" {
		params = []any{openapi31.PathIDParameter("projectId"),
			object{"name": "from", "in": "query", "required": true, "schema": checkSecond()},
			object{"name": "until", "in": "query", "required": true, "schema": checkSecond()}}
	}
	if output == "RiskView" {
		params = []any{openapi31.PathIDParameter("projectId"),
			object{"name": "from", "in": "query", "required": true, "schema": checkSecond()},
			object{"name": "until", "in": "query", "required": true, "schema": checkSecond()},
			object{"name": "kind", "in": "query", "required": true, "schema": object{"type": "string", "enum": []string{"CHECK_FAILURES", "SLOW_DELIVERY", "STALLED", "DELIVERY_FAILURE"}}},
			object{"name": "runId", "in": "query", "required": true, "description": "First run in the ordered risk evidence, including the baseline.", "schema": pipelineRunIDParameter()["schema"]},
			object{"name": "stepVersion", "in": "query", "required": true, "description": "Zero for series, exact positive starting stage version otherwise.", "schema": object{"type": "integer", "minimum": 0, "maximum": 13}},
			object{"name": "evidenceDigest", "in": "query", "required": true, "schema": object{"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}}}
	}
	if output == "ReleaseSchedules" || output == "ReleaseProgress" {
		responses["404"] = openapi31.ProblemResponses("404")["404"]
		filter := object{"name": "after", "in": "query", "schema": openapi31.Ref("ReleaseCursor")}
		if output == "ReleaseProgress" {
			filter = object{"name": "release", "in": "query", "required": true, "schema": object{"type": "string", "minLength": 1, "maxLength": 64}}
		}
		params = []any{openapi31.PathIDParameter("projectId"), filter}
	}
	if output == "WorkflowNodeCatalog" || output == "TaskCatalog" || output == "ProjectVerificationPlan" || output == "PlanCheckResult" || output == "PlanPolicyRevision" || output == "ReleaseView" || output == "ProjectReview" || output == "ReleasePermissionPreview" || output == "ReleaseEnforcement" {
		params = []any{openapi31.PathIDParameter("projectId")}
	}
	if output == "PoolDelegationPlan" || output == "PoolDelegationReceipt" || output == "PoolHeartbeatPlan" || output == "PoolHeartbeatReceipt" || output == "PoolClaimPlan" || output == "PoolReceiptPlan" || output == "PoolVerificationReceipt" {
		params = []any{openapi31.PathIDParameter("sourceConnectionId")}
	}
	if output == "InvocationHistory" {
		params = []any{openapi31.PathIDParameter("projectId"), openapi31.PathIDParameter("pipelineId")}
		responses["404"] = openapi31.ProblemResponses("404")["404"]
	}
	if output == "WorkflowNodeCatalog" || output == "TaskCatalog" || output == "ProjectVerificationPlan" {
		responses["404"] = openapi31.ProblemResponses("404")["404"]
	}
	if output == "DutyView" || output == "DutyDecision" || output == "BaselineView" || output == "SourceBaseline" {
		params = []any{openapi31.PathIDParameter("projectId")}
		if input == "" {
			responses["404"] = openapi31.ProblemResponses("404")["404"]
			params = append(params, object{"name": "release", "in": "query", "required": true, "schema": object{"type": "string", "minLength": 1, "maxLength": 64}},
				object{"name": "channel", "in": "query", "required": true, "schema": openapi31.ComponentRef("#/components/schemas/DutyChannel")},
				object{"name": "version", "in": "query", "schema": openapi31.ComponentRef("#/components/schemas/RequirementVersion"), "description": "Omit for the latest view. A positive revision returns the snapshot at the decision."})
		}
	}
	if output == "PlanPolicyRevision" {
		responses["404"] = openapi31.ProblemResponses("404")["404"]
		if input == "" {
			params = append(params, object{"name": "version", "in": "query", "description": "Omit for the active revision. Zero returns the platform defaults.", "schema": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger}})
		}
	}
	if output == "WorkflowHistory" {
		params = []any{openapi31.PathIDParameter("projectId"),
			object{"name": "id", "in": "query", "description": "Read a single instance including receipts. Mutually exclusive with workflowId and revision.", "schema": object{"type": "string", "pattern": "^instance-[0-9a-f]{64}$"}},
			object{"name": "workflowId", "in": "query", "description": "Requires the activation record revision.", "schema": object{"type": "string", "pattern": "^flow-[0-9a-f]{32}$"}},
			object{"name": "revision", "in": "query", "description": "Exact workflow activation record, with workflowId.", "schema": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}}}
	}
	if output == "WorkflowRead" || output == "WorkflowDefinition" {
		params = []any{openapi31.PathIDParameter("projectId")}
		if input == "" {
			params = append(params, object{"name": "id", "in": "query", "schema": object{"type": "string", "pattern": "^flow-[0-9a-f]{32}$"}}, object{"name": "revision", "in": "query", "schema": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}})
			params = append(params, object{"name": "compare", "in": "query", "schema": object{"type": "string", "enum": []string{"previous", "active"}}, "description": "Requires id and revision. Compare with the preceding saved version, skipping a duplicate activation, or with the earlier version active at that save. Both graphs must be readable."})
		}
	}
	if output == "TeamTaskRead" || output == "TeamTask" {
		params = []any{openapi31.PathIDParameter("projectId")}
		if input == "" {
			params = append(params, object{"name": "id", "in": "query", "schema": object{"type": "string", "pattern": "^team-[0-9a-f]{32}$"}}, object{"name": "revision", "in": "query", "schema": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}})
		}
	}
	if output == "ReleaseTemplateRead" || output == "ReleaseTemplate" {
		params = []any{openapi31.PathIDParameter("projectId")}
		if input == "" {
			params = append(params,
				object{"name": "templateId", "in": "query", "schema": object{"type": "string", "pattern": "^tpl-[0-9a-f]{32}$"}},
				object{"name": "version", "in": "query", "schema": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}})
		}
	}
	if output == "DeliveryRead" {
		params = append(params, object{"name": "view", "in": "query", "description": "Omit for DeliveryTimeline. Use workbench for DeliveryWorkbench, including verified change history.", "schema": object{"type": "string", "const": "workbench"}})
	}
	op := object{"operationId": name, "summary": summary, "responses": responses}
	if output == "RiskRegister" {
		op["description"] = "Project risk read permission and complete authorized project history are required. Returns outstanding work independent of subscriptions or personal actions. CLAIM is unassigned, HANDLE and RETURNED are owned, REVIEW awaits recovery, VERIFY awaits independent confirmation. The owner of a submitted report remains its author. Each evidenceDigest belongs to evidenceWindow when present, otherwise to the requested window. Older work follows the same complete-window and single-run bounds as the inbox. priorIncomplete flags omitted earlier evidence. No notes, personal receipts or grants are returned."
	}
	if output == "RiskInbox" {
		op["description"] = "Requires the same complete single-project history and risk read access as follow-up. Tasks depend on current handle and independent review rights. POST uses the reminderId itself as the Idempotency-Key. A read receipt affects the current viewer and exact task evidence only. Handlers can claim unresolved earlier triggers within 31 days of until, including the current interval, with one shared evidenceWindow ending at until. Older STALLED and DELIVERY_FAILURE signals can also be claimed using the single UTC second of admission as evidenceWindow, including all subsequent receipts for that run. The older lookup covers at most 64 candidate runs across eight admission seconds. Both initial claim paths use version zero. Recorded unresolved episodes follow their original evidence independently. evidenceWindow identifies the exact authorized interval to reopen. priorIncomplete flags an incomplete historical recheck without identifying unavailable sources. An incomplete primary window or obsolete reminder returns 409."
	}
	if output == "RiskView" {
		op["description"] = "Requires the complete authorized single project check history, its exact evidence digest and project devops.risk.read. Handle grants CLAIM, REPORT and RELEASE. Independent review grants RETURN, REASSIGN to the queue or VERIFY after the signal clears. Append at the event count with a unique actor/project Idempotency-Key. Replays require the original evidence and current access and return the current log with the original appliedVersion."
	}
	if input == "VerificationGraph" {
		op["description"] = "Read-only. Requires read access to this project and no Idempotency-Key. Each wave contains tasks able to start once their dependencies pass, subject to capacity. The two mandatory checks are required. Optional reviewed script nodes consume the same snapshot and pin their instance ID and parameters. Dependencies must point to another node in this plan and be acyclic. A preview grants no permission to run or save."
		op["requestBody"] = openapi31.JSONRequestBody(input)
	} else if input == "PlanCheckRequest" {
		op["description"] = "Read-only. Requires project and requirement read on the same project. No Idempotency-Key. Select at least one check. Official checks run first, then up to four distinct team tasks in request order. Stale, withdrawn or unapproved pins fail the whole request. LIMIT takes precedence over EMPTY. Passing a preview never grants approval or permission to release."
		op["requestBody"] = openapi31.JSONRequestBody(input)
	} else if input != "" {
		params = append(params, openapi31.ComponentRef("#/components/parameters/IdempotencyKey"))
		op["description"] = "Idempotency-Key is sha256:<hex> of the canonical command JSON. A repeated command cannot replace the enrollment or advance a different version."
		op["requestBody"] = openapi31.JSONRequestBody(input)
	}
	if output == "RiskSubscriptions" {
		op["description"] = "Personal to this tenant and user. Project IDs are omitted after losing project visibility. Subscribe requires project, pipeline collection and risk read with handling or review duties. Unsubscribe by original subscription number. POST uses one Idempotency-Key per intent and the last revision. A stale change or ninth subscription returns 409. Task evidence and permissions are checked independently by the risk inbox."
	}
	if input == "PoolVerificationCommand" {
		op["description"] = "Confirm one pool and purpose per intent. Use the template digest for BIND and the binding ID for REVOKE. Read back the binding. IAM consent alone never permits execution, release or deployment."
	}
	if input == "PoolHeartbeatCommand" {
		op["description"] = "Use one Idempotency-Key per intent. Confirm the template digest for BIND, the exact binding ID for REVOKE or RESUME. Re-read the plan after every write. No permission to claim a task, publish, or deploy."
	}
	if input == "RouteHostingReleaseCommand" || input == "RouteHostingRollbackCommand" {
		op["description"] = "Use one Idempotency-Key per purpose and intent. BIND confirms the original target authorization and immutable scope. ACTIVE represents a DevOps pairing only. Neither project approval nor rollback confirmation is implied. REVOKE needs only the DevOps binding and route version."
	}
	if input == "RouteHostingCommand" {
		op["description"] = "BIND confirms the route, assignment version, IAM template and exact target binding. REVOKE needs only the DevOps binding and route version. Use one Idempotency-Key per intent. ACTIVE describes the DevOps pairing only. Hosting always rechecks its own consent. No deployment or rollback rights."
	}
	if input == "RouteTaskCommand" {
		op["description"] = "Use one Idempotency-Key per purpose and intent. Confirm the assignment version, workload and either the template digest (BIND) or binding ID (REVOKE). Build claim and receipt are independent. Publication requires separate read and write authorization. Read alone may reconcile a previously authorized upload. None of these grants authorizes deployment."
	}
	if input == "RouteHeartbeatCommand" {
		op["description"] = "Use one Idempotency-Key per intent. Confirm the exact workload and assignment version. BIND confirms the template digest, REVOKE or RESUME the binding ID. Re-read the plan after each write. Requires a registered pool renewal channel and local approval. Never grants task execution, publication or deployment."
	}
	if input == "RouteDelegationCommand" {
		op["description"] = "Use one Idempotency-Key per intent. Confirm workload and assignment version. Bind the exact template digest or check and revoke the current binding ID. Verification reads DevOps assignment state only. It grants no registry or deployment operations."
	}
	if input == "PoolDelegationCommand" {
		op["description"] = "Use an Idempotency-Key per command. Confirm the exact workload and template digest for BIND. For REVOKE send the binding ID instead of the digest. A failed verification does not undo consent."
	}
	if input == "SealCommand" {
		op["description"] = "Requires current assigned duty and explicit integration duty and seal permissions. Confirm the latest baseline version (zero if none), duty version, MERGED report digest and prior joint receipt digest (empty string for one source). The server rechecks every source and current admission. Submit a single Idempotency-Key per intent."
	}
	if input == "DutyCommand" {
		op["description"] = "Requires project and requirement read plus integration duty for REQUEST, ACCEPT or WITHDRAW, or integration assign for ASSIGN, CANCEL or END. Separate the candidate from the dispatcher. One Idempotency-Key per intent. No repository, review or release rights are conferred."
	}
	if input == "PlanPolicyCommand" {
		op["description"] = "Requires project read and explicit release activation on the same project. Use one Idempotency-Key per intent. A repeated command returns the original revision. Restoring older limits adds a new revision. Limits apply to new planned batches only."
	}
	if output == "WorkflowNodeCatalog" {
		op["description"] = "Requires project read. Project pipelines require individual pipeline read and an active version with a ready GitLab binding. CONDITIONAL nodes require a supported event and configuration. MODELING nodes carry no execution authority."
	}
	if output == "WorkflowRead" {
		op["description"] = "Omit both parameters for visible project summaries. Supply both id and revision for one immutable graph. Project read and read on all named pipelines are required for the selected revision."
	}
	if input == "WorkflowCommand" {
		op["description"] = "Idempotency-Key is scoped to project and user. SAVE requires release edit and appends a draft. ACTIVATE requires release activate, the latest saved revision and its digest. Both require project read and read on all previous and proposed pipelines. Activation selects a definition only. It never sends work to an external system."
	}
	if output == "TeamTaskRead" {
		op["description"] = "Project read. Omit both query parameters for an ID-ordered directory, or supply both for a historical decision. A historical active version is not permission to use it."
	}
	if input == "TeamTaskCommand" {
		op["description"] = "Project read and exact project USER devops.team-task.submit, .review or .revoke. A reviewer cannot decide their own proposal. REVOKE targets the active version. Idempotency-Key is scoped to tenant, project and actor. A retry returns the original snapshot, not current eligibility. Reload before taking another action."
	}
	if output == "ReleaseTemplateRead" {
		op["description"] = "Omit both parameters for latest visible summaries in templateId order. Provide both templateId and version for one graph. Requires project read and read access to every referenced pipeline."
	}
	if input == "SaveReleaseTemplate" {
		op["description"] = "One Idempotency-Key per intent. A retry returns the original authorized revision. Project read, release edit and pipeline read on the previous and proposed graph are required. Provide a complete release graph with two to eight distinct project pipelines. Names are immutable and unique per project. No activation or release state changes."
	}
	if input == "ReleaseCommand" || input == "EnforceReleasePermissions" {
		op["description"] = "A unique Idempotency-Key per command is scoped to the current tenant, project and principal. An identical retry reads the latest authorized view."
	}
	op["parameters"] = params
	return op
}

// These closed wire objects describe the signed protocol, including its
// digest encodings. Implementations and private key material stay in DevOps.
func deliverySchemas(s object) {
	ref := openapi31.Ref
	closed := func(name string, props object, optional ...string) {
		required := make([]string, 0, len(props))
		for k := range props {
			if !slices.Contains(optional, k) {
				required = append(required, k)
			}
		}
		sort.Strings(required)
		s[name] = object{"type": "object", "additionalProperties": false, "properties": props, "required": required}
	}
	rows := func(item string) object { return object{"type": "array", "maxItems": 24, "items": ref(item)} }
	pattern := func(p string) object { return object{"type": "string", "pattern": p} }
	digest := pattern("^sha256:[a-f0-9]{64}$")
	commit := pattern("^[a-f0-9]{40}$")
	run := pattern("^pipeline-run-[a-f0-9]{48}$")
	id, stamp := ref("ResourceID"), ref("Timestamp")
	n := object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger}
	// PENDING is derived from source observations. Only the delegated build
	// channel may commit BUILT. Neither is a publisher command.
	reportable := []string{"BUILDING", "PUBLISHING", "PUBLISHED", "BUILD_FAILED", "PUBLISH_FAILED", "SUPERSEDED", "DEPLOYING", "DEPLOYED", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK", "ROLLBACK_FAILED"}
	phase := object{"type": "string", "enum": append([]string{"PENDING", "BUILT"}, reportable...)}
	closed("DeliveryDestination", object{"scope": ref("ResourceScope"), "projectId": id, "pipelineId": id, "revisionDigest": digest, "registryPin": digest, "repository": pattern("^team/[a-z0-9]+([._-][a-z0-9]+)*$")}, "")
	closed("DeliveryTarget", object{"applicationId": id, "deploymentId": id, "component": id, "generation": n, "resourceVersion": n})
	closed("ApplicationHandoff", object{"sourceGeneration": n, "previousRevisionId": id, "expectedResourceVersion": n, "generation": n, "operationId": id, "applicationRevisionId": id, "observedResourceVersion": n}, "operationId", "applicationRevisionId", "observedResourceVersion")
	closed("DeliveryEnrollment", object{"target": ref("DeliveryTarget"), "destination": ref("DeliveryDestination"), "publicKey": pattern("^[0-9a-f]{64}$")}, "target")
	closed("MainlineInput", object{"destination": ref("DeliveryDestination"), "runId": run, "inputDigest": digest, "bindingDigest": digest, "mergeCommit": commit, "sourceDigest": digest, "toolchain": digest}, "")
	closed("ArtifactVersion", object{"id": pattern("^artifact-[a-f0-9]{64}$"), "input": ref("MainlineInput"), "manifestDigest": digest}, "")
	closed("MainlineCandidate", object{"runId": run, "changeNumber": n, "mergeCommit": commit, "headCommit": commit, "baseCommit": commit, "revisionDigest": digest, "inputDigest": digest, "bindingDigest": digest, "pushId": id, "mergeId": id, "trialDigest": digest}, "trialDigest")
	closed("DeliveryTransition", object{"runId": run, "mergeCommit": commit, "expectedVersion": n, "phase": object{"type": "string", "enum": reportable}, "artifact": ref("ArtifactVersion"), "inventory": ref("GoInventory"), "handoff": ref("ApplicationHandoff")}, "artifact", "handoff", "inventory")
	transition := s["DeliveryTransition"].(object)
	transition["if"] = object{"properties": object{"phase": object{"const": "PUBLISHED"}}}
	transition["then"] = object{"required": []string{"artifact"}}
	transition["else"] = object{"properties": object{"artifact": false, "inventory": false}}
	closed("SignedTransition", object{"change": ref("DeliveryTransition"), "signature": pattern("^[0-9a-f]{128}$")}, "")
	closed("BuildEvidence", object{"sourceDigest": digest, "binaryDigest": digest, "manifestDigest": digest, "toolchain": object{"type": "string", "const": devopsv1.Go126OfflineToolchainImageDigest}})
	closed("MainlineDelivery", object{"candidate": ref("MainlineCandidate"), "phase": phase, "version": n, "attempt": n, "observedAt": stamp, "leaseUntil": stamp, "artifact": ref("ArtifactVersion"), "handoff": ref("ApplicationHandoff"), "build": ref("BuildEvidence")}, "artifact", "handoff", "build")
	s["MainlineDelivery"].(object)["if"] = object{"properties": object{"phase": object{"const": "BUILT"}}}
	s["MainlineDelivery"].(object)["then"] = object{"required": []string{"build"}, "properties": object{"artifact": false, "handoff": false}}
	s["MainlineDelivery"].(object)["else"] = object{"properties": object{"build": false}}
	closed("DeliveryCheck", object{"runId": run, "changeNumber": n, "headCommit": pattern("^([a-f0-9]{40}|[a-f0-9]{64})$"), "state": ref("PipelineRunState"), "updatedAt": stamp}, "")
	pkg := object{"type": "string", "pattern": "^\\./cmd/[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$"}
	s["DeliveryDestination"].(object)["properties"].(object)["package"] = pkg
	b := object{"type": "boolean"}
	closed("DeliveryExecutorCommand", object{"executorId": id, "profileDigest": digest, "revisionDigest": digest, "package": object{"oneOf": []any{pkg, object{"const": ""}}}, "deploy": b, "paused": b, "expectedVersion": n})
	closed("DeliveryExecutor", object{"id": id, "lastSeen": stamp, "online": b, "ready": b, "version": n, "command": ref("DeliveryExecutorCommand")})
	closed("DeliveryRollbackRequest", object{"runId": run, "version": n, "artifactId": pattern("^artifact-[a-f0-9]{64}$"), "deploymentId": id, "generation": n, "previousRevisionId": id})
	enum := func(values ...string) object { return object{"type": "string", "enum": values} }
	nodeID := pattern("^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")
	position := object{"type": "integer", "minimum": 0, "maximum": 4096}
	list := func(name string, min, max int) object {
		return object{"type": "array", "minItems": min, "maxItems": max, "items": ref(name)}
	}
	inventoryPolicy := enum("REQUIRE_INVENTORY_V1", "NO_LOCAL_REPLACEMENTS_V1")
	inventoryNode := object{"properties": object{"kind": enum("INVENTORY_CHECK")}, "required": []string{"kind"}}
	closed("ReleaseNode", object{"id": nodeID, "kind": enum("VERIFY", "PLAN_CHECK", "INVENTORY_CHECK", "CONDITION", "APPROVAL", "STOP", "RELEASE"), "x": position, "y": position, "pipelineId": id, "condition": enum("HAS_RETRY", "ALL_FIRST_PASS"), "task": ref("TeamTaskRef"), "inventoryPolicy": inventoryPolicy}, "pipelineId", "condition", "task", "inventoryPolicy")
	isPlanNode := object{"properties": object{"kind": enum("PLAN_CHECK")}, "required": []string{"kind"}}
	node := s["ReleaseNode"].(object)
	node["if"] = isPlanNode
	node["then"] = object{"required": []string{"task"}, "properties": object{"pipelineId": false, "condition": false}}
	node["else"] = object{"properties": object{"task": false}}
	node["allOf"] = []any{object{"if": inventoryNode, "then": object{"required": []string{"inventoryPolicy"}, "properties": object{"pipelineId": false, "condition": false}}, "else": object{"properties": object{"inventoryPolicy": false}}}}
	closed("ReleaseEdge", object{"from": nodeID, "to": nodeID, "on": enum("TRUE", "FALSE")}, "on")
	workloadID := pattern("^pool-[a-f0-9]{64}$")
	bindingID := pattern("^wrb-[a-f0-9]{64}$")
	for _, purpose := range []struct{ name, action string }{{"Claim", "claim"}, {"Receipt", "receipt"}} {
		template := "Pool" + purpose.name + "Template"
		plan := "Pool" + purpose.name + "Plan"
		closed(template, object{"id": object{"const": "devops.executor-pool-" + purpose.action, "type": "string"}, "version": object{"type": "integer", "enum": []int{1, 2, 3, 4, 5, 6, 7, 8}}, "contentDigest": digest})
		closed(plan, object{"poolId": id, "workloadId": workloadID, "template": ref(template), "sessionSeconds": object{"type": "integer", "const": 60},
			"permission": object{"type": "string", "const": "devops.executor-pool." + purpose.action}, "bindingId": bindingID, "status": enum("UNBOUND", "ACTIVE")}, "bindingId")
		s[plan].(object)["oneOf"] = []any{
			object{"properties": object{"status": object{"const": "UNBOUND"}, "bindingId": false}},
			object{"properties": object{"status": object{"const": "ACTIVE"}}, "required": []string{"bindingId"}},
		}
	}
	closed("PoolVerificationReceipt", object{"workloadId": workloadID, "bindingId": bindingID, "status": enum("ACTIVE", "REVOKED")})
	closed("PoolVerificationCommand", object{"action": enum("BIND", "REVOKE"), "workloadId": workloadID, "templateDigest": digest, "bindingId": bindingID}, "templateDigest", "bindingId")
	s["PoolVerificationCommand"].(object)["oneOf"] = []any{
		object{"properties": object{"action": object{"const": "BIND"}, "bindingId": false}, "required": []string{"templateDigest"}},
		object{"properties": object{"action": object{"const": "REVOKE"}, "templateDigest": false}, "required": []string{"bindingId"}},
	}
	closed("PoolHeartbeatTemplate", object{"id": object{"const": "devops.executor-pool-heartbeat", "type": "string"}, "version": object{"type": "integer", "enum": []int{1, 2, 3, 4, 5, 6, 7, 8, 9}}, "contentDigest": digest})
	closed("PoolHeartbeatPlan", object{"poolId": id, "workloadId": workloadID, "template": ref("PoolHeartbeatTemplate"), "sessionSeconds": object{"type": "integer", "const": 60},
		"permission": object{"type": "string", "const": "devops.executor-pool.heartbeat"},
		"bindingId":  bindingID, "status": enum("UNBOUND", "ACTIVE"), "state": enum("UNCONFIGURED", "INACTIVE", "PENDING", "CURRENT", "STALE", "PAUSED", "BLOCKED"),
		"observedAt": object{"type": "string", "format": "date-time"}}, "bindingId", "observedAt")
	s["PoolHeartbeatPlan"].(object)["oneOf"] = []any{
		object{"properties": object{"status": object{"const": "UNBOUND"}, "state": enum("UNCONFIGURED", "INACTIVE"), "bindingId": false, "observedAt": false}},
		object{"properties": object{"status": object{"const": "ACTIVE"}, "state": enum("UNCONFIGURED", "PENDING", "PAUSED", "BLOCKED"), "observedAt": false}, "required": []string{"bindingId"}},
		object{"properties": object{"status": object{"const": "ACTIVE"}, "state": enum("CURRENT", "STALE")}, "required": []string{"bindingId", "observedAt"}},
	}
	closed("PoolHeartbeatReceipt", object{"workloadId": workloadID, "bindingId": bindingID, "status": enum("ACTIVE", "REVOKED")})
	closed("PoolObserverTemplate", object{"id": object{"const": "devops.executor-pool-observer", "type": "string"}, "version": object{"type": "integer", "enum": []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}, "contentDigest": digest})
	closed("PoolDelegationPlan", object{"poolId": id, "workloadId": workloadID, "template": ref("PoolObserverTemplate"), "sessionSeconds": object{"type": "integer", "const": 60}, "permission": object{"type": "string", "const": "devops.executor-pool.discover"}})
	plan := s["PoolDelegationPlan"].(object)
	plan["properties"].(object)["status"] = enum("UNBOUND", "ACTIVE")
	plan["properties"].(object)["bindingId"] = bindingID
	plan["oneOf"] = []any{
		object{"properties": object{"status": object{"const": "UNBOUND"}, "bindingId": false}, "required": []string{"status"}},
		object{"properties": object{"status": object{"const": "ACTIVE"}}, "required": []string{"status", "bindingId"}},
	}
	closed("PoolHeartbeatCommand", object{"action": enum("BIND", "RESUME", "REVOKE"), "workloadId": workloadID, "templateDigest": digest, "bindingId": bindingID}, "templateDigest", "bindingId")
	s["PoolHeartbeatCommand"].(object)["oneOf"] = []any{
		object{"properties": object{"action": object{"const": "BIND"}}, "required": []string{"templateDigest"}, "not": object{"required": []string{"bindingId"}}},
		object{"properties": object{"action": enum("RESUME", "REVOKE")}, "required": []string{"bindingId"}, "not": object{"required": []string{"templateDigest"}}},
	}
	closed("PoolDelegationCommand", object{"action": enum("BIND", "CHECK", "REVOKE"), "workloadId": workloadID, "templateDigest": digest, "bindingId": bindingID}, "templateDigest", "bindingId")
	s["PoolDelegationCommand"].(object)["oneOf"] = []any{
		object{"properties": object{"action": object{"const": "BIND"}}, "required": []string{"templateDigest"}, "not": object{"required": []string{"bindingId"}}},
		object{"properties": object{"action": enum("CHECK", "REVOKE")}, "required": []string{"bindingId"}, "not": object{"required": []string{"templateDigest"}}},
	}
	routeID := pattern("^route-[a-f0-9]{64}$")
	assignmentVersion := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	closed("RouteObserverTemplate", object{"id": enum("devops.delivery-route-observer"), "version": object{"type": "integer", "enum": []int{1, 2, 3, 4, 5, 6}}, "contentDigest": digest})
	routeFields := func() object {
		return object{
			"status": enum("UNBOUND", "ACTIVE"), "bindingId": bindingID, "workloadId": routeID, "template": ref("RouteObserverTemplate"), "sessionSeconds": object{"type": "integer", "const": 60},
			"permission": enum("devops.delivery-route.discover"), "projectId": id, "pipelineId": id, "revisionDigest": digest,
			"assignmentVersion": assignmentVersion, "executorId": id, "profileDigest": digest, "repositoryBindingId": id, "sourceConnectionId": id,
			"package": object{"type": "string"}, "repository": pattern("^team/[a-z0-9]+([._-][a-z0-9]+)*$"), "registryPin": digest, "target": ref("DeliveryTarget")}
	}
	closed("RouteDelegationPlan", routeFields(), "bindingId", "target")
	for name, purpose := range map[string]string{"Claim": "claim", "Receipt": "receipt"} {
		template := "RouteBuild" + name + "Template"
		closed(template, object{"id": enum("devops.delivery-route-build-" + purpose), "version": object{"type": "integer", "enum": []int{1, 2, 3, 4}}, "contentDigest": digest})
		fields := routeFields()
		fields["template"] = ref(template)
		fields["permission"] = enum("devops.delivery-route.build." + purpose)
		key := "RouteBuild" + name + "Plan"
		closed(key, fields, "bindingId", "target")
		s[key].(object)["oneOf"] = plan["oneOf"]
	}
	closed("RouteHostingTemplate", object{"id": enum("devops.delivery-route-hosting-observer"), "version": object{"type": "integer", "enum": []int{1, 2}}, "contentDigest": digest})
	hosting := routeFields()
	hosting["template"] = ref("RouteHostingTemplate")
	hosting["permission"] = enum("devops.delivery-route.hosting.observe")
	hosting["targetBindingId"] = bindingID
	hosting["status"] = enum("UNBOUND", "INCOMPLETE", "ACTIVE")
	closed("RouteHostingPlan", hosting, "bindingId", "targetBindingId")
	s["RouteHostingPlan"].(object)["oneOf"] = []any{
		object{"properties": object{"status": enum("UNBOUND"), "bindingId": false, "targetBindingId": false}},
		object{"properties": object{"status": enum("INCOMPLETE"), "targetBindingId": false}, "required": []string{"bindingId"}},
		object{"properties": object{"status": enum("ACTIVE")}, "required": []string{"bindingId", "targetBindingId"}},
	}
	closed("RouteHostingCommand", object{"action": enum("BIND", "REVOKE"), "workloadId": routeID, "expectedVersion": assignmentVersion, "templateDigest": digest, "bindingId": bindingID, "targetBindingId": bindingID}, "templateDigest", "bindingId", "targetBindingId")
	s["RouteHostingCommand"].(object)["oneOf"] = []any{
		object{"properties": object{"action": enum("BIND"), "bindingId": false}, "required": []string{"templateDigest", "targetBindingId"}},
		object{"properties": object{"action": enum("REVOKE"), "templateDigest": false, "targetBindingId": false}, "required": []string{"bindingId"}},
	}
	for name, purpose := range map[string]string{"Release": "release", "Rollback": "rollback"} {
		key := "RouteHosting" + name
		closed(key+"Template", object{"id": enum("devops.delivery-route-hosting-" + purpose), "version": object{"type": "integer", "const": 1}, "contentDigest": digest})
		scope := object{"projectId": id, "pipelineId": id, "applicationId": id, "component": id, "registryPin": digest, "repository": hosting["repository"],
			"generation": assignmentVersion, "resourceVersion": assignmentVersion, "revisionId": id, "expiresAt": object{"type": "string", "format": "date-time", "pattern": "Z$"}}
		if name == "Rollback" {
			scope["sourceGeneration"] = assignmentVersion
			scope["sourceRevisionId"] = id
		}
		closed(key+"Scope", scope)
		fields := routeFields()
		fields["status"] = hosting["status"]
		fields["template"] = ref(key + "Template")
		fields["permission"] = enum("devops.delivery-route.hosting." + purpose)
		fields["targetBindingId"] = bindingID
		fields["targetScope"] = ref(key + "Scope")
		closed(key+"Plan", fields, "bindingId", "targetBindingId", "targetScope")
		s[key+"Plan"].(object)["oneOf"] = []any{
			object{"properties": object{"status": enum("UNBOUND"), "bindingId": false, "targetBindingId": false, "targetScope": false}},
			object{"properties": object{"status": enum("INCOMPLETE"), "targetBindingId": false, "targetScope": false}, "required": []string{"bindingId"}},
			object{"properties": object{"status": enum("ACTIVE")}, "required": []string{"bindingId", "targetBindingId", "targetScope"}},
		}
		closed(key+"Command", object{"action": enum("BIND", "REVOKE"), "workloadId": routeID, "expectedVersion": assignmentVersion, "bindingId": bindingID, "templateDigest": digest, "targetBindingId": bindingID, "targetScope": ref(key + "Scope")}, "templateDigest", "bindingId", "targetBindingId", "targetScope")
		s[key+"Command"].(object)["oneOf"] = []any{
			object{"properties": object{"action": enum("BIND"), "bindingId": false}, "required": []string{"templateDigest", "targetBindingId", "targetScope"}},
			object{"properties": object{"action": enum("REVOKE"), "templateDigest": false, "targetBindingId": false, "targetScope": false}, "required": []string{"bindingId"}},
		}
	}
	closed("RouteTaskCommand", object{"action": enum("BIND", "REVOKE"), "workloadId": routeID, "expectedVersion": assignmentVersion, "templateDigest": digest, "bindingId": bindingID}, "templateDigest", "bindingId")
	s["RouteTaskCommand"].(object)["oneOf"] = s["PoolVerificationCommand"].(object)["oneOf"]
	closed("RouteTaskReceipt", object{"workloadId": routeID, "bindingId": bindingID, "status": enum("ACTIVE", "REVOKED")})
	for name, purpose := range map[string]string{"Read": "read", "Write": "write"} {
		template := "RoutePublication" + name + "Template"
		closed(template, object{"id": enum("devops.delivery-route-publication-" + purpose), "version": object{"type": "integer", "enum": []int{1, 2, 3}}, "contentDigest": digest})
		fields := routeFields()
		fields["template"] = ref(template)
		fields["permission"] = enum("devops.delivery-route.publication." + purpose)
		key := "RoutePublication" + name + "Plan"
		closed(key, fields, "bindingId", "target")
		s[key].(object)["oneOf"] = plan["oneOf"]
	}
	closed("RouteHeartbeatTemplate", object{"id": enum("devops.delivery-route-heartbeat"), "version": object{"type": "integer", "enum": []int{1, 2, 3, 4, 5}}, "contentDigest": digest})
	heartbeatFields := routeFields()
	heartbeatFields["permission"] = enum("devops.delivery-route.heartbeat")
	heartbeatFields["template"] = ref("RouteHeartbeatTemplate")
	heartbeatFields["state"] = enum("UNCONFIGURED", "INACTIVE", "WAITING_POOL", "PENDING", "CURRENT", "STALE", "PAUSED", "BLOCKED")
	heartbeatFields["observedAt"] = object{"type": "string", "format": "date-time"}
	closed("RouteHeartbeatPlan", heartbeatFields, "bindingId", "target", "observedAt")
	s["RouteHeartbeatPlan"].(object)["oneOf"] = []any{
		object{"properties": object{"status": enum("UNBOUND"), "state": enum("UNCONFIGURED", "INACTIVE"), "bindingId": false, "observedAt": false}},
		object{"properties": object{"status": enum("ACTIVE"), "state": enum("CURRENT", "STALE")}, "required": []string{"bindingId", "observedAt"}},
		object{"properties": object{"status": enum("ACTIVE"), "state": enum("UNCONFIGURED", "WAITING_POOL", "PENDING", "BLOCKED", "PAUSED"), "observedAt": false}, "required": []string{"bindingId"}},
	}
	closed("RouteHeartbeatCommand", object{"action": enum("BIND", "RESUME", "REVOKE"), "workloadId": routeID, "expectedVersion": assignmentVersion, "templateDigest": digest, "bindingId": bindingID}, "templateDigest", "bindingId")
	s["RouteHeartbeatCommand"].(object)["oneOf"] = s["PoolHeartbeatCommand"].(object)["oneOf"]
	closed("RouteHeartbeatReceipt", object{"workloadId": routeID, "bindingId": bindingID, "status": enum("ACTIVE", "REVOKED")})
	s["RouteDelegationPlan"].(object)["oneOf"] = plan["oneOf"]
	closed("RouteDelegationCommand", object{"action": enum("BIND", "CHECK", "REVOKE"), "workloadId": routeID, "expectedVersion": assignmentVersion, "templateDigest": digest, "bindingId": bindingID}, "templateDigest", "bindingId")
	s["RouteDelegationCommand"].(object)["oneOf"] = s["PoolDelegationCommand"].(object)["oneOf"]
	closed("RouteObservation", object{"assignmentVersion": assignmentVersion, "paused": object{"type": "boolean"}, "online": object{"type": "boolean"}, "ready": object{"type": "boolean"}})
	closed("RouteDelegationReceipt", object{"workloadId": routeID, "bindingId": bindingID, "status": enum("ACTIVE", "REVOKED"), "verification": enum("VERIFIED", "DENIED", "UNAVAILABLE"), "observation": ref("RouteObservation")}, "verification", "observation")
	s["RouteDelegationReceipt"].(object)["oneOf"] = []any{
		object{"properties": object{"status": enum("REVOKED"), "verification": false, "observation": false}},
		object{"properties": object{"status": enum("ACTIVE"), "verification": enum("VERIFIED")}, "required": []string{"verification", "observation"}},
		object{"properties": object{"status": enum("ACTIVE"), "verification": enum("DENIED", "UNAVAILABLE"), "observation": false}, "required": []string{"verification"}},
	}
	closed("PoolObservation", object{"poolId": id, "version": n, "parallelism": n, "paused": object{"type": "boolean"}, "online": object{"type": "boolean"}, "nodes": ref("NodeObservation")}, "nodes")
	closed("NodeObservation", object{"status": enum("VERIFIED", "UNAVAILABLE"), "selected": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaxPoolNodes}, "connected": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaxPoolNodes}, "observedAt": object{"type": "string", "format": "date-time"}}, "selected", "connected", "observedAt")
	s["NodeObservation"].(object)["oneOf"] = []any{
		object{"properties": object{"status": object{"const": "VERIFIED"}}, "required": []string{"selected", "connected", "observedAt"}},
		object{"properties": object{"status": object{"const": "UNAVAILABLE"}, "connected": false, "selected": false, "observedAt": false}},
	}
	closed("PoolDelegationReceipt", object{"bindingId": bindingID, "workloadId": workloadID, "status": enum("ACTIVE", "REVOKED"), "verification": enum("VERIFIED", "DENIED", "UNAVAILABLE", "NOT_APPLICABLE"), "observation": ref("PoolObservation")}, "observation")
	closed("ReleasePermission", object{"action": enum("devops.release.edit", "devops.release.activate", "devops.release.start", "devops.release.review", "devops.release.execute", "devops.release.cancel", "devops.release.reset", "devops.release.rollback"), "granted": object{"type": "boolean"}})
	closed("EnforceReleasePermissions", object{"action": enum("ENFORCE"), "expectedVersion": n, "confirmProjectId": id})
	closed("ReleaseEnforcement", object{"projectId": id, "version": n, "mode": enum("ENFORCED")})
	closed("ProjectReview", object{"projectId": id, "version": n, "mode": enum("PREVIEW", "ENFORCED"), "status": enum("NONE", "READY", "SELF", "DENIED", "CLOSED", "EXPIRED", "BLOCKED"), "flow": ref("ReleaseView")}, "flow")
	s["ProjectReview"].(object)["oneOf"] = []any{
		object{"properties": object{"status": enum("READY"), "flow": object{
			"required": []string{"digest", "expiresAt", "graph", "author", "activatedBy", "startedBy"},
			"properties": object{"state": enum("WAITING_APPROVAL"), "approvedBy": false,
				"candidates": object{"minItems": 2, "maxItems": 8, "items": object{
					"required":   []string{"runId", "mergeCommit", "manifestDigest", "attempt", "applicationId", "deploymentId", "generation"},
					"properties": object{"phase": enum("PUBLISHED"), "generation": object{"minimum": 1}},
				}},
			},
		}}, "required": []string{"flow"}},
		object{"properties": object{"status": enum("NONE", "SELF", "DENIED", "CLOSED", "EXPIRED", "BLOCKED"), "flow": false}},
	}
	closed("ReleasePermissionPreview", object{"projectId": id, "version": n, "mode": enum("PREVIEW", "ENFORCED"), "pipelineCount": object{"type": "integer", "minimum": 0, "maximum": 17},
		"currentAction": enum("devops.pipeline.activate", "devops.project.create"), "currentGranted": object{"type": "boolean"}, "permissions": list("ReleasePermission", 8, 8)})
	closed("ReleaseGraph", object{"nodes": list("ReleaseNode", 1, 17), "edges": list("ReleaseEdge", 0, 32), "planRequired": object{"type": "boolean", "const": true}}, "planRequired")
	graphSchema := s["ReleaseGraph"].(object)
	graphNodes := graphSchema["properties"].(object)["nodes"].(object)
	graphNodes["contains"], graphNodes["minContains"], graphNodes["maxContains"] = inventoryNode, 0, 1
	graphSchema["if"] = object{"properties": object{"nodes": object{"contains": isPlanNode}}}
	graphSchema["then"] = object{"required": []string{"planRequired"}, "properties": object{"nodes": object{"contains": isPlanNode, "maxContains": 4}}}
	graphSchema["description"] = "PLAN_CHECK pins distinct active project tasks on a scheduled release. At most one INVENTORY_CHECK applies its versioned policy to every signed Go publication, with or without a schedule. All checks and verification roots must join before approval."
	templateID := pattern("^tpl-[0-9a-f]{32}$")
	templateName := object{"type": "string", "minLength": 1, "maxLength": 64}
	templateVersion := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	closed("ReleaseTemplateRef", object{"templateId": templateID, "version": templateVersion, "contentDigest": digest})
	closed("ReleaseTemplateOrigin", object{"templateId": templateID, "version": templateVersion, "contentDigest": digest, "name": templateName})
	closed("ReleaseTemplateSummary", object{"templateId": templateID, "version": templateVersion, "name": templateName, "savedAt": stamp, "digest": digest})
	workflowID := pattern("^flow-[0-9a-f]{32}$")
	workflowSubject := enum("CHANGE", "REQUIREMENT", "RELEASE")
	localID := pattern("^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")
	coord := object{"type": "integer", "minimum": -100000, "maximum": 100000}
	extent := object{"type": "integer", "minimum": 1, "maximum": 16384}
	closed("WorkflowPoint", object{"x": coord, "y": coord})
	closed("WorkflowLayout", object{"position": ref("WorkflowPoint"), "width": extent, "height": extent}, "position", "width", "height")
	s["WorkflowLayout"].(object)["minProperties"] = 1
	s["WorkflowLayout"].(object)["description"] = "Shared top-left coordinates in unscaled canvas units. Stages use the canvas origin, nodes use the owning stage origin. Omitted fields use automatic layout. Visual only, never defines dependencies or a viewer's camera."
	closed("WorkflowStage", object{"id": localID, "name": templateName, "layout": ref("WorkflowLayout")}, "layout")
	closed("WorkflowChoice", object{"name": enum("base", "direction", "mode", "reportType"), "type": enum("ENUM"), "required": object{"const": true}, "options": object{"type": "array", "items": object{"type": "string"}, "minItems": 2, "maxItems": 2, "uniqueItems": true}})
	closed("WorkflowInteger", object{"name": enum("minimumReviews", "timeoutHours"), "type": enum("INTEGER"), "required": object{"const": true}, "minimum": object{"const": 1}, "maximum": object{"type": "integer", "enum": []int{8, 168}}})
	closed("WorkflowText", object{"name": enum("targetStatus"), "type": enum("TEXT"), "required": object{"const": true}, "maxLength": object{"const": 64}})
	closed("WorkflowBinding", object{"name": enum("pipelineId"), "type": enum("PIPELINE"), "required": object{"const": false}})
	s["WorkflowParameter"] = object{"oneOf": []any{ref("WorkflowChoice"), ref("WorkflowInteger"), ref("WorkflowText"), ref("WorkflowBinding")}}
	closed("WorkflowNodeType", object{"code": pattern("^WF-0(0[1-9]|1[01])$"), "kind": enum("JIRA_SYNC", "JIRA_TRANSITION", "SHADOW_BRANCH", "SOURCE_CHECK", "PIPELINE", "JOINT_TEST", "CODE_REVIEW", "SECURITY_CHECK", "EXECUTION_ORIGIN", "APPROVAL", "JOIN"), "kindVersion": object{"type": "integer", "const": 1}, "category": enum("INTEGRATION", "SOURCE", "EXECUTION", "GATE", "CONTROL"), "availability": enum("MODELING", "CONDITIONAL"), "parameters": list("WorkflowParameter", 0, 2)})
	closed("WorkflowInvocationTarget", object{"pipelineId": id, "name": pattern("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"), "pipelineRevision": ref("PipelineRevisionReference")})
	closed("InvocationPlayback", object{"workflowName": templateName, "nodeName": templateName, "repositoryBindingId": id, "repositoryBindingDigest": digest, "inputDigest": digest})
	closed("NodeInvocation", object{"instanceId": pattern("^instance-[0-9a-f]{64}$"), "workflowId": workflowID, "workflowVersion": templateVersion, "runId": run, "nodeId": localID, "state": enum("SUCCEEDED", "FAILED", "CANCELLED", "RUNNING"), "headCommit": commit, "mergeRequest": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}, "startedAt": stamp, "playback": ref("InvocationPlayback")}, "playback")
	closed("InvocationHistory", object{"scope": ref("ResourceScope"), "projectId": id, "target": ref("WorkflowInvocationTarget"), "items": list("NodeInvocation", 0, 6)})
	closed("WorkflowNodeCatalog", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("WorkflowNodeType", 11, 11), "pipelines": list("WorkflowInvocationTarget", 0, 128)})
	var kinds []any
	workflowNode := func(name string, kind object, parameters object, optional ...string) {
		props := object{"id": localID, "stageId": localID, "name": templateName, "kind": kind, "kindVersion": object{"type": "integer", "const": 1}, "needs": object{"type": "array", "items": localID, "uniqueItems": true, "maxItems": 8}}
		for k, v := range parameters {
			props[k] = v
		}
		props["layout"] = ref("WorkflowLayout")
		closed(name, props, append(optional, "layout")...)
		kinds = append(kinds, ref(name))
	}
	workflowNode("WorkflowPipeline", enum("PIPELINE"), object{"mode": enum("OBSERVE", "INVOKE"), "pipelineId": id, "pipelineRevision": ref("PipelineRevisionReference")}, "pipelineId", "pipelineRevision")
	s["WorkflowPipeline"].(object)["if"] = object{"required": []string{"pipelineRevision"}}
	s["WorkflowPipeline"].(object)["then"] = object{"required": []string{"pipelineId"}, "properties": object{"mode": enum("INVOKE")}}
	workflowNode("WorkflowApproval", enum("APPROVAL"), object{"timeoutHours": object{"type": "integer", "minimum": 1, "maximum": 168}})
	workflowNode("WorkflowReview", enum("CODE_REVIEW"), object{"minimumReviews": object{"type": "integer", "minimum": 1, "maximum": 8}})
	workflowNode("WorkflowSecurity", enum("SECURITY_CHECK"), object{"reportType": enum("STATIC_ANALYSIS", "DEPENDENCY_RISK")})
	workflowNode("WorkflowJiraSync", enum("JIRA_SYNC"), object{"direction": enum("PULL", "PUSH")})
	workflowNode("WorkflowJiraTransition", enum("JIRA_TRANSITION"), object{"targetStatus": templateName})
	workflowNode("WorkflowShadowBranch", enum("SHADOW_BRANCH"), object{"base": enum("TARGET", "SOURCE")})
	workflowNode("WorkflowCheck", enum("SOURCE_CHECK", "EXECUTION_ORIGIN", "JOINT_TEST", "JOIN"), nil)
	s["WorkflowNode"] = object{"oneOf": kinds}
	closed("WorkflowGraph", object{"stages": list("WorkflowStage", 1, 12), "nodes": list("WorkflowNode", 0, 48)})
	s["WorkflowGraph"].(object)["description"] = "Explicit dependencies only, at most 128 edges from strictly earlier stages. Activation requires nonempty stages, a predecessor for every node outside the first stage, two or more inputs for each JOIN and one terminal node."
	closed("WorkflowVersion", object{"version": templateVersion, "digest": digest})
	workflowSummary := object{"id": workflowID, "name": templateName, "subject": workflowSubject, "revision": templateVersion, "version": templateVersion, "digest": digest, "active": ref("WorkflowVersion"), "action": enum("SAVE", "ACTIVATE"), "actorId": id, "recordedAt": stamp}
	closed("WorkflowSummary", workflowSummary, "active")
	definition := object{"scope": ref("ResourceScope"), "projectId": id, "graph": ref("WorkflowGraph")}
	for k, v := range workflowSummary {
		definition[k] = v
	}
	closed("WorkflowDefinition", definition, "active")
	instanceID := pattern("^instance-[0-9a-f]{64}$")
	closed("WorkflowExecutionSummary", object{"instanceId": instanceID, "workflowId": workflowID, "name": templateName, "version": templateVersion, "revision": templateVersion, "digest": digest,
		"origin": enum("MERGE_REQUEST", "JIRA"), "state": enum("RUNNING", "SUCCEEDED", "FAILED"), "startedAt": stamp,
		"eventCount": object{"type": "integer", "minimum": 0, "maximum": 67}, "repositoryBindingId": id, "repositoryBindingDigest": digest,
		"mergeRequest": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}, "headCommit": commit, "trustedBaseCommit": commit},
		"repositoryBindingId", "repositoryBindingDigest", "mergeRequest", "headCommit", "trustedBaseCommit")
	closed("WorkflowExecutionReceipt", object{"sequence": object{"type": "integer", "minimum": 1, "maximum": 67}, "nodeId": localID, "recordedAt": stamp,
		"kind":  enum("PIPELINE_INVOKED", "PIPELINE_COMPLETED", "INVOCATION_BLOCKED", "ISSUE_SYNCED", "TRANSITION_CLAIMED", "ISSUE_TRANSITIONED", "TRANSITION_UNCONFIRMED"),
		"runId": run, "inputDigest": digest, "outcome": enum("SUCCEEDED", "FAILED", "CANCELLED"), "reason": enum("CHANGE_SUPERSEDED", "WORKFLOW_CHANGED", "REVISION_CHANGED", "SALES_CLOSED", "JIRA_MOVE_UNAVAILABLE")},
		"runId", "inputDigest", "outcome", "reason")
	closed("WorkflowPlayback", object{"instanceId": instanceID, "graph": ref("WorkflowGraph"), "targets": object{"type": "object", "maxProperties": 32, "propertyNames": id, "additionalProperties": ref("PipelineRevisionReference")}, "events": list("WorkflowExecutionReceipt", 0, 67)})
	closed("WorkflowHistory", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("WorkflowExecutionSummary", 0, 20), "playback": ref("WorkflowPlayback"), "gitLab": ref("GitLabWeb"), "task": ref("WorkflowTask")}, "playback", "gitLab", "task")
	closed("WorkflowDirectory", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("WorkflowSummary", 0, 16)})
	closed("WorkflowComparison", object{"scope": ref("ResourceScope"), "projectId": id, "basis": enum("previous", "active"), "selected": ref("WorkflowSummary"), "baseline": ref("WorkflowDefinition")})
	s["WorkflowRead"] = object{"oneOf": []any{ref("WorkflowDirectory"), ref("WorkflowDefinition"), ref("WorkflowComparison")}}
	expectedWorkflow := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger - 1}
	closed("CreateWorkflow", object{"action": enum("SAVE"), "expectedRevision": object{"type": "integer", "const": 0}, "name": templateName, "subject": workflowSubject, "graph": ref("WorkflowGraph")})
	closed("EditWorkflow", object{"action": enum("SAVE"), "id": workflowID, "expectedRevision": expectedWorkflow, "name": templateName, "subject": workflowSubject, "graph": ref("WorkflowGraph")})
	closed("ActivateWorkflow", object{"action": enum("ACTIVATE"), "id": workflowID, "expectedRevision": expectedWorkflow, "digest": digest})
	s["WorkflowCommand"] = object{"oneOf": []any{ref("CreateWorkflow"), ref("EditWorkflow"), ref("ActivateWorkflow")}}
	closed("ReleaseTemplateList", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("ReleaseTemplateSummary", 0, 16)})
	closed("ReleaseTemplate", object{"scope": ref("ResourceScope"), "projectId": id, "templateId": templateID, "version": templateVersion, "name": templateName, "savedAt": stamp, "digest": digest, "graph": ref("ReleaseGraph")})
	s["ReleaseTemplateRead"] = object{"oneOf": []any{ref("ReleaseTemplateList"), ref("ReleaseTemplate")}}
	closed("CreateReleaseTemplate", object{"name": templateName, "expectedVersion": object{"type": "integer", "const": 0}, "graph": ref("ReleaseGraph")})
	closed("ReviseReleaseTemplate", object{"templateId": templateID, "name": templateName, "expectedVersion": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger - 1}, "graph": ref("ReleaseGraph")})
	s["SaveReleaseTemplate"] = object{"oneOf": []any{ref("CreateReleaseTemplate"), ref("ReviseReleaseTemplate")}}
	closed("ReleaseInput", object{"pipelineId": id, "runId": run})
	reason := object{"type": "string", "minLength": 1, "maxLength": 240}
	closed("PlanLimits", object{
		"maxRequirements":  object{"type": "integer", "minimum": 1, "maximum": 20},
		"maxWindowMinutes": object{"type": "integer", "minimum": 1, "maximum": 1440},
	})
	closed("PlanPolicy", object{"version": n, "digest": digest, "limits": ref("PlanLimits")})
	closed("PlanPolicyRevision", object{
		"scope": ref("ResourceScope"), "projectId": id, "version": n, "digest": digest, "limits": ref("PlanLimits"), "source": enum("PLATFORM", "PROJECT"),
		"platformLimits": ref("PlanLimits"), "activatedAt": stamp, "reason": reason, "restoredFrom": n,
	}, "activatedAt", "reason", "restoredFrom")
	closed("ActivatePlanPolicy", object{"action": enum("ACTIVATE"), "expectedVersion": n, "expectedDigest": digest, "limits": ref("PlanLimits"), "reason": reason})
	closed("RestorePlanPolicy", object{"action": enum("RESTORE"), "expectedVersion": n, "expectedDigest": digest, "restoreVersion": n, "reason": reason})
	s["PlanPolicyCommand"] = object{"oneOf": []any{ref("ActivatePlanPolicy"), ref("RestorePlanPolicy")}}
	closed("ReleaseCommand", object{"action": enum("SAVE", "ACTIVATE", "DEACTIVATE", "REPIN", "START", "APPROVE", "REJECT", "CANCEL", "RELEASE", "RESET"), "expectedVersion": n, "graph": ref("ReleaseGraph"), "template": ref("ReleaseTemplateRef"), "teamTasks": list("TeamTaskRef", 1, 4), "inputs": list("ReleaseInput", 2, 8), "plan": ref("ReleasePlan"), "digest": digest, "reason": reason}, "template", "teamTasks", "plan", "graph", "inputs", "digest", "reason")
	s["ReleaseCommand"].(object)["if"] = object{"required": []string{"template"}}
	s["ReleaseCommand"].(object)["then"] = object{"properties": object{"action": enum("SAVE")}, "required": []string{"graph"}}
	s["ReleaseCommand"].(object)["allOf"] = []any{object{
		"if":   object{"properties": object{"action": enum("REPIN")}},
		"then": object{"required": []string{"reason", "teamTasks"}, "properties": object{"plan": false, "template": false, "graph": false, "inputs": false, "digest": false}},
		"else": object{"properties": object{"teamTasks": false}},
	}}
	s["ReleaseCommand"].(object)["description"] = "SAVE requires a graph and may identify its exact, unchanged project template revision. Omitting template saves a custom draft. REPIN requires an armed graph, a reason and all pinned tasks in node order. Only newer active versions of the same tasks may replace existing pins, clearing template attribution. START requires the exact current inputs and a plan if and only if the activated graph requires it. APPROVE, REJECT and CANCEL require digest and reason. RELEASE requires digest. No other payload fields may be supplied."
	closed("ReleaseCandidate", object{"pipelineId": id, "repository": object{"type": "string"}, "runId": run, "mergeCommit": commit, "manifestDigest": digest, "attempt": n, "phase": object{"oneOf": []any{phase, object{"const": "NONE"}}}, "applicationId": id, "deploymentId": id, "generation": n, "component": id, "resourceVersion": n, "handoff": ref("ApplicationHandoff")}, "runId", "mergeCommit", "manifestDigest", "attempt", "applicationId", "deploymentId", "generation", "component", "resourceVersion", "handoff")
	closed("ReleaseStep", object{"nodeId": nodeID, "state": enum("WAITING", "SUCCEEDED", "SKIPPED", "BLOCKED", "REJECTED", "RUNNING", "FAILED")})
	s["RequirementID"] = pattern("^[a-z0-9][a-z0-9-]{0,47}$")
	s["RequirementCursor"] = pattern("^[a-z0-9][a-z0-9-]{0,47}[.][a-f0-9]{64}$")
	s["RequirementVersion"] = object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	objectID := pattern("^([a-f0-9]{40}|[a-f0-9]{64})$")
	s["VerificationOrdinal"] = object{"type": "integer", "minimum": 1, "maximum": 8}
	closed("WorkflowVerificationCommand", object{"requirementVersion": ref("RequirementVersion"), "itemOrdinal": ref("VerificationOrdinal"), "expectedEntry": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger - 1}, "basisDigest": digest})
	closed("VerificationChild", object{"runId": run, "inputDigest": digest, "revisionDigest": digest, "changeNumber": ref("RequirementVersion"), "headCommit": objectID, "checkState": ref("PipelineRunState"), "startedAt": stamp, "completedAt": stamp}, "completedAt")
	receiptFields := object{"scope": ref("ResourceScope"), "projectId": id, "requirementId": ref("RequirementID"), "requirementVersion": ref("RequirementVersion"), "itemOrdinal": ref("VerificationOrdinal"), "entry": ref("RequirementVersion"), "basisDigest": digest, "operationId": pattern("^operation-[0-9a-f]{64}$")}
	closed("WorkflowReceipt", receiptFields)
	workflowFields := object{"definitionId": object{"const": "requirement-verification"}, "definitionVersion": object{"const": 1}, "instanceId": digest, "nodeId": pattern("^verify-[1-8]$"), "pipelineId": id, "revisionId": pattern("^pipeline-revision-[0-9a-f]{48}$"), "revisionDigest": digest, "runId": run, "inputDigest": digest, "repositoryBindingId": id, "changeNumber": ref("RequirementVersion"), "headCommit": objectID, "baseCommit": objectID, "reportTo": object{"const": "WORKFLOW"}, "eligible": object{"type": "boolean"}, "child": ref("VerificationChild")}
	for name, field := range receiptFields {
		workflowFields[name] = field
	}
	workflowFields["entry"] = object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger}
	closed("WorkflowVerification", workflowFields, "operationId", "child")
	call := s["WorkflowVerification"].(object)
	call["if"] = object{"properties": object{"entry": object{"const": 0}}}
	call["then"] = object{"properties": object{"operationId": false, "child": false}}
	call["else"] = object{"required": []string{"operationId", "child"}}

	closed("MergeTrial", object{"status": enum("PREPARED", "CONFLICT", "UNAVAILABLE"), "mergeBase": objectID, "archiveDigest": digest}, "mergeBase", "archiveDigest")
	trial := s["MergeTrial"].(object)
	trial["if"] = object{"properties": object{"status": object{"const": "PREPARED"}}}
	trial["then"] = object{"required": []string{"mergeBase", "archiveDigest"}}
	trial["else"] = object{"properties": object{"mergeBase": false, "archiveDigest": false}}
	requirementState := enum("DRAFT", "REVIEWED", "RETURNED", "DEFERRED", "ACCEPTED", "DEFECT")
	integrationResult := enum("MERGED", "MERGE_UNCONFIRMED", "CHECKED", "CHECK_INCOMPLETE", "REPLAY", "CONFIG_CHANGED", "HEAD_CHANGED", "BASE_CHANGED", "NOT_MERGEABLE", "CLOSED", "REVIEW_REQUIRED", "UNVERIFIED")
	closed("IntegrationItem", object{"pipelineId": id, "runId": run, "inputDigest": digest, "repositoryBindingId": id,
		"changeNumber": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}, "headCommit": objectID, "baseCommit": objectID, "checkState": ref("PipelineRunState"),
		"status":      integrationResult,
		"currentHead": commit, "currentBase": commit, "mergeable": object{"type": "boolean"}, "mergeCommit": commit, "mergeTrial": ref("MergeTrial")},
		"currentHead", "currentBase", "mergeable", "mergeCommit", "mergeTrial")
	closed("IntegrationReview", object{"scope": ref("ResourceScope"), "projectId": id, "requirementId": ref("RequirementID"), "version": ref("RequirementVersion"), "observedAt": stamp,
		"status": enum("BLOCKED", "CHECKED", "PARTIAL", "MERGED"), "items": list("IntegrationItem", 1, 8), "workflow": ref("AdmissionWorkflow"), "admission": ref("IntegrationStage"), "provenance": ref("ExecutionProvenance")}, "admission", "provenance")
	closed("RequirementChange", object{"pipelineId": id, "runId": run, "inputDigest": digest})
	text := func(maximum int) object { return object{"type": "string", "minLength": 1, "maxLength": maximum} }
	title, release, notes, decisionReason := text(120), text(64), text(1500), text(240)
	provenanceStatus := enum("PASSED", "MISSING", "MISMATCH")
	proofFields := []string{"mode", "revisionDigest", "archiveDigest", "buildDigest", "checkDigest", "evidenceDigest", "verificationAttempt", "signedResults"}
	closed("ExecutionOrigin", object{"itemOrdinal": object{"type": "integer", "minimum": 1, "maximum": 8}, "pipelineId": id, "runId": run, "inputDigest": digest,
		"status": provenanceStatus, "reason": enum("VERIFIED", "NO_SOURCE", "NO_BUILD", "NO_REPORT", "NO_SIGNATURE", "MISMATCH"),
		"mode": enum("GRAPH", "SEQUENTIAL"), "revisionDigest": digest, "archiveDigest": digest, "buildDigest": digest, "checkDigest": digest, "evidenceDigest": digest,
		"verificationAttempt": object{"type": "integer", "minimum": 1, "maximum": 100}, "signedResults": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaxVerificationNodes}}, proofFields...)
	noProof := func(status string, reasons object) object {
		props := object{"status": enum(status), "reason": reasons}
		for _, key := range proofFields {
			props[key] = false
		}
		return object{"properties": props}
	}
	s["ExecutionOrigin"].(object)["oneOf"] = []any{
		object{"required": proofFields, "properties": object{"status": enum("PASSED"), "reason": enum("VERIFIED")},
			"if":   object{"properties": object{"mode": enum("SEQUENTIAL")}},
			"then": object{"properties": object{"signedResults": object{"const": 1}}},
			"else": object{"properties": object{"signedResults": object{"minimum": 2}}}},
		noProof("MISSING", enum("NO_SOURCE", "NO_BUILD", "NO_REPORT", "NO_SIGNATURE")),
		noProof("MISMATCH", enum("MISMATCH")),
	}
	closed("ExecutionProvenance", object{"checker": enum("MATRIX_EXECUTION_ORIGIN"), "checkerVersion": object{"const": 1}, "policy": enum("SIGNED_SOURCE"), "policyVersion": object{"const": 1},
		"entry": ref("RequirementVersion"), "basisDigest": digest, "issuedAt": stamp, "expiresAt": stamp, "status": provenanceStatus, "items": list("ExecutionOrigin", 1, 8), "reportDigest": digest})
	s["ExecutionProvenance"].(object)["description"] = "Immutable execution evidence issued once per submission. Ordered like the requirement changes. A later return, cancellation or expiry invalidates the entry even if its report passed."
	reviewSchema := s["IntegrationReview"].(object)
	reviewSchema["if"] = object{"required": []string{"admission"}, "properties": object{"admission": object{"required": []string{"last"}, "properties": object{"last": object{"properties": object{"definitionVersion": object{"const": 2}}}}}}}
	reviewSchema["then"] = object{"required": []string{"provenance"}}
	reviewSchema["else"] = object{"properties": object{"provenance": false}}
	stageAction := enum("SUBMIT", "APPROVE", "RETURN", "CANCEL")
	closed("IntegrationCommand", object{"action": stageAction, "basisDigest": digest, "reason": decisionReason, "requirementVersion": ref("RequirementVersion"), "expectedVersion": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger - 1}, "provenanceDigest": digest}, "provenanceDigest")
	decisionCommand := s["IntegrationCommand"].(object)
	decisionCommand["description"] = "Only APPROVE of a version 2 entry must echo that entry's reportDigest as provenanceDigest. Omit it for legacy approvals and every other action."
	decisionCommand["if"] = object{"required": []string{"provenanceDigest"}}
	decisionCommand["then"] = object{"properties": object{"action": enum("APPROVE")}}
	closed("IntegrationDecision", object{"scope": ref("ResourceScope"), "projectId": id, "requirementId": ref("RequirementID"), "requirementVersion": ref("RequirementVersion"), "release": release,
		"definitionVersion": object{"type": "integer", "enum": []int{1, 2}}, "version": ref("RequirementVersion"), "entry": ref("RequirementVersion"), "basisDigest": digest, "requestedBy": id, "submittedAt": stamp, "expiresAt": stamp, "actor": id, "action": stageAction, "reason": decisionReason, "recordedAt": stamp, "provenanceDigest": digest, "provenanceStatus": provenanceStatus}, "provenanceDigest", "provenanceStatus")
	receiptSchema := s["IntegrationDecision"].(object)
	receiptSchema["if"] = object{"properties": object{"definitionVersion": object{"const": 2}}}
	receiptSchema["then"] = object{"required": []string{"provenanceDigest", "provenanceStatus"}, "if": object{"properties": object{"action": enum("APPROVE")}}, "then": object{"properties": object{"provenanceStatus": enum("PASSED")}}}
	receiptSchema["else"] = object{"properties": object{"provenanceDigest": false, "provenanceStatus": false}}
	admissionStatus := enum("BLOCKED", "READY", "CANCELLED", "RETURNED", "MERGED", "PARTIAL", "EXPIRED", "CHANGED", "PROVENANCE_BLOCKED", "WAITING_EXTERNAL", "WAITING_REVIEW", "APPROVED")
	closed("IntegrationStage", object{"status": admissionStatus, "basisDigest": digest, "canSubmit": object{"type": "boolean"}, "last": ref("IntegrationDecision")}, "last")

	closed("AdmissionNode", object{"id": nodeID, "kind": object{"type": "string"}, "kindVersion": object{"const": 1},
		"needs":       object{"type": "array", "items": nodeID, "maxItems": 10, "uniqueItems": true},
		"itemOrdinal": object{"type": "integer", "minimum": 1, "maximum": 8}, "state": object{"type": "string"}}, "itemOrdinal")
	admissionNode := func(kind string, state object, min, max int, member bool) object {
		properties := object{"kind": object{"const": kind}, "state": state, "needs": object{"minItems": min, "maxItems": max}}
		variant := object{"properties": properties}
		if member {
			variant["required"] = []string{"itemOrdinal"}
		} else {
			properties["itemOrdinal"] = false
		}
		return variant
	}
	s["AdmissionNode"].(object)["oneOf"] = []any{
		admissionNode("REQUIREMENT_REVIEW", requirementState, 0, 0, false),
		admissionNode("RUN_RESULT", ref("PipelineRunState"), 0, 0, true),
		admissionNode("SOURCE_CHECK", integrationResult, 1, 1, true),
		admissionNode("SUBMISSION_GATE", enum("PASSED", "BLOCKED", "REVIEW_NEEDED", "PARTIAL", "MERGED"), 2, 9, false),
		admissionNode("EXECUTION_ORIGIN", enum("NOT_STARTED", "INVALIDATED", "EXPIRED", "LEGACY", "PASSED", "MISSING", "MISMATCH"), 1, 1, false),
		admissionNode("APPROVAL_GATE", enum("PASSED", "BLOCKED", "REVIEW_NEEDED", "PARTIAL", "MERGED", "WAITING_EXTERNAL", "WAITING_PROVENANCE"), 3, 10, false),
		admissionNode("HUMAN_ADMISSION", object{"oneOf": []any{admissionStatus, object{"const": "NOT_STARTED"}}}, 2, 2, false),
	}
	closed("AdmissionWorkflow", object{"definitionId": object{"const": "requirement-integration"}, "definitionVersion": object{"const": 2},
		"definitionDigest": digest, "nodes": list("AdmissionNode", 7, 21)})
	s["AdmissionWorkflow"].(object)["description"] = "Dependency graph of this assessment. Item ordinals start at one in items. The digest binds topology, not approval evidence. Passing a gate never grants an action."

	closed("PlannedRequirement", object{"id": ref("RequirementID"), "version": ref("RequirementVersion")})
	second := object{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
	planIDs := enum("PLAN_REVIEW", "PLAN_WINDOW", "PLAN_CHANGES")
	v1 := object{"const": 1}
	closed("CheckoutTask", object{
		"definitionDigest": digest,
		"id":               enum("CHECKOUT"), "version": v1, "provider": enum("MATRIX"), "input": enum("CHANGE"),
		"output": enum("SOURCE_SNAPSHOT"), "execution": enum("FETCH"), "network": enum("SOURCE_CONNECTION"),
		"modes":           object{"const": []string{devopsv1.CheckoutHead, devopsv1.CheckoutMergeCandidate}},
		"timeoutSeconds":  object{"const": devopsv1.CheckoutTimeoutSeconds},
		"requiredActions": object{"const": []string{"devops.pipeline.activate"}},
	})
	closed("CheckoutStep", object{"id": enum("CHECKOUT"), "version": v1, "mode": enum(devopsv1.CheckoutHead, devopsv1.CheckoutMergeCandidate)})
	closed("SourceTask", object{
		"definitionDigest": digest,
		"id":               enum("GO_TEST", "GO_VET"), "version": v1, "provider": enum("MATRIX"), "input": enum("SOURCE_SNAPSHOT"),
		"output": enum("TEST_RESULT", "VET_RESULT"), "execution": enum("FIXED_PIPELINE"), "network": enum("NONE"),
		"toolchainDigest": object{"const": devopsv1.Go126OfflineToolchainImageDigest}, "limits": ref("VerificationLimits"),
		"requiredActions": object{"const": []string{"devops.pipeline.activate"}},
	})
	closed("PlanTask", object{
		"definitionDigest": digest,
		"id":               planIDs, "version": v1, "provider": enum("MATRIX"), "input": enum("RELEASE_PLAN"),
		"output": enum("REQUIREMENT_BLOCKERS"), "execution": enum("READ_ONLY"), "network": enum("NONE"),
		"requiredActions": object{"const": []string{"devops.project.read", "devops.requirement.read"}},
	})
	s["OfficialTask"] = object{"oneOf": []any{ref("CheckoutTask"), ref("SourceTask"), ref("PlanTask")}}
	// Binding a task to a producer and selecting its parameters is separate
	// from the readiness dependencies in the compiled graph.
	closed("ResolvedCheckout", object{
		"task": ref("CheckoutTask"), "inputFrom": enum("RUN_CHANGE"),
		"parameters": object{"type": "object", "additionalProperties": false, "properties": object{"mode": enum(devopsv1.CheckoutHead, devopsv1.CheckoutMergeCandidate)}, "required": []string{"mode"}},
	})
	closed("ResolvedCheck", object{
		"task": ref("SourceTask"), "inputFrom": enum("CHECKOUT"), "parameters": object{"type": "object", "maxProperties": 0},
	})
	check := func(id, output string) object {
		return object{"allOf": []any{ref("ResolvedCheck"), object{"properties": object{"task": object{"properties": object{"id": enum(id), "output": enum(output)}}}}}}
	}
	resolved := object{"type": "array", "minItems": 3, "maxItems": 3, "prefixItems": []any{
		ref("ResolvedCheckout"), check("GO_TEST", "TEST_RESULT"), check("GO_VET", "VET_RESULT"),
	}}
	// Preview and execution share mandatory node keys and stable instance
	// IDs for independently parameterized copies of the reviewed script.
	slot := pattern("^script-[1-4]$")
	scriptID := enum(devopsv1.FileSizeTask().ID)
	fileSet := enum("ALL", "GO")
	fileKiB := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaxFileKiB}
	closed("FileSizeParameters", object{"scriptDigest": enum(devopsv1.FileSizeScriptDigest), "fileSet": fileSet, "maxFileKiB": fileKiB})
	closed("FileSizeScript", object{"availability": enum("EXECUTABLE"), "interpreter": enum("/bin/sh"), "scriptDigest": enum(devopsv1.FileSizeScriptDigest), "fileSets": object{"const": []string{"ALL", "GO"}}, "minKiB": object{"const": 1}, "maxKiB": object{"const": devopsv1.MaxFileKiB}})
	closed("ReviewedScriptTask", object{
		"id": scriptID, "version": v1, "provider": enum("MATRIX"), "input": enum("SOURCE_SNAPSHOT"),
		"output": enum("FILE_SIZE_RESULT"), "execution": enum("REVIEWED_SCRIPT"), "network": enum("NONE"),
		"definitionDigest": digest, "toolchainDigest": enum(devopsv1.Go126OfflineToolchainImageDigest), "limits": ref("VerificationLimits"),
		"requiredActions": object{"const": []string{"devops.pipeline.activate"}}, "script": ref("FileSizeScript"),
	})
	closed("ResolvedScript", object{"nodeId": slot, "task": ref("ReviewedScriptTask"), "inputFrom": enum("CHECKOUT"),
		"parameters": object{"type": "object", "additionalProperties": false, "properties": object{"fileSet": fileSet, "maxFileKiB": fileKiB}, "required": []string{"fileSet", "maxFileKiB"}}})
	scriptVersion := object{"type": "object", "additionalProperties": false, "properties": object{"id": scriptID, "version": v1}, "required": []string{"id", "version"}}
	maxChecks := devopsv1.MaxVerificationNodes
	fixedIDs := enum("GO_TEST", "GO_VET")
	s["VerificationNodeKey"] = object{"oneOf": []any{slot, fixedIDs}}
	key := ref("VerificationNodeKey")
	// The selector, the transient sample and every independent archived
	// chunk carry the same attempt and reusable-task identity.
	logNode := s["VerificationLogNode"].(object)
	logNode["properties"].(object)["nodeId"] = slot
	logNode["if"] = object{"properties": object{"task": scriptID}}
	logNode["then"] = object{"required": []string{"nodeId"}}
	logNode["else"] = object{"properties": object{"nodeId": false}}
	archived := s["PipelineRunLogChunk"].(object)
	archived["properties"].(object)["nodeId"] = slot
	archived["dependentRequired"] = object{"attempt": []string{"nodeSequence"}, "nodeSequence": []string{"attempt"}}
	archived["if"] = object{"properties": object{"step": object{"properties": object{"kind": scriptID}}}}
	archived["then"] = object{"required": []string{"nodeId", "attempt"}}
	archived["else"] = object{"properties": object{"nodeId": false}}
	var operations []any
	keys := []string{"GO_TEST", "GO_VET"}
	for i := 1; i <= devopsv1.MaxScriptNodes; i++ {
		keys = append(keys, fmt.Sprintf("script-%d", i))
	}
	for _, k := range []string{"GO_TEST", "GO_VET", "script-1"} {
		step, _ := devopsv1.VerificationStepForKey(k)
		operations = append(operations, object{"const": step})
	}
	s["VerificationStep"] = object{"oneOf": operations}

	needs := object{"type": "array", "maxItems": maxChecks - 1, "uniqueItems": true, "items": key}
	closed("RequiredCheck", object{"task": object{"allOf": []any{ref("TaskVersion"), object{"properties": object{"id": fixedIDs}}}}, "needs": needs})
	closed("ReviewedScriptNode", object{"task": scriptVersion, "needs": needs, "nodeId": slot, "script": ref("FileSizeParameters")})
	s["VerificationNode"] = object{"oneOf": []any{ref("RequiredCheck"), ref("ReviewedScriptNode")}}
	nodes := object{"type": "array", "minItems": 2, "maxItems": maxChecks, "items": ref("VerificationNode")}
	constraints := []any{object{"contains": object{"properties": object{"needs": object{"maxItems": 0}}}}}
	for _, task := range devopsv1.SourceTaskVersions() {
		constraints = append(constraints, object{"contains": object{"properties": object{"task": object{"properties": object{"id": enum(task.ID)}}}}, "minContains": 1, "maxContains": 1})
	}
	for i := 1; i <= devopsv1.MaxScriptNodes; i++ {
		constraints = append(constraints, object{"contains": object{"required": []string{"nodeId"}, "properties": object{"nodeId": enum(fmt.Sprintf("script-%d", i))}}, "minContains": 0, "maxContains": 1})
	}
	// An instance cannot depend on itself. A referenced script must be
	// present in this document. The compiler also rejects indirect cycles.
	for _, k := range keys {
		self := object{"required": []string{"nodeId"}, "properties": object{"nodeId": enum(k)}}
		if !devopsv1.ValidScriptNodeID(k) {
			self = object{"properties": object{"task": object{"properties": object{"id": enum(k)}}}}
		}
		refers := object{"properties": object{"needs": object{"contains": enum(k)}}}
		constraints = append(constraints, object{"items": object{"if": self, "then": object{"not": refers}}})
		if devopsv1.ValidScriptNodeID(k) {
			constraints = append(constraints, object{"if": object{"contains": refers}, "then": object{"contains": self}})
		}
	}
	nodes["allOf"] = constraints
	closed("VerificationGraph", object{"mergeCandidate": object{"type": "boolean"}, "nodes": nodes}, "mergeCandidate")
	previewWave := object{"type": "array", "minItems": 1, "maxItems": maxChecks, "uniqueItems": true, "items": key}
	resolved["maxItems"], resolved["items"] = maxChecks+1, ref("ResolvedScript")
	closed("ProjectVerificationPlan", object{"resolvedTasks": resolved, "checkout": ref("CheckoutStep"), "scope": ref("ResourceScope"), "projectId": id, "graph": ref("VerificationGraph"), "waves": object{"type": "array", "minItems": 1, "maxItems": maxChecks, "items": previewWave}, "planDigest": digest, "toolchainImageDigest": object{"const": devopsv1.Go126OfflineToolchainImageDigest}, "limits": ref("VerificationLimits")})
	preview := s["ProjectVerificationPlan"].(object)
	preview["if"] = object{"properties": object{"graph": object{"properties": object{"nodes": object{"minItems": 3}}}}}
	preview["then"] = object{"properties": object{"resolvedTasks": object{"minItems": 4}}}
	preview["else"] = object{"properties": object{"resolvedTasks": object{"maxItems": 3}}}
	closed("TaskCatalog", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("OfficialTask", 6, 6), "scriptTasks": list("ReviewedScriptTask", 1, 1)})
	s["TaskCatalog"].(object)["description"] = "Registered tasks and reviewed scripts. Pipeline activation requires separate authorization."
	teamID := pattern("^team-[0-9a-f]{32}$")
	teamRevision := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	teamExpected := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger - 1}
	minimum := object{"type": "integer", "minimum": 1, "maximum": 8}
	teamName := object{"type": "string", "minLength": 1, "maxLength": 64}
	closed("TeamTaskRef", object{"id": teamID, "version": teamRevision, "definitionDigest": digest})
	for name, states := range map[string]object{"TeamTaskVersion": enum("PENDING", "ACTIVE", "REJECTED", "REVOKED"), "ActiveTeamTask": enum("ACTIVE")} {
		closed(name, object{"id": teamID, "version": teamRevision, "definitionDigest": digest, "minimumPipelines": minimum, "author": id, "state": states})
	}
	closed("TeamTask", object{"scope": ref("ResourceScope"), "projectId": id, "id": teamID, "name": teamName, "revision": teamRevision,
		"latest": ref("TeamTaskVersion"), "active": ref("ActiveTeamTask"), "action": enum("SUBMIT", "APPROVE", "REJECT", "REVOKE"), "actor": id, "reason": reason, "recordedAt": stamp}, "active")
	s["TeamTask"].(object)["description"] = "Read-only RELEASE_PLAN to REQUIREMENT_BLOCKERS. Each requirement must reference at least minimumPipelines distinct pipelines. No external code, inputs or network. A pending or rejected latest version does not replace active."
	closed("TeamTaskList", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("TeamTask", 0, 16)})
	s["TeamTaskRead"] = object{"oneOf": []any{ref("TeamTaskList"), ref("TeamTask")}}
	closed("CreateTeamTask", object{"action": enum("SUBMIT"), "expectedRevision": object{"type": "integer", "const": 0}, "name": teamName, "minimumPipelines": minimum, "reason": reason})
	closed("ReviseTeamTask", object{"action": enum("SUBMIT"), "expectedRevision": teamExpected, "id": teamID, "minimumPipelines": minimum, "reason": reason})
	closed("DecideTeamTask", object{"action": enum("APPROVE", "REJECT", "REVOKE"), "expectedRevision": teamExpected, "id": teamID, "definitionDigest": digest, "reason": reason})
	s["TeamTaskCommand"] = object{"oneOf": []any{ref("CreateTeamTask"), ref("ReviseTeamTask"), ref("DecideTeamTask")}}
	closed("PlanTaskVersion", object{"id": planIDs, "version": v1})
	selected := list("PlanTaskVersion", 0, 3)
	selected["uniqueItems"] = true
	utc := object{"type": "string", "format": "date-time", "pattern": "^[2-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
	closed("PlanCheckRequest", object{"release": release, "opensAt": utc, "closesAt": utc, "tasks": selected, "teamTasks": list("TeamTaskRef", 1, 4)}, "teamTasks")
	s["PlanCheckRequest"].(object)["anyOf"] = []any{object{"properties": object{"tasks": list("PlanTaskVersion", 1, 3)}}, object{"required": []string{"teamTasks"}}}
	failed := list("RequirementID", 0, 20)
	failed["uniqueItems"] = true
	closed("OfficialPlanResult", object{"id": planIDs, "version": v1, "status": enum("PASSED", "BLOCKED"), "failedIds": failed})
	closed("TeamPlanResult", object{"id": teamID, "version": teamRevision, "definitionDigest": digest, "status": enum("PASSED", "BLOCKED"), "failedIds": failed})
	closed("ReleasePlanCheck", object{"nodeId": nodeID, "id": teamID, "version": teamRevision, "definitionDigest": digest, "name": teamName, "minimumPipelines": minimum, "inputDigest": digest, "status": enum("PASSED", "BLOCKED"), "failedIds": failed})
	s["ReleasePlanCheck"].(object)["if"] = object{"properties": object{"status": enum("PASSED")}}
	s["ReleasePlanCheck"].(object)["then"] = object{"properties": object{"failedIds": object{"maxItems": 0}}}
	s["ReleasePlanCheck"].(object)["else"] = object{"properties": object{"failedIds": object{"minItems": 1}}}
	s["PlanTaskResult"] = object{"oneOf": []any{ref("OfficialPlanResult"), ref("TeamPlanResult")}}
	closed("PlanCheckResult", object{
		"scope": ref("ResourceScope"), "projectId": id, "release": release, "opensAt": utc, "closesAt": utc,
		"policy": ref("PlanPolicy"), "status": enum("PASSED", "BLOCKED", "EMPTY", "LIMIT"),
		"requirements": list("PlannedRequirement", 0, 20), "checks": list("PlanTaskResult", 0, 7), "inputDigest": digest,
	}, "inputDigest")
	result := s["PlanCheckResult"].(object)
	result["if"] = object{"properties": object{"status": enum("EMPTY", "LIMIT")}}
	result["then"] = object{"properties": object{"inputDigest": false, "requirements": list("PlannedRequirement", 0, 0), "checks": list("PlanTaskResult", 0, 0)}}
	result["else"] = object{"required": []string{"inputDigest"}, "properties": object{"requirements": list("PlannedRequirement", 1, 20), "checks": list("PlanTaskResult", 1, 7)}}
	result["description"] = "The digest covers the active tenant-scoped project policy, exact release and UTC window, all current requirement IDs and immutable revisions ordered by ID, and selected task IDs and versions in order. A failed ID identifies one of those revisions."
	closed("ReleasePlan", object{"release": release, "opensAt": second, "closesAt": second, "requirements": list("PlannedRequirement", 1, 20)})
	s["ReleasePlan"].(object)["description"] = "Every current requirement for this project release, ordered by ID. All must be reviewed, scheduled in the half-open UTC window of at most 24 hours and cover exactly the verified inputs."
	risk := enum("LOW", "MEDIUM", "HIGH")
	changes := list("RequirementChange", 0, 8)
	decision := enum("APPROVE", "RETURN", "DEFER", "REPORT_DEFECT")
	save := object{"title": title, "release": release, "plannedAt": stamp, "criteria": notes, "design": notes, "risk": risk, "changes": changes, "action": enum("SAVE"), "expectedVersion": n}
	jiraID := pattern("^[1-9][0-9]{0,18}$")
	jiraKey := pattern("^[A-Z][A-Z0-9_]{0,31}-[1-9][0-9]{0,18}$")
	flag := object{"type": "boolean"}
	str := object{"type": "string"}
	closed("JiraRevision", object{"connection": digest, "grant": digest, "projectId": jiraID, "id": jiraID, "key": jiraKey, "statusId": jiraID, "status": str, "updatedAt": stamp, "digest": digest})
	closed("JiraIssue", object{"revision": ref("JiraRevision"), "summary": str, "description": str})
	closed("JiraTransition", object{"id": jiraID, "name": str, "targetId": jiraID, "target": str, "requiresInput": flag})
	closed("JiraAccount", object{"baseUrl": str, "onlyIssue": jiraKey, "connection": digest, "projectKey": str, "projectId": jiraID, "team": flag, "allowsTransition": flag, "managed": flag, "version": n, "status": enum("UNLINKED", "CONNECTED", "PENDING", "PAUSED", "INVALID"), "key": str, "display": str, "state": str, "redirectUri": str, "authorizeUrl": str}, "onlyIssue", "key", "display", "state", "redirectUri", "authorizeUrl")
	closed("JiraAccountView", object{"scope": ref("ResourceScope"), "projectId": id, "account": ref("JiraAccount")})
	closed("JiraIssueView", object{"scope": ref("ResourceScope"), "projectId": id, "issue": ref("JiraIssue"), "transitions": list("JiraTransition", 1, 128)}, "transitions")
	s["JiraView"] = object{"oneOf": []any{ref("JiraAccountView"), ref("JiraIssueView")}}
	closed("GetJiraAccount", object{"action": enum("STATUS"), "team": flag}, "team")
	closed("GetJiraIssue", object{"action": enum("ISSUE"), "issueKey": jiraKey, "team": flag}, "team")
	closed("LinkJiraAccount", object{"action": enum("AUTHORIZE", "DISCONNECT"), "expectedVersion": n, "team": flag}, "team")
	closed("ManageJiraConnection", object{"action": enum("PAUSE", "RESUME", "ENABLE"), "expectedVersion": n, "team": object{"const": true}})
	closed("ExchangeJiraCode", object{"action": enum("EXCHANGE"), "expectedVersion": n, "state": pattern("^[a-f0-9]{64}$"), "code": object{"type": "string", "writeOnly": true, "minLength": 6, "maxLength": 2048}, "team": flag}, "team")
	s["JiraCommand"] = object{"oneOf": []any{ref("GetJiraAccount"), ref("GetJiraIssue"), ref("LinkJiraAccount"), ref("ManageJiraConnection"), ref("ExchangeJiraCode")}}
	save["jira"] = ref("JiraRevision")
	closed("SaveRequirement", save, "jira")
	closed("DecideRequirement", object{"action": decision, "expectedVersion": ref("RequirementVersion"), "reason": decisionReason})
	closed("AcceptRequirement", object{"action": enum("ACCEPT"), "expectedVersion": ref("RequirementVersion"), "reason": decisionReason, "deliveryDigest": digest, "taskDigest": digest}, "taskDigest")
	s["AcceptRequirement"].(object)["description"] = "Review the current signed deployments first. Submit the observed delivery digest and, for tracked work, the observed task digest. A changed observation requires a fresh decision."
	s["RequirementCommand"] = object{"oneOf": []any{ref("SaveRequirement"), ref("DecideRequirement"), ref("AcceptRequirement")}, "description": "Use UTC for plannedAt. Text must be trimmed and contain no control characters except internal LF in design and criteria. Bind at most one exact run per pipeline."}
	summary := object{"id": ref("RequirementID"), "title": title, "release": release, "plannedAt": stamp, "version": ref("RequirementVersion"), "updatedAt": stamp, "state": requirementState}
	s["DutyChannel"] = enum("NORMAL", "HOTFIX")
	lane := ref("DutyChannel")
	rev := ref("RequirementVersion")
	closed("RequestDuty", object{"action": enum("REQUEST"), "release": release, "channel": lane, "expectedVersion": n, "reason": reason, "basisDigest": digest, "expiresAt": second})
	closed("ConfirmDuty", object{"action": enum("ASSIGN", "ACCEPT"), "release": release, "channel": lane, "expectedVersion": rev, "reason": reason, "basisDigest": digest})
	closed("CloseDuty", object{"action": enum("WITHDRAW", "CANCEL", "END"), "release": release, "channel": lane, "expectedVersion": rev, "reason": reason})
	s["DutyCommand"] = object{"oneOf": []any{ref("RequestDuty"), ref("ConfirmDuty"), ref("CloseDuty")}}
	closed("DutyTerm", object{"user": id, "assignedBy": id, "requestVersion": rev, "basisDigest": digest, "expiresAt": second}, "assignedBy")
	closed("DutyMember", object{"id": ref("RequirementID"), "version": rev, "title": title, "state": summary["state"]})
	closed("DutyDecision", object{"scope": ref("ResourceScope"), "projectId": id, "release": release, "channel": lane, "version": rev,
		"actor": id, "action": enum("REQUEST", "ASSIGN", "ACCEPT", "WITHDRAW", "CANCEL", "END"), "reason": reason, "recordedAt": stamp,
		"active": ref("DutyTerm"), "pending": ref("DutyTerm")}, "active", "pending")
	closed("DutyView", object{"scope": ref("ResourceScope"), "projectId": id, "release": release, "channel": lane, "version": n, "observedAt": stamp,
		"coverage": enum("CURRENT", "EMPTY", "LIMIT"), "members": list("DutyMember", 0, 20), "basisDigest": digest,
		"activeStatus": enum("VACANT", "ACTIVE", "CHANGED", "EXPIRED"), "pendingStatus": enum("NONE", "REQUESTED", "ASSIGNED", "CHANGED", "EXPIRED"),
		"decision": ref("DutyDecision"), "actors": list("ReleaseActor", 1, 4)}, "decision", "basisDigest", "actors")
	closed("IntegrationMember", object{"id": ref("RequirementID"), "version": ref("RequirementVersion"), "title": title, "state": summary["state"],
		"runIds":    object{"type": "array", "minItems": 0, "maxItems": 8, "uniqueItems": true, "items": run},
		"admission": admissionStatus, "basisDigest": digest, "decisionVersion": ref("RequirementVersion")}, "admission", "basisDigest", "decisionVersion")
	closed("CompetingChanges", object{"firstRunId": run, "secondRunId": run})
	closed("JointCommand", object{"release": release, "digest": digest, "hostRunId": run, "expectedAttempt": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger - 1, "description": "Zero for a new manifest. For a retry supply the last terminal attempt."}})
	closed("JointCheck", object{"hostRunId": run, "digest": digest, "attempt": ref("RequirementVersion"), "status": enum("QUEUED", "RUNNING", "PASSED", "FAILED", "UNAVAILABLE", "UNSUPPORTED"),
		"requestedAt": stamp, "completedAt": stamp, "archiveDigest": digest, "receiptDigest": digest, "test": enum("PASSED", "FAILED"), "vet": enum("PASSED", "FAILED", "NOT_RUN")},
		"completedAt", "archiveDigest", "receiptDigest", "test", "vet")
	closed("MergeComparison", object{"runId": run, "status": enum("BLOCKED", "REMAINING", "MATCHED", "UNVERIFIED", "DIFFERENT", "MOVED"), "archiveDigest": digest}, "archiveDigest")
	closed("ReleaseReconciliation", object{"status": enum("BLOCKED", "MATCHED", "REMAINING"), "reason": enum("SOURCE", "ADMISSION", "JOINT"), "items": list("MergeComparison", 1, 8), "prior": ref("JointCheck")}, "reason", "prior")
	closed("ReleaseIntegration", object{"scope": ref("ResourceScope"), "projectId": id, "release": release, "policy": ref("PlanPolicy"), "observedAt": stamp,
		"status": enum("EMPTY", "LIMIT", "READY", "BLOCKED", "PARTIAL", "MERGED"), "members": list("IntegrationMember", 0, 20), "items": list("IntegrationItem", 0, 8), "conflicts": list("CompetingChanges", 0, 28), "digest": digest, "joint": ref("JointCheck"), "reconciliation": ref("ReleaseReconciliation")}, "digest", "joint", "reconciliation")
	closed("SealCommand", object{"release": release, "channel": lane, "expectedVersion": n, "dutyVersion": rev, "reportDigest": digest, "jointReceiptDigest": object{"type": "string", "pattern": "^(sha256:[a-f0-9]{64})?$"}, "reason": reason})
	closed("EmptyBaseline", object{"scope": ref("ResourceScope"), "projectId": id, "release": release, "channel": lane, "version": object{"type": "integer", "const": 0}})
	closed("SourceBaseline", object{"scope": ref("ResourceScope"), "projectId": id, "release": release, "channel": lane, "version": rev, "dutyVersion": rev, "digest": digest, "previousDigest": digest, "actor": id, "reason": reason, "report": ref("ReleaseIntegration"), "sourceConnectionIds": object{"type": "array", "minItems": 1, "maxItems": 8, "items": id}}, "previousDigest")
	s["SourceBaseline"].(object)["allOf"] = []any{
		object{"if": object{"properties": object{"version": object{"minimum": 2}}}, "then": object{"required": []string{"previousDigest"}}, "else": object{"properties": object{"previousDigest": false}}},
		object{"properties": object{"report": object{"required": []string{"digest", "reconciliation"}, "properties": object{"status": enum("MERGED"), "members": object{"minItems": 1}, "items": object{"minItems": 1}, "reconciliation": object{"properties": object{"status": enum("MATCHED")}}}}}},
	}
	s["BaselineView"] = object{"oneOf": []any{ref("EmptyBaseline"), ref("SourceBaseline")}}
	closed("RequirementTaskGate", object{"requirementVersion": rev, "status": enum("BLOCKED", "STALE", "READY"), "digest": digest, "total": n, "merged": n, "untested": n, "pending": n, "returned": n, "passed": n, "openDefects": n})
	closed("RequirementDeploymentReceipt", object{"runId": run, "operationId": id, "version": rev, "manifestDigest": digest})
	closed("RequirementDeployment", object{"pipelineId": id, "runId": run, "inputDigest": digest, "status": enum("PENDING", "SUPERSEDED", "FAILED", "ROLLBACK_PENDING", "ROLLED_BACK", "ROLLBACK_FAILED", "UNVERIFIED", "DEPLOYED"), "receipt": ref("RequirementDeploymentReceipt")}, "receipt")
	entry := s["RequirementDeployment"].(object)
	entry["if"] = object{"properties": object{"status": enum("DEPLOYED")}}
	entry["then"] = object{"required": []string{"receipt"}}
	entry["else"] = object{"properties": object{"receipt": false}}
	closed("RequirementDelivery", object{"requirementVersion": rev, "status": enum("READY", "BLOCKED", "ACCEPTED"), "items": list("RequirementDeployment", 1, 8), "digest": digest}, "digest")
	deliveryView := s["RequirementDelivery"].(object)
	deliveryView["description"] = "Current reviewed inputs in saved order, or the immutable snapshot taken at acceptance. A blocked check carries no digest. Historical reviews never include live status."
	deliveryView["if"] = object{"properties": object{"status": enum("BLOCKED")}}
	blocked := object{"properties": object{"status": object{"not": enum("DEPLOYED")}}}
	deliveryView["then"] = object{"properties": object{"digest": false, "items": object{"contains": blocked}}}
	deliveryView["else"] = object{"required": []string{"digest"}, "properties": object{"items": object{"not": object{"contains": blocked}}}}
	summary["taskStartVersion"] = rev
	closed("RequirementSummary", summary, "taskStartVersion")
	s["ReleaseCursor"] = pattern("^[A-Za-z0-9_-]{2,342}[.][0-9a-f]{64}$")
	closed("ReleaseSchedule", object{"release": release, "firstPlannedAt": stamp, "lastPlannedAt": stamp, "total": rev, "reviewed": n, "accepted": n})
	closed("ReleaseSchedules", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("ReleaseSchedule", 0, 20), "nextAfter": ref("ReleaseCursor")}, "nextAfter")
	closed("PlannedBatch", object{"version": rev, "state": enum("WAITING_APPROVAL", "BLOCKED", "CANCELLED", "APPROVED", "REJECTED", "RELEASING"), "recordedAt": stamp, "archived": flag, "matches": flag, "digest": digest, "approvedBy": id, "plan": ref("ReleasePlan")}, "approvedBy")
	progressMember := object{"changes": changes, "taskGate": ref("RequirementTaskGate"), "deliveryCheck": ref("RequirementDelivery")}
	for k, v := range summary {
		progressMember[k] = v
	}
	closed("ReleaseProgressMember", progressMember, "taskStartVersion", "taskGate", "deliveryCheck")
	closed("ReleaseProgress", object{"scope": ref("ResourceScope"), "projectId": id, "release": release, "observedAt": stamp, "status": enum("EMPTY", "LIMIT", "IN_PROGRESS", "READY", "CONFLICT", "ACCEPTED"), "members": list("ReleaseProgressMember", 0, 20), "batch": ref("PlannedBatch"), "acceptanceDigest": digest}, "batch", "acceptanceDigest")
	progress := s["ReleaseProgress"].(object)
	progress["description"] = "Business acceptance is computed over the current ordered heads and their original receipts. An archived batch is the last recorded decision, never proof of deployment."
	progress["allOf"] = []any{
		object{"if": object{"properties": object{"status": enum("EMPTY", "LIMIT")}}, "then": object{"properties": object{"members": list("ReleaseProgressMember", 0, 0), "batch": false}}, "else": object{"properties": object{"members": list("ReleaseProgressMember", 1, 20)}}},
		object{"if": object{"properties": object{"status": enum("ACCEPTED")}}, "then": object{"required": []string{"acceptanceDigest"}, "properties": object{"members": object{"items": object{"required": []string{"deliveryCheck"}, "properties": object{"state": enum("ACCEPTED"), "deliveryCheck": object{"properties": object{"status": enum("ACCEPTED")}}}}}}}, "else": object{"properties": object{"acceptanceDigest": false}}},
	}
	closed("RequirementPage", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("RequirementSummary", 0, 20), "nextAfter": ref("RequirementCursor")}, "nextAfter")
	requirement := object{"scope": ref("ResourceScope"), "projectId": id, "owner": id, "actor": id, "action": enum("SAVE", "APPROVE", "RETURN", "DEFER", "ACCEPT", "REPORT_DEFECT"), "reason": decisionReason, "criteria": notes, "design": notes, "risk": risk, "changes": changes, "actors": list("ReleaseActor", 1, 2)}
	for key, field := range summary {
		requirement[key] = field
	}
	requirement["jira"] = ref("JiraRevision")
	requirement["taskGate"] = ref("RequirementTaskGate")
	requirement["deliveryCheck"] = ref("RequirementDelivery")
	closed("RequirementView", requirement, "actors", "reason", "jira", "taskStartVersion", "taskGate", "deliveryCheck")
	rv := s["RequirementView"].(object)
	rv["if"] = object{"properties": object{"state": enum("ACCEPTED")}}
	rv["then"] = object{"required": []string{"deliveryCheck"}, "properties": object{"deliveryCheck": object{"properties": object{"status": enum("ACCEPTED")}}}}
	rv["else"] = object{"properties": object{"deliveryCheck": object{"properties": object{"status": enum("READY", "BLOCKED")}}}}
	s["SoftwareReleaseTag"] = object{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "not": pattern("[.][.]|[.]$"), "description": "Case-sensitive distribution label scoped to one project pipeline. Does not create a Git or OCI tag."}
	s["SoftwareReleaseCursor"] = pattern("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}[.][a-f0-9]{64}$")
	positive := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	closed("SaveSoftwareRelease", object{"action": enum("SAVE"), "expectedVersion": n, "prerelease": object{"type": "boolean"}, "title": title, "notes": notes, "runId": run, "inputDigest": digest, "manifestDigest": digest})
	closed("PublishSoftwareRelease", object{"action": enum("PUBLISH"), "expectedVersion": positive, "manifestDigest": digest})
	s["SoftwareReleaseCommand"] = object{"oneOf": []any{ref("SaveSoftwareRelease"), ref("PublishSoftwareRelease")}}
	distribution := object{"tag": ref("SoftwareReleaseTag"), "title": title, "prerelease": object{"type": "boolean"}, "version": positive, "state": enum("DRAFT", "PUBLISHED"), "updatedAt": stamp, "manifestDigest": digest}
	closed("SoftwareReleaseSummary", distribution)
	closed("SoftwareReleasePage", object{"scope": ref("ResourceScope"), "projectId": id, "pipelineId": id, "items": list("SoftwareReleaseSummary", 0, 20), "nextAfter": ref("SoftwareReleaseCursor")}, "nextAfter")
	software := object{"scope": ref("ResourceScope"), "projectId": id, "pipelineId": id, "notes": notes, "runId": run, "inputDigest": digest,
		"artifactId": pattern("^artifact-[a-f0-9]{64}$"), "mergeCommit": commit, "repository": pattern("^team/[a-z0-9]+([._-][a-z0-9]+)*$"), "inventoryStatus": enum("MISSING", "VERIFIED"),
		"author": id, "actor": id, "actors": list("ReleaseActor", 1, 2)}
	for k, v := range distribution {
		software[k] = v
	}
	closed("SoftwareReleaseView", software, "actors")
	closed("ReleaseActor", object{"id": id, "username": object{"type": "string", "pattern": "^[a-z][a-z0-9._-]{2,63}$"}})
	closed("ReleaseInventoryItem", object{"pipelineId": id, "runId": run, "manifestDigest": digest, "signatureDigest": digest, "status": enum("PASSED", "BLOCKED"), "reason": enum("VERIFIED", "NO_INVENTORY", "LOCAL_REPLACEMENT"), "localReplacements": object{"type": "integer", "minimum": 0, "maximum": 256}}, "localReplacements")
	s["ReleaseInventoryItem"].(object)["oneOf"] = []any{
		object{"properties": object{"reason": enum("NO_INVENTORY"), "status": enum("BLOCKED"), "localReplacements": false}},
		object{"properties": object{"reason": enum("LOCAL_REPLACEMENT"), "status": enum("BLOCKED"), "localReplacements": object{"minimum": 1}}, "required": []string{"localReplacements"}},
		object{"properties": object{"reason": enum("VERIFIED"), "status": enum("PASSED")}, "required": []string{"localReplacements"}},
	}
	closed("ReleaseInventoryCheck", object{"nodeId": nodeID, "policy": inventoryPolicy, "status": enum("PASSED", "BLOCKED"), "items": list("ReleaseInventoryItem", 2, 8)})
	s["ReleaseInventoryCheck"].(object)["description"] = "Frozen candidate order. signatureDigest is SHA-256 of the verified PUBLISHED signature bytes. Only absent inventories omit the local replacement count. This gate does not assess vulnerabilities or licenses."
	closed("ReleaseView", object{"projectId": id, "version": n, "state": enum("EMPTY", "DRAFT", "ARMED", "WAITING_APPROVAL", "APPROVED", "BLOCKED", "REJECTED", "EXPIRED", "RELEASING", "SUCCEEDED", "FAILED", "CANCELLED"), "graph": ref("ReleaseGraph"), "template": ref("ReleaseTemplateOrigin"), "author": id, "activatedBy": id, "startedBy": id, "approvedBy": id, "actors": list("ReleaseActor", 1, 4), "reason": reason, "digest": digest, "expiresAt": stamp, "candidates": list("ReleaseCandidate", 0, 17), "steps": list("ReleaseStep", 0, 17), "planPolicy": ref("PlanPolicy"), "plan": ref("ReleasePlan"), "planStatus": enum("UPCOMING", "OPEN", "EXPIRED", "CHANGED", "COMPLETED"), "planChecks": list("ReleasePlanCheck", 1, 4), "inventoryCheck": ref("ReleaseInventoryCheck")}, "template", "inventoryCheck", "planChecks", "planPolicy", "plan", "planStatus", "graph", "author", "activatedBy", "startedBy", "approvedBy", "actors", "reason", "digest", "expiresAt")
	s["ReleaseView"].(object)["dependentRequired"] = object{"template": []string{"graph"}, "planChecks": []string{"graph", "digest", "plan", "planPolicy"}, "inventoryCheck": []string{"graph", "digest"}}
	view := s["ReleaseView"].(object)
	view["if"] = object{"required": []string{"digest", "graph"}, "properties": object{"graph": object{"properties": object{"nodes": object{"contains": inventoryNode}}}}}
	view["then"] = object{"required": []string{"inventoryCheck"}}
	view["else"] = object{"properties": object{"inventoryCheck": false}}
	closed("ProjectChange", object{
		"pipelineId": id, "repositoryBindingId": id, "inputDigest": digest, "runId": run, "changeNumber": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger},
		"headCommit": pattern("^([a-f0-9]{40}|[a-f0-9]{64})$"), "revisionDigest": digest, "checkState": ref("PipelineRunState"), "startedAt": stamp, "updatedAt": stamp, "replayOfRunId": run,
	}, "replayOfRunId")
	closed("ProjectChangePage", object{"scope": ref("ResourceScope"), "projectId": id, "items": list("ProjectChange", 0, 20), "changeNumber": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}, "bindingDigest": digest, "nextAfter": projectCursor()}, "changeNumber", "bindingDigest", "nextAfter")
	modulePath := object{"type": "string", "maxLength": 256, "pattern": "^[a-zA-Z0-9_~-][a-zA-Z0-9_~.-]*(/[a-zA-Z0-9_~-][a-zA-Z0-9_~.-]*)*$"}
	versionText := object{"type": "string", "maxLength": 96, "pattern": "^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(-[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)*)?([+]incompatible)?$"}
	closed("GoModuleVersion", object{"path": modulePath, "version": versionText})
	closed("GoLinkedModule", object{"path": modulePath, "version": versionText, "local": object{"const": true}, "replacement": ref("GoModuleVersion")}, "local", "replacement")
	s["GoLinkedModule"].(object)["not"] = object{"required": []string{"local", "replacement"}}
	closed("GoInventory", object{"module": modulePath, "goVersion": pattern("^go1[.]26[.](0|[1-9][0-9]{0,3})$"), "binaryDigest": digest, "modules": list("GoLinkedModule", 0, 256)})
	s["GoInventory"].(object)["description"] = "Sorted unique linked module paths. Local replacement paths are omitted. Canonical inventory is limited to 64 KiB."
	micros := object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger}
	timestamps := object{"completedAt": []string{"elapsedUs"}, "elapsedUs": []string{"completedAt"}}
	// Keep catalog order, including for a vet-first graph.
	receiptOptions := []any{}
	for _, waves := range [][][]string{nil, {{"GO_TEST", "GO_VET"}}, {{"GO_TEST"}, {"GO_VET"}}, {{"GO_VET"}, {"GO_TEST"}}} {
		outcomes := []string{"PASSED", "FAILED", "CANCELLED", "NOT_RUN"}
		for _, outcome := range outcomes[:3] {
			for _, test := range outcomes {
				for _, vet := range outcomes {
					option := object{"conclusion": outcome, "steps": []any{
						object{"ordinal": 1, "kind": devopsv1.VerificationStepGoTest, "conclusion": test},
						object{"ordinal": 2, "kind": devopsv1.VerificationStepGoVet, "conclusion": vet},
					}}
					if waves != nil {
						if !devopsv1.ValidGraphStepResults(waves, outcome, test, vet) {
							continue
						}
						option["waves"] = waves
					} else if !devopsv1.ValidFixedStepResults(outcome, test, vet) {
						continue
					}
					receiptOptions = append(receiptOptions, option)
				}
			}
		}
	}
	stepState := enum("PASSED", "FAILED", "NOT_RUN")
	checked := func(kind devopsv1.VerificationStepKind, ordinal int) object {
		fields := object{"ordinal": object{"const": ordinal}, "kind": enum(string(kind)), "conclusion": stepState}
		required := []string{"ordinal", "kind", "conclusion"}
		if kind == devopsv1.SourceFileSize {
			fields["nodeId"] = slot
			required = append(required, "nodeId")
		}
		return object{"type": "object", "additionalProperties": false, "properties": fields, "required": required}
	}
	closed("ScriptVerification", object{
		"waves":      object{"type": "array", "minItems": 1, "maxItems": maxChecks, "items": previewWave},
		"conclusion": enum("PASSED", "FAILED"),
		"steps": object{"type": "array", "minItems": 3, "maxItems": maxChecks,
			"prefixItems": []any{checked(devopsv1.VerificationStepGoTest, 1), checked(devopsv1.VerificationStepGoVet, 2)},
			"items":       checked(devopsv1.SourceFileSize, 4)},
	})
	s["CheckVerification"] = object{"oneOf": []any{object{"enum": receiptOptions}, ref("ScriptVerification")},
		"description": "Settled outcomes by instance key. NOT_RUN requires an unmet direct predecessor in the admitted graph. Waves record readiness, not observed overlap."}
	closed("CheckSourceSnapshot", object{
		"headCommit": objectID, "trustedBaseCommit": objectID, "mergeBase": objectID, "archiveDigest": digest,
		"archiveBytes":  object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumSourceArchiveBytes},
		"expandedBytes": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumSourceExpandedBytes},
		"pathCount":     object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumSourcePathCount},
	}, "mergeBase")
	closed("CheckNodeTiming", object{"reservedAt": stamp, "settledAt": stamp, "elapsedUs": micros}, "settledAt", "elapsedUs")
	nodeTiming := s["CheckNodeTiming"].(object)
	nodeTiming["dependentRequired"] = object{"settledAt": []string{"elapsedUs"}, "elapsedUs": []string{"settledAt"}}
	nodeTiming["description"] = "Database time at first reservation and at first accepted terminal observation, in UTC. Includes waits. A pending reservation has no measured duration."
	times, states, receiptKinds := object{}, object{}, object{}
	closed("CheckNodeReceipt", object{
		"task": ref("TaskVersion"), "nodeId": slot, "planDigest": digest, "toolchainImageDigest": digest,
		"sourceArchiveDigest": digest, "contentDigest": digest,
	}, "nodeId")
	for _, k := range keys {
		times[k] = ref("CheckNodeTiming")
		states[k] = enum("RESERVED", "PASSED", "FAILED", "CANCELLED")
		step, _ := devopsv1.VerificationStepForKey(k)
		binding := object{"properties": object{"task": object{"properties": object{"id": enum(string(step.Kind))}}, "nodeId": false}}
		if step.Kind == devopsv1.SourceFileSize {
			binding["required"] = []string{"nodeId"}
			binding["properties"].(object)["nodeId"] = enum(k)
		}
		receiptKinds[k] = object{"allOf": []any{ref("CheckNodeReceipt"), binding}}
	}
	nodeTimings := object{"type": "object", "minProperties": 1, "additionalProperties": false, "properties": times}
	nodeReceipts := object{"type": "object", "minProperties": 1, "additionalProperties": false, "properties": receiptKinds,
		"description": "Only passed or failed observations of this attempt, keyed by instance. No runner, lease or signature material."}
	closed("CheckExecution", object{"revision": positive, "revisionDigest": digest, "checkout": ref("CheckoutStep"), "graph": ref("VerificationGraph")})
	s["CheckExecution"].(object)["description"] = "Exact admitted verification graph. Requires an immutable revision with explicit dependencies. A fixed job has no execution graph."
	nodeStates := object{"type": "object", "minProperties": 1, "additionalProperties": false,
		"properties":  states,
		"description": "Durable reservations and accepted observations for this attempt. A single node outcome does not settle the check."}
	closed("CheckTaskTiming", object{
		"stage": enum("FETCH", "VERIFY", "REPORT"), "attempt": object{"type": "integer", "minimum": 1, "maximum": 100},
		"startedAt": stamp, "completedAt": stamp, "elapsedUs": micros, "reclaimed": b, "verification": ref("CheckVerification"),
		"checkout": ref("CheckoutStep"), "snapshot": ref("CheckSourceSnapshot"), "nodeTimings": nodeTimings,
		"nodeStates": nodeStates, "nodeReceipts": nodeReceipts, "reportConfirmed": object{"const": true},
	}, "completedAt", "elapsedUs", "verification", "checkout", "snapshot", "nodeTimings", "nodeStates", "nodeReceipts", "reportConfirmed")
	taskTiming := s["CheckTaskTiming"].(object)
	taskTiming["dependentRequired"] = timestamps
	taskTiming["if"] = object{"required": []string{"verification"}}
	taskTiming["then"] = object{"properties": object{"stage": object{"const": "VERIFY"}}, "required": []string{"completedAt"}}
	taskTiming["allOf"] = []any{object{
		"if":   object{"required": []string{"reportConfirmed"}},
		"then": object{"properties": object{"stage": enum("REPORT")}, "required": []string{"completedAt"}},
	}, object{
		"if":   object{"anyOf": []any{object{"required": []string{"nodeTimings"}}, object{"required": []string{"nodeStates"}}}},
		"then": object{"properties": object{"stage": enum("VERIFY"), "verification": object{"required": []string{"waves"}}}},
	}, object{
		"if": object{"anyOf": []any{object{"required": []string{"snapshot"}}, object{"required": []string{"checkout"}}}},
		"then": object{"properties": object{"stage": enum("FETCH")}, "required": []string{"completedAt", "checkout", "snapshot"},
			"if":   object{"properties": object{"checkout": object{"properties": object{"mode": enum(devopsv1.CheckoutMergeCandidate)}}}},
			"then": object{"properties": object{"snapshot": object{"required": []string{"mergeBase"}}}},
			"else": object{"properties": object{"snapshot": object{"not": object{"required": []string{"mergeBase"}}}}},
		},
	}}
	for _, k := range keys {
		present := object{"required": []string{"nodeReceipts"}, "properties": object{"nodeReceipts": object{"required": []string{k}}}}
		terminal := object{"required": []string{k}, "properties": object{k: enum("PASSED", "FAILED")}}
		taskTiming["allOf"] = append(taskTiming["allOf"].([]any), object{
			"if": present, "then": object{"required": []string{"nodeStates"}, "properties": object{"nodeStates": terminal}},
		})
	}
	taskTiming["description"] = "One command per stage and attempt. A reclaimed command retains its original start and includes any recovery delay."
	closed("ChangeTiming", object{
		"scope": ref("ResourceScope"), "projectId": id, "pipelineId": id, "runId": run, "inputDigest": digest,
		"checkState": ref("PipelineRunState"), "startedAt": stamp, "completedAt": stamp, "elapsedUs": micros,
		"firstClaimUs": micros, "taskUs": micros, "gapUs": micros,
		"coverage": enum("COMPLETE", "PARTIAL", "MISSING", "OPEN"), "tasks": list("CheckTaskTiming", 0, 300),
		"execution":       ref("CheckExecution"),
		"sourceDirectory": object{"type": "string", "pattern": devopsv1.SourceDirectoryPattern, "maxLength": devopsv1.MaxSourceDirectoryLength},
	}, "completedAt", "elapsedUs", "firstClaimUs", "taskUs", "gapUs", "execution", "sourceDirectory")
	timing := s["ChangeTiming"].(object)
	timing["dependentRequired"] = timestamps
	timing["if"] = object{"properties": object{"tasks": object{"contains": object{"required": []string{"nodeReceipts"}}}}}
	timing["then"] = object{"required": []string{"execution"}}
	timing["description"] = "Admission to check completion. firstClaimUs requires FETCH 1. Only COMPLETE accounts for the whole interval as firstClaimUs + taskUs + gapUs. An open check has no final duration."
	timing["oneOf"] = []any{
		object{"properties": object{"coverage": object{"const": "OPEN"}, "completedAt": false, "taskUs": false, "gapUs": false}},
		object{"properties": object{"coverage": object{"const": "MISSING"}, "tasks": object{"maxItems": 0}, "firstClaimUs": false, "taskUs": false, "gapUs": false}, "required": []string{"completedAt"}},
		object{"properties": object{"coverage": object{"const": "PARTIAL"}, "tasks": object{"minItems": 1}, "taskUs": false, "gapUs": false}, "required": []string{"completedAt"}},
		object{"properties": object{"coverage": object{"const": "COMPLETE"}, "tasks": object{"minItems": 1, "items": object{"required": []string{"completedAt"}, "properties": object{"reclaimed": object{"const": false}}}}}, "required": []string{"completedAt", "firstClaimUs", "taskUs", "gapUs"}},
	}
	closed("CheckWindow", object{"from": checkSecond(), "until": checkSecond(), "pipelineId": id}, "pipelineId")
	closed("CheckPercentiles", object{"samples": object{"type": "integer", "minimum": 0, "maximum": 64}, "p50Us": micros, "p95Us": micros, "p99Us": micros}, "p50Us", "p95Us", "p99Us")
	band := s["CheckPercentiles"].(object)
	band["description"] = "Nearest rank, microseconds. Only runs with the corresponding evidence contribute."
	band["if"] = object{"properties": object{"samples": object{"const": 0}}}
	band["then"] = object{"properties": object{"p50Us": false, "p95Us": false, "p99Us": false}}
	band["else"] = object{"required": []string{"p50Us", "p95Us", "p99Us"}}
	closed("CheckSummary", object{
		"succeeded": n, "failed": n, "cancelled": n, "manual": n, "open": n, "replays": n, "complete": n, "partial": n, "missing": n,
		"attempts": n, "retriedAttempts": n, "reclaimedAttempts": n, "elapsed": ref("CheckPercentiles"), "firstClaim": ref("CheckPercentiles"), "tasks": ref("CheckPercentiles"),
	})
	commandCount := object{"type": "integer", "minimum": 0, "maximum": 300}
	closed("CheckSample", object{
		"pipelineId": id, "repositoryBindingId": id, "inputDigest": digest, "runId": run, "revisionDigest": digest,
		"changeNumber": object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger},
		"checkState":   ref("PipelineRunState"), "reason": ref("PipelineRunReason"), "replay": b, "startedAt": stamp, "completedAt": stamp,
		"coverage": enum("COMPLETE", "PARTIAL", "MISSING", "OPEN"), "elapsedUs": micros, "firstClaimUs": micros, "taskUs": micros,
		"attempts": commandCount, "retriedAttempts": commandCount, "reclaimedAttempts": commandCount,
	}, "reason", "completedAt", "elapsedUs", "firstClaimUs", "taskUs")
	sample := s["CheckSample"].(object)
	sample["description"] = "One authorized admission including explicit replays. Retries count recorded attempts after the first per stage. A reclaimed attempt counts once regardless of lease count."
	sample["dependentRequired"] = timestamps
	sample["oneOf"] = []any{
		object{"properties": object{"coverage": object{"const": "OPEN"}, "completedAt": false, "taskUs": false}},
		object{"properties": object{"coverage": object{"const": "MISSING"}, "attempts": object{"const": 0}, "firstClaimUs": false, "taskUs": false}, "required": []string{"completedAt"}},
		object{"properties": object{"coverage": object{"const": "PARTIAL"}, "attempts": object{"minimum": 1}, "taskUs": false}, "required": []string{"completedAt"}},
		object{"properties": object{"coverage": object{"const": "COMPLETE"}, "attempts": object{"minimum": 1}, "reclaimedAttempts": object{"const": 0}}, "required": []string{"completedAt", "firstClaimUs", "taskUs"}},
	}
	closed("CheckMetrics", object{
		"scope": ref("ResourceScope"), "projectId": id, "window": ref("CheckWindow"), "observedAt": stamp,
		"status": enum("READY", "LIMIT"), "items": list("CheckSample", 0, 64), "summary": ref("CheckSummary"), "evidenceDigest": digest,
	}, "summary", "evidenceDigest")
	s["CheckMetrics"].(object)["oneOf"] = []any{
		object{"properties": object{"status": object{"const": "LIMIT"}, "items": object{"maxItems": 0}, "summary": false, "evidenceDigest": false}},
		object{"properties": object{"status": object{"const": "READY"}}, "required": []string{"summary", "evidenceDigest"}},
	}
	closed("HistoryPosition", object{"startedAt": stamp, "runId": run})
	historyCount := object{"type": "integer", "minimum": 0, "maximum": 64}
	closed("DeliveryStep", object{
		"version": object{"type": "integer", "minimum": 1, "maximum": 13}, "phase": object{"type": "string", "enum": append([]string{"BUILT"}, reportable...)},
		"attempt": object{"type": "integer", "minimum": 1, "maximum": 3}, "observedAt": stamp, "receivedAt": stamp, "processedAt": stamp, "sourceDigest": digest,
	})
	closed("DeliverySample", object{
		"mergeCommit": commit, "mergeReceivedAt": stamp, "pushReceivedAt": stamp,
		"artifactId": pattern("^artifact-[a-f0-9]{64}$"), "steps": list("DeliveryStep", 1, 13),
	}, "artifactId")
	deliverySample := s["DeliverySample"].(object)
	deliverySample["description"] = "One signed delivery chain for this original check. The later of the two authenticated event arrivals is when the merge evidence became available. Absence means no verified delivery history."
	deliverySample["if"] = object{"properties": object{"steps": object{"contains": object{"properties": object{"phase": object{"const": "PUBLISHED"}}}}}}
	deliverySample["then"] = object{"required": []string{"artifactId"}}
	deliverySample["else"] = object{"properties": object{"artifactId": false}}
	closed("DeliverySummary", object{
		"tracked": historyCount, "published": historyCount, "deployed": historyCount, "deployFailed": historyCount, "rolledBack": historyCount, "rollbackFailed": historyCount,
		"mergeWait": ref("CheckPercentiles"), "timeToPublish": ref("CheckPercentiles"), "timeToDeploy": ref("CheckPercentiles"), "timeToRollback": ref("CheckPercentiles"),
	})
	s["DeliverySummary"].(object)["description"] = "Count each outcome once per verified run, including deployment before rollback. Measure check completion to paired source arrival, paired arrival to publication, publication to successful deployment, and rollback start to success."
	stepCount := object{"type": "integer", "minimum": 0, "maximum": 64 * 13}
	closed("HistoryProgress", object{"expected": historyCount, "indexed": historyCount, "conflicts": historyCount,
		"deliveryExpected": stepCount, "deliveryIndexed": stepCount, "deliveryConflicts": stepCount,
		"through": ref("HistoryPosition"), "lastProcessedAt": stamp}, "through", "lastProcessedAt")
	closed("HistoryItem", object{"projectId": id, "eventId": pattern("^audit-[0-9a-f]{64}$"), "version": positive, "receivedAt": stamp, "processedAt": stamp,
		"delivery": ref("DeliverySample"), "check": object{"allOf": []any{ref("CheckSample"), object{"required": []string{"completedAt"}, "properties": object{"checkState": enum("SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION")}}}}}, "delivery")
	s["HistoryItem"].(object)["if"] = object{"required": []string{"delivery"}}
	s["HistoryItem"].(object)["then"] = object{"properties": object{"check": object{"properties": object{"checkState": object{"const": "SUCCEEDED"}, "replay": object{"const": false}}}}}
	closed("DeliveryIndicators", object{
		"passed": historyCount, "failed": historyCount, "retried": historyCount,
		"deployed": historyCount, "deployFailed": historyCount, "rolledBack": historyCount, "rollbackFailed": historyCount,
		"checkToDeploy": ref("CheckPercentiles"),
	})
	s["DeliveryIndicators"].(object)["description"] = "Original passed and failed checks by admission, excluding replays. Retried counts such checks with at least one retry. Deployment and rollback outcomes count separately. Check-to-deploy spans admission to a successful deployment observation."
	closed("DeliveryDay", object{"date": object{"type": "string", "format": "date"}, "outcomes": ref("DeliveryIndicators")})
	closed("DeliveryTrend", object{"overall": ref("DeliveryIndicators"), "days": list("DeliveryDay", 0, 32)})
	s["DeliveryTrend"].(object)["description"] = "Ascending UTC dates with visible terminal admissions. Later observations stay with their admission day. Overall percentiles use individual spans. A 31-day interval can intersect 32 UTC dates."
	closed("DeliveryRisk", object{"kind": enum("CHECK_FAILURES", "SLOW_DELIVERY", "STALLED", "DELIVERY_FAILURE"), "state": enum("ACTIVE", "VERIFYING", "CLEARED"), "runIds": object{"type": "array", "items": run, "minItems": 1, "maxItems": 64, "uniqueItems": true}, "stepVersion": object{"type": "integer", "minimum": 1, "maximum": 13}}, "stepVersion")
	s["DeliveryRisk"].(object)["oneOf"] = []any{
		object{"properties": object{"kind": object{"const": "CHECK_FAILURES"}, "stepVersion": false, "runIds": object{"minItems": 2}}},
		object{"properties": object{"kind": object{"const": "SLOW_DELIVERY"}, "stepVersion": false, "runIds": object{"minItems": 5}}},
		object{"properties": object{"kind": enum("STALLED", "DELIVERY_FAILURE"), "runIds": object{"maxItems": 1}}, "required": []string{"stepVersion"}},
	}
	riskAction := enum("CLAIM", "REPORT", "RELEASE", "VERIFY", "RETURN", "REASSIGN")
	riskReason := object{"type": "string", "minLength": 1, "maxLength": 240}
	riskVersion := object{"type": "integer", "minimum": 1, "maximum": 128}
	subscriptionNumber := object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	closed("RiskSubscription", object{"number": subscriptionNumber, "projectId": id}, "projectId")
	closed("RiskSubscriptions", object{"scope": ref("ResourceScope"), "viewerId": id, "revision": n, "items": list("RiskSubscription", 0, 8)})
	closed("RiskSubscriptionChange", object{"expectedRevision": object{"type": "integer", "minimum": 0, "maximum": devopsv1.MaximumContractInteger - 1}, "subscribe": id, "unsubscribe": subscriptionNumber}, "subscribe", "unsubscribe")
	s["RiskSubscriptionChange"].(object)["oneOf"] = []any{object{"required": []string{"subscribe"}}, object{"required": []string{"unsubscribe"}}}
	closed("RiskReceipt", object{"reminderId": digest})
	closed("RiskReminder", object{"reminderId": digest, "task": enum("CLAIM", "HANDLE", "RETURNED", "REVIEW", "VERIFY", "INTERVENE"), "since": stamp, "dueAt": stamp, "urgency": enum("NORMAL", "DUE_SOON", "OVERDUE"), "version": object{"type": "integer", "minimum": 0, "maximum": 127}, "read": object{"type": "boolean"}, "pipelineId": id, "repositoryBindingId": id, "risk": ref("DeliveryRisk"), "evidenceWindow": ref("CheckWindow")}, "evidenceWindow")
	closed("ProjectWorkspace", object{"viewerId": id, "scope": ref("ResourceScope"), "projectId": id, "actions": object{"type": "array", "uniqueItems": true, "maxItems": 15, "items": enum("devops.requirement.read", "devops.requirement.edit", "devops.requirement.review", "devops.requirement.accept", "devops.integration.test", "devops.release.edit", "devops.release.activate", "devops.release.start", "devops.release.review", "devops.release.execute", "devops.release.rollback", "devops.distribution.read", "devops.risk.read", "devops.risk.handle", "devops.risk.review")}})
	closed("RiskRegisterEntry", object{"task": enum("CLAIM", "HANDLE", "RETURNED", "REVIEW", "VERIFY"), "owner": id, "since": stamp, "dueAt": stamp, "urgency": enum("NORMAL", "DUE_SOON", "OVERDUE"), "version": object{"type": "integer", "minimum": 0, "maximum": 128}, "pipelineId": id, "repositoryBindingId": id, "risk": ref("DeliveryRisk"), "evidenceWindow": ref("CheckWindow"), "evidenceDigest": digest}, "owner", "evidenceWindow")
	closed("RiskRegister", object{"viewerId": id, "scope": ref("ResourceScope"), "projectId": id, "window": ref("CheckWindow"), "observedAt": stamp, "items": list("RiskRegisterEntry", 0, 1024), "priorIncomplete": b}, "priorIncomplete")
	closed("RiskInbox", object{"viewerId": id, "scope": ref("ResourceScope"), "projectId": id, "window": ref("CheckWindow"), "observedAt": stamp, "items": list("RiskReminder", 0, 1024), "priorIncomplete": b}, "priorIncomplete")
	closed("RiskCommand", object{"expectedVersion": object{"type": "integer", "minimum": 0, "maximum": 127}, "action": riskAction, "reason": riskReason})
	closed("RiskEvent", object{"version": riskVersion, "actor": id, "action": riskAction, "reason": riskReason, "recordedAt": stamp, "window": ref("CheckWindow"), "risk": ref("DeliveryRisk"), "evidenceDigest": digest})
	closed("RiskView", object{"viewerId": id, "scope": ref("ResourceScope"), "projectId": id, "risk": ref("DeliveryRisk"), "evidenceDigest": digest, "observedAt": stamp,
		"state": enum("UNCLAIMED", "OWNED", "SUBMITTED", "VERIFIED"), "owner": id, "events": list("RiskEvent", 0, 128), "appliedVersion": riskVersion,
		"actions": object{"type": "array", "items": riskAction, "uniqueItems": true, "maxItems": 2}}, "owner", "appliedVersion")
	closed("DeliveryRiskReview", object{"policyVersion": object{"const": 1}, "items": list("DeliveryRisk", 0, 960)})
	s["DeliveryRiskReview"].(object)["description"] = "Window-local evidence grouped by project, pipeline and repository binding. Two failed checks or two deployments at least 50 percent and five minutes slower than the preceding three-run median open one episode. Two good observations clear it. An in-flight stage without a receipt for 30 minutes is distinct from a failed deployment. A rollback does not prove service health."
	closed("CheckHistory", object{
		"scope": ref("ResourceScope"), "projectIds": historyProjects(), "window": object{"allOf": []any{ref("CheckWindow"), object{"properties": object{"pipelineId": false}}}},
		"observedAt": stamp, "status": enum("READY", "GAP", "LIMIT"), "progress": ref("HistoryProgress"), "items": list("HistoryItem", 0, 64), "summary": ref("CheckSummary"), "deliverySummary": ref("DeliverySummary"), "trend": ref("DeliveryTrend"), "risks": ref("DeliveryRiskReview"), "evidenceDigest": digest,
	}, "summary", "deliverySummary", "trend", "risks", "evidenceDigest", "progress")
	s["CheckHistory"].(object)["oneOf"] = []any{
		object{"properties": object{"status": object{"const": "LIMIT"}, "items": object{"maxItems": 0}, "progress": false, "summary": false, "deliverySummary": false, "trend": false, "risks": false, "evidenceDigest": false}},
		object{"properties": object{"status": object{"const": "GAP"}, "items": object{"maxItems": 0}, "summary": false, "deliverySummary": false, "trend": false, "risks": false, "evidenceDigest": false}, "required": []string{"progress"}},
		object{"properties": object{"status": object{"const": "READY"}, "progress": object{"properties": object{"conflicts": object{"const": 0}, "deliveryConflicts": object{"const": 0}}}, "summary": object{"properties": object{"open": object{"const": 0}}}}, "required": []string{"summary", "deliverySummary", "trend", "risks", "evidenceDigest", "progress"}},
	}
	closed("PersonalReplay", object{
		"pipelineId": id, "runId": run, "changeNumber": positive, "checkState": enum("FAILED", "SUCCEEDED"), "startedAt": stamp, "updatedAt": stamp,
		"latestRunId": object{"type": "string", "pattern": "^pipeline-run-[a-f0-9]{48}$", "description": "Present only on an earlier result. Points to the latest visible terminal rerun requested by this user for the same source run and frozen input in this project."},
	}, "latestRunId")
	taskKey := pattern("^task-[a-f0-9]{32}$")
	taskTitle := object{"type": "string", "minLength": 1, "maxLength": 120}
	taskInstance := pattern("^instance-[a-f0-9]{64}$")
	closed("PersonalTask", object{
		"id": taskKey, "title": taskTitle, "state": enum("TODO", "BRANCH_PENDING", "DEVELOPING", "MR_PENDING", "IN_REVIEW", "VERIFY", "AVAILABLE", "RETURNED"), "updatedAt": stamp,
		"mergeRequest": positive, "workflowState": enum("PENDING", "RUNNING", "SUCCEEDED", "FAILED"), "instanceId": taskInstance, "nodeId": id,
		"testVersion": object{"type": "integer", "minimum": 1, "maximum": 63},
	}, "mergeRequest", "workflowState", "instanceId", "nodeId", "testVersion")
	label := object{"type": "string", "minLength": 1, "maxLength": 240}
	closed("PendingReview", object{"version": positive, "digest": digest, "expiresAt": stamp, "title": label}, "title")
	closed("ReleaseProgress", object{"version": positive, "state": enum("WAITING_APPROVAL", "APPROVED", "BLOCKED", "RELEASING", "FAILED", "SUCCEEDED", "CANCELLED", "REJECTED", "EXPIRED"), "title": label}, "title")
	closed("ProjectWork", object{"projectId": id, "tasks": list("PersonalTask", 1, 20), "review": ref("PendingReview"), "release": ref("ReleaseProgress"), "replays": object{"type": "array", "maxItems": 20, "items": ref("PersonalReplay")}}, "review", "release", "tasks")
	s["ProjectWork"].(object)["not"] = object{"required": []string{"review", "release"}}
	s["ProjectWork"].(object)["anyOf"] = []any{object{"required": []string{"tasks"}}, object{"required": []string{"review"}}, object{"required": []string{"release"}}, object{"properties": object{"replays": object{"minItems": 1}}}}
	closed("PersonalWorkPage", object{"scope": ref("ResourceScope"), "subjectId": object{"type": "string", "minLength": 1}, "observedAt": stamp, "items": object{"type": "array", "maxItems": 8, "items": ref("ProjectWork")}, "nextAfter": id}, "nextAfter")
	closed("GoModulePublication", object{"pipelineId": id, "runId": run, "artifactId": pattern("^artifact-[a-f0-9]{64}$"), "manifestDigest": digest, "mergeCommit": commit, "recordedAt": stamp,
		"inventoryStatus": enum("MISSING", "VERIFIED"), "inventory": ref("GoInventory"), "target": ref("DeliveryTarget")}, "inventory", "target")
	s["GoModulePublication"].(object)["if"] = object{"properties": object{"inventoryStatus": object{"const": "VERIFIED"}}}
	s["GoModulePublication"].(object)["then"] = object{"required": []string{"inventory"}}
	s["GoModulePublication"].(object)["else"] = object{"properties": object{"inventory": false}}
	closed("GoModuleUsagePage", object{"scope": ref("ResourceScope"), "projectId": id, "observedAt": stamp, "items": object{"type": "array", "items": ref("GoModulePublication"), "maxItems": 8}, "nextAfter": pattern("^artifact-[a-f0-9]{64}$")}, "nextAfter")
	closed("ChangeSupplyChain", object{"scope": ref("ResourceScope"), "projectId": id, "pipelineId": id, "runId": run, "inputDigest": digest,
		"artifactId": pattern("^artifact-[a-f0-9]{64}$"), "manifestDigest": digest, "mergeCommit": commit, "sourceDigest": digest, "toolchain": digest, "revisionDigest": digest,
		"signerDigest": digest, "recordedAt": stamp, "checkState": object{"const": "SUCCEEDED"}, "inventoryStatus": enum("MISSING", "VERIFIED"),
		"inventory": ref("GoInventory"), "sbomDigest": digest}, "inventory", "sbomDigest")
	s["ChangeSupplyChain"].(object)["if"] = object{"properties": object{"inventoryStatus": object{"const": "VERIFIED"}}}
	s["ChangeSupplyChain"].(object)["then"] = object{"required": []string{"inventory", "sbomDigest"}}
	s["ChangeSupplyChain"].(object)["else"] = object{"properties": object{"inventory": false, "sbomDigest": false}}
	closed("CheckIssue", object{"stage": ref("PipelineRunStage"), "reason": enum("SOURCE_UNAVAILABLE", "COMMIT_MISMATCH", "EXECUTOR_UNAVAILABLE", "VERIFICATION_FAILED", "DEADLINE_EXCEEDED", "REPORT_UNAVAILABLE", "REPORT_CONFLICT", "CANCELLED", "EXTERNAL_EFFECT_UNCERTAIN", "RECONCILIATION_EXHAUSTED"), "mergeConflict": object{"const": true}}, "mergeConflict")
	s["CheckIssue"].(object)["if"] = object{"required": []string{"mergeConflict"}}
	s["CheckIssue"].(object)["then"] = object{"properties": object{"stage": object{"const": "FETCH"}, "reason": object{"const": "SOURCE_UNAVAILABLE"}}}
	closed("RunTaskRequirement", object{"id": ref("RequirementID"), "title": title, "version": ref("RequirementVersion"), "latestVersion": ref("RequirementVersion")})
	closed("WorkflowTask", object{"id": taskKey, "title": taskTitle, "instanceId": taskInstance, "requirement": ref("RunTaskRequirement")}, "requirement")
	closed("RunTask", object{"id": taskKey, "title": taskTitle, "instanceId": taskInstance, "nodeId": id, "requirement": ref("RunTaskRequirement")}, "requirement")
	closed("RunWorkflow", object{"instanceId": taskInstance, "nodeId": pattern("^[a-zA-Z][a-zA-Z0-9_-]{0,31}$"), "runId": run, "inputDigest": digest, "repositoryBindingDigest": digest})
	closed("ProjectChangeDetail", object{"workflow": ref("RunWorkflow"), "task": ref("RunTask"), "scope": ref("ResourceScope"), "projectId": id, "pipelineId": id, "repositoryBindingId": id, "inputDigest": digest, "flow": ref("DeliveryFlow"), "delivery": ref("MainlineDelivery"), "target": ref("DeliveryTarget"), "gitLab": ref("GitLabWeb"), "issue": ref("CheckIssue")}, "delivery", "target", "gitLab", "issue", "task", "workflow")
	closed("DeliveryFlowStage", object{"key": enum("CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"), "state": enum("WAITING", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "BLOCKED", "SKIPPED")})
	closed("DeliveryFlowStep", object{"version": object{"type": "integer", "minimum": 1, "maximum": 13}, "phase": object{"allOf": []any{phase, object{"not": object{"const": "PENDING"}}}}, "attempt": object{"type": "integer", "minimum": 1, "maximum": 3}, "observedAt": stamp, "handoff": ref("ApplicationHandoff")}, "handoff")
	closed("DeliveryFlow", object{
		"runId": run, "changeNumber": n, "headCommit": pattern("^([a-f0-9]{40}|[a-f0-9]{64})$"), "revisionDigest": digest, "checkState": ref("PipelineRunState"),
		"startedAt": stamp, "updatedAt": stamp, "completedAt": stamp, "replayOfRunId": run,
		"reason":  enum("CHECK_FAILED", "CHECK_CANCELLED", "MANUAL_INTERVENTION", "REPLAY_ONLY", "REVISION_CHANGED", "NOT_ENROLLED", "AWAITING_MERGE", "JOINT_RELEASE_PENDING", "PUBLICATION_AUTHORIZATION_REQUIRED", "EXECUTOR_PAUSED", "EXECUTOR_OFFLINE", "EXECUTOR_NOT_READY", "BUILD_FAILED", "PUBLISH_FAILED", "SUPERSEDED", "DEPLOY_FAILED", "ROLLBACK_REQUESTED", "ROLLBACK_FAILED"),
		"stages":  object{"type": "array", "minItems": 6, "maxItems": 6, "items": ref("DeliveryFlowStage"), "description": "Check, merge, build, publish, deploy and rollback, in order."},
		"history": object{"type": "array", "maxItems": 13, "items": ref("DeliveryFlowStep"), "description": "Verified consecutive transitions starting at version one. Empty before the first signed transition."},
	}, "completedAt", "replayOfRunId", "reason")
	timeline := func() object {
		return object{"deploymentHeld": b, "pipelineId": id, "projectId": id, "revisionDigest": object{"oneOf": []any{digest, object{"const": ""}}}, "enrollment": ref("DeliveryEnrollment"), "executor": ref("DeliveryExecutor"), "rollbackRequest": ref("DeliveryRollbackRequest"), "checks": rows("DeliveryCheck"), "deliveries": rows("MainlineDelivery"), "artifacts": rows("ArtifactVersion")}
	}
	closed("DeliveryTimeline", timeline(), "enrollment", "executor", "rollbackRequest", "deploymentHeld")
	workbench := timeline()
	workbench["flows"] = object{"type": "array", "maxItems": 48, "items": ref("DeliveryFlow"), "description": "Union of recent checks and mainline candidates by run ID, newest update first, then ascending run ID."}
	closed("DeliveryWorkbench", workbench, "enrollment", "executor", "rollbackRequest", "deploymentHeld")
	s["DeliveryRead"] = object{"oneOf": []any{ref("DeliveryTimeline"), ref("DeliveryWorkbench")}}
}

func applySemanticOverlays(schemas object) {
	deliverySchemas(schemas)
	source := schemas["SourceConnectionSpec"].(object)
	source["if"] = object{"properties": object{"adapterId": object{"const": devopsv1.GitLabAdapterID}}}
	source["then"] = object{"properties": object{
		"webhookSecretRef": false, "reportCredentialRef": false,
		"gitLabOAuthRef":     object{"not": object{"pattern": "^[Gg][Ll][Pp][Aa][Tt]-"}},
		"fetchCredentialRef": object{"not": object{"pattern": "^[Gg][Ll][Pp][Aa][Tt]-"}},
	}}
	source["else"] = object{"properties": object{"gitLabOAuthRef": false, "gitLabAccess": false}, "required": []string{"webhookSecretRef", "reportCredentialRef"}}
	source["properties"].(object)["gitLabAccess"] = object{"type": "string", "enum": []string{devopsv1.GitLabPersonal, devopsv1.GitLabPaused}}
	source["allOf"] = []object{{"if": object{"required": []string{"gitLabAccess"}, "properties": object{"gitLabAccess": object{"const": devopsv1.GitLabPersonal}}}, "then": object{"required": []string{"gitLabOAuthRef"}}}}
	req := schemas["GitLabAccountRequest"].(object)
	req["properties"].(object)["action"] = object{"type": "string", "enum": []string{"STATUS", "AUTHORIZE", "EXCHANGE", "DISCONNECT"}}
	req["properties"].(object)["code"] = object{"type": "string", "pattern": "^[A-Za-z0-9_-]{20,256}$"}
	req["properties"].(object)["state"] = object{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	req["if"] = object{"properties": object{"action": object{"const": "EXCHANGE"}}}
	req["then"] = object{"required": []string{"state", "code"}}
	req["else"] = object{"properties": object{"state": false, "code": false}}
	grant := schemas["GitLabAccount"].(object)
	gp := grant["properties"].(object)
	gp["status"] = object{"type": "string", "enum": []string{"LINKED", "UNLINKED", "REVOKE_UNCONFIRMED", "AUTHORIZE"}}
	gp["userId"] = object{"type": "string", "pattern": "^[1-9][0-9]{0,18}$"}
	gp["username"] = object{"type": "string", "pattern": "^[a-zA-Z0-9_.-]{1,255}$"}
	gp["expiresAt"] = object{"type": "integer", "minimum": 1, "maximum": 253402300799}
	gp["state"] = req["properties"].(object)["state"]
	gp["clientId"] = object{"type": "string", "pattern": "^[a-zA-Z0-9_-]{20,256}$"}
	gp["challenge"] = object{"type": "string", "pattern": "^[a-zA-Z0-9_-]{43}$"}
	gp["redirectUri"] = object{"type": "string", "pattern": "^https://[a-z0-9.:-]+/console/gitlab-return/$"}
	grant["allOf"] = []object{
		{"if": object{"properties": object{"status": object{"const": "LINKED"}}}, "then": object{"required": []string{"userId", "username", "expiresAt"}}, "else": object{"properties": object{"userId": false, "username": false, "expiresAt": false}}},
		{"if": object{"properties": object{"status": object{"const": "AUTHORIZE"}}}, "then": object{"required": []string{"state", "clientId", "redirectUri", "challenge"}}, "else": object{"properties": object{"state": false, "clientId": false, "redirectUri": false, "challenge": false}}},
	}
	candidates := schemas["RepositoryCandidates"].(object)["properties"].(object)
	candidates["items"].(object)["maxItems"] = devopsv1.RepositoryDiscoveryPageSize
	candidates["page"] = object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaxRepositoryPage}
	candidates["sourceConnectionVersion"] = object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger}
	schemas["CreateRepositoryBindingRequest"].(object)["properties"].(object)["sourceConnectionVersion"] = object{"type": "integer", "minimum": 1, "maximum": devopsv1.MaximumContractInteger, "description": "Confirm this connection version and a fresh remote repository read before creating the binding. Omit only for a pending declarative configuration."}
	schemas["RepositorySource"].(object)["properties"].(object)["provider"] = object{
		"type": "string", "enum": []string{devopsv1.RepositoryProviderGit, devopsv1.RepositoryProviderGitLab},
		"description": "Public product label for an authorized connection. Does not imply account or repository access.",
	}
	schemas["RepositorySource"].(object)["properties"].(object)["personal"] = object{"type": "boolean", "const": true, "description": "Present for GitLab connections requiring the current user’s OAuth grant. Does not reveal grant status."}
	schemas["RepositoryAddress"].(object)["properties"].(object)["provider"] = object{"type": "string", "enum": []string{devopsv1.RepositoryProviderGit, devopsv1.RepositoryProviderGitLab}, "description": "Exact source type. GitLab requires personal authorization."}
	actions := schemas["RepositoryDirectoryAccess"].(object)["properties"].(object)
	actions["recheck"] = object{"type": "array", "items": openapi31.Ref("ResourceID"), "uniqueItems": true, "maxItems": devopsv1.RepositoryDirectoryPageSize}
	actions["address"].(object)["description"] = "At least one visible source supports repository URL entry. Requires discovery access."
	schemas["RepositoryBindingPage"].(object)["properties"].(object)["gitLab"].(object)["maxItems"] = devopsv1.RepositoryDirectoryPageSize
	schemas["SourceCreationAccess"].(object)["properties"].(object)["canCreate"] = object{"type": "boolean", "const": true}
	for _, key := range []string{"repositories", "ready", "unavailable"} {
		schemas["RepositoryConnection"].(object)["properties"].(object)[key] = object{"type": "integer", "minimum": 0}
	}
	for _, page := range []string{"RepositoryConnectionPage", "RepositorySourcePage", "RepositoryBindingPage"} {
		fields := schemas[page].(object)["properties"].(object)
		fields["items"].(object)["maxItems"] = devopsv1.RepositoryDirectoryPageSize
	}
	for owner, kind := range map[string]string{
		"DevOpsProject":      "DevOpsProject",
		"SourceConnection":   "SourceConnection",
		"RepositoryBinding":  "RepositoryBinding",
		"Pipeline":           "Pipeline",
		"PipelineRevision":   "PipelineRevision",
		"PipelineActivation": "PipelineActivation",
		"SourceEvent":        "SourceEvent",
		"PipelineRun":        "PipelineRun",
		"PipelineRunLogPage": "PipelineRunLogPage",
	} {
		properties := schemas[owner].(object)["properties"].(object)
		properties["apiVersion"] = object{"const": devopsv1.APIVersion}
		properties["kind"] = object{"const": kind}
	}

	limits := schemas["VerificationLimits"].(object)["properties"].(object)
	limits["stepTimeoutSeconds"] = object{"const": devopsv1.FixedStepTimeoutSeconds}
	limits["runTimeoutSeconds"] = object{"const": devopsv1.FixedRunTimeoutSeconds}
	limits["cpuMillis"] = object{"const": devopsv1.FixedCPUMillis}
	limits["memoryBytes"] = object{"const": devopsv1.FixedMemoryBytes}
	limits["writableBytes"] = object{"const": devopsv1.FixedWritableBytes}
	limits["processLimit"] = object{"const": devopsv1.FixedProcessLimit}
	limits["maxLogBytes"] = object{"const": devopsv1.FixedMaxLogBytes}

	revision := schemas["PipelineRevisionSpec"].(object)["properties"].(object)
	for _, name := range []string{"PipelineDraftSpec", "PipelineRevisionSpec"} {
		spec := schemas[name].(object)
		spec["properties"].(object)["sourceDirectory"] = object{"type": "string", "pattern": devopsv1.SourceDirectoryPattern, "maxLength": devopsv1.MaxSourceDirectoryLength, "description": "Optional external GitLab HEAD subtree. Omit to check the entire repository."}
		spec["dependentSchemas"] = object{"sourceDirectory": object{"properties": object{"verificationGraph": object{"properties": object{"mergeCandidate": object{"const": false}}}}}}
		spec["if"] = object{"properties": object{"verificationProfile": object{"const": string(devopsv1.VerificationGo126OfflineDAGV1)}}}
		spec["then"] = object{"required": []string{"verificationGraph"}}
		spec["else"] = object{"properties": object{"verificationGraph": false}}
	}
	task := schemas["TaskVersion"].(object)["properties"].(object)
	task["id"] = openapi31.Ref("VerificationStepKind")
	task["version"] = object{"const": 1}
	revision["executorProfile"] = object{"const": string(devopsv1.ExecutorMatrixNativeIsolatedV1)}
	revision["toolchainImageDigest"] = object{"const": devopsv1.Go126OfflineToolchainImageDigest}
	revision["steps"] = object{
		"type": "array", "minItems": 2, "maxItems": 2, "items": false,
		"prefixItems": []any{
			object{
				"type": "object", "additionalProperties": false,
				"properties": object{
					"ordinal": object{"const": 1},
					"kind":    object{"const": string(devopsv1.VerificationStepGoTest)},
				},
				"required": []string{"kind", "ordinal"},
			},
			object{
				"type": "object", "additionalProperties": false,
				"properties": object{
					"ordinal": object{"const": 2},
					"kind":    object{"const": string(devopsv1.VerificationStepGoVet)},
				},
				"required": []string{"kind", "ordinal"},
			},
		},
	}

	connectionStatus := schemas["SourceConnectionStatus"].(object)
	connectionStatus["allOf"] = []any{
		healthReasonRule(
			string(devopsv1.SourceConnectionPending),
			[]string{string(devopsv1.SourceConnectionReasonConfigurationChanged)},
		),
		healthReasonRule(
			string(devopsv1.SourceConnectionReady),
			[]string{string(devopsv1.SourceConnectionReasonObserved)},
		),
		healthReasonRule(
			string(devopsv1.SourceConnectionUnavailable),
			openapi31.StringValues([]devopsv1.SourceConnectionHealthReason{
				devopsv1.SourceConnectionReasonSecretUnavailable,
				devopsv1.SourceConnectionReasonProviderUnavailable,
				devopsv1.SourceConnectionReasonProviderUnsupported,
				devopsv1.SourceConnectionReasonCredentialRejected,
			}),
		),
	}

	bindingStatus := schemas["RepositoryBindingStatus"].(object)
	bindingStatus["allOf"] = []any{
		healthReasonRule(
			string(devopsv1.RepositoryBindingPending),
			openapi31.StringValues([]devopsv1.RepositoryBindingHealthReason{
				devopsv1.RepositoryBindingReasonConfigurationChanged,
				devopsv1.RepositoryBindingReasonConnectionNotReady,
			}),
		),
		healthReasonRule(
			string(devopsv1.RepositoryBindingReady),
			[]string{string(devopsv1.RepositoryBindingReasonObserved)},
		),
		healthReasonRule(
			string(devopsv1.RepositoryBindingUnavailable),
			openapi31.StringValues([]devopsv1.RepositoryBindingHealthReason{
				devopsv1.RepositoryBindingReasonRepositoryUnavailable,
				devopsv1.RepositoryBindingReasonIdentityMismatch,
				devopsv1.RepositoryBindingReasonFetchPermissionDenied,
				devopsv1.RepositoryBindingReasonReportPermissionDenied,
			}),
		),
	}

	status := schemas["PipelineRunStatus"].(object)
	status["allOf"] = []any{
		pipelineRunStatusRule(
			devopsv1.PipelineRunQueued,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageReceive},
			[]devopsv1.PipelineRunReason{devopsv1.PipelineRunReasonEventAdmitted},
			false,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunFetching,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageFetch}, nil, false,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunVerifying,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageVerify}, nil, false,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunReporting,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageReport}, nil, false,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunSucceeded,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageReport},
			[]devopsv1.PipelineRunReason{devopsv1.PipelineRunReasonCompleted},
			true,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunFailed,
			devopsv1.PipelineRunStages(),
			[]devopsv1.PipelineRunReason{
				devopsv1.PipelineRunReasonSourceUnavailable,
				devopsv1.PipelineRunReasonCommitMismatch,
				devopsv1.PipelineRunReasonExecutorUnavailable,
				devopsv1.PipelineRunReasonVerificationFailed,
				devopsv1.PipelineRunReasonDeadlineExceeded,
				devopsv1.PipelineRunReasonReportUnavailable,
				devopsv1.PipelineRunReasonReportConflict,
			},
			true,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunCancelled,
			devopsv1.PipelineRunStages(),
			[]devopsv1.PipelineRunReason{devopsv1.PipelineRunReasonCancelled},
			true,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunReconciling,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageReport},
			[]devopsv1.PipelineRunReason{devopsv1.PipelineRunReasonExternalEffectUncertain},
			false,
		),
		pipelineRunStatusRule(
			devopsv1.PipelineRunManualIntervention,
			[]devopsv1.PipelineRunStage{devopsv1.PipelineRunStageReport},
			[]devopsv1.PipelineRunReason{devopsv1.PipelineRunReasonReconciliationExhausted},
			true,
		),
	}

	problem := schemas["Problem"].(object)
	problem["allOf"] = []any{
		problemStatusRule(devopsv1.ErrorInvalidArgument, []int{400, 422}),
		problemStatusRule(devopsv1.ErrorUnauthenticated, []int{401}),
		problemStatusRule(devopsv1.ErrorForbidden, []int{403}),
		problemStatusRule(devopsv1.ErrorNotFound, []int{404}),
		problemStatusRule(devopsv1.ErrorMethodNotAllowed, []int{405}),
		problemStatusRule(devopsv1.ErrorConflict, []int{409}),
		problemStatusRule(devopsv1.ErrorResourceExhausted, []int{429}),
		problemStatusRule(devopsv1.ErrorPayloadTooLarge, []int{413}),
		problemStatusRule(devopsv1.ErrorUnsupportedMediaType, []int{415}),
		problemStatusRule(devopsv1.ErrorPreconditionRequired, []int{428}),
		problemStatusRule(devopsv1.ErrorPreconditionFailed, []int{412}),
		problemStatusRule(devopsv1.ErrorInternal, []int{500}),
		problemStatusRule(devopsv1.ErrorUnavailable, []int{503}),
	}
}

func healthReasonRule(health string, reasons []string) object {
	return object{
		"if": object{
			"properties": object{"health": object{"const": health}},
			"required":   []string{"health"},
		},
		"then": object{
			"properties": object{"reason": object{"enum": reasons}},
			"required":   []string{"reason"},
		},
	}
}

func pipelineRunStatusRule(
	state devopsv1.PipelineRunState,
	stages []devopsv1.PipelineRunStage,
	reasons []devopsv1.PipelineRunReason,
	completed bool,
) object {
	stageValues := make([]any, len(stages))
	for index, stage := range stages {
		stageValues[index] = string(stage)
	}
	then := object{
		"properties": object{"stage": object{"enum": stageValues}},
	}
	if state == devopsv1.PipelineRunQueued {
		then["properties"].(object)["resourceVersion"] = object{"const": 1}
		then["properties"].(object)["cancellationRequestedAt"] = false
	}
	if len(reasons) == 0 {
		then["not"] = object{
			"anyOf": []any{
				object{"required": []string{"reason"}},
				object{"required": []string{"completedAt"}},
			},
		}
	} else {
		reasonValues := make([]any, len(reasons))
		for index, reason := range reasons {
			reasonValues[index] = string(reason)
		}
		then["properties"].(object)["reason"] = object{"enum": reasonValues}
		then["required"] = []string{"reason"}
		if completed {
			then["required"] = []string{"reason", "completedAt"}
		} else {
			then["not"] = object{"required": []string{"completedAt"}}
		}
	}
	if state == devopsv1.PipelineRunCancelled {
		then["required"] = []string{"reason", "cancellationRequestedAt", "completedAt"}
	}
	return object{
		"if": object{
			"properties": object{"state": object{"const": string(state)}},
			"required":   []string{"state"},
		},
		"then": then,
	}
}

func problemStatusRule(code devopsv1.ErrorCode, statuses []int) object {
	values := make([]any, len(statuses))
	for index, status := range statuses {
		values[index] = status
	}
	return object{
		"if": object{
			"properties": object{"code": object{"const": string(code)}},
			"required":   []string{"code"},
		},
		"then": object{
			"properties": object{"status": object{"enum": values}},
		},
	}
}

func fatalf(format string, values ...any) {
	_, _ = fmt.Fprintf(os.Stderr, format+"\n", values...)
	os.Exit(1)
}
