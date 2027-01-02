package devopsv1

import "time"

type TenantID string
type ResourceID string

type ResourceScope struct {
	TenantID TenantID `json:"tenantId"`
}

type ResourceMetadata struct {
	ID              ResourceID    `json:"id"`
	Name            string        `json:"name"`
	Scope           ResourceScope `json:"scope"`
	ResourceVersion uint64        `json:"resourceVersion"`
	CreatedAt       time.Time     `json:"createdAt"`
	UpdatedAt       time.Time     `json:"updatedAt"`
}

// Workspace listings never carry credential references or mutable configuration.
type WorkspaceResource struct {
	ID        ResourceID `json:"id"`
	Name      string     `json:"name"`
	ProjectID ResourceID `json:"projectId,omitempty"`
}

type WorkspacePage struct {
	Scope     ResourceScope       `json:"scope"`
	Items     []WorkspaceResource `json:"items"`
	NextAfter ResourceID          `json:"nextAfter,omitempty"`
}

type DevOpsProject struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Metadata   ResourceMetadata `json:"metadata"`
}

// CreateDevOpsProjectRequest contains only caller-owned desired fields. The
// tenant, resource version, timestamps, actor, and Audit correlation come from
// authenticated server-side boundaries.
type CreateDevOpsProjectRequest struct {
	ID   ResourceID `json:"id"`
	Name string     `json:"name"`
}

// GitLabAdapterID selects the GitLab v4 project discovery contract.
// Its API credential uses the fetch reference, scoped to this connection.
const GitLabAdapterID ResourceID = "source-adapter-gitlab-v1"

// SourceConnectionSpec binds one installed source adapter to one exact endpoint
// origin and secret-store references. Secret values never cross this
// contract. Adapter and endpoint identity are immutable after creation;
// updates can replace credential references and the GitLab access policy.
type SourceConnectionSpec struct {
	AdapterID           ResourceID `json:"adapterId"`
	EndpointOrigin      string     `json:"endpointOrigin"`
	WebhookSecretRef    ResourceID `json:"webhookSecretRef,omitempty"`
	FetchCredentialRef  ResourceID `json:"fetchCredentialRef"`
	ReportCredentialRef ResourceID `json:"reportCredentialRef,omitempty"`
	// Omitted on existing team connections. PERSONAL requires both the
	// connection and the signed-in user's scoped GitLab grant.
	GitLabAccess   string     `json:"gitLabAccess,omitempty"`
	GitLabOAuthRef ResourceID `json:"gitLabOAuthRef,omitempty"`
}

const (
	GitLabPersonal = "PERSONAL"
	GitLabPaused   = "PAUSED"
)

// GitLabAccountRequest never accepts a principal, provider URL, client ID,
// access token or refresh token from the browser.
type GitLabAccountRequest struct {
	Action string `json:"action"`
	State  string `json:"state,omitempty"`
	Code   string `json:"code,omitempty"`
}

type GitLabAccount struct {
	Status string `json:"status"`
	// Only AUTHORIZE returns the one-time public authorization parameters.
	ClientID    string `json:"clientId,omitempty"`
	RedirectURI string `json:"redirectUri,omitempty"`
	State       string `json:"state,omitempty"`
	Challenge   string `json:"challenge,omitempty"`
	UserID      string `json:"userId,omitempty"`
	Username    string `json:"username,omitempty"`
	ExpiresAt   int64  `json:"expiresAt,omitempty"`
}

type GitLabAccountView struct {
	Scope              ResourceScope `json:"scope"`
	ProjectID          ResourceID    `json:"projectId"`
	SourceConnectionID ResourceID    `json:"sourceConnectionId"`
	EndpointOrigin     string        `json:"endpointOrigin"`
	Account            GitLabAccount `json:"account"`
}

type SourceConnectionStatus struct {
	Health     SourceConnectionHealth       `json:"health"`
	Reason     SourceConnectionHealthReason `json:"reason"`
	ObservedAt time.Time                    `json:"observedAt"`
}

type SourceConnection struct {
	APIVersion string                 `json:"apiVersion"`
	Kind       string                 `json:"kind"`
	Metadata   ResourceMetadata       `json:"metadata"`
	Spec       SourceConnectionSpec   `json:"spec"`
	Status     SourceConnectionStatus `json:"status"`
}

type CreateSourceConnectionRequest struct {
	ID   ResourceID           `json:"id"`
	Name string               `json:"name"`
	Spec SourceConnectionSpec `json:"spec"`
}

type UpdateSourceConnectionRequest struct {
	Spec SourceConnectionSpec `json:"spec"`
}

// RepositoryBindingSpec contains the stable normalized repository identity.
// RepositoryPath is safe display/configuration data; ExternalRepositoryID and
// the canonical content digest are authority.
type RepositoryBindingSpec struct {
	SourceConnectionID   ResourceID `json:"sourceConnectionId"`
	ExternalRepositoryID ResourceID `json:"externalRepositoryId"`
	RepositoryPath       string     `json:"repositoryPath"`
	TrustedDefaultBranch string     `json:"trustedDefaultBranch"`
}

type RepositoryBindingStatus struct {
	Health     RepositoryBindingHealth       `json:"health"`
	Reason     RepositoryBindingHealthReason `json:"reason"`
	ObservedAt time.Time                     `json:"observedAt"`
}

type RepositoryBinding struct {
	APIVersion    string                  `json:"apiVersion"`
	Kind          string                  `json:"kind"`
	Metadata      ResourceMetadata        `json:"metadata"`
	ProjectID     ResourceID              `json:"projectId"`
	Spec          RepositoryBindingSpec   `json:"spec"`
	ContentDigest string                  `json:"contentDigest"`
	Status        RepositoryBindingStatus `json:"status"`
}

const RepositoryDirectoryPageSize = 24

// RepositoryAddress selects a repository within an already authorized connection.
// EndpointOrigin is only an equality constraint, never a request destination.
type RepositoryAddress struct {
	EndpointOrigin string `json:"endpointOrigin"`
	RepositoryPath string `json:"repositoryPath"`
	Provider       string `json:"provider"`
}

func RepositoryProvider(adapter ResourceID) string {
	if adapter == GitLabAdapterID {
		return RepositoryProviderGitLab
	}
	return RepositoryProviderGit
}

// RepositorySource is a picker entry, not an execution or authorization grant.
// The public provider label excludes adapter IDs, hosts and credential references.
type RepositorySource struct {
	ID       ResourceID `json:"id"`
	Name     string     `json:"name"`
	Provider string     `json:"provider"`
	Personal bool       `json:"personal,omitempty"`
}

const (
	RepositoryProviderGit    = "GIT"
	RepositoryProviderGitLab = "GITLAB"
)

// RepositorySourcePage is a project-scoped choice of tenant connections.
type RepositorySourcePage struct {
	Scope     ResourceScope      `json:"scope"`
	ProjectID ResourceID         `json:"projectId"`
	Items     []RepositorySource `json:"items"`
	NextAfter ResourceID         `json:"nextAfter,omitempty"`
}

// A visible binding reveals the connection ID alone. Source is present
// only for callers who may also discover repositories through this source.
// Health counters cover only the caller's readable bindings in this project.
type RepositoryConnection struct {
	ID           ResourceID        `json:"id"`
	Source       *RepositorySource `json:"source,omitempty"`
	Repositories int               `json:"repositories"`
	Ready        int               `json:"ready"`
	Unavailable  int               `json:"unavailable"`
}

type RepositoryConnectionPage struct {
	Scope     ResourceScope          `json:"scope"`
	ProjectID ResourceID             `json:"projectId"`
	Items     []RepositoryConnection `json:"items"`
	NextAfter ResourceID             `json:"nextAfter,omitempty"`
}

// GitLabWeb identifies the browser destination for one authorized binding.
// Never put transport credentials, private proxy addresses or an MR URL here.
type GitLabWeb struct {
	BindingID      ResourceID `json:"repositoryBindingId"`
	BindingDigest  string     `json:"bindingDigest"`
	RepositoryPath string     `json:"repositoryPath"`
	Origin         string     `json:"origin"`
	IntranetHTTP   bool       `json:"intranetHTTP,omitempty"`
}

// SourceCreationAccess describes the caller's permission on a proposed ID.
// It neither indicates whether the ID exists nor authorizes a later write.
type SourceCreationAccess struct {
	Scope              ResourceScope `json:"scope"`
	ProjectID          ResourceID    `json:"projectId"`
	SourceConnectionID ResourceID    `json:"sourceConnectionId"`
	CanCreate          bool          `json:"canCreate"`
}

// RepositoryDirectoryAccess is a snapshot for the visible page only.
// Discovery never authorizes creating a binding for a future ID.
type RepositoryDirectoryAccess struct {
	Address  bool         `json:"address"`
	Discover bool         `json:"discover"`
	Recheck  []ResourceID `json:"recheck"`
}

type RepositoryBindingPage struct {
	SourceConnectionID ResourceID                 `json:"sourceConnectionId,omitempty"`
	Access             *RepositoryDirectoryAccess `json:"access,omitempty"`
	GitLab             []GitLabWeb                `json:"gitLab,omitempty"`
	Scope              ResourceScope              `json:"scope"`
	ProjectID          ResourceID                 `json:"projectId"`
	Items              []RepositoryBinding        `json:"items"`
	NextAfter          ResourceID                 `json:"nextAfter,omitempty"`
}

const (
	RepositoryDiscoveryPageSize = 8
	MaxRepositoryPage           = 10000
)

// Only the read identity of the approved connection is used. These are
// candidates, not bindings, webhook permissions or delivery assignments.
type RepositoryCandidates struct {
	Scope                   ResourceScope           `json:"scope"`
	ProjectID               ResourceID              `json:"projectId"`
	SourceConnectionID      ResourceID              `json:"sourceConnectionId"`
	SourceConnectionVersion uint64                  `json:"sourceConnectionVersion"`
	ObservedAt              time.Time               `json:"observedAt"`
	Page                    uint64                  `json:"page"`
	HasMore                 bool                    `json:"hasMore"`
	Items                   []RepositoryBindingSpec `json:"items"`
}

type CreateRepositoryBindingRequest struct {
	// The project picker confirms a fresh remote read. Preconfigured
	// deployments also support provisioning pending bindings offline.
	SourceConnectionVersion *uint64               `json:"sourceConnectionVersion,omitempty"`
	ID                      ResourceID            `json:"id"`
	Name                    string                `json:"name"`
	ProjectID               ResourceID            `json:"projectId"`
	Spec                    RepositoryBindingSpec `json:"spec"`
}

type UpdateRepositoryBindingRequest struct {
	Spec RepositoryBindingSpec `json:"spec"`
}

// PipelineDraftSpec contains only choices available to a tenant. It cannot
// carry commands, images, host paths, credentials, or provider-native data.
type PipelineDraftSpec struct {
	SourceDirectory     string                 `json:"sourceDirectory,omitempty"`
	VerificationGraph   *VerificationGraph     `json:"verificationGraph,omitempty"`
	RepositoryBindingID ResourceID             `json:"repositoryBindingId"`
	TriggerPolicy       TriggerPolicy          `json:"triggerPolicy"`
	VerificationProfile VerificationProfile    `json:"verificationProfile"`
	DependencyEgress    DependencyEgressPolicy `json:"dependencyEgress"`
	ReporterPolicy      ReporterPolicy         `json:"reporterPolicy"`
}

type PipelineDraft struct {
	Spec          PipelineDraftSpec `json:"spec"`
	ContentDigest string            `json:"contentDigest"`
}

type PipelineRevisionReference struct {
	ID            ResourceID `json:"id"`
	Revision      uint64     `json:"revision"`
	ContentDigest string     `json:"contentDigest"`
}

type Pipeline struct {
	APIVersion     string                     `json:"apiVersion"`
	Kind           string                     `json:"kind"`
	Metadata       ResourceMetadata           `json:"metadata"`
	ProjectID      ResourceID                 `json:"projectId"`
	Draft          PipelineDraft              `json:"draft"`
	ActiveRevision *PipelineRevisionReference `json:"activeRevision,omitempty"`
}

type CreatePipelineRequest struct {
	ID        ResourceID        `json:"id"`
	Name      string            `json:"name"`
	ProjectID ResourceID        `json:"projectId"`
	Draft     PipelineDraftSpec `json:"draft"`
}

type UpdatePipelineDraftRequest struct {
	Draft PipelineDraftSpec `json:"draft"`
}

type VerificationStep struct {
	Ordinal uint32               `json:"ordinal"`
	Kind    VerificationStepKind `json:"kind"`
}

type VerificationLimits struct {
	StepTimeoutSeconds uint32 `json:"stepTimeoutSeconds"`
	RunTimeoutSeconds  uint32 `json:"runTimeoutSeconds"`
	CPUMillis          int64  `json:"cpuMillis"`
	MemoryBytes        int64  `json:"memoryBytes"`
	WritableBytes      int64  `json:"writableBytes"`
	ProcessLimit       uint32 `json:"processLimit"`
	MaxLogBytes        int64  `json:"maxLogBytes"`
}

// PipelineRevisionSpec is the fully resolved, immutable execution contract.
// Human-readable command text and executor-vendor details are deliberately
// absent; closed step and profile identities carry those semantics.
type PipelineRevisionSpec struct {
	SourceDirectory         string                 `json:"sourceDirectory,omitempty"`
	RepositoryBindingID     ResourceID             `json:"repositoryBindingId"`
	RepositoryBindingDigest string                 `json:"repositoryBindingDigest"`
	TriggerPolicy           TriggerPolicy          `json:"triggerPolicy"`
	VerificationProfile     VerificationProfile    `json:"verificationProfile"`
	VerificationGraph       *VerificationGraph     `json:"verificationGraph,omitempty"`
	ExecutorProfile         ExecutorProfile        `json:"executorProfile"`
	ToolchainImageDigest    string                 `json:"toolchainImageDigest"`
	DependencyEgress        DependencyEgressPolicy `json:"dependencyEgress"`
	ReporterPolicy          ReporterPolicy         `json:"reporterPolicy"`
	Steps                   []VerificationStep     `json:"steps"`
	Limits                  VerificationLimits     `json:"limits"`
}

type SubjectRef struct {
	Kind SubjectKind `json:"kind"`
	ID   string      `json:"id"`
}

type PipelineRevision struct {
	APIVersion    string               `json:"apiVersion"`
	Kind          string               `json:"kind"`
	ID            ResourceID           `json:"id"`
	Scope         ResourceScope        `json:"scope"`
	PipelineID    ResourceID           `json:"pipelineId"`
	ProjectID     ResourceID           `json:"projectId"`
	Revision      uint64               `json:"revision"`
	Spec          PipelineRevisionSpec `json:"spec"`
	ContentDigest string               `json:"contentDigest"`
	ActivatedBy   SubjectRef           `json:"activatedBy"`
	ActivatedAt   time.Time            `json:"activatedAt"`
}

// PipelineActivation is the atomic result of activating one draft. The
// Pipeline points at the exact immutable revision returned alongside it.
type PipelineActivation struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Pipeline   Pipeline         `json:"pipeline"`
	Revision   PipelineRevision `json:"revision"`
}

// ChangeIdentity is provider-neutral, authenticated source identity. Commit
// values are Git object IDs; CanonicalPayloadDigest below is the security
// digest of the untouched provider request.
type ChangeIdentity struct {
	Number            uint64       `json:"number"`
	Action            ChangeAction `json:"action"`
	HeadCommit        string       `json:"headCommit"`
	TrustedBaseCommit string       `json:"trustedBaseCommit"`
}

// SourceEventSpec contains the immutable normalized fields admitted from one
// authenticated source-provider delivery. Provider-native payloads and actor
// claims are deliberately absent.
type SourceEventSpec struct {
	ProjectID               ResourceID     `json:"projectId"`
	SourceConnectionID      ResourceID     `json:"sourceConnectionId"`
	RepositoryBindingID     ResourceID     `json:"repositoryBindingId"`
	RepositoryBindingDigest string         `json:"repositoryBindingDigest"`
	ExternalRepositoryID    ResourceID     `json:"externalRepositoryId"`
	DeliveryID              string         `json:"deliveryId"`
	CanonicalPayloadDigest  string         `json:"canonicalPayloadDigest"`
	Change                  ChangeIdentity `json:"change"`
}

type SourceEvent struct {
	APIVersion    string          `json:"apiVersion"`
	Kind          string          `json:"kind"`
	ID            ResourceID      `json:"id"`
	Scope         ResourceScope   `json:"scope"`
	Spec          SourceEventSpec `json:"spec"`
	ContentDigest string          `json:"contentDigest"`
	ReceivedAt    time.Time       `json:"receivedAt"`
}

// PipelineRunInput seals the immutable event and PipelineRevision selected at
// admission. The duplicated commits and binding digests avoid consulting
// mutable configuration during later execution and support evidence reads.
type PipelineRunInput struct {
	SourceEventID           ResourceID     `json:"sourceEventId"`
	SourceEventDigest       string         `json:"sourceEventDigest"`
	PipelineRevisionID      ResourceID     `json:"pipelineRevisionId"`
	PipelineRevisionDigest  string         `json:"pipelineRevisionDigest"`
	RepositoryBindingID     ResourceID     `json:"repositoryBindingId"`
	RepositoryBindingDigest string         `json:"repositoryBindingDigest"`
	Change                  ChangeIdentity `json:"change"`
}

type PipelineRunStatus struct {
	State                   PipelineRunState  `json:"state"`
	Stage                   PipelineRunStage  `json:"stage"`
	Reason                  PipelineRunReason `json:"reason,omitempty"`
	ResourceVersion         uint64            `json:"resourceVersion"`
	ObservedAt              time.Time         `json:"observedAt"`
	CancellationRequestedAt *time.Time        `json:"cancellationRequestedAt,omitempty"`
	CompletedAt             *time.Time        `json:"completedAt,omitempty"`
}

// PipelineRunReplay records the immutable IAM-authorized cause of a manual
// replay. It deliberately lives outside PipelineRunInput so replayed work has
// the exact same executor input and input digest as the selected source run.
type PipelineRunReplay struct {
	SourceRunID ResourceID `json:"sourceRunId"`
	CommandID   ResourceID `json:"commandId"`
	RequestedBy SubjectRef `json:"requestedBy"`
}

// MergeTrial identifies the actual code given to VERIFY. PREPARED only
// confirms acquisition. The run outcome decides whether the checks passed.
type MergeTrial struct {
	Status        string `json:"status"`
	MergeBase     string `json:"mergeBase,omitempty"`
	ArchiveDigest string `json:"archiveDigest,omitempty"`
}

type PipelineRun struct {
	APIVersion  string             `json:"apiVersion"`
	Kind        string             `json:"kind"`
	ID          ResourceID         `json:"id"`
	Scope       ResourceScope      `json:"scope"`
	ProjectID   ResourceID         `json:"projectId"`
	PipelineID  ResourceID         `json:"pipelineId"`
	Input       PipelineRunInput   `json:"input"`
	InputDigest string             `json:"inputDigest"`
	Replay      *PipelineRunReplay `json:"replay,omitempty"`
	MergeTrial  *MergeTrial        `json:"mergeTrial,omitempty"`
	Status      PipelineRunStatus  `json:"status"`
	CreatedAt   time.Time          `json:"createdAt"`
	UpdatedAt   time.Time          `json:"updatedAt"`
}

// PipelineRunLogChunk is the public, normalized evidence for one verification
// step. Executor identities, native byte counts, integrity digests, commands,
// paths, and environment data remain behind the delivery boundary.
type PipelineRunLogChunk struct {
	// Independent archives retain their VERIFY attempt. Reusable tasks
	// additionally carry the instance key from the frozen graph.
	Attempt uint32 `json:"attempt,omitempty"`
	NodeID  string `json:"nodeId,omitempty"`
	// Sequence belongs to the whole run. Only independently reserved nodes
	// have a local counter, which restarts at one for each node.
	NodeSequence *uint64          `json:"nodeSequence,omitempty"`
	Sequence     uint64           `json:"sequence"`
	Step         VerificationStep `json:"step"`
	Content      string           `json:"content"`
	ExpiresAt    time.Time        `json:"expiresAt"`
}

// VerificationLogNode selects the independent output for one VERIFY attempt.
// A change of worker lease does not change the attempt.
type VerificationLogNode struct {
	NodeID  string               `json:"nodeId,omitempty"`
	Task    VerificationStepKind `json:"task"`
	Attempt uint32               `json:"attempt"`
}

func (node VerificationLogNode) Key() string {
	if node.NodeID != "" {
		return node.NodeID
	}
	return string(node.Task)
}

func (chunk PipelineRunLogChunk) Node() VerificationLogNode {
	return VerificationLogNode{Task: chunk.Step.Kind, NodeID: chunk.NodeID, Attempt: chunk.Attempt}
}

// VerificationLogPreview is a replaceable sample of complete normalized
// lines. ThroughBytes is local to a slot, never a paging cursor or a verdict.
type VerificationLogPreview struct {
	Node         VerificationLogNode `json:"node"`
	ThroughBytes int64               `json:"throughBytes"`
	Content      string              `json:"content"`
	ObservedAt   time.Time           `json:"observedAt"`
	ExpiresAt    time.Time           `json:"expiresAt"`
}

// PipelineRunLogPage is an exact-cursor, fixed-size page. Truncated is true
// when retained output after the requested cursor has already expired; an
// empty page is therefore distinguishable from output that never existed.
type PipelineRunLogPage struct {
	Node          *VerificationLogNode  `json:"node,omitempty"`
	APIVersion    string                `json:"apiVersion"`
	Kind          string                `json:"kind"`
	RunID         ResourceID            `json:"runId"`
	AfterSequence uint64                `json:"afterSequence"`
	NextSequence  uint64                `json:"nextSequence"`
	Chunks        []PipelineRunLogChunk `json:"chunks"`
	HasMore       bool                  `json:"hasMore"`
	Truncated     bool                  `json:"truncated"`
	ReadAt        time.Time             `json:"readAt"`
}

type Readiness struct {
	APIVersion    string         `json:"apiVersion"`
	Kind          string         `json:"kind"`
	State         ReadinessState `json:"state"`
	SchemaVersion uint64         `json:"schemaVersion"`
	CheckedAt     time.Time      `json:"checkedAt"`
}

type FieldViolation struct {
	Field       string `json:"field"`
	Description string `json:"description"`
}

type Problem struct {
	Type       string           `json:"type"`
	Title      string           `json:"title"`
	Status     int              `json:"status"`
	Code       ErrorCode        `json:"code"`
	Detail     string           `json:"detail,omitempty"`
	Instance   string           `json:"instance,omitempty"`
	TraceID    string           `json:"traceId"`
	Retryable  bool             `json:"retryable"`
	Violations []FieldViolation `json:"violations,omitempty"`
}
