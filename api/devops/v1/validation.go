package devopsv1

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	idPattern                = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	namePattern              = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	projectNamePattern       = regexp.MustCompile(`^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N} ._-]{0,61}[\p{L}\p{M}\p{N}])?$`)
	digestPattern            = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	fieldPattern             = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.\[\]-]{0,127}$`)
	hostPattern              = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	repositorySegmentPattern = regexp.MustCompile(
		`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$`,
	)
	branchPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	deliveryIDPattern = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
	gitObjectIDPattern   = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	pipelineRunIDPattern = regexp.MustCompile(`^pipeline-run-[0-9a-f]{48}$`)
	operationIDPattern   = regexp.MustCompile(`^operation-[0-9a-f]{64}$`)
)

func ValidateID(name, value string) error {
	if !idPattern.MatchString(value) {
		return fmt.Errorf("%s must be an opaque 1-128 character identifier", name)
	}
	return nil
}

func ValidatePipelineRunID(name string, value ResourceID) error {
	if !pipelineRunIDPattern.MatchString(string(value)) {
		return fmt.Errorf("%s must be a canonical PipelineRun identity", name)
	}
	return nil
}

func ValidateOperationID(name string, value ResourceID) error {
	if !operationIDPattern.MatchString(string(value)) {
		return fmt.Errorf("%s must be a canonical Operation identity", name)
	}
	return nil
}

func ValidateDigest(name, value string) error {
	if !digestPattern.MatchString(value) {
		return fmt.Errorf("%s must be a lowercase sha256 digest", name)
	}
	return nil
}

func ValidateResourceScope(value ResourceScope) error {
	return ValidateID("scope.tenantId", string(value.TenantID))
}

func ValidateResourceMetadata(value ResourceMetadata) error {
	if !namePattern.MatchString(value.Name) {
		return errors.Join(validateResourceIdentity(value), errors.New("metadata.name must be a DNS label"))
	}
	return validateResourceIdentity(value)
}

func validateResourceIdentity(value ResourceMetadata) error {
	var problems []error
	problems = append(problems,
		ValidateID("metadata.id", string(value.ID)),
		ValidateResourceScope(value.Scope),
		validateContractTime("metadata.createdAt", value.CreatedAt),
		validateContractTime("metadata.updatedAt", value.UpdatedAt),
	)
	if value.ResourceVersion == 0 || value.ResourceVersion > MaximumContractInteger {
		problems = append(problems, errors.New("metadata.resourceVersion is invalid"))
	}
	if value.UpdatedAt.Before(value.CreatedAt) {
		problems = append(problems, errors.New("metadata.updatedAt cannot precede createdAt"))
	}
	return errors.Join(problems...)
}

func ValidateDevOpsProject(value DevOpsProject) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "DevOpsProject" {
		problems = append(problems, errors.New("DevOps project type metadata is invalid"))
	}
	problems = append(problems, validateResourceIdentity(value.Metadata), validateProjectName(value.Metadata.Name))
	return errors.Join(problems...)
}

func ValidateCreateDevOpsProjectRequest(value CreateDevOpsProjectRequest) error {
	return errors.Join(ValidateID("id", string(value.ID)), validateProjectName(value.Name))
}

func validateProjectName(name string) error {
	if !projectNamePattern.MatchString(name) {
		return errors.New("invalid project display name")
	}
	return nil
}

// ValidateGitLabCredentialRef prevents a pasted default GitLab access token
// from being stored as a publicly readable connection reference.
func ValidateGitLabCredentialRef(ref ResourceID) error {
	if strings.HasPrefix(strings.ToLower(string(ref)), "glpat-") {
		return errors.New("expected an API credential reference, not a token")
	}
	return ValidateID("spec.fetchCredentialRef", string(ref))
}

var (
	gitLabOpaque    = regexp.MustCompile(`^[a-zA-Z0-9_-]{20,256}$`)
	gitLabState     = regexp.MustCompile(`^[a-f0-9]{64}$`)
	gitLabChallenge = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)
	gitLabLogin     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,255}$`)
)

const GitLabCallbackPath = "/console/gitlab-return/"

func ValidateGitLabApplication(id, callback string) bool {
	return gitLabOpaque.MatchString(id) && strings.HasSuffix(callback, GitLabCallbackPath) &&
		validateEndpointOrigin(strings.TrimSuffix(callback, GitLabCallbackPath)) == nil
}

func (q GitLabAccountRequest) Valid() bool {
	switch q.Action {
	case "STATUS", "AUTHORIZE", "DISCONNECT":
		return q.State == "" && q.Code == ""
	case "EXCHANGE":
		return gitLabState.MatchString(q.State) && gitLabOpaque.MatchString(q.Code)
	}
	return false
}

func (a GitLabAccount) ValidFor(q GitLabAccountRequest) bool {
	if !q.Valid() {
		return false
	}
	switch a.Status {
	case "UNLINKED", "REVOKE_UNCONFIRMED":
		return (q.Action == "DISCONNECT" || q.Action == "STATUS" && a.Status == "UNLINKED") && a == (GitLabAccount{Status: a.Status})
	case "AUTHORIZE":
		return q.Action == "AUTHORIZE" && ValidateGitLabApplication(a.ClientID, a.RedirectURI) &&
			gitLabState.MatchString(a.State) && gitLabChallenge.MatchString(a.Challenge) && a.UserID == "" && a.Username == "" && a.ExpiresAt == 0
	case "LINKED":
		id, e := strconv.ParseInt(a.UserID, 10, 64)
		return (q.Action == "STATUS" || q.Action == "EXCHANGE") && e == nil && id > 0 && strconv.FormatInt(id, 10) == a.UserID && gitLabLogin.MatchString(a.Username) &&
			a.ExpiresAt > 0 && a.ExpiresAt <= 253402300799 && a.ClientID == "" && a.RedirectURI == "" && a.State == "" && a.Challenge == ""
	}
	return false
}

func ValidateSourceConnectionSpec(value SourceConnectionSpec) error {
	problems := []error{
		ValidateID("spec.adapterId", string(value.AdapterID)),
		validateEndpointOrigin(value.EndpointOrigin),
	}
	if value.AdapterID == GitLabAdapterID {
		if value.GitLabAccess != "" && value.GitLabAccess != GitLabPersonal && value.GitLabAccess != GitLabPaused {
			problems = append(problems, errors.New("invalid GitLab access policy"))
		}
		if value.GitLabAccess == GitLabPersonal || value.GitLabOAuthRef != "" {
			problems = append(problems, ValidateGitLabCredentialRef(value.GitLabOAuthRef))
			if value.GitLabOAuthRef == value.FetchCredentialRef {
				problems = append(problems, errors.New("GitLab application and team credentials must be distinct"))
			}
		}
		problems = append(problems, ValidateGitLabCredentialRef(value.FetchCredentialRef))
		if value.WebhookSecretRef != "" || value.ReportCredentialRef != "" {
			problems = append(problems, errors.New("a GitLab connection only accepts its API credential reference"))
		}
		return errors.Join(problems...)
	}
	if value.GitLabAccess != "" || value.GitLabOAuthRef != "" {
		problems = append(problems, errors.New("GitLab settings on a different provider"))
	}
	problems = append(problems,
		ValidateID("spec.fetchCredentialRef", string(value.FetchCredentialRef)),
		ValidateID("spec.webhookSecretRef", string(value.WebhookSecretRef)),
		ValidateID("spec.reportCredentialRef", string(value.ReportCredentialRef)),
	)
	if value.WebhookSecretRef == value.FetchCredentialRef ||
		value.WebhookSecretRef == value.ReportCredentialRef ||
		value.FetchCredentialRef == value.ReportCredentialRef {
		problems = append(problems, errors.New("source connection credential references must be distinct"))
	}
	return errors.Join(problems...)
}

func ValidateSourceConnectionStatus(value SourceConnectionStatus) error {
	var problems []error
	if !contains(SourceConnectionHealthStates(), value.Health) ||
		!contains(SourceConnectionHealthReasons(), value.Reason) ||
		!validSourceConnectionHealthPair(value.Health, value.Reason) {
		problems = append(problems, errors.New("source connection health is invalid"))
	}
	problems = append(problems, validateContractTime("status.observedAt", value.ObservedAt))
	return errors.Join(problems...)
}

func ValidateSourceConnection(value SourceConnection) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "SourceConnection" {
		problems = append(problems, errors.New("source connection type metadata is invalid"))
	}
	problems = append(problems,
		ValidateResourceMetadata(value.Metadata),
		ValidateSourceConnectionSpec(value.Spec),
		ValidateSourceConnectionStatus(value.Status),
	)
	if value.Status.ObservedAt.Before(value.Metadata.CreatedAt) ||
		value.Status.ObservedAt.After(value.Metadata.UpdatedAt) {
		problems = append(problems, errors.New("source connection observation time is invalid"))
	}
	return errors.Join(problems...)
}

func ValidateCreateSourceConnectionRequest(value CreateSourceConnectionRequest) error {
	var problems []error
	problems = append(problems,
		ValidateID("id", string(value.ID)),
		ValidateSourceConnectionSpec(value.Spec),
	)
	if !namePattern.MatchString(value.Name) {
		problems = append(problems, errors.New("name must be a DNS label"))
	}
	return errors.Join(problems...)
}

func ValidateUpdateSourceConnectionRequest(value UpdateSourceConnectionRequest) error {
	return ValidateSourceConnectionSpec(value.Spec)
}

// ValidateEndpointOrigin exposes the same canonical HTTPS-origin contract to
// installation-owned source trust without making trust material part of a
// SourceConnection resource.
func ValidateEndpointOrigin(value string) error {
	return validateEndpointOrigin(value)
}

// RepositoryMatchesSource checks the source-specific shape after validation
// of the generic binding. Discovery and observation verify remote identity.
func RepositoryMatchesSource(adapter ResourceID, spec RepositoryBindingSpec) bool {
	if adapter != GitLabAdapterID {
		return strings.Count(spec.RepositoryPath, "/") == 1
	}
	id, err := strconv.ParseInt(string(spec.ExternalRepositoryID), 10, 64)
	return err == nil && id > 0 && strconv.FormatInt(id, 10) == string(spec.ExternalRepositoryID)
}

func ValidateRepositoryBindingSpec(value RepositoryBindingSpec) error {
	return errors.Join(
		ValidateID("spec.sourceConnectionId", string(value.SourceConnectionID)),
		ValidateID("spec.externalRepositoryId", string(value.ExternalRepositoryID)),
		ValidateRepositoryPath(value.RepositoryPath),
		validateTrustedBranch(value.TrustedDefaultBranch),
	)
}

// ValidateTrustedDefaultBranch exposes the same closed branch-name contract to
// provider adapters without making provider payload types part of this API.
func ValidateTrustedDefaultBranch(value string) error {
	return validateTrustedBranch(value)
}

func ValidateRepositoryBindingStatus(value RepositoryBindingStatus) error {
	var problems []error
	if !contains(RepositoryBindingHealthStates(), value.Health) ||
		!contains(RepositoryBindingHealthReasons(), value.Reason) ||
		!validRepositoryBindingHealthPair(value.Health, value.Reason) {
		problems = append(problems, errors.New("repository binding health is invalid"))
	}
	problems = append(problems, validateContractTime("status.observedAt", value.ObservedAt))
	return errors.Join(problems...)
}

func ValidateRepositoryBinding(value RepositoryBinding) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "RepositoryBinding" {
		problems = append(problems, errors.New("repository binding type metadata is invalid"))
	}
	problems = append(problems,
		ValidateResourceMetadata(value.Metadata),
		ValidateID("projectId", string(value.ProjectID)),
		ValidateRepositoryBindingSpec(value.Spec),
		validateExactDigest(
			"contentDigest", value.ContentDigest, RepositoryBindingSpecDigest(value.Spec),
		),
		ValidateRepositoryBindingStatus(value.Status),
	)
	if value.Status.ObservedAt.Before(value.Metadata.CreatedAt) ||
		value.Status.ObservedAt.After(value.Metadata.UpdatedAt) {
		problems = append(problems, errors.New("repository binding observation time is invalid"))
	}
	return errors.Join(problems...)
}

func ValidateCreateRepositoryBindingRequest(value CreateRepositoryBindingRequest) error {
	var problems []error
	if version := value.SourceConnectionVersion; version != nil && (*version == 0 || *version > MaximumContractInteger) {
		problems = append(problems, errors.New("invalid source connection version"))
	}
	problems = append(problems,
		ValidateID("id", string(value.ID)),
		ValidateID("projectId", string(value.ProjectID)),
		ValidateRepositoryBindingSpec(value.Spec),
	)
	if !namePattern.MatchString(value.Name) {
		problems = append(problems, errors.New("name must be a DNS label"))
	}
	return errors.Join(problems...)
}

func ValidateUpdateRepositoryBindingRequest(value UpdateRepositoryBindingRequest) error {
	return ValidateRepositoryBindingSpec(value.Spec)
}

func validateVerificationProfile(profile VerificationProfile, graph *VerificationGraph) error {
	switch profile {
	case VerificationGo126OfflineV1:
		if graph != nil {
			return errors.New("only a graph profile can carry dependencies")
		}
		return nil
	case VerificationGo126OfflineDAGV1:
		if graph == nil {
			return errors.New("verification graph is required")
		}
		_, err := CompileVerificationGraph(*graph)
		return err
	default:
		return errors.New("verificationProfile is not supported")
	}
}

// A source directory is a path inside the verified commit, never a path
// on the host. Empty retains the original whole-repository contract.
const SourceDirectoryPattern = `^([A-Za-z0-9][A-Za-z0-9_-]{0,47}/){0,7}[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`
const MaxSourceDirectoryLength = 128

var sourceDirectoryPattern = regexp.MustCompile(SourceDirectoryPattern)

func validateSourceDirectory(dir string, graph *VerificationGraph) error {
	if dir != "" && (len(dir) > MaxSourceDirectoryLength || !sourceDirectoryPattern.MatchString(dir) || graph != nil && graph.MergeCandidate) {
		return errors.New("sourceDirectory requires a bounded repository-relative directory and HEAD checkout")
	}
	return nil
}

func ValidatePipelineDraftSpec(value PipelineDraftSpec) error {
	var problems []error
	problems = append(problems, ValidateID("repositoryBindingId", string(value.RepositoryBindingID)))
	if !contains(TriggerPolicies(), value.TriggerPolicy) {
		problems = append(problems, errors.New("triggerPolicy is not supported"))
	}
	problems = append(problems, validateVerificationProfile(value.VerificationProfile, value.VerificationGraph), validateSourceDirectory(value.SourceDirectory, value.VerificationGraph))
	if !contains(DependencyEgressPolicies(), value.DependencyEgress) {
		problems = append(problems, errors.New("dependencyEgress is not supported"))
	}
	if !contains(ReporterPolicies(), value.ReporterPolicy) {
		problems = append(problems, errors.New("reporterPolicy is not supported"))
	}
	return errors.Join(problems...)
}

func ValidatePipelineDraft(value PipelineDraft) error {
	return errors.Join(
		ValidatePipelineDraftSpec(value.Spec),
		validateExactDigest("draft.contentDigest", value.ContentDigest, PipelineDraftSpecDigest(value.Spec)),
	)
}

func ValidatePipelineRevisionReference(value PipelineRevisionReference) error {
	var problems []error
	problems = append(problems,
		ValidateID("activeRevision.id", string(value.ID)),
		ValidateDigest("activeRevision.contentDigest", value.ContentDigest),
	)
	if value.Revision == 0 || value.Revision > MaximumContractInteger {
		problems = append(problems, errors.New("activeRevision.revision is invalid"))
	}
	return errors.Join(problems...)
}

func ValidatePipeline(value Pipeline) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "Pipeline" {
		problems = append(problems, errors.New("Pipeline type metadata is invalid"))
	}
	problems = append(problems,
		ValidateResourceMetadata(value.Metadata),
		ValidateID("projectId", string(value.ProjectID)),
		ValidatePipelineDraft(value.Draft),
	)
	if value.ActiveRevision != nil {
		problems = append(problems, ValidatePipelineRevisionReference(*value.ActiveRevision))
	}
	return errors.Join(problems...)
}

func ValidateCreatePipelineRequest(value CreatePipelineRequest) error {
	var problems []error
	problems = append(problems,
		ValidateID("id", string(value.ID)),
		ValidateID("projectId", string(value.ProjectID)),
		ValidatePipelineDraftSpec(value.Draft),
	)
	if !namePattern.MatchString(value.Name) {
		problems = append(problems, errors.New("name must be a DNS label"))
	}
	return errors.Join(problems...)
}

func ValidateUpdatePipelineDraftRequest(value UpdatePipelineDraftRequest) error {
	return ValidatePipelineDraftSpec(value.Draft)
}

func ValidateVerificationLimits(value VerificationLimits) error {
	if value != FixedVerificationLimits() {
		return errors.New("verification limits do not match the approved profile")
	}
	return nil
}

func ValidatePipelineRevisionSpec(value PipelineRevisionSpec) error {
	var problems []error
	problems = append(problems,
		ValidateID("spec.repositoryBindingId", string(value.RepositoryBindingID)),
		ValidateDigest("spec.repositoryBindingDigest", value.RepositoryBindingDigest),
		ValidateDigest("spec.toolchainImageDigest", value.ToolchainImageDigest),
		ValidateVerificationLimits(value.Limits),
		validateSourceDirectory(value.SourceDirectory, value.VerificationGraph),
		validateVerificationProfile(value.VerificationProfile, value.VerificationGraph),
	)
	if value.TriggerPolicy != TriggerChange ||
		value.ExecutorProfile != ExecutorMatrixNativeIsolatedV1 ||
		value.ToolchainImageDigest != Go126OfflineToolchainImageDigest ||
		value.DependencyEgress != DependencyEgressNone ||
		value.ReporterPolicy != ReporterChangeCheckV1 {
		problems = append(problems, errors.New("revision does not match the approved execution profile"))
	}
	wantSteps := FixedVerificationSteps()
	if !slices.Equal(value.Steps, wantSteps) {
		problems = append(problems, errors.New("verification steps do not match the approved profile"))
	}
	return errors.Join(problems...)
}

func ValidateSubjectRef(value SubjectRef) error {
	var problems []error
	if !contains(SubjectKinds(), value.Kind) {
		problems = append(problems, errors.New("subject kind is invalid"))
	}
	problems = append(problems, ValidateID("subject.id", value.ID))
	return errors.Join(problems...)
}

func ValidatePipelineRevision(value PipelineRevision) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "PipelineRevision" {
		problems = append(problems, errors.New("Pipeline revision type metadata is invalid"))
	}
	problems = append(problems,
		ValidateID("id", string(value.ID)),
		ValidateResourceScope(value.Scope),
		ValidateID("pipelineId", string(value.PipelineID)),
		ValidateID("projectId", string(value.ProjectID)),
		ValidatePipelineRevisionSpec(value.Spec),
		ValidateSubjectRef(value.ActivatedBy),
		validateContractTime("activatedAt", value.ActivatedAt),
	)
	if value.Revision == 0 || value.Revision > MaximumContractInteger {
		problems = append(problems, errors.New("revision is invalid"))
	}
	contentDigest := PipelineRevisionSpecDigest(value.Spec)
	problems = append(problems, validateExactDigest("contentDigest", value.ContentDigest, contentDigest))
	expectedID, err := PipelineRevisionID(value.Scope, value.PipelineID, value.Revision, contentDigest)
	if err != nil || value.ID != expectedID {
		problems = append(problems, errors.New("Pipeline revision identity is invalid"))
	}
	return errors.Join(problems...)
}

func ValidatePipelineActivation(value PipelineActivation) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "PipelineActivation" {
		problems = append(problems, errors.New("Pipeline activation type metadata is invalid"))
	}
	spec := value.Revision.Spec
	resolved := PipelineDraftSpec{SourceDirectory: spec.SourceDirectory, RepositoryBindingID: spec.RepositoryBindingID, TriggerPolicy: spec.TriggerPolicy,
		VerificationProfile: spec.VerificationProfile, VerificationGraph: spec.VerificationGraph,
		DependencyEgress: spec.DependencyEgress, ReporterPolicy: spec.ReporterPolicy}
	if value.Pipeline.Draft.ContentDigest != PipelineDraftSpecDigest(resolved) {
		problems = append(problems, errors.New("activation must resolve its submitted draft"))
	}
	return errors.Join(append(problems, ValidateActiveRevision(value.Pipeline, value.Revision))...)
}

// ValidateActiveRevision checks the immutable association used at admission.
// A later draft is allowed to differ from the revision still taking traffic.
func ValidateActiveRevision(pipeline Pipeline, revision PipelineRevision) error {
	var problems []error
	problems = append(problems, ValidatePipeline(pipeline), ValidatePipelineRevision(revision))
	active := pipeline.ActiveRevision
	if active == nil || active.ID != revision.ID ||
		active.Revision != revision.Revision ||
		active.ContentDigest != revision.ContentDigest ||
		pipeline.Metadata.Scope != revision.Scope ||
		pipeline.Metadata.ID != revision.PipelineID ||
		pipeline.ProjectID != revision.ProjectID {
		problems = append(problems, errors.New("Pipeline activation does not bind one exact revision"))
	}
	return errors.Join(problems...)
}

func ValidateChangeIdentity(value ChangeIdentity) error {
	var problems []error
	if value.Number == 0 || value.Number > MaximumContractInteger {
		problems = append(problems, errors.New("change number is invalid"))
	}
	if !contains(ChangeActions(), value.Action) {
		problems = append(problems, errors.New("change action is invalid"))
	}
	if !gitObjectIDPattern.MatchString(value.HeadCommit) {
		problems = append(problems, errors.New("head commit is invalid"))
	}
	if !gitObjectIDPattern.MatchString(value.TrustedBaseCommit) {
		problems = append(problems, errors.New("trusted base commit is invalid"))
	}
	return errors.Join(problems...)
}

func ValidateSourceEventSpec(value SourceEventSpec) error {
	return errors.Join(
		ValidateID("spec.projectId", string(value.ProjectID)),
		ValidateID("spec.sourceConnectionId", string(value.SourceConnectionID)),
		ValidateID("spec.repositoryBindingId", string(value.RepositoryBindingID)),
		ValidateDigest("spec.repositoryBindingDigest", value.RepositoryBindingDigest),
		ValidateID("spec.externalRepositoryId", string(value.ExternalRepositoryID)),
		validateDeliveryID(value.DeliveryID),
		ValidateDigest("spec.canonicalPayloadDigest", value.CanonicalPayloadDigest),
		ValidateChangeIdentity(value.Change),
	)
}

func ValidateSourceEvent(value SourceEvent) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "SourceEvent" {
		problems = append(problems, errors.New("source event type metadata is invalid"))
	}
	problems = append(problems,
		ValidateID("id", string(value.ID)),
		ValidateResourceScope(value.Scope),
		ValidateSourceEventSpec(value.Spec),
		validateExactDigest("contentDigest", value.ContentDigest, SourceEventSpecDigest(value.Spec)),
		validateContractTime("receivedAt", value.ReceivedAt),
	)
	expectedID, err := SourceEventID(value.Scope, value.Spec.SourceConnectionID, value.Spec.DeliveryID)
	if err != nil || value.ID != expectedID {
		problems = append(problems, errors.New("source event identity is invalid"))
	}
	return errors.Join(problems...)
}

func ValidatePipelineRunInput(value PipelineRunInput) error {
	return errors.Join(
		ValidateID("input.sourceEventId", string(value.SourceEventID)),
		ValidateDigest("input.sourceEventDigest", value.SourceEventDigest),
		ValidateID("input.pipelineRevisionId", string(value.PipelineRevisionID)),
		ValidateDigest("input.pipelineRevisionDigest", value.PipelineRevisionDigest),
		ValidateID("input.repositoryBindingId", string(value.RepositoryBindingID)),
		ValidateDigest("input.repositoryBindingDigest", value.RepositoryBindingDigest),
		ValidateChangeIdentity(value.Change),
	)
}

func ValidatePipelineRunReplay(value PipelineRunReplay) error {
	var problems []error
	problems = append(problems,
		ValidatePipelineRunID("replay.sourceRunId", value.SourceRunID),
		ValidateOperationID("replay.commandId", value.CommandID),
		ValidateSubjectRef(value.RequestedBy),
	)
	return errors.Join(problems...)
}

func ValidatePipelineRunStatus(value PipelineRunStatus) error {
	var problems []error
	if !contains(PipelineRunStates(), value.State) {
		problems = append(problems, errors.New("PipelineRun state is invalid"))
	}
	if !contains(PipelineRunStages(), value.Stage) {
		problems = append(problems, errors.New("PipelineRun stage is invalid"))
	}
	if value.Reason != "" && !contains(PipelineRunReasons(), value.Reason) {
		problems = append(problems, errors.New("PipelineRun reason is invalid"))
	}
	if value.ResourceVersion == 0 || value.ResourceVersion > MaximumContractInteger {
		problems = append(problems, errors.New("PipelineRun status resourceVersion is invalid"))
	}
	problems = append(problems, validateContractTime("status.observedAt", value.ObservedAt))
	if value.CancellationRequestedAt != nil {
		problems = append(problems, validateContractTime("status.cancellationRequestedAt", *value.CancellationRequestedAt))
		if value.CancellationRequestedAt.After(value.ObservedAt) {
			problems = append(problems, errors.New("PipelineRun cancellation request exceeds its observation time"))
		}
	}
	if value.CompletedAt != nil {
		problems = append(problems, validateContractTime("status.completedAt", *value.CompletedAt))
		if value.CompletedAt.After(value.ObservedAt) {
			problems = append(problems, errors.New("PipelineRun completion exceeds its observation time"))
		}
	}

	switch value.State {
	case PipelineRunQueued:
		if value.Stage != PipelineRunStageReceive ||
			value.Reason != PipelineRunReasonEventAdmitted ||
			value.ResourceVersion != 1 || value.CancellationRequestedAt != nil || value.CompletedAt != nil {
			problems = append(problems, errors.New("queued PipelineRun status is invalid"))
		}
	case PipelineRunFetching:
		if value.Stage != PipelineRunStageFetch || value.Reason != "" || value.CompletedAt != nil {
			problems = append(problems, errors.New("fetching PipelineRun status is invalid"))
		}
	case PipelineRunVerifying:
		if value.Stage != PipelineRunStageVerify || value.Reason != "" || value.CompletedAt != nil {
			problems = append(problems, errors.New("verifying PipelineRun status is invalid"))
		}
	case PipelineRunReporting:
		if value.Stage != PipelineRunStageReport || value.Reason != "" || value.CompletedAt != nil {
			problems = append(problems, errors.New("reporting PipelineRun status is invalid"))
		}
	case PipelineRunSucceeded:
		if value.Stage != PipelineRunStageReport || value.Reason != PipelineRunReasonCompleted ||
			value.CompletedAt == nil {
			problems = append(problems, errors.New("succeeded PipelineRun status is invalid"))
		}
	case PipelineRunFailed:
		if !pipelineRunFailureReason(value.Reason) || value.CompletedAt == nil {
			problems = append(problems, errors.New("failed PipelineRun status is invalid"))
		}
	case PipelineRunCancelled:
		if value.Reason != PipelineRunReasonCancelled || value.CancellationRequestedAt == nil || value.CompletedAt == nil {
			problems = append(problems, errors.New("cancelled PipelineRun status is invalid"))
		}
	case PipelineRunReconciling:
		if value.Stage != PipelineRunStageReport ||
			value.Reason != PipelineRunReasonExternalEffectUncertain || value.CompletedAt != nil {
			problems = append(problems, errors.New("reconciling PipelineRun status is invalid"))
		}
	case PipelineRunManualIntervention:
		if value.Stage != PipelineRunStageReport ||
			value.Reason != PipelineRunReasonReconciliationExhausted || value.CompletedAt == nil {
			problems = append(problems, errors.New("manual-intervention PipelineRun status is invalid"))
		}
	}
	return errors.Join(problems...)
}

func (t *MergeTrial) Equal(other *MergeTrial) bool {
	return t == other || t != nil && other != nil && *t == *other
}

func (t MergeTrial) ValidFor(status PipelineRunStatus, change ChangeIdentity) bool {
	switch t.Status {
	case "PREPARED":
		return (status.Stage == PipelineRunStageVerify || status.Stage == PipelineRunStageReport) &&
			gitObjectIDPattern.MatchString(t.MergeBase) && strings.Trim(t.MergeBase, "0") != "" &&
			len(t.MergeBase) == len(change.HeadCommit) && len(t.MergeBase) == len(change.TrustedBaseCommit) &&
			ValidateDigest("archiveDigest", t.ArchiveDigest) == nil
	case "CONFLICT", "UNAVAILABLE":
		return status.Stage == PipelineRunStageFetch && status.State == PipelineRunFailed &&
			(status.Reason == PipelineRunReasonSourceUnavailable ||
				t.Status == "UNAVAILABLE" && (status.Reason == PipelineRunReasonCommitMismatch || status.Reason == PipelineRunReasonDeadlineExceeded)) &&
			t.MergeBase == "" && t.ArchiveDigest == ""
	}
	return false
}

func ValidatePipelineRun(value PipelineRun) error {
	var problems []error
	if value.MergeTrial != nil && !value.MergeTrial.ValidFor(value.Status, value.Input.Change) {
		problems = append(problems, errors.New("invalid merge trial evidence"))
	}
	if value.APIVersion != APIVersion || value.Kind != "PipelineRun" {
		problems = append(problems, errors.New("PipelineRun type metadata is invalid"))
	}
	problems = append(problems,
		ValidateID("id", string(value.ID)),
		ValidateResourceScope(value.Scope),
		ValidateID("projectId", string(value.ProjectID)),
		ValidateID("pipelineId", string(value.PipelineID)),
		ValidatePipelineRunInput(value.Input),
		validateExactDigest("inputDigest", value.InputDigest, PipelineRunInputDigest(value.Input)),
		ValidatePipelineRunStatus(value.Status),
		validateContractTime("createdAt", value.CreatedAt),
		validateContractTime("updatedAt", value.UpdatedAt),
	)
	var expectedID ResourceID
	var err error
	if value.Replay == nil {
		expectedID, err = PipelineRunID(
			value.Scope,
			value.Input.SourceEventID,
			value.Input.PipelineRevisionID,
			value.InputDigest,
		)
	} else {
		problems = append(problems, ValidatePipelineRunReplay(*value.Replay))
		expectedID, err = ReplayedPipelineRunID(
			value.Scope,
			value.Replay.SourceRunID,
			value.Replay.CommandID,
			value.InputDigest,
		)
		if value.Replay.SourceRunID == value.ID {
			problems = append(problems, errors.New("PipelineRun cannot replay itself"))
		}
	}
	if err != nil || value.ID != expectedID {
		problems = append(problems, errors.New("PipelineRun identity is invalid"))
	}
	if value.UpdatedAt.Before(value.CreatedAt) || !value.UpdatedAt.Equal(value.Status.ObservedAt) {
		problems = append(problems, errors.New("PipelineRun observation time is invalid"))
	}
	if value.Status.State == PipelineRunQueued && !value.CreatedAt.Equal(value.UpdatedAt) {
		problems = append(problems, errors.New("queued PipelineRun timestamps are invalid"))
	}
	if value.Status.CompletedAt != nil && !value.Status.CompletedAt.Equal(value.UpdatedAt) {
		problems = append(problems, errors.New("terminal PipelineRun timestamp is invalid"))
	}
	if value.Status.CancellationRequestedAt != nil && value.Status.CancellationRequestedAt.Before(value.CreatedAt) {
		problems = append(problems, errors.New("PipelineRun cancellation request predates creation"))
	}
	return errors.Join(problems...)
}

func ValidatePipelineRunLogChunk(value PipelineRunLogChunk) error {
	var problems []error
	if value.Sequence == 0 || value.Sequence > uint64(FixedMaxLogBytes) {
		problems = append(problems, errors.New("PipelineRun log sequence is invalid"))
	}
	if n := value.NodeSequence; n != nil {
		node := value.Node()
		step, ok := VerificationStepForKey(node.Key())
		if !ok || step != value.Step || ValidateVerificationLogNode(&node) != nil ||
			*n < 1 || *n > FixedMaxLogChunksPerBatch || *n > value.Sequence ||
			value.Sequence-*n > (MaxVerificationNodes-1)*FixedMaxLogChunksPerBatch {
			problems = append(problems, errors.New("PipelineRun node log identity or sequence is invalid"))
		}
	} else if value.Attempt != 0 || value.NodeID != "" || !contains(FixedVerificationSteps(), value.Step) {
		problems = append(problems, errors.New("PipelineRun sequential log step is invalid"))
	}
	problems = append(problems,
		validatePipelineRunLogContent(value.Content),
		validateContractTime("log.expiresAt", value.ExpiresAt),
	)
	return errors.Join(problems...)
}

func ValidateVerificationLogNode(node *VerificationLogNode) error {
	if node == nil {
		return nil
	}
	step, ok := VerificationStepForKey(node.Key())
	if !ok || node.Attempt < 1 || node.Attempt > 100 || step.Kind != node.Task || (node.NodeID != "") != (node.Task == SourceFileSize) {
		return errors.New("invalid verification log node")
	}
	return nil
}

func ValidateVerificationLogPreview(p VerificationLogPreview) error {
	if ValidateVerificationLogNode(&p.Node) != nil ||
		p.ThroughBytes < int64(len(p.Content)) || p.ThroughBytes > FixedMaxLogBytes ||
		len(p.Content) > FixedMaxLogPreviewBytes || !strings.HasSuffix(p.Content, "\n") || validatePipelineRunLogContent(p.Content) != nil ||
		validateContractTime("observedAt", p.ObservedAt) != nil || validateContractTime("expiresAt", p.ExpiresAt) != nil ||
		!p.ObservedAt.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.ObservedAt) > FixedLogPreviewSeconds*time.Second {
		return errors.New("invalid verification log preview")
	}
	return nil
}

func ValidatePipelineRunLogPage(value PipelineRunLogPage) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "PipelineRunLogPage" {
		problems = append(problems, errors.New("PipelineRun log page type metadata is invalid"))
	}
	problems = append(problems,
		ValidatePipelineRunID("runId", value.RunID),
		validateContractTime("readAt", value.ReadAt),
		ValidateVerificationLogNode(value.Node),
	)
	if value.AfterSequence > uint64(FixedMaxLogBytes) ||
		value.NextSequence > uint64(FixedMaxLogBytes) ||
		value.NextSequence < value.AfterSequence {
		problems = append(problems, errors.New("PipelineRun log cursor is invalid"))
	}
	if value.Chunks == nil || len(value.Chunks) > FixedLogPageChunkCount {
		problems = append(problems, errors.New("PipelineRun log page size is invalid"))
	}
	if value.Node != nil && value.Truncated && len(value.Chunks) != 0 {
		return errors.New("an independent node log expires as one batch")
	}
	next := value.AfterSequence
	sealed := make(map[VerificationLogNode]bool)
	for index, chunk := range value.Chunks {
		problems = append(problems, ValidatePipelineRunLogChunk(chunk))
		if chunk.Sequence <= next {
			problems = append(problems, errors.New("PipelineRun log chunks are not ordered after the cursor"))
		}
		if !chunk.ExpiresAt.After(value.ReadAt) {
			problems = append(problems, errors.New("PipelineRun log chunk is expired"))
		}
		next = chunk.Sequence
		if node := value.Node; node != nil && (chunk.NodeSequence == nil || chunk.Node() != *node) {
			return errors.New("PipelineRun log chunk does not belong to the selected node")
		}
		if index == 0 {
			// A different node may have completed first. Its sequences are
			// outside the selected page, not expired or missing output.
			firstInNode := value.Node != nil && chunk.NodeSequence != nil && *chunk.NodeSequence == 1
			if chunk.NodeSequence != nil && !value.Truncated && !firstInNode && chunk.Sequence != value.AfterSequence+1 {
				problems = append(problems, errors.New("PipelineRun node log cursor gap"))
			}
			continue
		}
		prev := value.Chunks[index-1]
		switch {
		case (chunk.NodeSequence == nil) != (prev.NodeSequence == nil):
			problems = append(problems, errors.New("PipelineRun mixed sequential and node logs"))
		case chunk.NodeSequence == nil:
			if prev.Step.Ordinal > chunk.Step.Ordinal {
				problems = append(problems, errors.New("PipelineRun log steps are not ordered"))
			}
		case chunk.Sequence != prev.Sequence+1:
			problems = append(problems, errors.New("PipelineRun node log cursor gap"))
		case prev.Node() == chunk.Node():
			if *chunk.NodeSequence != *prev.NodeSequence+1 {
				problems = append(problems, errors.New("PipelineRun node log is not consecutive"))
			}
		default:
			// Each reservation seals exactly one batch. Different instances
			// can have the same catalog step and unrelated local counters.
			sealed[prev.Node()] = true
			if *chunk.NodeSequence != 1 || sealed[chunk.Node()] || chunk.Attempt < prev.Attempt {
				problems = append(problems, errors.New("PipelineRun node log boundary is invalid"))
			}
		}
	}
	if value.NextSequence != next {
		problems = append(problems, errors.New("PipelineRun log next cursor is invalid"))
	}
	if value.HasMore && len(value.Chunks) != FixedLogPageChunkCount {
		problems = append(problems, errors.New("PipelineRun log continuation is invalid"))
	}
	return errors.Join(problems...)
}

func ValidateReadiness(value Readiness) error {
	var problems []error
	if value.APIVersion != APIVersion || value.Kind != "Readiness" {
		problems = append(problems, errors.New("readiness type metadata is invalid"))
	}
	if !contains(ReadinessStates(), value.State) {
		problems = append(problems, errors.New("readiness state is invalid"))
	}
	if value.SchemaVersion == 0 || value.SchemaVersion > MaximumContractInteger {
		problems = append(problems, errors.New("readiness schemaVersion is invalid"))
	}
	problems = append(problems, validateContractTime("readiness.checkedAt", value.CheckedAt))
	return errors.Join(problems...)
}

func validateDeliveryID(value string) error {
	if !deliveryIDPattern.MatchString(value) || value == "00000000-0000-0000-0000-000000000000" {
		return errors.New("deliveryId must be a canonical non-zero UUID")
	}
	return nil
}

func pipelineRunFailureReason(value PipelineRunReason) bool {
	switch value {
	case PipelineRunReasonSourceUnavailable,
		PipelineRunReasonCommitMismatch,
		PipelineRunReasonExecutorUnavailable,
		PipelineRunReasonVerificationFailed,
		PipelineRunReasonDeadlineExceeded,
		PipelineRunReasonReportUnavailable,
		PipelineRunReasonReportConflict:
		return true
	default:
		return false
	}
}

func ValidateProblem(value Problem) error {
	var problems []error
	parsed, err := url.Parse(value.Type)
	if err != nil || !parsed.IsAbs() || parsed.Scheme != "https" || parsed.Host != "errors.matrix.xiak.com" {
		problems = append(problems, errors.New("problem type is invalid"))
	}
	if value.Status < 400 || value.Status > 599 || !contains(ErrorCodes(), value.Code) ||
		!errorCodeAcceptsStatus(value.Code, value.Status) {
		problems = append(problems, errors.New("problem status or code is invalid"))
	}
	problems = append(problems,
		validateSafeText("title", value.Title, 1, 160),
		ValidateID("traceId", value.TraceID),
	)
	if value.Detail != "" {
		problems = append(problems, validateSafeText("detail", value.Detail, 1, 512))
	}
	if value.Instance != "" && (!strings.HasPrefix(value.Instance, "/") ||
		validateSafeText("instance", value.Instance, 1, 256) != nil) {
		problems = append(problems, errors.New("problem instance is invalid"))
	}
	if len(value.Violations) > 32 {
		problems = append(problems, errors.New("too many field violations"))
	}
	previous := ""
	for _, violation := range value.Violations {
		if !fieldPattern.MatchString(violation.Field) || violation.Field <= previous {
			problems = append(problems, errors.New("field violations are invalid, duplicated, or unsorted"))
		}
		problems = append(problems, validateSafeText("violation.description", violation.Description, 1, 256))
		previous = violation.Field
	}
	return errors.Join(problems...)
}

func errorCodeAcceptsStatus(code ErrorCode, status int) bool {
	switch code {
	case ErrorInvalidArgument:
		return status == 400 || status == 422
	case ErrorUnauthenticated:
		return status == 401
	case ErrorForbidden:
		return status == 403
	case ErrorNotFound:
		return status == 404
	case ErrorMethodNotAllowed:
		return status == 405
	case ErrorConflict:
		return status == 409
	case ErrorResourceExhausted:
		return status == 429
	case ErrorPayloadTooLarge:
		return status == 413
	case ErrorUnsupportedMediaType:
		return status == 415
	case ErrorPreconditionRequired:
		return status == 428
	case ErrorPreconditionFailed:
		return status == 412
	case ErrorInternal:
		return status == 500
	case ErrorUnavailable:
		return status == 503
	default:
		return false
	}
}

func validateExactDigest(name, value, expected string) error {
	if ValidateDigest(name, value) != nil || value != expected {
		return fmt.Errorf("%s does not match canonical content", name)
	}
	return nil
}

func validateContractTime(name string, value time.Time) error {
	if value.IsZero() || value.Location() != time.UTC || value != value.Round(0) ||
		value.Nanosecond()%1_000 != 0 {
		return fmt.Errorf("%s is invalid", name)
	}
	return nil
}

func validateEndpointOrigin(value string) error {
	if validateSafeText("endpoint origin", value, 1, 512) != nil {
		return errors.New("endpoint origin is invalid")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.Opaque != "" || parsed.Path != "" ||
		parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || parsed.String() != value {
		return errors.New("endpoint origin must be a canonical HTTPS origin")
	}
	host := parsed.Hostname()
	if host == "" || host != strings.ToLower(host) || !hostPattern.MatchString(host) ||
		strings.Contains(host, "..") || host == "localhost" ||
		strings.HasSuffix(host, ".localhost") {
		return errors.New("endpoint origin host is invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") ||
			strings.HasSuffix(label, "-") {
			return errors.New("endpoint origin host is invalid")
		}
	}
	port := parsed.Port()
	if port != "" {
		numeric, err := strconv.Atoi(port)
		if err != nil || numeric < 1 || numeric > 65535 ||
			strconv.Itoa(numeric) != port {
			return errors.New("endpoint origin port is invalid")
		}
	}
	return nil
}

func validSourceConnectionHealthPair(
	health SourceConnectionHealth,
	reason SourceConnectionHealthReason,
) bool {
	switch health {
	case SourceConnectionPending:
		return reason == SourceConnectionReasonConfigurationChanged
	case SourceConnectionReady:
		return reason == SourceConnectionReasonObserved
	case SourceConnectionUnavailable:
		switch reason {
		case SourceConnectionReasonSecretUnavailable,
			SourceConnectionReasonProviderUnavailable,
			SourceConnectionReasonProviderUnsupported,
			SourceConnectionReasonCredentialRejected:
			return true
		}
	}
	return false
}

func validRepositoryBindingHealthPair(
	health RepositoryBindingHealth,
	reason RepositoryBindingHealthReason,
) bool {
	switch health {
	case RepositoryBindingPending:
		return reason == RepositoryBindingReasonConfigurationChanged ||
			reason == RepositoryBindingReasonConnectionNotReady
	case RepositoryBindingReady:
		return reason == RepositoryBindingReasonObserved
	case RepositoryBindingUnavailable:
		switch reason {
		case RepositoryBindingReasonRepositoryUnavailable,
			RepositoryBindingReasonIdentityMismatch,
			RepositoryBindingReasonFetchPermissionDenied,
			RepositoryBindingReasonReportPermissionDenied:
			return true
		}
	}
	return false
}

func (a RepositoryAddress) Valid() bool {
	return (a.Provider == RepositoryProviderGitLab || a.Provider == RepositoryProviderGit && strings.Count(a.RepositoryPath, "/") == 1) &&
		ValidateEndpointOrigin(a.EndpointOrigin) == nil && ValidateRepositoryPath(a.RepositoryPath) == nil
}

func ValidateRepositoryPath(value string) error {
	if validateSafeText("repositoryPath", value, 3, 257) != nil {
		return errors.New("repositoryPath is invalid")
	}
	segments := strings.Split(value, "/")
	if len(segments) < 2 {
		return errors.New("repositoryPath must include a namespace and repository")
	}
	for _, segment := range segments {
		if !repositorySegmentPattern.MatchString(segment) || segment == "." ||
			segment == ".." || strings.Contains(segment, "..") {
			return errors.New("repositoryPath contains an invalid segment")
		}
	}
	return nil
}

func validateTrustedBranch(value string) error {
	if !branchPattern.MatchString(value) || strings.Contains(value, "..") ||
		strings.Contains(value, "//") || strings.Contains(value, "@{") ||
		strings.HasSuffix(value, "/") || strings.HasSuffix(value, ".") {
		return errors.New("trustedDefaultBranch is invalid")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || strings.HasPrefix(segment, ".") ||
			strings.HasSuffix(segment, ".lock") {
			return errors.New("trustedDefaultBranch is invalid")
		}
	}
	return nil
}

func validateSafeText(name, value string, minimum, maximum int) error {
	if !utf8.ValidString(value) || len(value) < minimum || len(value) > maximum ||
		strings.TrimSpace(value) != value {
		return fmt.Errorf("%s is invalid", name)
	}
	for _, character := range value {
		if unicode.IsControl(character) || character == unicode.ReplacementChar {
			return fmt.Errorf("%s is invalid", name)
		}
	}
	return nil
}

func validatePipelineRunLogContent(value string) error {
	if len(value) == 0 || int64(len(value)) > FixedMaxLogChunkBytes ||
		!utf8.ValidString(value) {
		return errors.New("PipelineRun log content is invalid")
	}
	for _, character := range value {
		if character != '\n' && character != '\t' && unicode.IsControl(character) {
			return errors.New("PipelineRun log content is invalid")
		}
	}
	lines := strings.Split(value, "\n")
	for index, line := range lines {
		if line == "" && index == len(lines)-1 {
			continue
		}
		if (!strings.HasPrefix(line, "[stdout] ") &&
			!strings.HasPrefix(line, "[stderr] ")) ||
			int64(len(line)) > int64(len("[stdout] "))+FixedMaxLogLineBytes {
			return errors.New("PipelineRun log content is invalid")
		}
	}
	return nil
}

func contains[T comparable](values []T, target T) bool {
	return slices.Contains(values, target)
}

var mainPackage = regexp.MustCompile("^\\./cmd/[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")

// An empty package is the module root. It is omitted in existing signed receipts.
func ValidMainPackage(path string) bool { return path == "" || mainPackage.MatchString(path) }

// Dedicated slots are bound to a tenant by the installation-issued client
// certificate. The opaque suffix identifies the node and slot, not a user ID.
const MaxPoolNodes = 8

var poolRunnerPattern = regexp.MustCompile(`^pool-[0-9a-f]{24}-[0-9a-f]{64}$`)

func PoolRunnerPrefix(tenant TenantID) string {
	h := sha256.Sum256([]byte(tenant))
	return "pool-" + hex.EncodeToString(h[:12]) + "-"
}

func IsPoolRunner(id string) bool { return poolRunnerPattern.MatchString(id) }

// Canonical ordering keeps the selection comparable and part of the durable
// execution request. An empty set uses the installation's original slots.
func ValidPoolNodes(tenant TenantID, ids string) bool {
	if ids == "" {
		return true
	}
	if len(ids) > MaxPoolNodes*95 {
		return false
	}
	prior := ""
	for _, id := range strings.Split(ids, ",") {
		if id <= prior || !IsPoolRunner(id) || (tenant != "" && !strings.HasPrefix(id, PoolRunnerPrefix(tenant))) {
			return false
		}
		prior = id
	}
	return true
}

func PoolAllows(ids, id string) bool {
	if ids == "" {
		return !strings.HasPrefix(id, "pool-")
	}
	return IsPoolRunner(id) && strings.Contains(","+ids+",", ","+id+",")
}
