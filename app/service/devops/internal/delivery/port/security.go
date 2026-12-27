// Package port owns delivery's boundaries to side effects and independently
// deployed services.
package port

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

var traceParentPattern = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

var (
	ErrUnauthenticated     = errors.New("IAM authentication failed")
	ErrPermissionDenied    = errors.New("IAM authorization denied")
	ErrPoolBindingConflict = errors.New("pool delegation no longer matches")
	// Only a validated negative decision can be shown as a missing grant.
	// Transport refusals must abort the entire preview.
	ErrActionDenied             = fmt.Errorf("IAM policy decision: %w", ErrPermissionDenied)
	ErrAuthorizationUnavailable = errors.New("IAM authorization unavailable")
)

// AuthorizationRequest carries a transient caller credential to IAM. Delivery
// must never persist or log Credential.
type AuthorizationRequest struct {
	List          bool
	Credential    string
	Action        iamv1.Action
	Resource      iamv1.ResourceReference
	RequestID     string
	CorrelationID string
	TraceParent   string
}

// Authorization is the trusted, action-bound IAM result used by delivery.
// Tenant and subject are never reconstructed from HTTP headers or documents.
type Authorization struct {
	List          bool
	TenantID      devopsv1.TenantID
	Subject       devopsv1.SubjectRef
	DecisionID    string
	Action        iamv1.Action
	Resource      iamv1.ResourceReference
	RequestID     string
	CorrelationID string
	TraceParent   string
}

type Authorizer interface {
	Authorize(context.Context, AuthorizationRequest) (Authorization, error)
}

// PoolRoleSpec is selected by the use case, never by the request body.
// Observation, capacity, task acquisition and receipts have disjoint ceilings.
type PoolRoleSpec struct {
	Template     iamv1.ServiceRoleTemplateID
	Policy       iamv1.PolicyID
	Bind, Unbind iamv1.Action
}

func PoolRole(action iamv1.Action) (PoolRoleSpec, bool) {
	switch action {
	case iamv1.ActionDevOpsExecutorPoolDiscover:
		return PoolRoleSpec{"devops.executor-pool-observer", iamv1.SystemPolicyDevOpsPoolObserver, iamv1.ActionDevOpsExecutorPoolRoleBind, iamv1.ActionDevOpsExecutorPoolRoleUnbind}, true
	case iamv1.ActionDevOpsExecutorPoolClaim:
		return PoolRoleSpec{"devops.executor-pool-claim", iamv1.SystemPolicyDevOpsPoolClaim, iamv1.ActionDevOpsExecutorPoolClaimBind, iamv1.ActionDevOpsExecutorPoolClaimUnbind}, true
	case iamv1.ActionDevOpsExecutorPoolReceipt:
		return PoolRoleSpec{"devops.executor-pool-receipt", iamv1.SystemPolicyDevOpsPoolReceipt, iamv1.ActionDevOpsExecutorPoolReceiptBind, iamv1.ActionDevOpsExecutorPoolReceiptUnbind}, true
	case iamv1.ActionDevOpsExecutorPoolHeartbeat:
		return PoolRoleSpec{"devops.executor-pool-heartbeat", iamv1.SystemPolicyDevOpsPoolHeartbeat, iamv1.ActionDevOpsExecutorPoolHeartbeatBind, iamv1.ActionDevOpsExecutorPoolHeartbeatUnbind}, true
	}
	return PoolRoleSpec{}, false
}

// Historical consent is looked up by immutable reference. New bindings can
// only use the head returned by IAM for the current installation.
func (s PoolRoleSpec) priorDigests() []string {
	switch s.Policy {
	case iamv1.SystemPolicyDevOpsPoolObserver:
		return []string{"sha256:2f74549b5539f6cd48c5f188b5a788a0a09fde30f75989a90a423febabcc9a69", "sha256:2e683ed58eb2d4bd53219cd6fc62d15817168e50ad7a7eb5eee23c4aada66a26", "sha256:a5d2c357c63ba0c4f76253fcbcc34256df4605ee17f459c85b3006e52bd32c3a"}
	case iamv1.SystemPolicyDevOpsPoolHeartbeat:
		return []string{"sha256:b8ae7fcbd288acdd9c048f6c2de6b79ace2a6a17131455fbaf87aed700f83611", "sha256:10c58dcf95ba84e768d3e544bdb97cc44c79af65857022d4bb6ea49897f150b8"}
	case iamv1.SystemPolicyDevOpsPoolClaim:
		return []string{"sha256:555c68a39a5876936321df2fdf87f3e20c2e4a17876739e27307b54ce4167dc7"}
	case iamv1.SystemPolicyDevOpsPoolReceipt:
		return []string{"sha256:6f7953f220016e8316a1287d506c6715192eee339fd869788ba0b78a246008a8"}
	}
	return nil
}

func (s PoolRoleSpec) CurrentVersion() uint64 {
	return uint64(len(s.priorDigests())) + 1
}

func (s PoolRoleSpec) Previous(version uint64) (iamv1.ServiceRoleTemplateReference, bool) {
	prior := s.priorDigests()
	if version < 2 || version > uint64(len(prior)+1) {
		return iamv1.ServiceRoleTemplateReference{}, false
	}
	return iamv1.ServiceRoleTemplateReference{ID: s.Template, Version: version - 1, ContentDigest: prior[version-2]}, true
}

func (s PoolRoleSpec) Recognizes(ref iamv1.ServiceRoleTemplateReference) bool {
	if ref.ID != s.Template || ref.Version < 1 || ref.Version > s.CurrentVersion() {
		return false
	}
	return ref.Version == s.CurrentVersion() || s.priorDigests()[ref.Version-1] == ref.ContentDigest
}

// PoolDelegations keeps the service session and both caller credentials in
// the IAM adapter. A role decision is never promoted to a user Authorization.
type PoolDelegations interface {
	Authorizer
	PoolTemplate(context.Context, string, iamv1.Action) (iamv1.ServiceRoleTemplate, error)
	ResolvePoolBinding(context.Context, string, iamv1.ResolveWorkloadRoleBindingRequest) (iamv1.WorkloadRoleBindingResolution, error)
	BindPoolRole(context.Context, string, iamv1.CreateWorkloadRoleBindingRequest) (iamv1.WorkloadRoleBinding, error)
	RevokePoolRole(context.Context, string, iamv1.WorkloadRoleBindingID, iamv1.RevokeWorkloadRoleBindingRequest) (iamv1.WorkloadRoleBinding, error)
	AuthorizePoolRole(context.Context, iamv1.WorkloadRoleBinding, iamv1.Action) (iamv1.AuthorizationDecision, error)
	AuthorizeVerification(context.Context, iamv1.WorkloadRoleBinding, iamv1.Action, string) (iamv1.AuthorizationDecision, error)
}

// ProjectReviews verifies an existing approval for the current execution.
type ProjectReviews interface {
	VerifyProjectReview(context.Context, string, iamv1.VerifyProjectReviewRequest) (iamv1.ProjectReview, error)
}

// ProjectActors resolves decision evidence, never arbitrary principal IDs.
type ProjectActors interface {
	ResolveProjectActors(context.Context, string, iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error)
}

func ValidateAuthorizationRequest(value AuthorizationRequest) error {
	var problems []error
	if value.Credential == "" || strings.TrimSpace(value.Credential) != value.Credential ||
		len([]byte(value.Credential)) > 16*1024 {
		problems = append(problems, errors.New("authorization credential is invalid"))
	}
	expectedKind, known := iamv1.ResourceKindForAction(value.Action)
	if !known {
		problems = append(problems, fmt.Errorf("unknown authorization action %q", value.Action))
	} else if value.Resource.Kind != expectedKind {
		problems = append(problems, errors.New("authorization action and resource kind differ"))
	}
	problems = append(problems,
		devopsv1.ValidateID("authorization.resource.id", value.Resource.ID),
		devopsv1.ValidateID("authorization.requestId", value.RequestID),
		devopsv1.ValidateID("authorization.correlationId", value.CorrelationID),
	)
	problems = append(problems, ValidateTraceParent(value.TraceParent))
	return errors.Join(problems...)
}

func ValidateAuthorization(value Authorization) error {
	var problems []error
	problems = append(problems,
		devopsv1.ValidateID("authorization.tenantId", string(value.TenantID)),
		devopsv1.ValidateSubjectRef(value.Subject),
		devopsv1.ValidateID("authorization.decisionId", value.DecisionID),
		devopsv1.ValidateID("authorization.resource.id", value.Resource.ID),
		devopsv1.ValidateID("authorization.requestId", value.RequestID),
		devopsv1.ValidateID("authorization.correlationId", value.CorrelationID),
	)
	expectedKind, known := iamv1.ResourceKindForAction(value.Action)
	if !known {
		problems = append(problems, fmt.Errorf("unknown authorization action %q", value.Action))
	} else if value.Resource.Kind != expectedKind {
		problems = append(problems, errors.New("authorization action and resource kind differ"))
	}
	problems = append(problems, ValidateTraceParent(value.TraceParent))
	return errors.Join(problems...)
}

func ValidateTraceParent(value string) error {
	if value != "" && !traceParentPattern.MatchString(value) {
		return errors.New("traceparent is invalid")
	}
	return nil
}

func ValidateAuthorizationForRequest(
	value Authorization,
	action iamv1.Action,
	resourceKind iamv1.ResourceKind,
	resourceID devopsv1.ResourceID,
) error {
	var problems []error
	problems = append(problems, ValidateAuthorization(value))
	if value.List || value.Action != action || value.Resource.Kind != resourceKind ||
		value.Resource.ID != string(resourceID) {
		problems = append(problems, errors.New("IAM decision does not authorize this request"))
	}
	return errors.Join(problems...)
}

// Collection decisions never grant access to an instance named "collection".
func ValidateDecision(a Authorization, r AuthorizationRequest) error {
	if ValidateAuthorization(a) != nil || a.List != r.List || a.Action != r.Action || a.Resource != r.Resource ||
		a.RequestID != r.RequestID || a.CorrelationID != r.CorrelationID || a.TraceParent != r.TraceParent || (a.List && a.Resource.ID != "collection") {
		return ErrAuthorizationUnavailable
	}
	return nil
}
