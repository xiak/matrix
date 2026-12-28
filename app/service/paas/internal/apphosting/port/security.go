package port

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
)

var (
	ErrUnauthenticated          = errors.New("IAM authentication failed")
	ErrPermissionDenied         = errors.New("IAM authorization denied")
	ErrAuthorizationReplay      = errors.New("IAM signed request was already consumed")
	ErrAuthorizationUnavailable = errors.New("IAM authorization unavailable")
)

const (
	AuthorizeApplicationCreate           = iamv1.ActionPaaSApplicationCreate
	AuthorizeApplicationRead             = iamv1.ActionPaaSApplicationRead
	AuthorizeApplicationLabelSet         = iamv1.ActionPaaSApplicationLabelSet
	AuthorizeApplicationLabelDelete      = iamv1.ActionPaaSApplicationLabelDelete
	AuthorizeConfigurationCreate         = iamv1.ActionPaaSConfigurationCreate
	AuthorizeConfigurationRead           = iamv1.ActionPaaSConfigurationRead
	AuthorizeConfigurationRevisionCreate = iamv1.ActionPaaSConfigurationRevisionCreate
	AuthorizeConfigurationRevisionRead   = iamv1.ActionPaaSConfigurationRevisionRead
	AuthorizeApplicationRevisionCreate   = iamv1.ActionPaaSApplicationRevisionCreate
	AuthorizeApplicationRevisionRead     = iamv1.ActionPaaSApplicationRevisionRead
	AuthorizeDeploymentCreate            = iamv1.ActionPaaSDeploymentCreate
	AuthorizeDeploymentUpdate            = iamv1.ActionPaaSDeploymentUpdate
	AuthorizeDeploymentStop              = iamv1.ActionPaaSDeploymentStop
	AuthorizeDeploymentRollback          = iamv1.ActionPaaSDeploymentRollback
	AuthorizeDeploymentRead              = iamv1.ActionPaaSDeploymentRead
	AuthorizeOperationRead               = iamv1.ActionPaaSOperationRead
	AuthorizeExecutionPoolCreate         = iamv1.ActionPaaSExecutionPoolCreate
	AuthorizeExecutionPoolRead           = iamv1.ActionPaaSExecutionPoolRead
	AuthorizeExecutionTargetRegister     = iamv1.ActionPaaSExecutionTargetRegister
	AuthorizeExecutionTargetRead         = iamv1.ActionPaaSExecutionTargetRead
	AuthorizeExecutionTargetDrain        = iamv1.ActionPaaSExecutionTargetDrain
	AuthorizeExecutionTargetActivate     = iamv1.ActionPaaSExecutionTargetActivate
	AuthorizeExecutionTargetRemove       = iamv1.ActionPaaSExecutionTargetRemove
	AuthorizeNodeEnrollmentCreate        = iamv1.ActionPaaSNodeEnrollmentCreate
	AuthorizeNodeEnrollmentRead          = iamv1.ActionPaaSNodeEnrollmentRead
	AuthorizeNodeEnrollmentRevoke        = iamv1.ActionPaaSNodeEnrollmentRevoke
	AuthorizeNodeEnrollmentRegenerate    = iamv1.ActionPaaSNodeEnrollmentRegenerate
	AuthorizePlatformOperationRead       = iamv1.ActionPaaSPlatformOperationRead
	AuthorizeTerminalSessionCreate       = iamv1.ActionPaaSTerminalSessionCreate
	AuthorizeTerminalSessionClose        = iamv1.ActionPaaSTerminalSessionClose
)

const (
	ResourceApplication           = "Application"
	ResourceConfiguration         = "Configuration"
	ResourceConfigurationRevision = "ConfigurationRevision"
	ResourceApplicationRevision   = "ApplicationRevision"
	ResourceDeployment            = "Deployment"
	ResourceOperation             = "Operation"
	ResourceExecutionPool         = "ExecutionPool"
	ResourceExecutionTarget       = "ExecutionTarget"
	ResourceNodeEnrollment        = "NodeEnrollment"
	ResourceTerminalSession       = "TerminalSession"
)

// A role can be assumed only by hosting itself and targets a single
// deployment. Bind and unbind are user decisions, never machine powers.
type DeploymentRole struct {
	Template             iamv1.ServiceRoleTemplateID
	Version              uint64
	Policy               iamv1.PolicyID
	Bind, Unbind, Action iamv1.Action
}

const ObserveDelivery = "OBSERVE"

func RoleForDelivery(purpose string) (DeploymentRole, bool) {
	switch purpose {
	case ObserveDelivery:
		return DeploymentRole{"paas.deployment-delivery-observer", 2, iamv1.SystemPolicyPaaSDeploymentDeliveryObserver, iamv1.ActionPaaSDeliveryBind, iamv1.ActionPaaSDeliveryUnbind, iamv1.ActionPaaSDeliveryObserve}, true
	case paasv1.DeliveryRelease:
		return DeploymentRole{"paas.deployment-delivery-release", 1, iamv1.SystemPolicyPaaSDeploymentDeliveryRelease, iamv1.ActionPaaSDeliveryReleaseBind, iamv1.ActionPaaSDeliveryReleaseUnbind, iamv1.ActionPaaSDeliveryRelease}, true
	case paasv1.DeliveryRollback:
		return DeploymentRole{"paas.deployment-delivery-rollback", 1, iamv1.SystemPolicyPaaSDeploymentDeliveryRollback, iamv1.ActionPaaSDeliveryRollbackBind, iamv1.ActionPaaSDeliveryRollbackUnbind, iamv1.ActionPaaSDeliveryRollback}, true
	}
	return DeploymentRole{}, false
}

// The only legacy grant is the read-only role of profile 16. Installation
// upgrades keep its original policy digest; new consent always uses the head.
func (r DeploymentRole) Previous() (iamv1.ServiceRoleTemplateReference, bool) {
	if r.Action != iamv1.ActionPaaSDeliveryObserve || r.Version != 2 {
		return iamv1.ServiceRoleTemplateReference{}, false
	}
	return iamv1.ServiceRoleTemplateReference{ID: r.Template, Version: 1, ContentDigest: "sha256:a9d7af353185df7e0596bf8cbe370c612db82cc61e12aca1dd7b19c12b664dc6"}, true
}
func (r DeploymentRole) Recognizes(t iamv1.ServiceRoleTemplateReference) bool {
	previous, ok := r.Previous()
	return (ok && previous == t) || (r.Template == t.ID && r.Version == t.Version && iamv1.ValidateServiceRoleTemplateReference(t) == nil)
}

// DeploymentConsentRequest carries only transient user authorization inputs.
// The network address is the same peer used for the deployment read.
type DeploymentConsentRequest struct {
	Purpose    string
	Credential string
	SourceIP   string
	Key        string
}

// DeploymentRoleScope identifies a grant, not its current status. Only
// IAM can activate this exact binding and authorize the single deployment.
type DeploymentRoleScope struct {
	ID        iamv1.WorkloadRoleBindingID
	AccountID iamv1.AccountID
	RoleID    iamv1.RoleID
	Workload  iamv1.ResourceReference
}

// DeploymentRoleAuthority keeps the role credential at the hosting boundary.
type DeploymentRoleAuthority interface {
	ResolveDeploymentRole(context.Context, string, paasv1.ResourceID, string) (iamv1.WorkloadRoleBindingResolution, error)
	BindDeploymentRole(context.Context, DeploymentConsentRequest, iamv1.WorkloadRoleBindingResolution) (iamv1.WorkloadRoleBinding, error)
	RevokeDeploymentRole(context.Context, DeploymentConsentRequest, iamv1.WorkloadRoleBinding) error
	// WithDeploymentObserver brackets a single target read with authorization
	// checks. Results must stay private until session closure is confirmed.
	WithDeploymentObserver(context.Context, DeploymentRoleScope, string, func(Authorization) error) error
}

// DeliveryWriter keeps the observer and target writer in separate sessions.
// Only the mutually authenticated command listener requires both uses.
type DeliveryWriter interface {
	DeploymentRoleAuthority
	WithDeploymentWriter(context.Context, DeploymentRoleScope, string, string, func(Authorization, Authorization) error) error
}

// AuthorizationRequest carries transient credential material to the IAM
// boundary. Credential must never be persisted, logged, or copied into Audit.
type AuthorizationRequest struct {
	Credential      string
	Action          iamv1.Action
	Resource        paasv1.ResourceRef
	ResourceMode    iamv1.AuthorizationResourceMode
	CollectionUsage iamv1.AuthorizationCollectionUsage
	SourceIP        string
	RequestLabels   map[string]string
	ResourceLabels  map[string]string
	RequestID       string
	CorrelationID   string
}

// AccessKeyAuthorizationRequest carries the exact external request extracted
// by the product HTTP boundary. It is neither a bearer credential nor a
// reusable permit and must be sent to IAM at most once.
type AccessKeyAuthorizationRequest struct {
	Action          iamv1.Action
	Resource        paasv1.ResourceRef
	ResourceMode    iamv1.AuthorizationResourceMode
	CollectionUsage iamv1.AuthorizationCollectionUsage
	SourceIP        string
	RequestLabels   map[string]string
	ResourceLabels  map[string]string
	RequestID       string
	CorrelationID   string
	SignedRequest   iamv1.AccessKeySignedRequest
}

// AuthorizationBatchRequest is one bounded set of exact candidate instances
// evaluated under one bearer authentication and IAM transaction snapshot.
// The collection guard is deliberately separate and must already allow.
type AuthorizationBatchRequest struct {
	Credential string
	Requests   []AuthorizationRequest
}

type AuthorizationBatchItem struct {
	Resource     paasv1.ResourceRef
	Allowed      bool
	DecisionID   string
	RequestID    string
	RequestTags  []iamv1.AuthorizationTag
	ResourceTags []iamv1.AuthorizationTag
}

type AuthorizationBatch struct {
	TenantID paasv1.TenantID
	Subject  paasv1.SubjectRef
	Items    []AuthorizationBatchItem
}

// AccessKeyListAuthorizationRequest binds a collection guard and one ordered
// candidate page to exactly one externally signed HTTP request.
type AccessKeyListAuthorizationRequest struct {
	Collection AccessKeyAuthorizationRequest
	Instances  []AccessKeyAuthorizationRequest
}

type AccessKeyListAuthorization struct {
	Collection Authorization
	Instances  AuthorizationBatch
}

// Authorization is the trusted IAM result consumed by apphosting. Tenant and
// subject are never reconstructed from HTTP headers or request documents.
type Authorization struct {
	TenantID       paasv1.TenantID
	InstallationID string
	Subject        paasv1.SubjectRef
	DecisionID     string
	RequestID      string
	RequestTags    []iamv1.AuthorizationTag
	ResourceTags   []iamv1.AuthorizationTag
	AuditID        string
	TraceParent    string
}

// SubjectResolutionRequest carries only the transient bearer. The adapter
// supplies the exact current PaaS Profile; no caller-controlled Account,
// Subject, Action, resource or tag selector crosses this boundary.
type SubjectResolutionRequest struct {
	Credential string
}

// AuthorizationSubjectContext is sufficient to open an Account-scoped
// resource lookup. It is not an authorization result and must never be used
// to return or mutate a resource without a subsequent decision.
type AuthorizationSubjectContext struct {
	TenantID paasv1.TenantID
	Subject  paasv1.SubjectRef
	Profile  iamv1.AuthorizationProfileReference
}

// Authorizer is implemented by the independently deployable IAM boundary.
// Implementations must fail closed when identity or current policy cannot be
// established.
type Authorizer interface {
	Authorize(context.Context, AuthorizationRequest) (Authorization, error)
	ResolveSubject(context.Context, SubjectResolutionRequest) (AuthorizationSubjectContext, error)
}

type BatchAuthorizer interface {
	AuthorizeBatch(context.Context, AuthorizationBatchRequest) (AuthorizationBatch, error)
}

// AccessKeyAuthorizer is a separate capability so products cannot silently
// reinterpret a signed request as a login bearer.
type AccessKeyAuthorizer interface {
	ResolveAccessKeySubject(context.Context, iamv1.AccessKeySignedRequest) (AuthorizationSubjectContext, error)
	AuthorizeAccessKey(context.Context, AccessKeyAuthorizationRequest) (Authorization, error)
}

type AccessKeyListAuthorizer interface {
	AuthorizeAccessKeyList(context.Context, AccessKeyListAuthorizationRequest) (AccessKeyListAuthorization, error)
}

func validAuthorizationCredential(credential string) bool {
	return credential != "" && strings.TrimSpace(credential) == credential && len(credential) <= 16*1024
}

func ValidateAuthorizationRequest(value AuthorizationRequest) error {
	var problems []error
	if !validAuthorizationCredential(value.Credential) {
		problems = append(problems, errors.New("authorization credential is invalid"))
	}
	_, requestErr := NewIAMAuthorizationRequest(value)
	problems = append(problems, requestErr)
	return errors.Join(problems...)
}

func ValidateAccessKeyAuthorizationRequest(value AccessKeyAuthorizationRequest) error {
	_, err := NewIAMAccessKeyAuthorizationRequest(value)
	if err != nil {
		return errors.New("access-key authorization request is invalid")
	}
	return nil
}

// NewIAMAccessKeyAuthorizationRequest maps the product-owned business shape
// without inventing a bearer credential. The SignedRequest remains a distinct
// authentication proof in IAM's AccessKey request.
func NewIAMAccessKeyAuthorizationRequest(value AccessKeyAuthorizationRequest) (iamv1.AuthorizationRequest, error) {
	profile := authorizationProfile()
	request, err := newIAMAuthorizationRequest(profile, value.Action, value.Resource, value.ResourceMode,
		value.CollectionUsage, value.SourceIP, value.RequestLabels, value.ResourceLabels, value.RequestID, value.CorrelationID)
	if err != nil || iamv1.ValidateAccessKeySignedRequest(value.SignedRequest) != nil ||
		request.Profile.Product != value.SignedRequest.Parameters.Audience ||
		iamv1.CheckAuthorizationProfileUserAuthentication(
			profile, request.Profile, value.Action, iamv1.UserAuthenticationAccessKey,
		) != nil {
		return iamv1.AuthorizationRequest{}, errors.New("access-key authorization request is invalid")
	}
	return request, nil
}

func ValidateAccessKeyAuthorizationForRequest(value Authorization, request AccessKeyAuthorizationRequest) error {
	problems := []error{ValidateAuthorization(value), ValidateAccessKeyAuthorizationRequest(request)}
	if value.RequestID != request.RequestID || value.Subject.AccessKeyID == "" ||
		value.Subject.AccessKeyID != string(request.SignedRequest.Parameters.AccessKeyID) {
		problems = append(problems, errors.New("IAM access-key authorization binding mismatch"))
	}
	iamRequest, err := NewIAMAccessKeyAuthorizationRequest(request)
	if err != nil || !slices.Equal(value.RequestTags, iamRequest.RequestTags) ||
		!slices.Equal(value.ResourceTags, iamRequest.ResourceTags) {
		problems = append(problems, errors.New("IAM access-key authorization tags mismatch"))
	}
	return errors.Join(problems...)
}

func authorizationProfile() iamv1.AuthorizationProfile {
	profile, _ := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	return profile
}

// NewIAMAuthorizationRequest is the single PaaS-to-IAM vocabulary adapter.
// The release-owned Profile remains the authority for actions, shapes,
// conditions and caller purpose; this function only translates PaaS resource
// names and binds the network fact observed by the PEP.
func NewIAMAuthorizationRequest(value AuthorizationRequest) (iamv1.AuthorizationRequest, error) {
	return mapIAMAuthorizationRequest(authorizationProfile(), value)
}

func mapIAMAuthorizationRequest(profile iamv1.AuthorizationProfile, value AuthorizationRequest) (iamv1.AuthorizationRequest, error) {
	return newIAMAuthorizationRequest(profile, value.Action, value.Resource, value.ResourceMode,
		value.CollectionUsage, value.SourceIP, value.RequestLabels, value.ResourceLabels, value.RequestID, value.CorrelationID)
}

func newIAMAuthorizationRequest(
	profile iamv1.AuthorizationProfile,
	action iamv1.Action,
	resource paasv1.ResourceRef,
	resourceMode iamv1.AuthorizationResourceMode,
	collectionUsage iamv1.AuthorizationCollectionUsage,
	sourceIP string,
	requestLabels map[string]string,
	resourceLabels map[string]string,
	requestID string,
	correlationID string,
) (iamv1.AuthorizationRequest, error) {
	if !isAppHostingAction(action) {
		return iamv1.AuthorizationRequest{}, errors.New("authorization action is outside apphosting")
	}
	if requestLabels != nil && action != AuthorizeApplicationCreate &&
		action != AuthorizeApplicationLabelSet && action != AuthorizeApplicationLabelDelete {
		return iamv1.AuthorizationRequest{}, errors.New("authorization labels are outside application creation")
	}
	if resourceLabels != nil && action != AuthorizeApplicationRead &&
		action != AuthorizeApplicationLabelSet && action != AuthorizeApplicationLabelDelete {
		return iamv1.AuthorizationRequest{}, errors.New("authorization resource labels are outside application read")
	}
	if err := paasv1.ValidateLabels(requestLabels); err != nil {
		return iamv1.AuthorizationRequest{}, errors.New("authorization labels are invalid")
	}
	if err := paasv1.ValidateLabels(resourceLabels); err != nil {
		return iamv1.AuthorizationRequest{}, errors.New("authorization resource labels are invalid")
	}
	iamResource, err := iamResourceReference(resource)
	if err != nil {
		return iamv1.AuthorizationRequest{}, err
	}
	if correlationID == "" {
		correlationID = requestID
	}
	request, err := iamv1.NewAuthorizationRequest(action, iamResource,
		resourceMode, collectionUsage, requestID, correlationID)
	if err != nil || profile.Product != iamv1.ProductPaaS || iamv1.CheckAuthorizationProfileReference(profile, request.Profile) != nil ||
		profile.CallingService != iamv1.ServicePaaS {
		return iamv1.AuthorizationRequest{}, errors.New("authorization request is outside the PaaS profile")
	}
	if authorizationActionAcceptsSourceIP(profile, action) {
		request, err = iamv1.BindAuthorizationSourceIP(request, sourceIP)
		if err != nil {
			return iamv1.AuthorizationRequest{}, errors.New("authorization network context is invalid")
		}
	}
	request, err = iamv1.BindAuthorizationRequestTags(request, requestLabels)
	if err != nil {
		return iamv1.AuthorizationRequest{}, errors.New("authorization request tags are invalid")
	}
	request, err = iamv1.BindAuthorizationResourceTags(request, resourceLabels)
	if err != nil {
		return iamv1.AuthorizationRequest{}, errors.New("authorization resource tags are invalid")
	}
	return request, nil
}

func authorizationActionAcceptsSourceIP(profile iamv1.AuthorizationProfile, action iamv1.Action) bool {
	for _, declaration := range profile.Actions {
		if declaration.Action != action {
			continue
		}
		for _, condition := range declaration.Conditions {
			if condition.Key == iamv1.ConditionRequestSourceIP &&
				condition.ValueType == iamv1.ConditionIP &&
				condition.Source == iamv1.ConditionCallingServiceNetwork {
				return true
			}
		}
		return false
	}
	return false
}

// NewIAMAuthorizationBatchRequest binds each candidate once, then verifies
// the complete ordered batch against the same credential and PaaS profile.
func NewIAMAuthorizationBatchRequest(value AuthorizationBatchRequest) (iamv1.AuthorizationBatchRequest, error) {
	if !validAuthorizationCredential(value.Credential) || len(value.Requests) < 1 ||
		len(value.Requests) > iamv1.MaxAuthorizationBatchItems {
		return iamv1.AuthorizationBatchRequest{}, errors.New("authorization batch is invalid")
	}
	batch := iamv1.AuthorizationBatchRequest{Requests: make([]iamv1.AuthorizationRequest, len(value.Requests))}
	// One private declaration copy per mapping. Credentials, tags, source IP
	// and exact action/target bindings are still verified per candidate.
	profile := authorizationProfile()
	for index, request := range value.Requests {
		if request.Credential != value.Credential {
			return iamv1.AuthorizationBatchRequest{}, errors.New("authorization batch credential differs")
		}
		mapped, err := mapIAMAuthorizationRequest(profile, request)
		if err != nil {
			return iamv1.AuthorizationBatchRequest{}, errors.New("authorization batch item is invalid")
		}
		batch.Requests[index] = mapped
	}
	if iamv1.ValidateAuthorizationBatchRequestForProfile(batch, profile) != nil {
		return iamv1.AuthorizationBatchRequest{}, errors.New("authorization batch is outside the PaaS profile")
	}
	return batch, nil
}

func ValidateAuthorizationBatchForRequest(value AuthorizationBatch, request AuthorizationBatchRequest) error {
	mapped, err := NewIAMAuthorizationBatchRequest(request)
	if err != nil || value.Items == nil || len(value.Items) != len(request.Requests) ||
		paasv1.ValidateID("authorization.tenantId", string(value.TenantID)) != nil ||
		paasv1.ValidateSubjectRef(value.Subject) != nil ||
		(value.Subject.Type != paasv1.SubjectUser && value.Subject.Type != paasv1.SubjectRole) {
		return errors.New("authorization batch response is invalid")
	}
	for index, item := range value.Items {
		expected := mapped.Requests[index]
		if item.Resource != request.Requests[index].Resource || item.RequestID != request.Requests[index].RequestID ||
			paasv1.ValidateID("authorization.decisionId", item.DecisionID) != nil ||
			!slices.Equal(item.RequestTags, expected.RequestTags) || !slices.Equal(item.ResourceTags, expected.ResourceTags) {
			return errors.New("authorization batch response differs")
		}
	}
	return nil
}

func NewIAMAccessKeyListAuthorizationRequest(value AccessKeyListAuthorizationRequest) (iamv1.AccessKeyListAuthorizationRequest, error) {
	collection, err := NewIAMAccessKeyAuthorizationRequest(value.Collection)
	if err != nil || value.Instances == nil || len(value.Instances) > iamv1.MaxAuthorizationBatchItems {
		return iamv1.AccessKeyListAuthorizationRequest{}, errors.New("access-key list authorization request is invalid")
	}
	instances := make([]iamv1.AuthorizationRequest, len(value.Instances))
	signedDigest, err := iamv1.AccessKeySignedRequestDigest(value.Collection.SignedRequest)
	if err != nil {
		return iamv1.AccessKeyListAuthorizationRequest{}, errors.New("access-key list authorization request is invalid")
	}
	for index, request := range value.Instances {
		requestDigest, digestErr := iamv1.AccessKeySignedRequestDigest(request.SignedRequest)
		mapped, mapErr := NewIAMAccessKeyAuthorizationRequest(request)
		if digestErr != nil || mapErr != nil || requestDigest != signedDigest {
			return iamv1.AccessKeyListAuthorizationRequest{}, errors.New("access-key list authorization item is invalid")
		}
		instances[index] = mapped
	}
	result := iamv1.AccessKeyListAuthorizationRequest{
		Collection: collection, Instances: instances, SignedRequest: value.Collection.SignedRequest,
	}
	if iamv1.ValidateAccessKeyListAuthorizationRequest(result) != nil {
		return iamv1.AccessKeyListAuthorizationRequest{}, errors.New("access-key list authorization request is outside the PaaS profile")
	}
	return result, nil
}

func ValidateAccessKeyListAuthorizationRequest(value AccessKeyListAuthorizationRequest) error {
	_, err := NewIAMAccessKeyListAuthorizationRequest(value)
	return err
}

func ValidateAccessKeyListAuthorizationForRequest(
	value AccessKeyListAuthorization,
	request AccessKeyListAuthorizationRequest,
) error {
	if ValidateAccessKeyListAuthorizationRequest(request) != nil ||
		ValidateAccessKeyAuthorizationForRequest(value.Collection, request.Collection) != nil ||
		value.Instances.Items == nil ||
		paasv1.ValidateID("authorization.tenantId", string(value.Instances.TenantID)) != nil ||
		paasv1.ValidateSubjectRef(value.Instances.Subject) != nil ||
		value.Collection.RequestID != request.Collection.RequestID ||
		value.Collection.TenantID != value.Instances.TenantID ||
		!value.Collection.Subject.Equal(value.Instances.Subject) ||
		len(value.Instances.Items) != len(request.Instances) {
		return errors.New("access-key list authorization response differs")
	}
	for index, item := range value.Instances.Items {
		mapped, err := NewIAMAccessKeyAuthorizationRequest(request.Instances[index])
		if err != nil || item.Resource != request.Instances[index].Resource || item.RequestID != request.Instances[index].RequestID ||
			paasv1.ValidateID("authorization.decisionId", item.DecisionID) != nil ||
			!slices.Equal(item.RequestTags, mapped.RequestTags) || !slices.Equal(item.ResourceTags, mapped.ResourceTags) {
			return errors.New("access-key list authorization response differs")
		}
	}
	return nil
}

// isAppHostingAction is the PEP route boundary within the wider PaaS product
// Profile. It includes both tenant app-hosting actions and the installation-
// scoped host control actions served by this process. Authority scope is
// checked separately and may never be inferred from an HTTP selector.
func isAppHostingAction(value iamv1.Action) bool {
	switch value {
	case AuthorizeApplicationCreate, AuthorizeApplicationRead,
		AuthorizeApplicationLabelSet, AuthorizeApplicationLabelDelete,
		AuthorizeConfigurationCreate, AuthorizeConfigurationRead,
		AuthorizeConfigurationRevisionCreate, AuthorizeConfigurationRevisionRead,
		AuthorizeApplicationRevisionCreate, AuthorizeApplicationRevisionRead,
		AuthorizeDeploymentCreate, AuthorizeDeploymentUpdate,
		AuthorizeDeploymentStop, AuthorizeDeploymentRollback,
		AuthorizeDeploymentRead, AuthorizeOperationRead,
		AuthorizeExecutionPoolCreate, AuthorizeExecutionPoolRead,
		AuthorizeExecutionTargetRegister, AuthorizeExecutionTargetRead,
		AuthorizeExecutionTargetDrain, AuthorizeExecutionTargetActivate,
		AuthorizeExecutionTargetRemove,
		AuthorizeNodeEnrollmentCreate, AuthorizeNodeEnrollmentRead,
		AuthorizeNodeEnrollmentRevoke, AuthorizeNodeEnrollmentRegenerate,
		AuthorizePlatformOperationRead,
		AuthorizeTerminalSessionCreate, AuthorizeTerminalSessionClose:
		return true
	default:
		return false
	}
}

func iamResourceReference(value paasv1.ResourceRef) (iamv1.ResourceReference, error) {
	kinds := map[string]iamv1.ResourceKind{
		ResourceApplication:           iamv1.ResourceApplication,
		ResourceConfiguration:         iamv1.ResourceConfiguration,
		ResourceConfigurationRevision: iamv1.ResourceConfigurationRevision,
		ResourceApplicationRevision:   iamv1.ResourceApplicationRevision,
		ResourceDeployment:            iamv1.ResourceDeployment,
		ResourceOperation:             iamv1.ResourceOperation,
		ResourceExecutionPool:         iamv1.ResourceExecutionPool,
		ResourceExecutionTarget:       iamv1.ResourceExecutionTarget,
		ResourceNodeEnrollment:        iamv1.ResourceNodeEnrollment,
		ResourceTerminalSession:       iamv1.ResourceTerminalSession,
	}
	kind, known := kinds[value.Kind]
	if !known {
		return iamv1.ResourceReference{}, fmt.Errorf("unknown PaaS resource kind %q", value.Kind)
	}
	return iamv1.ResourceReference{Kind: kind, ID: string(value.ID)}, nil
}

func ValidateAuthorizationForRequest(
	value Authorization,
	request AuthorizationRequest,
) error {
	validate := ValidateTenantAuthorization
	if iamv1.IsPlatformAction(request.Action) {
		validate = ValidatePlatformAuthorization
	}
	problems := []error{validate(value)}
	if value.RequestID != request.RequestID {
		problems = append(problems, errors.New("IAM authorization request correlation mismatch"))
	}
	iamRequest, err := NewIAMAuthorizationRequest(request)
	if err != nil || !slices.Equal(value.RequestTags, iamRequest.RequestTags) ||
		!slices.Equal(value.ResourceTags, iamRequest.ResourceTags) {
		problems = append(problems, errors.New("IAM authorization request tags mismatch"))
	}
	return errors.Join(problems...)
}

func ValidateTenantAuthorization(value Authorization) error {
	if ValidateAuthorization(value) != nil || value.TenantID == "" || value.InstallationID != "" {
		return errors.New("tenant authorization is invalid")
	}
	return nil
}

// ValidateAuthorizationTagsForAction re-binds a product command immediately
// before the use case mutates state. A handler decision cannot be paired with
// changed labels by an in-process caller.
func ValidateAuthorizationTagsForAction(value Authorization, action iamv1.Action, labels map[string]string) error {
	if err := paasv1.ValidateLabels(labels); err != nil || iamv1.CheckAuthorizationTagsForAction(value.RequestTags, action, labels) != nil {
		return errors.New("IAM authorization request tags mismatch")
	}
	return nil
}

func ValidateAuthorizationResourceTagsForAction(value Authorization, action iamv1.Action, labels map[string]string) error {
	if err := paasv1.ValidateLabels(labels); err != nil || iamv1.CheckAuthorizationResourceTagsForAction(value.ResourceTags, action, labels) != nil {
		return errors.New("IAM authorization resource tags mismatch")
	}
	return nil
}

func ValidateApplicationLabelKeyForAction(action iamv1.Action, key string) error {
	if action != AuthorizeApplicationLabelSet && action != AuthorizeApplicationLabelDelete {
		return errors.New("action is not an application label mutation")
	}
	requestKey, requestErr := iamv1.NewRequestTagConditionKey(key)
	resourceKey, resourceErr := iamv1.NewResourceTagConditionKey(key)
	requestDefinition, requestDeclared := iamv1.LookupActionConditionDefinition(action, requestKey)
	resourceDefinition, resourceDeclared := iamv1.LookupActionConditionDefinition(action, resourceKey)
	if requestErr != nil || resourceErr != nil || !requestDeclared || !resourceDeclared ||
		requestDefinition.Source != iamv1.ConditionCallingServiceRequestTag ||
		resourceDefinition.Source != iamv1.ConditionCallingServiceResourceTag ||
		requestDefinition.ValueType != iamv1.ConditionString || resourceDefinition.ValueType != iamv1.ConditionString {
		return errors.New("application label key is not declared by the PaaS Profile")
	}
	return nil
}

func ValidateSubjectResolutionRequest(value SubjectResolutionRequest) error {
	if value.Credential == "" || strings.TrimSpace(value.Credential) != value.Credential || len([]byte(value.Credential)) > 16*1024 {
		return errors.New("subject credential is invalid")
	}
	return nil
}

func ValidateAuthorizationSubjectContext(value AuthorizationSubjectContext) error {
	profile, known := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	if !known || iamv1.CheckAuthorizationProfileReference(profile, value.Profile) != nil ||
		paasv1.ValidateID("authorizationSubject.tenantId", string(value.TenantID)) != nil ||
		paasv1.ValidateSubjectRef(value.Subject) != nil ||
		(value.Subject.Type != paasv1.SubjectUser && value.Subject.Type != paasv1.SubjectRole) {
		return errors.New("authorization subject context is invalid")
	}
	return nil
}

func ValidateAuthorizationForSubjectContext(value Authorization, subject AuthorizationSubjectContext) error {
	if ValidateAuthorization(value) != nil || ValidateAuthorizationSubjectContext(subject) != nil ||
		value.TenantID != subject.TenantID || !value.Subject.Equal(subject.Subject) {
		return errors.New("authorization subject context changed")
	}
	return nil
}

func ValidateAuthorization(value Authorization) error {
	var problems []error
	if (value.TenantID == "") == (value.InstallationID == "") {
		problems = append(problems, errors.New("authorization requires exactly one tenant or installation authority"))
	} else if value.TenantID != "" {
		problems = append(problems, paasv1.ValidateID("authorization.tenantId", string(value.TenantID)))
	} else {
		problems = append(problems, paasv1.ValidateID("authorization.installationId", value.InstallationID))
	}
	problems = append(problems,
		paasv1.ValidateSubjectRef(value.Subject),
		paasv1.ValidateID("authorization.decisionId", value.DecisionID),
		paasv1.ValidateID("authorization.requestId", value.RequestID),
	)
	if value.AuditID != "" {
		problems = append(problems, paasv1.ValidateID("authorization.auditId", value.AuditID))
	}
	if value.TraceParent != "" {
		problems = append(problems,
			paasv1.ValidateSafeExternalText("authorization.traceparent", value.TraceParent, 55, false),
		)
	}
	if value.RequestTags != nil && (len(value.RequestTags) < 1 || len(value.RequestTags) > iamv1.MaxAuthorizationTags) {
		problems = append(problems, errors.New("authorization request tags are invalid"))
	}
	previous := ""
	for _, tag := range value.RequestTags {
		if iamv1.ValidateAuthorizationTag(tag) != nil || tag.Key <= previous {
			problems = append(problems, errors.New("authorization request tags are invalid"))
			break
		}
		previous = tag.Key
	}
	if value.ResourceTags != nil && (len(value.ResourceTags) < 1 || len(value.ResourceTags) > iamv1.MaxAuthorizationTags) {
		problems = append(problems, errors.New("authorization resource tags are invalid"))
	}
	previous = ""
	for _, tag := range value.ResourceTags {
		if iamv1.ValidateAuthorizationTag(tag) != nil || tag.Key <= previous {
			problems = append(problems, errors.New("authorization resource tags are invalid"))
			break
		}
		previous = tag.Key
	}
	return errors.Join(problems...)
}

func ValidatePlatformAuthorization(value Authorization) error {
	if ValidateAuthorization(value) != nil || value.TenantID != "" || value.InstallationID == "" ||
		value.Subject.Type != paasv1.SubjectUser || value.Subject.RoleSession != nil ||
		value.Subject.AccessKeyID != "" {
		return errors.New("platform authorization is invalid")
	}
	return nil
}
