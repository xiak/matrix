package authority

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

var (
	ErrUnauthenticated             = errors.New("IAM authentication failed")
	ErrInvalidAuthorizationRequest = errors.New("IAM authorization request is invalid")
	ErrAuthorityUnavailable        = errors.New("IAM authority state is unavailable")
	ErrInvalidRoleSessionRequest   = errors.New("IAM role session request is invalid")
)

// RoleTrustAllowsUser checks only the selected carrier trust. The issuance
// use case must separately authenticate the exact bearer/generation and obtain
// a current AssumeRole decision inside its transaction. This is not a permit.
func RoleTrustAllowsUser(source SubjectContext, role iamv1.Role, version iamv1.RoleTrustVersion, databaseTime time.Time) (bool, error) {
	if err := validateSubjectContext(source, databaseTime); err != nil {
		return false, err
	}
	if iamv1.ValidateRole(role) != nil || iamv1.ValidateRoleTrustVersion(version) != nil ||
		role.AccountID != source.Organization.ID || version.AccountID != role.AccountID || version.RoleID != role.ID ||
		version.ID != role.CurrentTrustVersionID || version.CreatedAt.Before(role.CreatedAt) ||
		version.CreatedAt.After(role.UpdatedAt) || role.UpdatedAt.After(databaseTime) {
		return false, ErrAuthorityUnavailable
	}
	if source.Principal.Type != iamv1.PrincipalUser || source.Principal.MustChangePassword || role.Status != iamv1.RoleActive {
		return false, nil
	}
	allowed, denied := false, false
	for _, statement := range version.Document.Statements {
		for _, principal := range statement.Principals {
			if principal.ID == source.Principal.ID {
				allowed = allowed || statement.Effect == iamv1.PolicyAllow
				denied = denied || statement.Effect == iamv1.PolicyDeny
			}
		}
	}
	return allowed && !denied, nil
}

// RoleSessionDeadline uses one authoritative instant. Short source lifetimes
// are clipped, not renewed to the requested minimum; equality means expired.
func RoleSessionDeadline(databaseTime time.Time, requestedSeconds, maximumSeconds uint32, sourceExpiresAt time.Time) (time.Time, error) {
	if validateAuthorityTime(databaseTime) != nil || validateAuthorityTime(sourceExpiresAt) != nil ||
		maximumSeconds < iamv1.MinRoleSessionDurationSeconds || maximumSeconds > iamv1.MaxRoleSessionDurationSeconds {
		return time.Time{}, ErrAuthorityUnavailable
	}
	if requestedSeconds < iamv1.MinRoleSessionDurationSeconds || requestedSeconds > iamv1.MaxRoleSessionDurationSeconds {
		return time.Time{}, ErrInvalidRoleSessionRequest
	}
	if !databaseTime.Before(sourceExpiresAt) {
		return time.Time{}, ErrUnauthenticated
	}
	deadline := databaseTime.Add(time.Duration(min(requestedSeconds, maximumSeconds)) * time.Second)
	if sourceExpiresAt.Before(deadline) {
		deadline = sourceExpiresAt
	}
	return deadline, nil
}

type SubjectContext struct {
	Organization iamv1.Organization
	Principal    iamv1.Principal
	Session      iamv1.Session
	Policies     []AttachedPolicy
	Boundary     *ResolvedUserBoundary
	// InstallationID is read from the sealed IAM bootstrap receipt, not a
	// request field or an organization ID. Empty context cannot grant platform
	// authority even when an attachment has been supplied.
	InstallationID string
	checks         *iamv1.PolicyCompilationChecks
	sourceProfiles map[iamv1.ProductID]iamv1.AuthorizationProfile
}

// ForCapabilityProjection confines compilation reuse to a local copy of
// the authenticated snapshot. Never store this copy or share it across workers.
func (context SubjectContext) ForCapabilityProjection() SubjectContext {
	context.checks = &iamv1.PolicyCompilationChecks{}
	context.sourceProfiles = make(map[iamv1.ProductID]iamv1.AuthorizationProfile)
	return context
}

// AccessKeyContext is resolved under the credential/identity authority locks.
// It has no login Session. The use case separately verifies the exact MAC and
// persists nonce consumption with the evaluation before returning any result.
type AccessKeyContext struct {
	Organization                   iamv1.Organization
	Principal                      iamv1.Principal
	RootUserID                     iamv1.PrincipalID
	Key                            iamv1.AccessKey
	AccountSecuritySettingsVersion uint64
	AccountNetworkRestrictions     iamv1.AccessKeyNetworkRestrictions
	Policies                       []AttachedPolicy
	Boundary                       *ResolvedUserBoundary
	InstallationID                 string
	// Read directly under the USER/source-authority locks. Current policy
	// snapshots omit RETIRED policies and cannot prove this attachment absent.
	HasUnrevokedPlatformAttachment bool
}

// RoleSessionContext is a separate credential-bound identity. The adapter
// checks the issued credential/security generations and complete revision
// vectors; this context does not promote its source USER into a ROLE principal.
type RoleSessionContext struct {
	AuthorityContractVersion      uint64
	SourceAuthorizationGeneration uint64
	SourceGroupGenerations        []RoleSourceGroupGeneration
	Session                       iamv1.RoleSession
	Source                        SubjectContext
	SourceSessionID               iamv1.SessionID
	CredentialGeneration          uint64
	SecurityGeneration            uint64
	AssumeDecisionID              iamv1.DecisionID
	Role                          iamv1.Role
	Trust                         iamv1.RoleTrustVersion
	Policies                      []AttachedPolicy
	Boundary                      *ResolvedRoleBoundary
	SessionPolicy                 *ResolvedSessionPolicy
	Service                       *ServiceRoleSessionAuthority
}

// ServiceRoleSessionAuthority is the current, database-resolved half of a
// SERVICE-origin RoleSession. It is neither a policy attachment nor customer
// trust: the exact release template and PolicyVersion are the grant ceiling,
// while the workload binding narrows that ceiling to one product resource.
type ServiceRoleSessionAuthority struct {
	Identity               iamv1.ServiceIdentity
	LookupDigest           string
	BindingID              iamv1.WorkloadRoleBindingID
	BindingResourceVersion uint64
	Template               iamv1.ServiceRoleTemplate
	Workload               iamv1.ResourceReference
	PermissionVersion      iamv1.PolicyVersion
	PermissionProfiles     []iamv1.AuthorizationProfile
}

// Private issuance evidence, not public group metadata or current permissions.
type RoleSourceGroupGeneration struct {
	GroupID                   iamv1.GroupID           `json:"groupId"`
	MembershipID              iamv1.GroupMembershipID `json:"membershipId"`
	MembershipResourceVersion uint64                  `json:"membershipResourceVersion"`
	AuthorizationGeneration   uint64                  `json:"authorizationGeneration"`
}

func ValidateRoleSourceAuthority(contract, generation uint64, groups []RoleSourceGroupGeneration) error {
	if contract != 2 || generation == 0 || generation > 9007199254740991 || groups == nil || len(groups) > 100 {
		return ErrAuthorityUnavailable
	}
	var previous iamv1.GroupID
	for _, group := range groups {
		if iamv1.ValidateID("groupId", string(group.GroupID)) != nil || group.GroupID <= previous ||
			iamv1.ValidateID("membershipId", string(group.MembershipID)) != nil || group.MembershipResourceVersion != 1 ||
			group.AuthorizationGeneration == 0 || group.AuthorizationGeneration > 9007199254740991 {
			return ErrAuthorityUnavailable
		}
		previous = group.GroupID
	}
	return nil
}

func AuthenticateRoleSession(value RoleSessionContext, storedDigest string, credential iamv1.Secret, now time.Time) error {
	if err := validateRoleSessionContext(value, now); err != nil {
		return err
	}
	verified, err := VerifyCredential(CredentialRoleSession, string(value.Session.ID), credential, storedDigest)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	if !verified {
		return ErrUnauthenticated
	}
	return nil
}

func validateRoleSessionContext(value RoleSessionContext, now time.Time) error {
	if iamv1.ValidateRoleSession(value.Session) != nil || iamv1.ValidateRole(value.Role) != nil || validateAuthorityTime(now) != nil ||
		value.Session.AccountID != value.Role.AccountID || value.Session.RoleID != value.Role.ID ||
		value.Session.IssuedAt.After(now) || value.SecurityGeneration == 0 || value.SecurityGeneration > 9007199254740991 {
		return ErrAuthorityUnavailable
	}
	if value.Session.Status != iamv1.SessionActive || !now.Before(value.Session.ExpiresAt) {
		return ErrUnauthenticated
	}
	if value.Session.SourceServicePrincipalID != "" {
		return validateServiceRoleSessionContext(value)
	}
	if value.Service != nil || ValidateRoleSourceAuthority(value.AuthorityContractVersion, value.SourceAuthorizationGeneration, value.SourceGroupGenerations) != nil ||
		value.Session.AccountID != value.Source.Organization.ID || value.Session.SourceUserID != value.Source.Principal.ID ||
		value.SourceSessionID != value.Source.Session.ID || value.Session.ExpiresAt.After(value.Source.Session.ExpiresAt) ||
		value.CredentialGeneration == 0 || value.CredentialGeneration > 9007199254740991 ||
		iamv1.ValidateID("assumeDecisionId", string(value.AssumeDecisionID)) != nil {
		return ErrAuthorityUnavailable
	}
	if ValidateRoleBoundary(value.Boundary, value.Session.AccountID) != nil ||
		ValidateSessionPolicy(value.SessionPolicy) != nil {
		return ErrAuthorityUnavailable
	}
	trusted, err := RoleTrustAllowsUser(value.Source, value.Role, value.Trust, now)
	if err != nil {
		return err
	}
	if !trusted {
		return ErrUnauthenticated
	}
	// Re-evaluate time-dependent source conditions, not just a revision digest.
	// This internal eligibility evaluation is not recorded as a fabricated
	// business decision and never contributes source grants to role permissions.
	request, err := iamv1.NewAuthorizationRequest(iamv1.ActionIAMRoleAssume,
		iamv1.ResourceReference{Kind: iamv1.ResourceRole, ID: string(value.Role.ID)}, iamv1.AuthorizationResourceInstance, "",
		string(value.Session.ID), string(value.Session.ID))
	if err != nil {
		return ErrAuthorityUnavailable
	}
	result, err := Decide(value.Source, iamv1.ServiceIAM, request, iamv1.DecisionID(value.Session.ID), now)
	if err != nil {
		return err
	}
	if !result.Allowed {
		return ErrUnauthenticated
	}
	return nil
}

func validateServiceRoleSessionContext(value RoleSessionContext) error {
	service := value.Service
	if service == nil || value.AuthorityContractVersion != 3 || value.SourceAuthorizationGeneration != 0 ||
		value.SourceGroupGenerations != nil || value.Session.SourceUserID != "" ||
		value.Source.Organization.ID != "" || value.Source.Principal.ID != "" || value.Source.Session.ID != "" ||
		value.Source.Policies != nil || value.Source.Boundary != nil || value.Source.InstallationID != "" ||
		value.SourceSessionID != "" || value.CredentialGeneration != 0 || value.AssumeDecisionID != "" ||
		value.Policies != nil || value.Boundary != nil || value.SessionPolicy != nil ||
		value.Trust.ID != "" || value.Trust.AccountID != "" || value.Trust.RoleID != "" ||
		value.Trust.Document.Statements != nil || value.Trust.ContentDigest != "" || !value.Trust.CreatedAt.IsZero() ||
		iamv1.ValidateServiceIdentity(service.Identity) != nil ||
		iamv1.ValidateDigest("serviceLookupDigest", service.LookupDigest) != nil ||
		iamv1.ValidateID("bindingId", string(service.BindingID)) != nil ||
		service.BindingResourceVersion == 0 || service.BindingResourceVersion > 9007199254740991 ||
		iamv1.ValidateServiceRoleTemplate(service.Template) != nil ||
		iamv1.ValidatePolicyVersion(service.PermissionVersion) != nil ||
		iamv1.ValidateID("workload.id", service.Workload.ID) != nil || service.Workload.Kind == "" ||
		value.Role.Management != iamv1.RoleServiceLinked || value.Role.Status != iamv1.RoleActive ||
		value.Session.SourceServicePrincipalID != service.Identity.PrincipalID ||
		value.Role.MaxSessionDurationSeconds != service.Template.Spec.MaxSessionDurationSeconds ||
		value.Session.ExpiresAt.After(value.Session.IssuedAt.Add(time.Duration(service.Template.Spec.MaxSessionDurationSeconds)*time.Second)) ||
		service.Template.Status != iamv1.ServiceRoleTemplateActive ||
		service.Template.Spec.ServicePurpose != service.Identity.Purpose ||
		service.Template.Spec.PolicyVersion != (iamv1.PolicyVersionReference{PolicyID: service.PermissionVersion.PolicyID,
			VersionID: service.PermissionVersion.ID, ContentDigest: service.PermissionVersion.ContentDigest}) {
		return ErrAuthorityUnavailable
	}
	workloadAllowed := false
	for _, workload := range service.Template.Spec.Workloads {
		if workload.ResourceKind == service.Workload.Kind {
			workloadAllowed = true
			break
		}
	}
	if !workloadAllowed {
		return ErrAuthorityUnavailable
	}
	return nil
}

// AuthorizationEvaluation keeps private policy provenance alongside the
// sanitized public decision. Only the decision is returned to a caller.
type AuthorizationEvaluation struct {
	iamv1.AuthorizationDecision
	PolicyEvidence           []PolicyAttachmentEvidence `json:"-"`
	BoundaryEvidence         UserBoundaryEvidence       `json:"-"`
	RoleEvidence             *RoleAuthorizationEvidence `json:"-"`
	PolicyEvaluation         PolicyEvaluation           `json:"-"`
	UserBoundaryEvaluation   *PolicyEvaluation          `json:"-"`
	RoleBoundaryEvaluation   *PolicyEvaluation          `json:"-"`
	SessionPolicyEvaluation  *PolicyEvaluation          `json:"-"`
	CredentialRestricted     bool                       `json:"-"`
	SubjectSupported         bool                       `json:"-"`
	CallingServiceSupported  bool                       `json:"-"`
	ResourceContextSupported bool                       `json:"-"`
}

// This reference resolves to the immutable issuance ledger, which owns the
// full source and role authority vectors. The SQL recorder checks each field;
// delivery checks the original vectors, never a current login or policy head.
type RoleAuthorizationEvidence struct {
	AuthorityContractVersion      uint64                            `json:"authorityContractVersion"`
	SourceAuthorizationGeneration uint64                            `json:"sourceAuthorizationGeneration"`
	SourceGroupGenerations        []RoleSourceGroupGeneration       `json:"sourceGroupGenerations"`
	SessionID                     iamv1.RoleSessionID               `json:"sessionId"`
	RoleID                        iamv1.RoleID                      `json:"roleId"`
	SourceUserID                  iamv1.PrincipalID                 `json:"sourceUserId"`
	SourceSessionID               iamv1.SessionID                   `json:"sourceSessionId"`
	CredentialGeneration          uint64                            `json:"credentialGeneration"`
	SecurityGeneration            uint64                            `json:"securityGeneration"`
	TrustVersionID                iamv1.RoleTrustVersionID          `json:"trustVersionId"`
	TrustDigest                   string                            `json:"trustDigest"`
	AssumeDecisionID              iamv1.DecisionID                  `json:"assumeDecisionId"`
	Boundary                      RoleBoundaryEvidence              `json:"boundary"`
	SessionPolicy                 *RoleSessionPolicyEvidence        `json:"sessionPolicy"`
	Service                       *ServiceRoleAuthorizationEvidence `json:"-"`
}

// ServiceRoleAuthorizationEvidence is immutable issuance provenance. Current
// service credential, binding, template and policy eligibility are checked
// separately for each request; historical outbox delivery can still prove the
// decision after any of them is revoked.
type ServiceRoleAuthorizationEvidence struct {
	Identity               iamv1.ServiceIdentity              `json:"identity"`
	LookupDigest           string                             `json:"lookupDigest"`
	BindingID              iamv1.WorkloadRoleBindingID        `json:"bindingId"`
	BindingResourceVersion uint64                             `json:"bindingResourceVersion"`
	Template               iamv1.ServiceRoleTemplateReference `json:"template"`
	Workload               iamv1.ResourceReference            `json:"workload"`
	PermissionVersion      iamv1.PolicyVersionReference       `json:"permissionVersion"`
	ContractVersion        uint64                             `json:"contractVersion"`
	Compilation            *iamv1.PolicyCompilation           `json:"compilation,omitempty"`
}

// MarshalJSON preserves the already-published USER evidence shape byte for
// byte while giving SERVICE sessions a disjoint shape. Zero-valued USER fields
// are never serialized as fake service lineage, and vice versa.
func (value RoleAuthorizationEvidence) MarshalJSON() ([]byte, error) {
	if value.AuthorityContractVersion == 3 {
		if value.Service == nil {
			return nil, errors.New("service role authorization evidence is incomplete")
		}
		return json.Marshal(struct {
			AuthorityContractVersion uint64                           `json:"authorityContractVersion"`
			SessionID                iamv1.RoleSessionID              `json:"sessionId"`
			RoleID                   iamv1.RoleID                     `json:"roleId"`
			SourceServicePrincipalID iamv1.PrincipalID                `json:"sourceServicePrincipalId"`
			SecurityGeneration       uint64                           `json:"securityGeneration"`
			Service                  ServiceRoleAuthorizationEvidence `json:"service"`
		}{value.AuthorityContractVersion, value.SessionID, value.RoleID,
			value.Service.Identity.PrincipalID, value.SecurityGeneration, *value.Service})
	}
	if value.Service != nil {
		return nil, errors.New("user role authorization evidence contains service lineage")
	}
	return json.Marshal(struct {
		AuthorityContractVersion      uint64                      `json:"authorityContractVersion"`
		SourceAuthorizationGeneration uint64                      `json:"sourceAuthorizationGeneration"`
		SourceGroupGenerations        []RoleSourceGroupGeneration `json:"sourceGroupGenerations"`
		SessionID                     iamv1.RoleSessionID         `json:"sessionId"`
		RoleID                        iamv1.RoleID                `json:"roleId"`
		SourceUserID                  iamv1.PrincipalID           `json:"sourceUserId"`
		SourceSessionID               iamv1.SessionID             `json:"sourceSessionId"`
		CredentialGeneration          uint64                      `json:"credentialGeneration"`
		SecurityGeneration            uint64                      `json:"securityGeneration"`
		TrustVersionID                iamv1.RoleTrustVersionID    `json:"trustVersionId"`
		TrustDigest                   string                      `json:"trustDigest"`
		AssumeDecisionID              iamv1.DecisionID            `json:"assumeDecisionId"`
		Boundary                      RoleBoundaryEvidence        `json:"boundary"`
		SessionPolicy                 *RoleSessionPolicyEvidence  `json:"sessionPolicy"`
	}{value.AuthorityContractVersion, value.SourceAuthorizationGeneration,
		value.SourceGroupGenerations, value.SessionID, value.RoleID, value.SourceUserID,
		value.SourceSessionID, value.CredentialGeneration, value.SecurityGeneration,
		value.TrustVersionID, value.TrustDigest, value.AssumeDecisionID, value.Boundary,
		value.SessionPolicy})
}

type RoleBoundaryEvidence struct {
	BoundaryID      string                       `json:"boundaryId"`
	ResourceVersion uint64                       `json:"resourceVersion"`
	Version         iamv1.PolicyVersionReference `json:"version"`
	ContractVersion uint64                       `json:"contractVersion"`
	Compilation     *iamv1.PolicyCompilation     `json:"compilation,omitempty"`
}

type RoleSessionPolicyEvidence struct {
	ContentDigest string                  `json:"contentDigest"`
	Compilation   iamv1.PolicyCompilation `json:"compilation"`
}

func AuthenticateSession(
	session iamv1.Session,
	storedDigest string,
	credential iamv1.Secret,
	databaseTime time.Time,
) error {
	if validateAuthorityTime(databaseTime) != nil || iamv1.ValidateSession(session) != nil {
		return ErrAuthorityUnavailable
	}
	if session.Status != iamv1.SessionActive || !databaseTime.Before(session.ExpiresAt) {
		return ErrUnauthenticated
	}
	verified, err := VerifyCredential(
		CredentialSession,
		string(session.ID),
		credential,
		storedDigest,
	)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	if !verified {
		return ErrUnauthenticated
	}
	return nil
}

func Decide(
	context SubjectContext,
	callingService iamv1.ServicePurpose,
	request iamv1.AuthorizationRequest,
	decisionID iamv1.DecisionID,
	databaseTime time.Time,
) (AuthorizationEvaluation, error) {
	// The source catalog returns a deep copy. A sequential projection can
	// own one such copy per product. Caller-supplied profiles never enter it.
	profile, known := context.sourceProfiles[request.Profile.Product]
	if !known {
		profile, known = iamv1.LookupAuthorizationProfile(request.Profile.Product)
		if !known {
			return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
		}
		if context.sourceProfiles != nil {
			context.sourceProfiles[request.Profile.Product] = profile
		}
	}
	return DecideWithProfile(context, callingService, request, profile, decisionID, databaseTime)
}

// DecideWithProfile evaluates one request against the exact current Profile
// selected by the owning IAM transaction. Supplying a Profile here does not
// authenticate its publisher or calling service.
func DecideWithProfile(
	context SubjectContext,
	callingService iamv1.ServicePurpose,
	request iamv1.AuthorizationRequest,
	profile iamv1.AuthorizationProfile,
	decisionID iamv1.DecisionID,
	databaseTime time.Time,
) (AuthorizationEvaluation, error) {
	if err := validateSubjectContext(context, databaseTime); err != nil {
		return AuthorizationEvaluation{}, err
	}
	return decide(
		context.Organization.ID,
		context.InstallationID,
		iamv1.Subject{Type: iamv1.SubjectType(context.Principal.Type), ID: string(context.Principal.ID)},
		context.Principal.MustChangePassword,
		context.Policies,
		context.Boundary,
		context.checks,
		callingService,
		request,
		profile,
		decisionID,
		databaseTime,
	)
}

// ProjectReviewer has no login session or credential. This limited check
// cannot mint a new approval or be used to choose a different IAM action.
type ProjectReviewer struct {
	AccountID iamv1.AccountID
	ID        iamv1.PrincipalID
	Policies  []AttachedPolicy
	Boundary  *ResolvedUserBoundary
}

func (r ProjectReviewer) StillEligible(q iamv1.VerifyProjectReviewRequest, profile iamv1.AuthorizationProfile, now time.Time) (bool, error) {
	if iamv1.ValidateVerifyProjectReviewRequest(q) != nil || iamv1.ValidateID("accountId", string(r.AccountID)) != nil || iamv1.ValidateID("principalId", string(r.ID)) != nil || profile.Product != iamv1.ProductDevOps {
		return false, ErrInvalidAuthorizationRequest
	}
	for _, action := range []iamv1.Action{iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsReleaseReview} {
		request, err := iamv1.NewAuthorizationRequest(action, iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsProject, ID: q.ProjectID}, iamv1.AuthorizationResourceInstance, "", q.ExecuteDecisionID, q.ReviewDecisionID)
		if err != nil {
			return false, err
		}
		// Only the boolean leaves this evaluation. The immutable original
		// authorization remains the evidence of the human's action.
		evaluation, err := decide(r.AccountID, "", iamv1.Subject{Type: iamv1.SubjectUser, ID: string(r.ID)}, false, r.Policies, r.Boundary, nil, iamv1.ServiceDevOps, request, profile, iamv1.DecisionID(q.ReviewDecisionID), now)
		if err != nil || !evaluation.Allowed {
			return false, err
		}
	}
	return true, nil
}

// DecideAccessKey applies the same USER policy/boundary evaluator to this
// request's credential-bound identity. Metadata or a returned value alone is
// not MAC authentication, a consumed nonce, or a reusable business permit.
func DecideAccessKey(value AccessKeyContext, callingService iamv1.ServicePurpose, request iamv1.AuthorizationRequest,
	decisionID iamv1.DecisionID, databaseTime time.Time, signedAt int64,
) (AuthorizationEvaluation, error) {
	profile, known := iamv1.LookupAuthorizationProfile(request.Profile.Product)
	if !known {
		return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
	}
	return DecideAccessKeyWithProfile(value, callingService, request, profile, decisionID, databaseTime, signedAt)
}

func DecideAccessKeyWithProfile(value AccessKeyContext, callingService iamv1.ServicePurpose, request iamv1.AuthorizationRequest,
	profile iamv1.AuthorizationProfile, decisionID iamv1.DecisionID, databaseTime time.Time, signedAt int64,
) (AuthorizationEvaluation, error) {
	eligible, err := accessKeyEligibility(value, request.NetworkContext, databaseTime, signedAt)
	if err != nil {
		return AuthorizationEvaluation{}, err
	}
	return decide(value.Organization.ID, value.InstallationID,
		iamv1.Subject{Type: iamv1.SubjectUser, ID: string(value.Principal.ID), AccessKeyID: value.Key.ID},
		!eligible, value.Policies, value.Boundary, nil, callingService, request, profile, decisionID, databaseTime)
}

// Eligibility is distinct from MAC authentication and policy permission. A
// known restriction yields a recorded Deny only after the use case verifies
// the signature; corrupt authority is not a normal denial.
func accessKeyEligibility(value AccessKeyContext, network *iamv1.AuthorizationNetworkContext, databaseTime time.Time, signedAt int64) (bool, error) {
	if err := validateAccessKeyLookupContext(value, databaseTime); err != nil {
		return false, err
	}
	accountSourceAllowed, keySourceAllowed := len(value.AccountNetworkRestrictions.AllowedSourceCIDRs) == 0, len(value.Key.NetworkRestrictions.AllowedSourceCIDRs) == 0
	if network != nil {
		var err error
		accountSourceAllowed, err = accessKeySourceAllowed(value.AccountNetworkRestrictions, network.SourceIP)
		if err != nil {
			return false, err
		}
		keySourceAllowed, err = accessKeySourceAllowed(value.Key.NetworkRestrictions, network.SourceIP)
		if err != nil {
			return false, err
		}
	}
	if signedAt <= 0 || signedAt > 253402300799 {
		return false, ErrInvalidAuthorizationRequest
	}
	restricted := value.Organization.Status != iamv1.AccountActive || value.Principal.Status != iamv1.PrincipalActive ||
		value.Principal.MustChangePassword || value.RootUserID == value.Principal.ID || value.Key.Status != iamv1.AccessKeyEnabled ||
		value.Key.CredentialState != iamv1.AccessKeyCredentialCurrent || value.HasUnrevokedPlatformAttachment ||
		!accountSourceAllowed || !keySourceAllowed || ValidateAccessKeySignatureTime(signedAt, databaseTime) != nil
	for _, row := range value.Policies {
		if row.Attachment.Scope == iamv1.AuthorityScopeInstallation && row.Attachment.RevokedAt == nil && !value.HasUnrevokedPlatformAttachment {
			return false, ErrAuthorityUnavailable
		}
	}
	return !restricted, nil
}

func accessKeySourceAllowed(restrictions iamv1.AccessKeyNetworkRestrictions, source string) (bool, error) {
	if iamv1.ValidateAccessKeyNetworkRestrictions(restrictions) != nil {
		return false, ErrAuthorityUnavailable
	}
	allowed, err := iamv1.AccessKeyNetworkRestrictionsAllowSource(restrictions, source)
	if err != nil {
		return false, ErrInvalidAuthorizationRequest
	}
	return allowed, nil
}

// ValidateAccessKeyLookupContext permits a product to open only the Account
// scope bound to a successfully verified, fresh signed request. Status,
// forced-change, platform-binding and Policy restrictions remain inputs to the
// later once-only authorization decision; this function never grants access.
func ValidateAccessKeyLookupContext(value AccessKeyContext, databaseTime time.Time, signedAt int64) error {
	if err := validateAccessKeyLookupContext(value, databaseTime); err != nil {
		return err
	}
	return ValidateAccessKeySignatureTime(signedAt, databaseTime)
}

func validateAccessKeyLookupContext(value AccessKeyContext, databaseTime time.Time) error {
	if validateAuthorityTime(databaseTime) != nil || iamv1.ValidateOrganization(value.Organization) != nil ||
		iamv1.ValidatePrincipal(value.Principal) != nil || value.Principal.Type != iamv1.PrincipalUser ||
		iamv1.ValidateAccessKey(value.Key) != nil || iamv1.ValidateID("rootUserId", string(value.RootUserID)) != nil ||
		value.AccountSecuritySettingsVersion == 0 || value.AccountSecuritySettingsVersion > 9007199254740991 ||
		iamv1.ValidateAccessKeyNetworkRestrictions(value.AccountNetworkRestrictions) != nil ||
		iamv1.ValidateID("installationId", value.InstallationID) != nil ||
		value.Principal.AccountID != value.Organization.ID || value.Key.AccountID != value.Organization.ID ||
		value.Key.UserID != value.Principal.ID || value.Principal.CreatedAt.Before(value.Organization.CreatedAt) ||
		value.Key.CreatedAt.Before(value.Principal.CreatedAt) || value.Key.UpdatedAt.After(databaseTime) ||
		value.Principal.UpdatedAt.After(databaseTime) || value.Organization.UpdatedAt.After(databaseTime) ||
		ValidateUserBoundary(value.Boundary, value.Organization.ID, value.Principal.ID, value.Principal.ResourceVersion) != nil {
		return ErrAuthorityUnavailable
	}
	return nil
}

// DecideService authorizes the credential-bound service as its own subject.
// The installation verification endpoint is its only Phase 1 consumer.
func DecideService(
	identity iamv1.ServiceIdentity,
	policies []AttachedPolicy,
	request iamv1.AuthorizationRequest,
	decisionID iamv1.DecisionID,
	databaseTime time.Time,
) (AuthorizationEvaluation, error) {
	profile, known := iamv1.LookupAuthorizationProfile(request.Profile.Product)
	if !known {
		return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
	}
	return DecideServiceWithProfile(identity, policies, request, profile, decisionID, databaseTime)
}

func DecideServiceWithProfile(
	identity iamv1.ServiceIdentity,
	policies []AttachedPolicy,
	request iamv1.AuthorizationRequest,
	profile iamv1.AuthorizationProfile,
	decisionID iamv1.DecisionID,
	databaseTime time.Time,
) (AuthorizationEvaluation, error) {
	if iamv1.ValidateServiceIdentity(identity) != nil ||
		validateAuthorityTime(databaseTime) != nil {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	return decide(
		identity.AccountID,
		identity.InstallationID,
		iamv1.Subject{Type: iamv1.SubjectServiceAccount, ID: string(identity.PrincipalID)},
		false,
		policies,
		nil,
		nil,
		identity.Purpose,
		request,
		profile,
		decisionID,
		databaseTime,
	)
}

func DecideRole(value RoleSessionContext, callingService iamv1.ServicePurpose, request iamv1.AuthorizationRequest, decisionID iamv1.DecisionID, now time.Time) (AuthorizationEvaluation, error) {
	profile, known := iamv1.LookupAuthorizationProfile(request.Profile.Product)
	if !known {
		return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
	}
	return DecideRoleWithProfile(value, callingService, request, profile, decisionID, now)
}

func DecideRoleWithProfile(value RoleSessionContext, callingService iamv1.ServicePurpose, request iamv1.AuthorizationRequest,
	profile iamv1.AuthorizationProfile, decisionID iamv1.DecisionID, now time.Time,
) (AuthorizationEvaluation, error) {
	if err := validateRoleSessionContext(value, now); err != nil {
		return AuthorizationEvaluation{}, err
	}
	if iamv1.ValidateAuthorizationRequestForProfile(request, profile) != nil {
		return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
	}
	if iamv1.ValidateID("decisionId", string(decisionID)) != nil || !knownServicePurpose(callingService) {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	if value.Service != nil {
		return decideServiceRole(value, callingService, request, profile, decisionID, now)
	}
	subject := iamv1.Subject{Type: iamv1.SubjectRole, ID: string(value.Role.ID), RoleSession: &iamv1.RoleSessionReference{SessionID: value.Session.ID, SourceUserID: value.Session.SourceUserID}}
	grant, policies, err := EvaluateAttachedPoliciesForProfile(now, value.Session.AccountID, "", subject, value.Policies, request, profile)
	supported := !errors.Is(err, errUnsupportedPolicySubject)
	if err != nil && supported {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	if policies == nil {
		policies = []PolicyAttachmentEvidence{}
	}
	policyEvaluation := grant
	var boundaryEvaluation, sessionEvaluation *PolicyEvaluation
	if supported {
		context := policyEvaluationContext{databaseTime: now, accountID: value.Session.AccountID, subject: subject,
			currentProfile: profile, profiles: make(map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile)}
		if context.includeProfiles(value.Boundary.Profiles) != nil {
			return AuthorizationEvaluation{}, ErrAuthorityUnavailable
		}
		boundary, err := evaluatePolicies(context, []iamv1.PolicyVersion{value.Boundary.Version}, request)
		if err != nil {
			return AuthorizationEvaluation{}, ErrAuthorityUnavailable
		}
		session, err := evaluateSessionPolicy(value.SessionPolicy, context, request)
		if err != nil {
			return AuthorizationEvaluation{}, ErrAuthorityUnavailable
		}
		grant.Allowed = grant.Allowed && boundary.Allowed && session.Allowed
		boundaryEvaluation, sessionEvaluation = &boundary, &session
	}
	proof := &RoleAuthorizationEvidence{AuthorityContractVersion: value.AuthorityContractVersion,
		SourceAuthorizationGeneration: value.SourceAuthorizationGeneration, SourceGroupGenerations: append([]RoleSourceGroupGeneration{}, value.SourceGroupGenerations...),
		SessionID: value.Session.ID, RoleID: value.Role.ID, SourceUserID: value.Session.SourceUserID,
		SourceSessionID: value.SourceSessionID, CredentialGeneration: value.CredentialGeneration, SecurityGeneration: value.SecurityGeneration,
		TrustVersionID: value.Trust.ID, TrustDigest: value.Trust.ContentDigest, AssumeDecisionID: value.AssumeDecisionID,
		Boundary: RoleBoundaryEvidence{BoundaryID: value.Boundary.BoundaryID, ResourceVersion: value.Boundary.ResourceVersion,
			Version:         iamv1.PolicyVersionReference{PolicyID: value.Boundary.Policy.ID, VersionID: value.Boundary.Version.ID, ContentDigest: value.Boundary.Version.ContentDigest},
			ContractVersion: value.Boundary.Version.ContractVersion, Compilation: value.Boundary.Version.Compilation}}
	if value.SessionPolicy != nil {
		proof.SessionPolicy = &RoleSessionPolicyEvidence{ContentDigest: value.SessionPolicy.ContentDigest, Compilation: value.SessionPolicy.Compilation}
	}
	serviceSupported := ServiceCanRequestProfile(callingService, profile, request.Action)
	allowed := supported && grant.Allowed && serviceSupported
	decision, err := authorizationDecisionForProfile(value.Session.AccountID, "", subject, request, profile, decisionID, now, allowed)
	if err != nil {
		return AuthorizationEvaluation{}, err
	}
	return AuthorizationEvaluation{AuthorizationDecision: decision, PolicyEvidence: policies, BoundaryEvidence: UserBoundaryEvidence{State: "NOT_APPLICABLE"}, RoleEvidence: proof,
		PolicyEvaluation: policyEvaluation, RoleBoundaryEvaluation: boundaryEvaluation, SessionPolicyEvaluation: sessionEvaluation,
		SubjectSupported: supported, CallingServiceSupported: serviceSupported, ResourceContextSupported: true}, nil
}

func decideServiceRole(value RoleSessionContext, callingService iamv1.ServicePurpose, request iamv1.AuthorizationRequest,
	profile iamv1.AuthorizationProfile, decisionID iamv1.DecisionID, now time.Time,
) (AuthorizationEvaluation, error) {
	service := value.Service
	if service == nil || callingService != service.Identity.Purpose {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	subject := iamv1.Subject{Type: iamv1.SubjectRole, ID: string(value.Role.ID), RoleSession: &iamv1.RoleSessionReference{
		SessionID: value.Session.ID, SourceServicePrincipalID: value.Session.SourceServicePrincipalID,
	}}
	context := policyEvaluationContext{databaseTime: now, accountID: value.Session.AccountID, subject: subject,
		currentProfile: profile, profiles: make(map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile)}
	if context.includeProfiles(service.PermissionProfiles) != nil {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	grant, err := evaluatePolicies(context, []iamv1.PolicyVersion{service.PermissionVersion}, request)
	supported := !errors.Is(err, errUnsupportedPolicySubject)
	if err != nil && supported {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	serviceSupported := ServiceCanRequestProfile(callingService, profile, request.Action)
	resourceSupported := request.Resource == service.Workload
	allowed := supported && grant.Allowed && resourceSupported && serviceSupported
	decision, err := authorizationDecisionForProfile(value.Session.AccountID, "", subject, request, profile, decisionID, now, allowed)
	if err != nil {
		return AuthorizationEvaluation{}, err
	}
	permission := iamv1.PolicyVersionReference{PolicyID: service.PermissionVersion.PolicyID,
		VersionID: service.PermissionVersion.ID, ContentDigest: service.PermissionVersion.ContentDigest}
	proof := &RoleAuthorizationEvidence{AuthorityContractVersion: value.AuthorityContractVersion,
		SessionID: value.Session.ID, RoleID: value.Role.ID, SecurityGeneration: value.SecurityGeneration,
		Service: &ServiceRoleAuthorizationEvidence{Identity: service.Identity, LookupDigest: service.LookupDigest,
			BindingID: service.BindingID, BindingResourceVersion: service.BindingResourceVersion,
			Template: service.Template.Reference(), Workload: service.Workload, PermissionVersion: permission,
			ContractVersion: service.PermissionVersion.ContractVersion, Compilation: service.PermissionVersion.Compilation}}
	return AuthorizationEvaluation{AuthorizationDecision: decision, PolicyEvidence: []PolicyAttachmentEvidence{},
		BoundaryEvidence: UserBoundaryEvidence{State: "NOT_APPLICABLE"}, RoleEvidence: proof, PolicyEvaluation: grant,
		SubjectSupported: supported, CallingServiceSupported: serviceSupported, ResourceContextSupported: resourceSupported}, nil
}

func decide(
	tenantID iamv1.AccountID,
	installationID string,
	subject iamv1.Subject,
	credentialRestricted bool,
	policies []AttachedPolicy,
	boundary *ResolvedUserBoundary,
	checks *iamv1.PolicyCompilationChecks,
	callingService iamv1.ServicePurpose,
	request iamv1.AuthorizationRequest,
	profile iamv1.AuthorizationProfile,
	decisionID iamv1.DecisionID,
	databaseTime time.Time,
) (AuthorizationEvaluation, error) {
	if iamv1.ValidateAuthorizationRequestForProfile(request, profile) != nil {
		return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
	}
	if iamv1.ValidateID("decisionId", string(decisionID)) != nil {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	if !knownServicePurpose(callingService) {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	evaluation, evidence, err := evaluateAttachedPolicies(databaseTime, tenantID, installationID, subject, policies, request, profile, checks)
	subjectSupported := !errors.Is(err, errUnsupportedPolicySubject)
	if err != nil && subjectSupported {
		return AuthorizationEvaluation{}, ErrAuthorityUnavailable
	}
	if evidence == nil {
		// A known unsupported carrier is a recordable Deny with no matching
		// grants, not missing provenance that makes the transaction unavailable.
		evidence = []PolicyAttachmentEvidence{}
	}
	policyEvaluation := evaluation
	boundaryEvidence := UserBoundaryEvidence{State: "NOT_APPLICABLE"}
	var boundaryEvaluation *PolicyEvaluation
	definition, known := iamv1.LookupAuthorizationProfileActionDefinition(profile, request.Action)
	if !known {
		return AuthorizationEvaluation{}, ErrInvalidAuthorizationRequest
	}
	if subject.Type == iamv1.SubjectUser && definition.AuthorityScope == iamv1.AuthorityScopeTenant {
		limit, proof, err := evaluateUserBoundary(boundary, policyEvaluationContext{databaseTime: databaseTime, accountID: tenantID, subject: subject, currentProfile: profile, checks: checks}, request)
		if err != nil && !errors.Is(err, errUnsupportedPolicySubject) {
			return AuthorizationEvaluation{}, ErrAuthorityUnavailable
		}
		evaluation.Allowed = evaluation.Allowed && limit.Allowed
		boundaryEvidence = proof
		boundaryEvaluation = &limit
	}
	platform := definition.AuthorityScope == iamv1.AuthorityScopeInstallation
	platformContext := !platform || subject.Type == iamv1.SubjectUser && subject.AccessKeyID == "" && iamv1.ValidateID("installationId", installationID) == nil
	probeContext := definition.AuthorityScope != iamv1.AuthorityScopeInstallationProbe ||
		subject.Type == iamv1.SubjectServiceAccount && request.Resource.ID == installationID
	serviceSupported := ServiceCanRequestProfile(callingService, profile, request.Action)
	resourceSupported := platformContext && probeContext
	allowed := subjectSupported && evaluation.Allowed && !credentialRestricted && resourceSupported && serviceSupported
	decision, err := authorizationDecisionForProfile(tenantID, installationID, subject, request, profile, decisionID, databaseTime, allowed)
	if err != nil {
		return AuthorizationEvaluation{}, err
	}
	return AuthorizationEvaluation{AuthorizationDecision: decision, PolicyEvidence: evidence, BoundaryEvidence: boundaryEvidence,
		PolicyEvaluation: policyEvaluation, UserBoundaryEvaluation: boundaryEvaluation, CredentialRestricted: credentialRestricted,
		SubjectSupported: subjectSupported, CallingServiceSupported: serviceSupported, ResourceContextSupported: resourceSupported}, nil
}

func authorizationDecisionForProfile(tenantID iamv1.AccountID, installationID string, subject iamv1.Subject,
	request iamv1.AuthorizationRequest, profile iamv1.AuthorizationProfile, decisionID iamv1.DecisionID,
	databaseTime time.Time, allowed bool,
) (iamv1.AuthorizationDecision, error) {
	profileReference := request.Profile
	decision := iamv1.AuthorizationDecision{
		APIVersion:      iamv1.APIVersion,
		Kind:            "AuthorizationDecision",
		ID:              decisionID,
		Allowed:         allowed,
		Reason:          iamv1.DecisionDenied,
		Action:          request.Action,
		Resource:        request.Resource,
		RequestID:       request.RequestID,
		DecidedAt:       databaseTime,
		Profile:         &profileReference,
		ResourceMode:    request.ResourceMode,
		CollectionUsage: request.CollectionUsage,
		CorrelationID:   request.CorrelationID,
	}
	if request.NetworkContext != nil {
		network := *request.NetworkContext
		decision.NetworkContext = &network
	}
	decision.RequestTags = slices.Clone(request.RequestTags)
	decision.ResourceTags = slices.Clone(request.ResourceTags)
	if allowed {
		decision.Reason = iamv1.DecisionAllowed
		definition, known := iamv1.LookupAuthorizationProfileActionDefinition(profile, request.Action)
		if !known {
			return iamv1.AuthorizationDecision{}, ErrAuthorityUnavailable
		}
		if definition.AuthorityScope == iamv1.AuthorityScopeInstallation {
			decision.InstallationID = installationID
		} else {
			decision.TenantID = tenantID
		}
		decision.Subject = &subject
	}
	if err := iamv1.CheckAuthorizationDecisionForProfileAndRequest(decision, request, profile); err != nil {
		return iamv1.AuthorizationDecision{}, ErrAuthorityUnavailable
	}
	return decision, nil
}

// ServiceCanRequest confines each authorization action to the service that
// owns its product boundary. APISIX forwards credentials but never asks IAM
// for product authorization on another service's behalf.
func ServiceCanRequest(purpose iamv1.ServicePurpose, action iamv1.Action) bool {
	definition, known := iamv1.LookupActionDefinition(action)
	if !known {
		return false
	}
	profile, known := iamv1.LookupAuthorizationProfile(definition.Product)
	return known && ServiceCanRequestProfile(purpose, profile, action)
}

// ServiceCanRequestProfile binds the authenticated service purpose to the
// exact current declaration. A matching product name or action prefix is not
// sufficient.
func ServiceCanRequestProfile(purpose iamv1.ServicePurpose, profile iamv1.AuthorizationProfile, action iamv1.Action) bool {
	definition, known := iamv1.LookupAuthorizationProfileActionDefinition(profile, action)
	return known && definition.CallingService == purpose && profile.CallingService == purpose
}

func validateSubjectContext(context SubjectContext, databaseTime time.Time) error {
	if validateAuthorityTime(databaseTime) != nil ||
		iamv1.ValidateOrganization(context.Organization) != nil ||
		iamv1.ValidatePrincipal(context.Principal) != nil ||
		iamv1.ValidateSession(context.Session) != nil {
		return ErrAuthorityUnavailable
	}
	if context.Principal.AccountID != context.Organization.ID ||
		context.Session.AccountID != context.Organization.ID ||
		context.Session.PrincipalID != context.Principal.ID {
		return ErrAuthorityUnavailable
	}
	if ValidateUserBoundary(context.Boundary, context.Organization.ID, context.Principal.ID, context.Principal.ResourceVersion) != nil {
		return ErrAuthorityUnavailable
	}
	if context.Organization.Status != iamv1.AccountActive ||
		context.Principal.Status != iamv1.PrincipalActive ||
		context.Session.Status != iamv1.SessionActive ||
		!databaseTime.Before(context.Session.ExpiresAt) {
		return ErrUnauthenticated
	}
	return nil
}

func knownServicePurpose(purpose iamv1.ServicePurpose) bool {
	for _, candidate := range iamv1.AllServicePurposes() {
		if purpose == candidate {
			return true
		}
	}
	return false
}

func validateAuthorityTime(value time.Time) error {
	if value.IsZero() || value.Location() != time.UTC || value != value.Round(0) || value.Nanosecond()%1_000 != 0 {
		return ErrAuthorityUnavailable
	}
	return nil
}
