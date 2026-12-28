package authority

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

const MaxEvaluationPolicies = 256
const MaxEvaluationStatements = 4096

var ErrInvalidPolicyState = errors.New("IAM policy authority state is invalid")

// A valid current action may exclude a subject type or USER authentication
// carrier. The decision layer records a normal Deny, unlike corrupt evidence.
var errUnsupportedPolicySubject = errors.Join(ErrInvalidPolicyState, errors.New("IAM action subject is not supported"))

// AttachedPolicy is one database-resolved relationship, not a caller-provided
// permission document. A non-nil Membership proves one live group inheritance
// path; both direct and inherited authority enter the same evaluator.
type AttachedPolicy struct {
	Policy     iamv1.Policy                 `json:"policy"`
	Version    iamv1.PolicyVersion          `json:"version"`
	Attachment iamv1.PolicyAttachment       `json:"attachment"`
	Membership *iamv1.GroupMembership       `json:"membership,omitempty"`
	Profiles   []iamv1.AuthorizationProfile `json:"-"`
}

type PolicyAttachmentEvidence struct {
	AttachmentID              iamv1.PolicyAttachmentID     `json:"attachmentId"`
	ResourceVersion           uint64                       `json:"resourceVersion"`
	MembershipID              iamv1.GroupMembershipID      `json:"membershipId,omitempty"`
	MembershipResourceVersion uint64                       `json:"membershipResourceVersion,omitempty"`
	Version                   iamv1.PolicyVersionReference `json:"version"`
	ContractVersion           uint64                       `json:"contractVersion"`
	Compilation               *iamv1.PolicyCompilation     `json:"compilation,omitempty"`
}

// ResolvedUserBoundary is a current database snapshot, never a request field
// or an attachment. NONE is explicit so a missing row/decoder result fails
// closed rather than silently dropping an upper bound.
type ResolvedUserBoundary struct {
	State               string                       `json:"state"`
	AccountID           iamv1.AccountID              `json:"accountId"`
	UserID              iamv1.PrincipalID            `json:"userId"`
	UserResourceVersion uint64                       `json:"userResourceVersion"`
	BoundaryID          string                       `json:"boundaryId,omitempty"`
	ResourceVersion     uint64                       `json:"resourceVersion,omitempty"`
	Policy              *iamv1.Policy                `json:"policy,omitempty"`
	Version             *iamv1.PolicyVersion         `json:"version,omitempty"`
	Profiles            []iamv1.AuthorizationProfile `json:"-"`
}

type UserBoundaryEvidence struct {
	State               string                        `json:"state"`
	UserResourceVersion uint64                        `json:"userResourceVersion,omitempty"`
	BoundaryID          string                        `json:"boundaryId,omitempty"`
	ResourceVersion     uint64                        `json:"resourceVersion,omitempty"`
	Version             *iamv1.PolicyVersionReference `json:"version,omitempty"`
	ContractVersion     uint64                        `json:"contractVersion,omitempty"`
	Compilation         *iamv1.PolicyCompilation      `json:"compilation,omitempty"`
}

// A role ceiling is mandatory, unlike a USER's explicit NONE boundary. These
// records are resolved from IAM's frozen/current state, never from a request.
type ResolvedRoleBoundary struct {
	BoundaryID      string
	ResourceVersion uint64
	Policy          iamv1.Policy
	Version         iamv1.PolicyVersion
	Profiles        []iamv1.AuthorizationProfile
}

// A session restriction has no Policy or PolicyVersion identity. Its immutable
// compilation is bound to issuance and uses the same statement evaluator.
type ResolvedSessionPolicy struct {
	Document      iamv1.PolicyDocument
	Compilation   iamv1.PolicyCompilation
	ContentDigest string
	Profiles      []iamv1.AuthorizationProfile
}

func ValidateRoleBoundary(value *ResolvedRoleBoundary, account iamv1.AccountID) error {
	if value == nil || iamv1.ValidateID("boundaryId", value.BoundaryID) != nil ||
		value.ResourceVersion == 0 || value.ResourceVersion > 9007199254740991 ||
		iamv1.ValidatePolicy(value.Policy) != nil || iamv1.ValidatePolicyVersion(value.Version) != nil ||
		value.Policy.Status != iamv1.PolicyActive || value.Policy.Scope != iamv1.AuthorityScopeTenant ||
		(value.Policy.Management == iamv1.PolicyCustomerManaged && value.Policy.AccountID != account) ||
		value.Version.PolicyID != value.Policy.ID || value.Version.ID != value.Policy.DefaultVersionID || value.Version.Document.Scope != value.Policy.Scope {
		return ErrInvalidPolicyState
	}
	return nil
}

func ValidateSessionPolicy(value *ResolvedSessionPolicy) error {
	if value == nil {
		return nil
	}
	_, digest, err := iamv1.CanonicalizePolicyCompilation(value.Document, value.Compilation, value.Profiles)
	if err != nil || value.Document.Scope != iamv1.AuthorityScopeTenant || digest != value.ContentDigest {
		return ErrInvalidPolicyState
	}
	return nil
}

func ValidateUserBoundary(value *ResolvedUserBoundary, account iamv1.AccountID, user iamv1.PrincipalID, revision uint64) error {
	if iamv1.ValidateID("accountId", string(account)) != nil || iamv1.ValidateID("userId", string(user)) != nil ||
		value == nil || value.AccountID != account || value.UserID != user ||
		value.UserResourceVersion != revision || revision == 0 || revision > 9007199254740991 {
		return ErrInvalidPolicyState
	}
	switch value.State {
	case "NONE":
		if value.BoundaryID != "" || value.ResourceVersion != 0 || value.Policy != nil || value.Version != nil {
			return ErrInvalidPolicyState
		}
	case "BOUND":
		if iamv1.ValidateID("boundaryId", value.BoundaryID) != nil || value.ResourceVersion == 0 || value.ResourceVersion > 9007199254740991 ||
			value.Policy == nil || value.Version == nil || iamv1.ValidatePolicy(*value.Policy) != nil ||
			iamv1.ValidatePolicyVersion(*value.Version) != nil {
			return ErrInvalidPolicyState
		}
		policy, version := value.Policy, value.Version
		if policy.Status != iamv1.PolicyActive || policy.Scope != iamv1.AuthorityScopeTenant ||
			(policy.Management == iamv1.PolicyCustomerManaged && policy.AccountID != account) ||
			version.PolicyID != policy.ID || version.ID != policy.DefaultVersionID || version.Document.Scope != policy.Scope {
			return ErrInvalidPolicyState
		}
	default:
		return ErrInvalidPolicyState
	}
	return nil
}

// Boundary statements use the same evaluator and current typed context as
// grants; their result and provenance must not be merged into grant sources.
func evaluateUserBoundary(value *ResolvedUserBoundary, context policyEvaluationContext, request iamv1.AuthorizationRequest) (PolicyEvaluation, UserBoundaryEvidence, error) {
	evidence := UserBoundaryEvidence{State: value.State, UserResourceVersion: value.UserResourceVersion}
	if value.State == "NONE" {
		return PolicyEvaluation{Allowed: true}, evidence, nil
	}
	evidence.BoundaryID, evidence.ResourceVersion = value.BoundaryID, value.ResourceVersion
	evidence.Version = &iamv1.PolicyVersionReference{PolicyID: value.Policy.ID, VersionID: value.Version.ID, ContentDigest: value.Version.ContentDigest}
	evidence.ContractVersion, evidence.Compilation = value.Version.ContractVersion, value.Version.Compilation
	context.profiles = make(map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile)
	if context.includeProfiles(value.Profiles) != nil {
		return PolicyEvaluation{}, UserBoundaryEvidence{}, ErrInvalidPolicyState
	}
	result, err := evaluatePolicies(context, []iamv1.PolicyVersion{*value.Version}, request)
	if err != nil {
		return PolicyEvaluation{}, evidence, err
	}
	return result, evidence, nil
}

type PolicyEvaluation struct {
	Allowed              bool
	HasAllow             bool
	ExplicitDeny         bool
	MatchedVersions      []iamv1.PolicyVersionReference
	MatchedAllowVersions []iamv1.PolicyVersionReference
	MatchedDenyVersions  []iamv1.PolicyVersionReference
}

// Constructed from the owner-validated snapshot, never decoded from a request.
// Keep condition sources typed rather than admitting a caller attribute map.
type policyEvaluationContext struct {
	databaseTime   time.Time
	accountID      iamv1.AccountID
	subject        iamv1.Subject
	currentProfile iamv1.AuthorizationProfile
	checks         *iamv1.PolicyCompilationChecks
	profiles       map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile
}

func (context *policyEvaluationContext) includeProfiles(profiles []iamv1.AuthorizationProfile) error {
	for _, profile := range profiles {
		_, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
		if err != nil {
			return ErrInvalidPolicyState
		}
		reference := iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest}
		context.profiles[reference] = profile
	}
	return nil
}

// LegacySystemPolicyReferences describes only the exact source-owned seeds at
// the supported interpretation baseline. It is NOT proof of a row's binary
// provenance, a CUSTOMER compatibility path or a migration backfill.
func LegacySystemPolicyReferences(version iamv1.PolicyVersion) ([]iamv1.AuthorizationProfileReference, bool) {
	if version.ContractVersion != iamv1.PolicyVersionLegacyContract || iamv1.ValidatePolicyVersion(version) != nil {
		return nil, false
	}
	seeds := map[iamv1.PolicyID]string{
		iamv1.SystemPolicyAccountAdministrator: "2202a829e32905bb3d522996f01b4b5141430a25d0733fa1c75ad620deb24273",
		iamv1.SystemPolicyPlatformOperator:     "3f4d1db89d94ef13aca81c5da190bf67d03f1c24d217387981f983ec911de3b7",
		iamv1.SystemPolicyPaaSDeveloper:        "a3483d842d049b77a7406f8ba068ad74147b75e6a27d7a53d1e475090c59949c",
		iamv1.SystemPolicyPaaSViewer:           "f50cb1247177f209740ac2b8487b12be62c7d00d575ae382be1e64af0aed1305",
		iamv1.SystemPolicyAuditReader:          "51ac082ac0e5053510ae920a4af9b870f0b08c4c8854b28d59650e695625f890",
		iamv1.SystemPolicyInstallationVerifier: "230e3de1d9a19cd85b53e268f1f3fc7680489e52e05fb1ac362fa62724451823",
	}
	hex, found := seeds[version.PolicyID]
	if !found || version.ContentDigest != "sha256:"+hex || version.ID != iamv1.PolicyVersionID("version-"+hex) {
		return nil, false
	}
	// Exact archive keys, never a lookup of today's head or a guessed revision.
	return []iamv1.AuthorizationProfileReference{
		{Product: iamv1.ProductIAM, Revision: 1, ContentDigest: "sha256:9e6176c37a0b1566987e6c666c1fef9da1f81b90078c6d7fb8a91473ae666a44"},
		{Product: iamv1.ProductPaaS, Revision: 1, ContentDigest: "sha256:f2409682d451b564cbd55b2b315543c2f4b333e3f027f3b4377b103ecc1e2876"},
		{Product: iamv1.ProductManagedService, Revision: 1, ContentDigest: "sha256:5b728c9d7cdd97cc7eeb4cc095d9e053bbf5dab74ca2c08a239b25a6a4c99e2f"},
		{Product: iamv1.ProductAudit, Revision: 1, ContentDigest: "sha256:6bae9c16c05ad781662190c02ab2adb1e552ef2889c0a05d78de7d4553147052"},
		{Product: iamv1.ProductInstallation, Revision: 1, ContentDigest: "sha256:04493b4c1dfacebbb6a2ed0d47b38c686c6d56a5526acdcf2a886d00ac45b730"},
	}, true
}

func (context policyEvaluationContext) policyInterpretation(version iamv1.PolicyVersion) (iamv1.PolicyCompilation, string, []iamv1.AuthorizationProfile, error) {
	var references []iamv1.AuthorizationProfileReference
	if version.ContractVersion == iamv1.PolicyVersionCompiledContract && version.Compilation != nil {
		references = version.Compilation.Profiles
	} else {
		var supported bool
		references, supported = LegacySystemPolicyReferences(version)
		if !supported {
			return iamv1.PolicyCompilation{}, "", nil, ErrInvalidPolicyState
		}
	}
	profiles := make([]iamv1.AuthorizationProfile, 0, len(references))
	for _, reference := range references {
		profile, found := context.profiles[reference]
		if !found {
			return iamv1.PolicyCompilation{}, "", nil, ErrInvalidPolicyState
		}
		profiles = append(profiles, profile)
	}
	if version.ContractVersion == iamv1.PolicyVersionCompiledContract {
		return *version.Compilation, version.ContentDigest, profiles, nil
	}
	// Interpret the fixed legacy SYSTEM bytes against their explicit ceiling
	// using the sole grammar. Nothing is written back or presented as the
	// author's compilation; the original version/digest remains the evidence.
	compilation, err := iamv1.CompilePolicyDocument(version.Document, profiles)
	if err != nil {
		return iamv1.PolicyCompilation{}, "", nil, ErrInvalidPolicyState
	}
	_, digest, err := iamv1.CanonicalizePolicyCompilation(version.Document, compilation, profiles)
	return compilation, digest, profiles, err
}

// EvaluateAttachedPolicies joins current policy metadata, immutable content and
// a live attachment inside an already authenticated authority snapshot. It
// invokes the sole statement evaluator only after every ownership link agrees.
func EvaluateAttachedPolicies(databaseTime time.Time, accountID iamv1.AccountID, installationID string, subject iamv1.Subject,
	attached []AttachedPolicy, request iamv1.AuthorizationRequest,
) (PolicyEvaluation, []PolicyAttachmentEvidence, error) {
	profile, known := iamv1.LookupAuthorizationProfile(request.Profile.Product)
	if !known {
		return PolicyEvaluation{}, nil, ErrInvalidAuthorizationRequest
	}
	return EvaluateAttachedPoliciesForProfile(databaseTime, accountID, installationID, subject, attached, request, profile)
}

// EvaluateAttachedPoliciesForProfile uses one exact current registry head for
// request capability checks while every immutable Policy version keeps its own
// archived Profile evidence.
func EvaluateAttachedPoliciesForProfile(databaseTime time.Time, accountID iamv1.AccountID, installationID string, subject iamv1.Subject,
	attached []AttachedPolicy, request iamv1.AuthorizationRequest, currentProfile iamv1.AuthorizationProfile,
) (PolicyEvaluation, []PolicyAttachmentEvidence, error) {
	return evaluateAttachedPolicies(databaseTime, accountID, installationID, subject, attached, request, currentProfile, nil)
}

func evaluateAttachedPolicies(databaseTime time.Time, accountID iamv1.AccountID, installationID string, subject iamv1.Subject,
	attached []AttachedPolicy, request iamv1.AuthorizationRequest, currentProfile iamv1.AuthorizationProfile, checks *iamv1.PolicyCompilationChecks,
) (PolicyEvaluation, []PolicyAttachmentEvidence, error) {
	if iamv1.ValidateID("accountId", string(accountID)) != nil ||
		iamv1.ValidateSubject(subject) != nil ||
		(installationID != "" && iamv1.ValidateID("installationId", installationID) != nil) ||
		len(attached) > MaxEvaluationPolicies {
		return PolicyEvaluation{}, nil, ErrInvalidPolicyState
	}
	versions := make([]iamv1.PolicyVersion, 0, len(attached))
	context := policyEvaluationContext{databaseTime: databaseTime, accountID: accountID, subject: subject,
		currentProfile: currentProfile, checks: checks, profiles: make(map[iamv1.AuthorizationProfileReference]iamv1.AuthorizationProfile)}
	seen := make(map[iamv1.PolicyAttachmentID]bool, len(attached))
	for _, row := range attached {
		policy, attachment := row.Policy, row.Attachment
		directSource := row.Membership == nil && attachment.Target.ID == string(subject.ID) &&
			string(attachment.Target.Kind) == string(subject.Type)
		groupSource := row.Membership != nil && subject.Type == iamv1.SubjectUser &&
			iamv1.ValidateGroupMembership(*row.Membership) == nil && row.Membership.RemovedAt == nil &&
			attachment.Scope == iamv1.AuthorityScopeTenant && attachment.Target.Kind == iamv1.PolicyTargetGroup &&
			row.Membership.AccountID == accountID && string(row.Membership.UserID) == subject.ID &&
			string(row.Membership.GroupID) == attachment.Target.ID
		if iamv1.ValidatePolicy(policy) != nil || iamv1.ValidatePolicyAttachment(attachment) != nil ||
			policy.Status != iamv1.PolicyActive || attachment.RevokedAt != nil || seen[attachment.ID] ||
			attachment.AccountID != accountID || (!directSource && !groupSource) ||
			(policy.Management == iamv1.PolicyCustomerManaged && policy.AccountID != accountID) ||
			attachment.PolicyID != policy.ID || row.Version.PolicyID != policy.ID ||
			row.Version.ID != policy.DefaultVersionID || row.Version.Document.Scope != policy.Scope ||
			attachment.Scope != policy.Scope ||
			(attachment.Scope != iamv1.AuthorityScopeTenant && attachment.InstallationID != installationID) {
			return PolicyEvaluation{}, nil, ErrInvalidPolicyState
		}
		seen[attachment.ID] = true
		if err := context.includeProfiles(row.Profiles); err != nil {
			return PolicyEvaluation{}, nil, err
		}
		if subject.Type == iamv1.SubjectServiceAccount {
			for _, statement := range row.Version.Document.Statements {
				if len(statement.Conditions) != 0 {
					return PolicyEvaluation{}, nil, ErrInvalidPolicyState
				}
			}
		}
		versions = append(versions, row.Version)
	}
	result, err := evaluatePolicies(context, versions, request)
	if err != nil {
		return PolicyEvaluation{}, nil, err
	}
	matched := make(map[iamv1.PolicyID]iamv1.PolicyVersionReference, len(result.MatchedVersions))
	for _, version := range result.MatchedVersions {
		matched[version.PolicyID] = version
	}
	evidence := make([]PolicyAttachmentEvidence, 0, len(result.MatchedVersions))
	for _, row := range attached {
		if version, found := matched[row.Policy.ID]; found {
			item := PolicyAttachmentEvidence{AttachmentID: row.Attachment.ID,
				ResourceVersion: row.Attachment.ResourceVersion, Version: version,
				ContractVersion: row.Version.ContractVersion, Compilation: row.Version.Compilation}
			if row.Membership != nil {
				item.MembershipID = row.Membership.ID
				item.MembershipResourceVersion = row.Membership.ResourceVersion
			}
			evidence = append(evidence, item)
		}
	}
	slices.SortFunc(evidence, func(left, right PolicyAttachmentEvidence) int {
		return cmp.Compare(left.AttachmentID, right.AttachmentID)
	})
	return result, evidence, nil
}

// evaluatePolicies evaluates a current, owner-validated policy snapshot. It
// does not authenticate a subject, resolve ownership, or authorize attachment
// management. Those checks surround it in the existing authority transaction.
func evaluatePolicies(context policyEvaluationContext, versions []iamv1.PolicyVersion, request iamv1.AuthorizationRequest) (PolicyEvaluation, error) {
	currentProfile, err := policyRequestProfile(context, request)
	if err != nil {
		return PolicyEvaluation{}, err
	}
	context.currentProfile = currentProfile
	if len(versions) > MaxEvaluationPolicies {
		return PolicyEvaluation{}, ErrInvalidPolicyState
	}
	seen := make(map[iamv1.PolicyID]iamv1.PolicyVersionReference, len(versions))
	statementCount := 0
	result := PolicyEvaluation{}
	hasAllow := false
	for _, version := range versions {
		statementCount += len(version.Document.Statements)
		if statementCount > MaxEvaluationStatements || iamv1.ValidateID("policyId", string(version.PolicyID)) != nil ||
			iamv1.ValidateID("versionId", string(version.ID)) != nil {
			return PolicyEvaluation{}, ErrInvalidPolicyState
		}
		compilation, digest, profiles, err := context.policyInterpretation(version)
		if err != nil {
			return PolicyEvaluation{}, ErrInvalidPolicyState
		}
		if context.subject.AccessKeyID != "" {
			err = iamv1.CheckAccessKeyPolicyCompilationRequest(version.Document, compilation, digest, profiles, currentProfile, request)
		} else {
			err = context.checks.CheckRequest(version.Document, compilation, digest, profiles, currentProfile, request, context.subject.Type)
		}
		if err != nil {
			return PolicyEvaluation{}, ErrInvalidPolicyState
		}
		reference := iamv1.PolicyVersionReference{PolicyID: version.PolicyID, VersionID: version.ID, ContentDigest: version.ContentDigest}
		if previous, duplicate := seen[version.PolicyID]; duplicate {
			if previous != reference {
				return PolicyEvaluation{}, ErrInvalidPolicyState
			}
			continue
		}
		seen[version.PolicyID] = reference
		part, err := evaluateCompiledStatements(context, version.Document, compilation, request)
		if err != nil {
			return PolicyEvaluation{}, err
		}
		hasAllow = hasAllow || part.HasAllow
		result.ExplicitDeny = result.ExplicitDeny || part.ExplicitDeny
		if part.HasAllow {
			result.MatchedAllowVersions = append(result.MatchedAllowVersions, reference)
		}
		if part.ExplicitDeny {
			result.MatchedDenyVersions = append(result.MatchedDenyVersions, reference)
		}
		if part.Allowed || part.ExplicitDeny {
			result.MatchedVersions = append(result.MatchedVersions, reference)
		}
	}
	// Do not return early for ALLOW or DENY: another record may reveal a corrupt
	// snapshot or an explicit denial. Source order never changes the outcome.
	result.Allowed = hasAllow && !result.ExplicitDeny
	result.HasAllow = hasAllow
	slices.SortFunc(result.MatchedVersions, func(left, right iamv1.PolicyVersionReference) int { return cmp.Compare(left.PolicyID, right.PolicyID) })
	slices.SortFunc(result.MatchedAllowVersions, func(left, right iamv1.PolicyVersionReference) int { return cmp.Compare(left.PolicyID, right.PolicyID) })
	slices.SortFunc(result.MatchedDenyVersions, func(left, right iamv1.PolicyVersionReference) int { return cmp.Compare(left.PolicyID, right.PolicyID) })
	return result, nil
}

func policyRequestProfile(context policyEvaluationContext, request iamv1.AuthorizationRequest) (iamv1.AuthorizationProfile, error) {
	if validateAuthorityTime(context.databaseTime) != nil || iamv1.ValidateID("accountId", string(context.accountID)) != nil || iamv1.ValidateSubject(context.subject) != nil {
		return iamv1.AuthorizationProfile{}, ErrInvalidPolicyState
	}
	profile := context.currentProfile
	if profile.Product == "" {
		var known bool
		profile, known = iamv1.LookupAuthorizationProfile(request.Profile.Product)
		if !known {
			return iamv1.AuthorizationProfile{}, ErrInvalidAuthorizationRequest
		}
	}
	if iamv1.ValidateAuthorizationRequestForProfile(request, profile) != nil {
		return iamv1.AuthorizationProfile{}, ErrInvalidAuthorizationRequest
	}
	if iamv1.CheckAuthorizationProfileSubject(profile, request.Profile, request.Action, context.subject.Type) != nil {
		return iamv1.AuthorizationProfile{}, errUnsupportedPolicySubject
	}
	if context.subject.Type == iamv1.SubjectUser {
		method := iamv1.UserAuthenticationLoginSession
		if context.subject.AccessKeyID != "" {
			method = iamv1.UserAuthenticationAccessKey
		}
		if iamv1.CheckAuthorizationProfileUserAuthentication(profile, request.Profile, request.Action, method) != nil {
			return iamv1.AuthorizationProfile{}, errUnsupportedPolicySubject
		}
	}
	return profile, nil
}

// Used for both persisted policy versions and the issuance-bound restriction.
// The caller has checked the complete compilation against the exact profiles;
// a session document does not acquire a fabricated PolicyVersion identity.
func evaluateCompiledStatements(context policyEvaluationContext, document iamv1.PolicyDocument, compilation iamv1.PolicyCompilation, request iamv1.AuthorizationRequest) (PolicyEvaluation, error) {
	result := PolicyEvaluation{}
	definition, known := iamv1.LookupAuthorizationProfileActionDefinition(context.currentProfile, request.Action)
	if !known {
		return PolicyEvaluation{}, ErrInvalidPolicyState
	}
	if document.Scope != definition.AuthorityScope {
		return result, nil
	}
	resolvedActions := make(map[string][]iamv1.Action, len(compilation.ResolvedStatements))
	for _, resolved := range compilation.ResolvedStatements {
		resolvedActions[resolved.SID] = resolved.Actions
	}
	for _, statement := range document.Statements {
		if !slices.Contains(resolvedActions[statement.SID], request.Action) {
			continue
		}
		matched, err := policyConditionsMatch(statement.Conditions, request.Action, context, request)
		if err != nil {
			return PolicyEvaluation{}, err
		}
		if !matched {
			continue
		}
		for _, selector := range statement.Resources {
			if selector.Kind != request.Resource.Kind {
				continue
			}
			resourceMatches := false
			switch selector.Match {
			case iamv1.PolicyResourceExact:
				resourceMatches = selector.ID == request.Resource.ID
			case iamv1.PolicyResourceAnyInAuthority:
				resourceMatches = true
			case iamv1.PolicyResourcePrefixInAuthority:
				resourceMatches = request.ResourceMode == iamv1.AuthorizationResourceInstance && strings.HasPrefix(request.Resource.ID, selector.ID)
			default:
				return PolicyEvaluation{}, ErrInvalidPolicyState
			}
			if resourceMatches {
				result.HasAllow = result.HasAllow || statement.Effect == iamv1.PolicyAllow
				result.ExplicitDeny = result.ExplicitDeny || statement.Effect == iamv1.PolicyDeny
				break
			}
		}
	}
	result.Allowed = result.HasAllow && !result.ExplicitDeny
	return result, nil
}

func evaluateSessionPolicy(value *ResolvedSessionPolicy, context policyEvaluationContext, request iamv1.AuthorizationRequest) (PolicyEvaluation, error) {
	if value == nil {
		return PolicyEvaluation{Allowed: true}, nil
	}
	profile, err := policyRequestProfile(context, request)
	if err != nil {
		return PolicyEvaluation{}, err
	}
	if ValidateSessionPolicy(value) != nil || iamv1.CheckPolicyCompilationRequest(value.Document, value.Compilation, value.ContentDigest, value.Profiles, profile, request, context.subject.Type) != nil {
		return PolicyEvaluation{}, ErrInvalidPolicyState
	}
	return evaluateCompiledStatements(context, value.Document, value.Compilation, request)
}

func policyConditionsMatch(conditions []iamv1.PolicyCondition, action iamv1.Action, context policyEvaluationContext, request iamv1.AuthorizationRequest) (bool, error) {
	matched := true
	for _, condition := range conditions {
		definition, supported := iamv1.LookupAuthorizationProfileActionConditionDefinition(context.currentProfile, action, condition.Key)
		if !supported || (context.subject.Type != iamv1.SubjectUser && context.subject.Type != iamv1.SubjectRole) {
			return false, ErrInvalidPolicyState
		}
		if definition.Source == iamv1.ConditionIAMIdentity {
			if definition.ValueType != iamv1.ConditionString || len(condition.Values) < 1 || len(condition.Values) > iamv1.MaxStringConditionValues {
				return false, ErrInvalidPolicyState
			}
			var actual string
			switch condition.Key {
			case iamv1.ConditionIAMAccountID:
				actual = string(context.accountID)
			case iamv1.ConditionIAMPrincipalID:
				actual = string(context.subject.ID)
			default:
				return false, ErrInvalidPolicyState
			}
			if iamv1.ValidateID("condition.actual", actual) != nil {
				return false, ErrInvalidPolicyState
			}
			equals := slices.Contains(condition.Values, actual)
			switch condition.Operator {
			case iamv1.PolicyStringEquals:
				matched = matched && equals
			case iamv1.PolicyStringNotEquals:
				matched = matched && !equals
			default:
				return false, ErrInvalidPolicyState
			}
			continue
		}
		if definition.Source == iamv1.ConditionCallingServiceNetwork {
			if definition.ValueType != iamv1.ConditionIP || condition.Key != iamv1.ConditionRequestSourceIP ||
				request.NetworkContext == nil || len(condition.Values) < 1 || len(condition.Values) > iamv1.MaxIPConditionValues {
				return false, ErrInvalidPolicyState
			}
			address, err := iamv1.ParseAuthorizationSourceIP(request.NetworkContext.SourceIP)
			if err != nil {
				return false, ErrInvalidPolicyState
			}
			contained := false
			for _, value := range condition.Values {
				prefix, err := iamv1.ParsePolicyCIDR(value)
				if err != nil {
					return false, ErrInvalidPolicyState
				}
				contained = contained || prefix.Contains(address)
			}
			switch condition.Operator {
			case iamv1.PolicyIPAddress:
				matched = matched && contained
			case iamv1.PolicyNotIPAddress:
				matched = matched && !contained
			default:
				return false, ErrInvalidPolicyState
			}
			continue
		}
		if definition.Source == iamv1.ConditionCallingServiceRequestTag {
			if definition.ValueType != iamv1.ConditionString || len(condition.Values) < 1 ||
				len(condition.Values) > iamv1.MaxStringConditionValues {
				return false, ErrInvalidPolicyState
			}
			name, valid := iamv1.ParseRequestTagConditionKey(condition.Key)
			if !valid {
				return false, ErrInvalidPolicyState
			}
			actual, present := "", false
			for _, tag := range request.RequestTags {
				if tag.Key == name {
					actual, present = tag.Value, true
					break
				}
			}
			equals := present && slices.Contains(condition.Values, actual)
			switch condition.Operator {
			case iamv1.PolicyStringEquals:
				matched = matched && equals
			case iamv1.PolicyStringNotEquals:
				// Absence never satisfies a negative tag condition; otherwise
				// omitting a mandatory create label would become a grant.
				matched = matched && present && !equals
			default:
				return false, ErrInvalidPolicyState
			}
			continue
		}
		if definition.Source == iamv1.ConditionCallingServiceResourceTag {
			if definition.ValueType != iamv1.ConditionString || len(condition.Values) < 1 ||
				len(condition.Values) > iamv1.MaxStringConditionValues {
				return false, ErrInvalidPolicyState
			}
			name, valid := iamv1.ParseResourceTagConditionKey(condition.Key)
			if !valid {
				return false, ErrInvalidPolicyState
			}
			actual, present := "", false
			for _, tag := range request.ResourceTags {
				if tag.Key == name {
					actual, present = tag.Value, true
					break
				}
			}
			equals := present && slices.Contains(condition.Values, actual)
			switch condition.Operator {
			case iamv1.PolicyStringEquals:
				matched = matched && equals
			case iamv1.PolicyStringNotEquals:
				matched = matched && present && !equals
			default:
				return false, ErrInvalidPolicyState
			}
			continue
		}
		if definition.Source != iamv1.ConditionIAMTransactionTime || definition.ValueType != iamv1.ConditionTime || len(condition.Values) != 1 {
			return false, ErrInvalidPolicyState
		}
		boundary, err := iamv1.ParsePolicyTime(condition.Values[0])
		if err != nil {
			return false, ErrInvalidPolicyState
		}
		switch condition.Operator {
		case iamv1.PolicyDateGreaterThanEquals:
			matched = matched && !context.databaseTime.Before(boundary)
		case iamv1.PolicyDateLessThan:
			matched = matched && context.databaseTime.Before(boundary)
		default:
			return false, ErrInvalidPolicyState
		}
	}
	return matched, nil
}

// SystemPolicyVersion publishes the code-owned permission documents used by
// the evaluator and, at the storage cutover, the policy seed. The version ID
// follows the canonical content; adding a permitted action cannot silently
// change the document under an existing version ID.
func SystemPolicyVersion(id iamv1.PolicyID) (iamv1.PolicyVersion, error) {
	return systemPolicyVersion(id, iamv1.AllAuthorizationProfiles())
}

// systemPolicyVersion compiles one source-owned policy against an explicit
// release declaration set. Current callers use the current heads; retained
// service-role templates use only their exact archived product declaration so
// a later Profile revision cannot reinterpret an immutable policy version.
func systemPolicyVersion(id iamv1.PolicyID, profiles []iamv1.AuthorizationProfile) (iamv1.PolicyVersion, error) {
	var actions []iamv1.Action
	scope := iamv1.AuthorityScopeTenant
	switch id {
	case iamv1.SystemPolicyGroupReader:
		actions = []iamv1.Action{iamv1.ActionIAMGroupList, iamv1.ActionIAMGroupRead}
	case iamv1.SystemPolicyEnterpriseAdministrator:
		actions = []iamv1.Action{
			iamv1.ActionIAMEnterpriseDirectoryRead, iamv1.ActionIAMEnterpriseDirectoryManage,
			iamv1.ActionIAMUserList, iamv1.ActionIAMUserRead, iamv1.ActionIAMUserCreate,
			iamv1.ActionIAMUserUpdate, iamv1.ActionIAMUserSetStatus, iamv1.ActionIAMUserDelete,
			iamv1.ActionIAMGroupList, iamv1.ActionIAMGroupRead, iamv1.ActionIAMGroupCreate,
			iamv1.ActionIAMGroupUpdate, iamv1.ActionIAMGroupDelete, iamv1.ActionIAMGroupMembershipList,
			iamv1.ActionIAMGroupMembershipCreate, iamv1.ActionIAMGroupMembershipRemove,
			iamv1.ActionIAMGroupPolicyAttachmentCreate, iamv1.ActionIAMGroupPolicyAttachmentRevoke,
			iamv1.ActionIAMPolicyList, iamv1.ActionIAMPolicyRead, iamv1.ActionIAMPolicyAttachmentChangeRead,
		}
	case iamv1.SystemPolicyAccountAdministrator:
		actions = []iamv1.Action{
			iamv1.ActionPlatformProductRead,
			iamv1.ActionIAMAccountAliasSet, iamv1.ActionIAMUserList, iamv1.ActionIAMPolicyList,
			iamv1.ActionIAMPolicyCreate, iamv1.ActionIAMPolicyRead,
			iamv1.ActionIAMPolicyVersionList, iamv1.ActionIAMPolicyVersionRead, iamv1.ActionIAMPolicyVersionCreate, iamv1.ActionIAMPolicySetDefaultVersion,
			iamv1.ActionIAMPolicyVersionDelete,
			iamv1.ActionIAMPolicyUpdate,
			iamv1.ActionIAMPolicyDelete,
			iamv1.ActionIAMUserSetStatus, iamv1.ActionIAMUserPasswordReset,
			iamv1.ActionIAMUserCreate, iamv1.ActionIAMUserRead,
			iamv1.ActionIAMUserUpdate, iamv1.ActionIAMUserDelete,
			iamv1.ActionIAMUserPermissionBoundarySet, iamv1.ActionIAMUserPermissionBoundaryRemove,
			iamv1.ActionIAMPolicyAttachmentCreate, iamv1.ActionIAMPolicyAttachmentRevoke, iamv1.ActionIAMPolicyAttachmentChangeRead,
			iamv1.ActionIAMGroupList, iamv1.ActionIAMGroupCreate, iamv1.ActionIAMGroupRead,
			iamv1.ActionIAMGroupUpdate, iamv1.ActionIAMGroupDelete,
			iamv1.ActionIAMGroupMembershipList, iamv1.ActionIAMGroupMembershipCreate, iamv1.ActionIAMGroupMembershipRemove,
			iamv1.ActionIAMGroupPolicyAttachmentCreate, iamv1.ActionIAMGroupPolicyAttachmentRevoke,
			iamv1.ActionIAMRoleList, iamv1.ActionIAMRoleCreate, iamv1.ActionIAMRoleRead, iamv1.ActionIAMRoleUpdate,
			iamv1.ActionIAMRoleSetStatus, iamv1.ActionIAMRoleDelete, iamv1.ActionIAMRoleTrustSet,
			iamv1.ActionIAMRolePolicyAttachmentCreate, iamv1.ActionIAMRolePolicyAttachmentRevoke,
			iamv1.ActionIAMRolePermissionBoundarySet, iamv1.ActionIAMRolePermissionBoundaryRemove, iamv1.ActionIAMRoleAssume,
			iamv1.ActionIAMRoleSessionList, iamv1.ActionIAMRoleSessionRead, iamv1.ActionIAMRoleSessionRevoke,
			iamv1.ActionIAMSessionRevoke,
			iamv1.ActionIAMSecurityReportCreate, iamv1.ActionIAMSecurityReportRead, iamv1.ActionIAMSecurityReportDownload,
			iamv1.ActionIAMAccessAnalyzerCreate, iamv1.ActionIAMAccessAnalyzerList, iamv1.ActionIAMAccessAnalyzerRead,
			iamv1.ActionIAMAccessAnalyzerUpdate, iamv1.ActionIAMAccessFindingList, iamv1.ActionIAMAccessFindingRead,
			iamv1.ActionIAMAccessAnalyzerSetDisposition, iamv1.ActionIAMAccessFindingArchive, iamv1.ActionIAMAccessFindingUnarchive,
			iamv1.ActionPaaSApplicationCreate, iamv1.ActionPaaSApplicationRead,
			iamv1.ActionPaaSApplicationLabelSet, iamv1.ActionPaaSApplicationLabelDelete,
			iamv1.ActionPaaSConfigurationCreate, iamv1.ActionPaaSConfigurationRead,
			iamv1.ActionPaaSConfigurationRevisionCreate, iamv1.ActionPaaSConfigurationRevisionRead,
			iamv1.ActionPaaSApplicationRevisionCreate, iamv1.ActionPaaSApplicationRevisionRead,
			iamv1.ActionPaaSDeploymentCreate, iamv1.ActionPaaSDeploymentUpdate,
			iamv1.ActionPaaSDeploymentRollback, iamv1.ActionPaaSDeploymentStop,
			iamv1.ActionPaaSDeploymentRead, iamv1.ActionPaaSOperationRead,
			iamv1.ActionPaaSTerminalSessionCreate, iamv1.ActionPaaSTerminalSessionClose,
			iamv1.ActionManagedServiceDefinitionRead,
			iamv1.ActionManagedServiceActivationRead,
			iamv1.ActionManagedServiceActivationActivate,
			iamv1.ActionManagedServiceOfferingRead, iamv1.ActionManagedServiceRegionRead,
			iamv1.ActionManagedServiceQuotaEntitlementActivate, iamv1.ActionManagedServiceQuotaEntitlementRead,
			iamv1.ActionManagedServiceInstallationCreate, iamv1.ActionManagedServiceInstallationRead,
			iamv1.ActionManagedServiceInstallationTerminate, iamv1.ActionManagedServiceInstallationUse,
			iamv1.ActionDevOpsProjectCreate, iamv1.ActionDevOpsProjectRead,
			iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ActionDevOpsSourceConnectionRead,
			iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ActionDevOpsSourceConnectionRecheck,
			iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ActionDevOpsRepositoryBindingRead,
			iamv1.ActionDevOpsRepositoryBindingUpdate, iamv1.ActionDevOpsRepositoryBindingRecheck,
			iamv1.ActionDevOpsPipelineCreate, iamv1.ActionDevOpsPipelineRead,
			iamv1.ActionDevOpsPipelineUpdate, iamv1.ActionDevOpsPipelineActivate,
			iamv1.ActionDevOpsRunRead, iamv1.ActionDevOpsRunReplay,
			iamv1.ActionDevOpsRunCancel, iamv1.ActionDevOpsLogRead,
			iamv1.ActionAuditRecordRead, iamv1.ActionAuditIntegrityVerify,
		}
	case iamv1.SystemPolicyPlatformOperator:
		scope = iamv1.AuthorityScopeInstallation
		actions = []iamv1.Action{
			iamv1.ActionIAMAccountCreate, iamv1.ActionIAMAccountRead, iamv1.ActionIAMPlatformPolicyList,
			iamv1.ActionIAMAccountSetStatus, iamv1.ActionIAMAccountRootCredentialsRecover,
			iamv1.ActionIAMPlatformPolicyAttachmentCreate, iamv1.ActionIAMPlatformPolicyAttachmentRevoke,
			iamv1.ActionIAMPlatformPolicyAttachmentChangeRead,
			iamv1.ActionPaaSExecutionPoolCreate, iamv1.ActionPaaSExecutionPoolRead,
			iamv1.ActionPaaSExecutionTargetRegister, iamv1.ActionPaaSExecutionTargetRead,
			iamv1.ActionPaaSExecutionTargetDrain, iamv1.ActionPaaSExecutionTargetActivate, iamv1.ActionPaaSExecutionTargetRemove,
			iamv1.ActionPaaSNodeEnrollmentCreate, iamv1.ActionPaaSNodeEnrollmentRead,
			iamv1.ActionPaaSNodeEnrollmentRevoke, iamv1.ActionPaaSNodeEnrollmentRegenerate,
			iamv1.ActionPaaSPlatformOperationRead,
			iamv1.ActionAuditPlatformRecordRead, iamv1.ActionAuditPlatformIntegrityVerify,
		}
	case iamv1.SystemPolicyPaaSDeveloper:
		actions = []iamv1.Action{
			iamv1.ActionPlatformProductRead,
			iamv1.ActionPaaSApplicationCreate, iamv1.ActionPaaSApplicationRead,
			iamv1.ActionPaaSApplicationLabelSet, iamv1.ActionPaaSApplicationLabelDelete,
			iamv1.ActionPaaSConfigurationCreate, iamv1.ActionPaaSConfigurationRead,
			iamv1.ActionPaaSConfigurationRevisionCreate, iamv1.ActionPaaSConfigurationRevisionRead,
			iamv1.ActionPaaSApplicationRevisionCreate, iamv1.ActionPaaSApplicationRevisionRead,
			iamv1.ActionPaaSDeploymentCreate, iamv1.ActionPaaSDeploymentUpdate,
			iamv1.ActionPaaSDeploymentRollback, iamv1.ActionPaaSDeploymentStop,
			iamv1.ActionPaaSDeploymentRead, iamv1.ActionPaaSOperationRead,
			iamv1.ActionPaaSTerminalSessionCreate, iamv1.ActionPaaSTerminalSessionClose,
			iamv1.ActionManagedServiceDefinitionRead,
			iamv1.ActionManagedServiceActivationRead,
			iamv1.ActionManagedServiceOfferingRead, iamv1.ActionManagedServiceRegionRead,
			iamv1.ActionManagedServiceQuotaEntitlementActivate, iamv1.ActionManagedServiceQuotaEntitlementRead,
			iamv1.ActionManagedServiceInstallationCreate, iamv1.ActionManagedServiceInstallationRead,
			iamv1.ActionManagedServiceInstallationTerminate, iamv1.ActionManagedServiceInstallationUse,
		}
	case iamv1.SystemPolicyPaaSViewer:
		actions = []iamv1.Action{
			iamv1.ActionPlatformProductRead,
			iamv1.ActionPaaSApplicationRead, iamv1.ActionPaaSConfigurationRead,
			iamv1.ActionPaaSConfigurationRevisionRead, iamv1.ActionPaaSApplicationRevisionRead,
			iamv1.ActionPaaSDeploymentRead, iamv1.ActionPaaSOperationRead,
			iamv1.ActionManagedServiceDefinitionRead,
			iamv1.ActionManagedServiceActivationRead,
			iamv1.ActionManagedServiceOfferingRead, iamv1.ActionManagedServiceRegionRead,
			iamv1.ActionManagedServiceQuotaEntitlementRead, iamv1.ActionManagedServiceInstallationRead,
		}
	case iamv1.SystemPolicyAuditReader:
		actions = []iamv1.Action{iamv1.ActionPlatformProductRead, iamv1.ActionAuditRecordRead, iamv1.ActionAuditIntegrityVerify}
	case iamv1.SystemPolicyInstallationVerifier:
		scope = iamv1.AuthorityScopeInstallationProbe
		actions = []iamv1.Action{iamv1.ActionInstallationVerify}
	case iamv1.SystemPolicyDevOpsRouteBuildClaim:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteBuildClaim}
	case iamv1.SystemPolicyDevOpsRouteBuildReceipt:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteBuildReceipt}
	case iamv1.SystemPolicyPaaSDeploymentDeliveryRelease:
		actions = []iamv1.Action{iamv1.ActionPaaSDeliveryRelease, iamv1.ActionPaaSDeliveryReleaseRevision}
	case iamv1.SystemPolicyPaaSDeploymentDeliveryRollback:
		actions = []iamv1.Action{iamv1.ActionPaaSDeliveryRollback}
	case iamv1.SystemPolicyPaaSDeploymentDeliveryObserver:
		actions = []iamv1.Action{iamv1.ActionPaaSDeliveryObserve}
	case iamv1.SystemPolicyDevOpsRoutePublicationRead:
		actions = []iamv1.Action{iamv1.ActionDevOpsRoutePublicationRead}
	case iamv1.SystemPolicyDevOpsRouteHostingRelease:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteHostingRelease}
	case iamv1.SystemPolicyDevOpsRouteHostingRollback:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteHostingRollback}
	case iamv1.SystemPolicyDevOpsRouteHostingObserver:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteHostingObserve}
	case iamv1.SystemPolicyDevOpsRoutePublicationWrite:
		actions = []iamv1.Action{iamv1.ActionDevOpsRoutePublicationWrite}
	case iamv1.SystemPolicyDevOpsRouteHeartbeat:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteHeartbeat}
	case iamv1.SystemPolicyDevOpsRouteObserver:
		actions = []iamv1.Action{iamv1.ActionDevOpsRouteDiscover}
	case iamv1.SystemPolicyDevOpsPoolClaim:
		actions = []iamv1.Action{iamv1.ActionDevOpsExecutorPoolClaim}
	case iamv1.SystemPolicyDevOpsPoolReceipt:
		actions = []iamv1.Action{iamv1.ActionDevOpsExecutorPoolReceipt}
	case iamv1.SystemPolicyDevOpsPoolHeartbeat:
		actions = []iamv1.Action{iamv1.ActionDevOpsExecutorPoolHeartbeat}
	case iamv1.SystemPolicyDevOpsPoolObserver:
		actions = []iamv1.Action{iamv1.ActionDevOpsExecutorPoolDiscover}
	case iamv1.SystemPolicyManagedServiceInstallationReader:
		actions = []iamv1.Action{iamv1.ActionManagedServiceInstallationRead}
	case iamv1.SystemPolicyServiceRoleAdministrator:
		actions = []iamv1.Action{
			iamv1.ActionIAMServiceRoleTemplateList, iamv1.ActionIAMServiceLinkedRoleList,
			iamv1.ActionIAMServiceLinkedRoleRead, iamv1.ActionIAMServiceLinkedRoleCreate,
			iamv1.ActionIAMRolePass, iamv1.ActionIAMWorkloadRoleBindingRevoke,
			iamv1.ActionManagedServiceInstallationRoleBind, iamv1.ActionManagedServiceInstallationRoleUnbind,
		}
	case iamv1.SystemPolicyServiceActivationAdministrator:
		actions = []iamv1.Action{
			iamv1.ActionManagedServiceDefinitionRead,
			iamv1.ActionManagedServiceActivationRead,
			iamv1.ActionManagedServiceActivationActivate,
		}
	default:
		return iamv1.PolicyVersion{}, ErrInvalidPolicyState
	}
	resources := make([]iamv1.PolicyResourceSelector, 0)
	seen := make(map[iamv1.ResourceKind]bool)
	for _, action := range actions {
		definition, known := iamv1.LookupActionDefinition(action)
		if !known || definition.AuthorityScope != scope {
			return iamv1.PolicyVersion{}, ErrInvalidPolicyState
		}
		if !seen[definition.ResourceKind] {
			resources = append(resources, iamv1.PolicyResourceSelector{Kind: definition.ResourceKind, Match: iamv1.PolicyResourceAnyInAuthority})
			seen[definition.ResourceKind] = true
		}
	}
	document := iamv1.PolicyDocument{LanguageVersion: iamv1.PolicyLanguageVersion, Scope: scope,
		Statements: []iamv1.PolicyStatement{{SID: "permissions", Effect: iamv1.PolicyAllow, Actions: actions, Resources: resources}}}
	compilation, err := iamv1.CompilePolicyDocument(document, profiles)
	if err != nil {
		return iamv1.PolicyVersion{}, ErrInvalidPolicyState
	}
	_, digest, err := iamv1.CanonicalizePolicyCompilation(document, compilation, profiles)
	if err != nil {
		return iamv1.PolicyVersion{}, ErrInvalidPolicyState
	}
	return iamv1.PolicyVersion{PolicyID: id, ID: iamv1.PolicyVersionID("version-" + digest[len("sha256:"):]), Document: document, ContentDigest: digest,
		ContractVersion: iamv1.PolicyVersionCompiledContract, Compilation: &compilation}, nil
}
